"""Export a private HTML report from a verified workload Gate execution."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent / "publishing")]
import ci_gate as gate
from generate_report import EXEC_SCHEMA, public_result
from records import ARCHIVE, MODEL_ID, RUNTIME
from render import SOURCE_REPOSITORY, html_report


def local_path(path):
    absolute = path.absolute()
    gate.require(".." not in absolute.parts and not any(p.is_symlink() for p in (absolute, *absolute.parents)),
                 "Symlink or traversal in local report path")
    return absolute


def checksummed(path):
    data = gate.regular(path, 16 * 1024 * 1024)
    checksum = gate.sha(data)
    sidecar = local_path(path.with_suffix(".json.sha256"))
    gate.require(gate.regular(sidecar, 128) == f"{checksum}  {path.name}\n".encode(),
                 f"Incorrect checksum for {path.name}")
    return checksum, gate.strict_json(data)


def source_links(document, commit, line_counts):
    links = {}
    for row in document["ranked_supported_findings"] + document["unsupported_findings"]:
        name, start, end = row["source_path"], row["line_start"], row["line_end"]
        gate.require(row["finding_id"] not in links, "Duplicate finding identity")
        gate.require(type(start) is int and type(end) is int and name in line_counts
                     and 1 <= start <= end <= line_counts[name], "Finding span does not match the scanned Git blob")
        links[row["finding_id"]] = f"{SOURCE_REPOSITORY}/blob/{commit}/terraform/{quote(name, safe='')}#L{start}-L{end}"
    return links


def verify_execution(execution, source):
    commit = execution["scanned_commit_sha"]
    code = execution["gate_exit_code"]
    gate.require(execution["schema_version"] == EXEC_SCHEMA and execution["enforcement"] == "ADVISORY_ONLY"
                 and execution["execution_origin"] in {"github_actions", "local_preview"}
                 and type(code) is int and code in (0, 10)
                 and gate.EXIT[code] == execution["gate_status"] == execution["wrapper_status"]
                 and code == execution["process_exit_code"] == execution["wrapper_exit_code"]
                 and execution["scan_complete"] is True and execution["failure_stage"] is None
                 and isinstance(commit, str) and gate.SHA40.fullmatch(commit) and commit == execution["input_commit_sha"],
                 "Expected a complete, verified workload execution and its scanned commit")
    for field, expected in (("release_id", gate.RELEASE_ID), ("manifest_sha256", gate.MANIFEST_SHA),
                            ("model_sha256", gate.MODEL_SHA), ("deployment_model_id", MODEL_ID),
                            ("model_trust_status", "verified"), ("runtime_archive_sha256", ARCHIVE),
                            ("trusted_runtime_commit_sha", RUNTIME)):
        gate.require(execution[field] == expected, f"Unexpected {field}")
    provenance = execution["context_provenance"]
    context = execution["business_context"]
    profile = execution["context_profile_id"]
    gate.bc.validate_provenance(provenance, context, profile, pr_number=execution["pr_number"],
                                input_commit=commit, event=execution["trigger_event"])
    gate.require(provenance["assessment_type"] != "fixture", "Expected a workload under terraform/")
    if provenance["context_source"] == "trusted_workload_config":
        config = gate.git(source, "show", f"{provenance['control_revision']}:{gate.bc.CONFIG}")
        gate.require(gate.sha(config) == provenance["configuration_sha256"] and gate.strict_json(config) == context,
                     "Business context differs from the recorded control revision")
    return commit, code, profile, gate.bc.values(context)


def export(raw, execution_path, bundle, source, output):
    gate.require(os.environ.get("GITHUB_ACTIONS") != "true", "Authorized export is for offline local use only")
    raw, execution_path, bundle, source, output = map(local_path, (raw, execution_path, bundle, source, output))
    gate.require(raw.name == "gate.json" and execution_path.name == "execution.json",
                 "Expected the original gate.json and execution.json with sidecars")
    gate.require(output.suffix.lower() == ".html" and output.parent.is_dir(), "Expected a new local HTML file")
    gate.require(not any((p / ".git").exists() for p in output.parents), "Output must be outside Git worktrees")

    execution_digest, execution = checksummed(execution_path)
    commit, code, profile, context = verify_execution(execution, source)
    checksum, document = gate.verified_document(bundle, raw.parent, code, profile, context)
    counts, complete = gate.result_counts(document)
    gate.require(checksum == execution["gate_json_sha256"] and complete and counts == execution["counts"]
                 and document["model_provenance"]["trust_status"] == "verified",
                 "Gate JSON does not match the verified execution")
    # The validated release package supplies the same Terraform artifact identity used by Gate.
    from scripts.prototype_v1.normalization_identity import artifact_id
    with tempfile.TemporaryDirectory() as temporary:
        staged = Path(temporary) / "source"
        gate.prepare_input(source, commit, staged)
        digest, names = artifact_id(staged)
        gate.require(digest == execution["terraform_artifact_sha256"] == document["input"]["artifact_sha256"]
                     and names == document["input"]["terraform_files"],
                     "Terraform artifact does not match the scanned commit")
        line_counts = {name: len((staged / name).read_bytes().splitlines()) for name in names}
        links = source_links(document, commit, line_counts)

    result = public_result(document, checksum)
    for group in ("ranked_supported_findings", "unsupported_findings"):
        original = {row["finding_id"]: row for row in document[group]}
        for row in result[group]:
            raw_row = original[row["finding_id"]]
            row.update({key: raw_row[key] for key in ("check_name", "resource_type", "resource", "source_path",
                                                       "line_start", "line_end")})
    html = html_report(execution, result, execution_digest, None, authorized_links=links)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(output, flags, 0o600), "w", encoding="utf-8") as stream:
        stream.write(html)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gate", type=Path, required=True, help="original gate.json next to gate.json.sha256")
    parser.add_argument("--execution", type=Path, required=True, help="matching execution.json next to its checksum")
    parser.add_argument("--bundle", type=Path, required=True, help="unpacked, verified CI release")
    parser.add_argument("--source", type=Path, default=HERE.parent.parent, help="checkout at the scanned commit")
    parser.add_argument("--output", type=Path, required=True, help="new private HTML file outside Git worktrees")
    args = parser.parse_args()
    try:
        export(args.gate, args.execution, args.bundle, args.source, args.output)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, ImportError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Authorized report rejected: {error}\n")
    print(args.output)


if __name__ == "__main__":
    main()
