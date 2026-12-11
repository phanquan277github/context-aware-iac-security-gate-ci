"""CI metadata for the frozen D-039 business-context inputs."""
import base64
from hashlib import sha1
import re

from push_assessment import workload_branch

KEYS = ("environment", "asset_criticality", "data_sensitivity")
DOMAINS = (("dev", "prod"), ("low", "high"), ("low", "high"))
PROFILES = {
    ("dev", "low", "low"): "CTX01",
    ("dev", "low", "high"): "CTX02",
    ("dev", "high", "low"): "CTX03",
    ("dev", "high", "high"): "CTX04",
    ("prod", "low", "low"): "CTX05",
    ("prod", "low", "high"): "CTX06",
    ("prod", "high", "low"): "CTX07",
    ("prod", "high", "high"): "CTX08",
}
SOURCES = {
    "automatic_push": "trusted_workload_config",
    "automatic_pr": "trusted_workload_config",
    "on_demand_pr": "dispatch_parameters",
    "fixture": "trusted_fixture_profile",
}
EXPERIMENT = "workload_branch_experiment"
CONFIG = "config/business-context.json"
VERSION = "ci5c-context-v1"


def values(document):
    if not isinstance(document, dict) or set(document) != set(KEYS):
        raise ValueError("Expected exactly the three D-039 context keys")
    result = tuple(document[key] for key in KEYS)
    if any(value not in domain for value, domain in zip(result, DOMAINS)):
        raise ValueError("Unsupported D-039 business context value")
    return result


def configuration_bytes(fetch, revision):
    """Read bounded regular config bytes from a pinned Git commit."""
    def tree_entry(tree, name):
        response = fetch(f"git/trees/{tree}")
        if response["truncated"] is not False:
            raise ValueError("Incomplete Git tree for workload context")
        entries = [entry for entry in response["tree"] if entry["path"] == name]
        if len(entries) != 1 or not re.fullmatch(r"[0-9a-f]{40}", entries[0]["sha"]):
            raise ValueError("Missing or invalid workload context path")
        return entries[0]

    directory, name = CONFIG.split("/")
    root = tree_entry(revision, directory)
    if (root["type"], root["mode"]) != ("tree", "040000"):
        raise ValueError("Expected a Git directory for workload context")
    entry = tree_entry(root["sha"], name)
    size = entry.get("size")
    if ((entry["type"], entry["mode"]) not in {("blob", "100644"), ("blob", "100755")}
            or type(size) is not int or not 0 < size <= 4096):
        raise ValueError("Workload context must be a bounded regular JSON blob")
    blob = fetch(f"git/blobs/{entry['sha']}")
    if blob["sha"] != entry["sha"] or blob["size"] != size or blob["encoding"] != "base64":
        raise ValueError("Workload context blob metadata mismatch")
    data = base64.b64decode("".join(blob["content"].splitlines()), validate=True)
    if len(data) != size or sha1(f"blob {size}\0".encode() + data, usedforsecurity=False).hexdigest() != entry["sha"]:
        raise ValueError("Workload context bytes differ from the Git object")
    return data


def provenance(kind, revision, *, config_sha=None, expected_head=None, source_branch=None, experimental=False):
    result = dict(schema_version=VERSION, assessment_type=kind, context_source=SOURCES[kind],
                control_revision=revision, configuration_sha256=config_sha, expected_head_sha=expected_head)
    if kind == "automatic_push":
        result["source_branch"] = source_branch
        if experimental:
            result.update(context_source=EXPERIMENT, configuration_revision=expected_head)
    return result


def validate_provenance(info, context, profile, *, pr_number, input_commit, event):
    if not isinstance(info, dict):
        raise ValueError("Missing context provenance object")
    kind = info.get("assessment_type")
    if kind not in SOURCES:
        raise ValueError("Invalid assessment type")
    revision = info.get("control_revision")
    config_sha = info.get("configuration_sha256")
    expected = info.get("expected_head_sha")
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Invalid context control revision")
    branch = info.get("source_branch")
    experimental = info.get("context_source") == EXPERIMENT
    if info != provenance(kind, revision, config_sha=config_sha, expected_head=expected, source_branch=branch,
                          experimental=experimental):
        raise ValueError("Unexpected context provenance fields")
    if profile != PROFILES[values(context)]:
        raise ValueError("Business context/profile mismatch")
    if kind == "automatic_push":
        valid = (event == "workflow_run" and pr_number is None and workload_branch(branch)
                 and (not experimental or branch != "main")
                 and isinstance(expected, str) and re.fullmatch(r"[a-f0-9]{40}", expected)
                 and expected == input_commit and isinstance(config_sha, str) and re.fullmatch(r"[a-f0-9]{64}", config_sha))
    elif kind == "automatic_pr":
        valid = (event == "workflow_run" and type(pr_number) is int and pr_number > 0 and expected is None
                 and isinstance(config_sha, str) and re.fullmatch(r"[a-f0-9]{64}", config_sha))
    elif kind == "on_demand_pr":
        valid = (event == "workflow_dispatch" and type(pr_number) is int and pr_number > 0 and config_sha is None
                 and isinstance(expected, str) and re.fullmatch(r"[a-f0-9]{40}", expected)
                 and expected == input_commit)
    else:
        valid = (event == "workflow_dispatch" and pr_number is None and config_sha is None and expected is None
                 and input_commit == revision and profile in {"CTX01", "CTX08"})
    if not valid:
        raise ValueError("Context provenance does not match the assessment")
