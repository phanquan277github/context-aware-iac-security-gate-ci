"""Source location checks shared by Authorized Report and approved public reports."""
from hashlib import sha256
import json
import re
from urllib.parse import quote

SOURCE_REPOSITORY = "https://github.com/phanquan277github/context-aware-iac-security-gate-ci"
REPOSITORY = "phanquan277github/context-aware-iac-security-gate-ci"
FILENAME = re.compile(r"[A-Za-z0-9_.-]+\.tf")
COMMIT = re.compile(r"[0-9a-f]{40}")
ADDRESS = re.compile(r"(aws_[a-z0-9_]+)\.([A-Za-z_][A-Za-z0-9_-]{0,127})(?:\[(?:0|[1-9][0-9]{0,11})\])?")
LOCATION_FIELDS = ("resource", "source_path", "line_start", "line_end")


def valid_span(item):
    name, start, end = item.get("source_path"), item.get("line_start"), item.get("line_end")
    return (isinstance(name, str) and len(name) <= 255 and name != ".tf" and FILENAME.fullmatch(name)
            and type(start) is int and type(end) is int and 1 <= start <= end <= 2**20)


def source_link(commit, item):
    if not isinstance(commit, str) or not COMMIT.fullmatch(commit) or not valid_span(item):
        raise ValueError("Invalid pinned source location")
    name = quote(item["source_path"], safe="")
    return f"{SOURCE_REPOSITORY}/blob/{commit}/terraform/{name}#L{item['line_start']}-L{item['line_end']}"


def source_links(document, commit, line_counts):
    links = {}
    for row in document["ranked_supported_findings"] + document["unsupported_findings"]:
        name = row["source_path"]
        key = row["finding_id"]
        if key in links:
            raise ValueError("Duplicate finding identity")
        if not valid_span(row) or name not in line_counts or row["line_end"] > line_counts[name]:
            raise ValueError("Finding span does not match the scanned Git blob")
        links[key] = source_link(commit, row)
    return links


def public_address(item, resource_type):
    address = item.get("resource")
    match = ADDRESS.fullmatch(address) if isinstance(address, str) else None
    return match if match and match[1] == resource_type else None


def location_finding_id(check_id, item):
    # Frozen Gate identity for findings with a unique source key. Findings needing
    # scanner evidence to disambiguate keep their locations private.
    key = dict(check_id=check_id, resource_identity=item["resource"], relative_source_path=item["source_path"],
               line_start=item["line_start"], line_end=item["line_end"])
    return sha256(json.dumps(key, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                             allow_nan=False).encode()).hexdigest()


def matches_public_resource(item, resource_type, files):
    """Confirm the reviewed root-resource address starts at its declaration in the scanned blob."""
    match = public_address(item, resource_type)
    if not match or not valid_span(item) or item["source_path"] not in files:
        return False
    lines = files[item["source_path"]].splitlines()
    if item["line_end"] > len(lines):
        return False
    declaration = lines[item["line_start"] - 1].decode("utf-8", errors="replace")
    resource_type, name = map(re.escape, match.groups())
    return bool(re.match(rf'^\s*resource\s+"{resource_type}"\s+"{name}"\s*\{{', declaration))
