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


V2_LOCATION_FIELDS = (*LOCATION_FIELDS, "resource_type", "instance_key_redacted")
ADDRESS_PARTS = re.compile(
    r'(data\.)?(aws_[a-z0-9_]{1,110})\.([A-Za-z_][A-Za-z0-9_-]{0,127})(?:\[([^\r\n]{1,256})\])?'
)
FACTOR = re.compile(r"\b(count|for_each)\s*=")
CREDENTIAL_LIKE = re.compile(
    r"(?i)(password|passwd|secret|credential|access.?key|api.?key|private.?key|token|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|[0-9]{12}|[a-z0-9]{28,})"
)


def safe_public_location(item):
    if not valid_span(item) or CREDENTIAL_LIKE.search(item["source_path"]):
        return False
    address = item.get("resource")
    match = ADDRESS_PARTS.fullmatch(address) if isinstance(address, str) else None
    if not match:
        return False
    _, kind, label, index = match.groups()
    masked = item.get("instance_key_redacted")
    return (kind == item.get("resource_type") and not CREDENTIAL_LIKE.search(label)
            and type(masked) is bool
            and (index is None or not masked and re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", index)))


def source_declaration(item, files):
    """Read only the matching text span at the verified scan location."""
    if not safe_public_location(item) or item["source_path"] not in files:
        return None
    lines = files[item["source_path"]].splitlines()
    if item["line_end"] > len(lines):
        return None
    span = b"\n".join(lines[item["line_start"] - 1:item["line_end"]]).decode("utf-8", errors="replace")
    data, kind, label, _ = ADDRESS_PARTS.fullmatch(item["resource"]).groups()
    block = "data" if data else "resource"
    kind, label = map(re.escape, (kind, label))
    # Use the scanner's declaration location. Reject a name inferred from a reference or comment.
    if not re.match(rf'^\s*{block}\s+(?:"{kind}"|{kind})\s+(?:"{label}"|{label})\s*\{{', span):
        return None
    return frozenset(FACTOR.findall(span))


def disclose_location(row, files):
    raw = row.get("resource")
    addr = ADDRESS_PARTS.fullmatch(raw) if isinstance(raw, str) else None
    if (not addr or not valid_span(row)
            or location_finding_id(row["check_id"], row) != row["finding_id"]):
        return None
    data, kind, label, index = addr.groups()
    if row.get("resource_type") != kind:
        return None
    item = {key: row[key] for key in ("source_path", "line_start", "line_end")}
    item.update(resource=f"{data or ''}{kind}.{label}", resource_type=kind, instance_key_redacted=False)
    factors = source_declaration(item, files)
    if factors is None:
        return None
    if index is not None:
        if factors == {"count"} and re.fullmatch(r"(?:0|[1-9][0-9]{0,5})", index):
            item["resource"] = raw
        elif "for_each" in factors:
            item["instance_key_redacted"] = True
        else:
            return None
    return item


def matches_snapshot_location(item, files):
    factors = source_declaration(item, files)
    if factors is None:
        return False
    if item["instance_key_redacted"]:
        return "for_each" in factors
    return "[" not in item["resource"] or factors == {"count"}
