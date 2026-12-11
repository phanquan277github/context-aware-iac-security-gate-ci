"""Opt-in location disclosure for exact reviewed public Terraform snapshots."""
import json
from pathlib import Path
import re
import urllib.request

from source_provenance import COMMIT, REPOSITORY

CATALOG = Path(__file__).with_name("public-source-approvals.json")
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = "public-source-locations-v1"


def is_approved(commit, artifact_digest, catalog=None):
    catalog = CATALOG if catalog is None else catalog
    try:
        policy = json.loads(catalog.read_bytes())
        approved = policy["approved_snapshots"]
        if (policy["schema_version"] != VERSION or set(policy) != {"schema_version", "approved_snapshots"}
                or not isinstance(approved, list)):
            return False
        seen = {}
        for item in approved:
            sha, digest = item["scanned_commit_sha"], item["terraform_artifact_sha256"]
            if (set(item) != {"scanned_commit_sha", "terraform_artifact_sha256"} or not COMMIT.fullmatch(sha)
                    or not SHA256.fullmatch(digest) or sha in seen):
                return False
            seen[sha] = digest
        return bool(artifact_digest and seen.get(commit) == artifact_digest)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def publicly_accessible(commit, opener=None):
    """Use the anonymous API, so access via a CI token cannot justify public disclosure."""
    if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
        return False
    if opener is None:
        opener = urllib.request.urlopen
    try:
        def get(path):
            req = urllib.request.Request(
                f"https://api.github.com/repos/{REPOSITORY}{path}",
                headers={"Accept": "application/vnd.github+json", "User-Agent": "security-gate-public-source"},
            )
            with opener(req, timeout=10) as response:
                return json.loads(response.read(1_000_000))
        repository = get("")
        return (repository.get("full_name") == REPOSITORY and repository.get("private") is False
                and repository.get("visibility") == "public" and get(f"/commits/{commit}").get("sha") == commit)
    except (OSError, ValueError, TypeError, AttributeError):
        return False
