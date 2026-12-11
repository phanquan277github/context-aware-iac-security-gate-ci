"""Resolve trusted GitHub metadata for an automatic Terraform push assessment."""
import re
from urllib.parse import urlencode

SIGNAL_PATH = ".github/workflows/security-gate-push.yml"
CONTEXT_STEP = "Mark workload context change"
# Known read-only signal used by branches before the context trigger was added.
LEGACY_SIGNAL_SHA256 = "6686a96d0fa9f56327e674286f55a28cf7885ba15b577008269fd5d3a4e2b75d"
SHA = re.compile(r"[0-9a-f]{40}")


def workload_branch(branch):
    return (isinstance(branch, str) and branch != "gh-pages"
            and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}", branch) is not None)


def source_identity(run, repository_id):
    branch, commit = run.get("head_branch"), run.get("head_sha")
    if (run.get("event") != "push" or run.get("path") != SIGNAL_PATH or run.get("conclusion") != "success"
            or type(repository_id) is not int or (run.get("head_repository") or {}).get("id") != repository_id
            or not workload_branch(branch) or not isinstance(commit, str) or not SHA.fullmatch(commit)
            or commit == "0" * 40):
        raise ValueError("Untrusted Terraform push signal")
    return branch, commit


def context_changed(fetch, run):
    number, attempt = run["id"], run["run_attempt"]
    if any(type(value) is not int or value <= 0 for value in (number, attempt)):
        raise ValueError("Invalid push signal run or attempt")
    jobs = fetch(f"actions/runs/{number}/attempts/{attempt}/jobs")
    if len(jobs["jobs"]) != 1:
        raise ValueError("Expected a single push signal job")
    job = jobs["jobs"][0]
    steps = [step for step in job["steps"] if step["name"] == CONTEXT_STEP]
    if (job["name"] != "signal" or job["run_attempt"] != attempt or job["head_sha"] != run["head_sha"]
            or job["conclusion"] != "success" or len(steps) != 1
            or steps[0]["conclusion"] not in {"success", "skipped"}):
        raise ValueError("Could not verify the context-change step of the exact push signal")
    return steps[0]["conclusion"] == "success"


def has_eligible_pr(fetch, repo, branch, commit):
    """Prefer the official PR lane only when it can assess this exact head."""
    if branch == "main":
        return False
    owner = repo["full_name"].split("/", 1)[0]
    query = urlencode({"state": "open", "base": "main", "head": f"{owner}:{branch}", "per_page": 100})
    for pr in fetch("pulls?" + query):
        number = pr["number"]
        head, base = pr["head"], pr["base"]
        if (type(number) is not int or number <= 0 or pr["state"] != "open"
                or head["ref"] != branch or head["sha"] != commit or base["ref"] != "main"
                or any((side.get("repo") or {}).get("id") != repo["id"] for side in (head, base))):
            continue
        # GitHub caps the PR files API. An inconclusive lookup leaves the push lane available.
        for page in range(1, 31):
            files = fetch(f"pulls/{number}/files?per_page=100&page={page}")
            if any(file["filename"].startswith("terraform/") for file in files):
                return True
            if len(files) < 100:
                break
    return False
