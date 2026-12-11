"""Repository-wide publication trust for verified public Terraform snapshots."""
import json
from pathlib import Path
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from source_provenance import COMMIT, FILENAME, REPOSITORY

CATALOG = Path(__file__).with_name("public-source-repository.json")
VERSION = "public-source-locations-v2"


def trusted_repository(name, repository_id, catalog=None):
    try:
        policy = json.loads((CATALOG if catalog is None else catalog).read_bytes())
        return (set(policy) == {"schema_version", "enabled", "repository", "repository_id"}
                and policy["schema_version"] == "public-source-repository-v1"
                and policy["enabled"] is True and name == policy["repository"] == REPOSITORY
                and type(policy["repository_id"]) is int and type(repository_id) is int
                and policy["repository_id"] == repository_id)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def publicly_accessible(commit, repository_id, sources, opener=None):
    """Verify the repository and exact source bytes without any CI credential."""
    if (not isinstance(commit, str) or not COMMIT.fullmatch(commit) or not sources
            or not trusted_repository(REPOSITORY, repository_id)):
        return False
    if opener is None:
        opener = urllib.request.urlopen

    def get(url, limit):
        req = urllib.request.Request(url, headers={"User-Agent": "security-gate-public-source"})
        with opener(req, timeout=10) as response:
            return response.read(limit + 1)

    def check_file(item):
        name, expected = item
        return (FILENAME.fullmatch(name) and name != ".tf"
                and get(f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/terraform/{name}",
                        len(expected)) == expected)

    try:
        repository = json.loads(get(f"https://api.github.com/repos/{REPOSITORY}", 1_000_000))
        if (repository.get("full_name") != REPOSITORY or repository.get("id") != repository_id
                or repository.get("private") is not False or repository.get("visibility") != "public"):
            return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            return all(pool.map(check_file, sources.items()))
    except (OSError, ValueError, TypeError, AttributeError):
        return False
