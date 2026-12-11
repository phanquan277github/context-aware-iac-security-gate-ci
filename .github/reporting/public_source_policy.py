"""Repository-wide publication trust for verified public Terraform snapshots."""
import json
from pathlib import Path
import urllib.request
from urllib.error import HTTPError, URLError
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


def public_repository(metadata):
    return (isinstance(metadata, dict) and trusted_repository(metadata.get("full_name"), metadata.get("id"))
            and metadata.get("private") is False and metadata.get("visibility", "public") == "public")


def publicly_accessible(commit, repository_id, sources, opener=None):
    """Verify the exact source bytes without any CI credential."""
    if (not isinstance(commit, str) or not COMMIT.fullmatch(commit) or not sources
            or not trusted_repository(REPOSITORY, repository_id)):
        return False
    if opener is None:
        opener = urllib.request.urlopen

    def get(url, limit):
        req = urllib.request.Request(url, headers={"User-Agent": "security-gate-public-source"})
        for attempt in range(2):
            try:
                with opener(req, timeout=10) as response:
                    return response.read(limit + 1)
            except HTTPError as error:
                if attempt or error.code not in (429, 500, 502, 503, 504):
                    raise
            except (TimeoutError, URLError):
                if attempt:
                    raise

    def check_file(item):
        name, expected = item
        return (FILENAME.fullmatch(name) and name != ".tf"
                and get(f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/terraform/{name}",
                        len(expected)) == expected)

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            return all(pool.map(check_file, sources.items()))
    except (OSError, ValueError, TypeError, AttributeError):
        return False
