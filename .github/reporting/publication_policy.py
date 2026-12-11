"""Historical base projection. New resource metadata uses verified source locations."""
import json
from pathlib import Path
import re

PRIVATE_FIELDS = ("check_name", "resource", "source_path", "line_start", "line_end")


def load_resource_types(path):
    catalog = json.loads(path.read_bytes())
    types = catalog.get("resource_types") if isinstance(catalog, dict) else None
    if (not isinstance(types, list) or not types
            or catalog.get("schema_version") != "public-resource-types-v1"
            or set(catalog) != {"schema_version", "resource_types"}
            or any(not isinstance(item, str) or not re.fullmatch(r"aws_[a-z0-9_]+", item) for item in types)
            or types != sorted(set(types))):
        raise ValueError("Invalid public resource-type catalog")
    return frozenset(types)


PUBLIC_RESOURCE_TYPES = load_resource_types(Path(__file__).with_name("public-resource-types.json"))


def public_resource_type(value):
    return value if isinstance(value, str) and value in PUBLIC_RESOURCE_TYPES else None
