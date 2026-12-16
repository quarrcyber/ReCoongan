"""Summarize a local CloudFront export without retaining its identifiers or secrets."""

import json
from dataclasses import dataclass
from pathlib import Path


MAX_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class EdgeConfig:
    provider: str
    distribution_enabled: bool
    web_acl: str
    cache_behaviors: int
    function_associations: int | None
    lambda_associations: int | None
    enforcement_verified: bool = False


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate fields in the configuration JSON.")
        result[key] = value
    return result


def _entries(group, field):
    if isinstance(group, dict):
        items = group.get("Items", [])
        quantity = group.get("Quantity")
        if (type(quantity) is int and isinstance(items, list) and len(items) == quantity
                and all(isinstance(item, dict) for item in items)):
            return items
    raise ValueError(f"Invalid CloudFront {field} collection.")


def _associations(behaviors, field):
    total = 0
    complete = True
    for behavior in behaviors:
        if field not in behavior:
            complete = False
        else:
            total += len(_entries(behavior[field], field))
    # An omitted collection is not evidence that the count is zero.
    return total if complete else None


def read_edge_config(path: Path) -> EdgeConfig:
    """Read AWS GetDistributionConfig or GetDistribution JSON only."""
    if path.drive.startswith("\\\\") or not path.is_file():
        raise ValueError("Provide a local CloudFront JSON file.")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Configuration must be 2 MiB or smaller.")
    try:
        document = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_fields)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Expected valid UTF-8 JSON.") from exc
    if not isinstance(document, dict) or ("Distribution" in document and "DistributionConfig" in document):
        raise ValueError("Expected one CloudFront distribution export.")
    envelope = document.get("Distribution", document)
    config = envelope.get("DistributionConfig") if isinstance(envelope, dict) else None
    if not (isinstance(config, dict) and isinstance(config.get("Enabled"), bool)
            and isinstance(config.get("Origins"), dict)
            and isinstance(config.get("DefaultCacheBehavior"), dict)):
        raise ValueError("Expected CloudFront DistributionConfig with Enabled, Origins and DefaultCacheBehavior.")

    acl = config.get("WebACLId")
    if acl is not None and not isinstance(acl, str):
        raise ValueError("Invalid CloudFront WebACLId.")
    acl_status = "unknown" if acl is None else ("declared" if acl.strip() else "empty")
    behaviors = [config["DefaultCacheBehavior"]]
    if "CacheBehaviors" in config:
        behaviors.extend(_entries(config["CacheBehaviors"], "CacheBehaviors"))
    return EdgeConfig(
        provider="Amazon CloudFront",
        distribution_enabled=config["Enabled"],
        web_acl=acl_status,
        cache_behaviors=len(behaviors),
        function_associations=_associations(behaviors, "FunctionAssociations"),
        lambda_associations=_associations(behaviors, "LambdaFunctionAssociations"),
    )
