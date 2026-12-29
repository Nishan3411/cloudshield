"""Chooses the collector for an account."""

from __future__ import annotations

import re
from typing import Any

from .collectors.base import CollectorError
from .db import Database
from .demo import demo_snapshot
from .model import Snapshot
from .settings import Settings

_PATTERNS = {
    "region": re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$"),
    "role_arn": re.compile(r"^arn:aws[\w-]*:iam::\d{12}:role/[\w+=,.@/-]{1,500}$"),
    "profile": re.compile(r"^[\w.-]{1,64}$"),
    "external_id": re.compile(r"^[\w+=,.@:/-]{2,200}$"),
    "subscription_id": re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"),
    "project_id": re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$"),
}
FIELDS = {"aws": ("regions", "role_arn", "external_id", "profile"), "azure": ("subscription_id",), "gcp": ("project_id",)}


def validate_options(provider: str, options: dict[str, Any]) -> dict[str, Any]:
    """Only references to credentials are accepted (a role, a profile name). Keys are never stored."""
    extra = set(options) - set(FIELDS[provider])
    if extra:
        raise ValueError(f"Unknown setting: {', '.join(sorted(extra))}")
    clean = {k: v for k, v in options.items() if v not in (None, "", [])}
    if provider == "aws":
        regions = clean.get("regions")
        if not isinstance(regions, list) or not 1 <= len(regions) <= 30 or not all(isinstance(r, str) and _PATTERNS["region"].match(r) for r in regions):
            raise ValueError("Give at least one AWS region, for example eu-west-1")
    for key in ("role_arn", "profile", "external_id", "subscription_id", "project_id"):
        if key in clean and not (isinstance(clean[key], str) and _PATTERNS[key].match(clean[key])):
            raise ValueError(f"{key} has an unexpected format")
    required = {"azure": "subscription_id", "gcp": "project_id"}.get(provider)
    if required and required not in clean:
        raise ValueError(f"{required} is required")
    return clean


def make_collect(db: Database, settings: Settings):
    def collect(account: dict[str, Any]) -> Snapshot:
        provider, options = account["provider"], account["options"]
        if account["mode"] == "demo":
            return demo_snapshot(provider, [(r["uid"], r["policy"]) for r in db.all("SELECT uid, policy FROM demo_fixes ORDER BY applied_at")])
        if not settings.live:
            raise CollectorError("Live collection is off. Set CLOUDSHIELD_ENABLE_LIVE=true to allow it.")
        # The SDKs are large, so they are only loaded when an account needs them.
        try:
            if provider == "aws":
                from .collectors.aws import AwsCollector

                return AwsCollector(options["regions"], profile=options.get("profile"), role_arn=options.get("role_arn"), external_id=options.get("external_id"), endpoint_url=settings.aws_endpoint_url).collect()
            if provider == "azure":
                from .collectors.azure import AzureCollector

                return AzureCollector(options["subscription_id"]).collect()
            from .collectors.gcp import GcpCollector

            return GcpCollector(options["project_id"]).collect()
        except CollectorError:
            raise
        except Exception as exc:
            raise CollectorError(f"{type(exc).__name__}: {exc}"[:300]) from exc

    return collect
