"""The normalised resource every collector produces and every analysis consumes."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

UNKNOWN_KEY = "$unknown"


def unknown(reason: str) -> dict[str, str]:
    """Marks a value the collector could not read, for example because a permission is missing.

    The policy engine treats the marker as "unknown" rather than guessing pass or fail.
    """
    return {UNKNOWN_KEY: reason}


def is_unknown(value: Any) -> bool:
    return isinstance(value, dict) and UNKNOWN_KEY in value


@dataclass(slots=True)
class Resource:
    uid: str  # ARN, Azure resource ID or GCP full resource name
    provider: str  # aws | azure | gcp
    type: str  # for example aws.s3.bucket
    name: str
    account_id: str
    region: str = "global"
    config: dict[str, Any] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Resource:
        return cls(**{k: data[k] for k in cls.__slots__ if k in data})

    def content_hash(self) -> str:
        """Identity of this configuration version. Volatile values must not be put in config."""
        body = json.dumps([self.name, self.region, self.config, self.tags], sort_keys=True, default=str)
        return hashlib.sha256(body.encode()).hexdigest()


@dataclass(slots=True)
class Snapshot:
    """Everything one collector run saw, plus the calls it was not allowed to make."""

    account_id: str
    provider: str
    resources: list[Resource]
    errors: list[dict[str, str]] = field(default_factory=list)
    # False when a listing call failed: resources that are missing may still exist, so none is treated as deleted.
    complete: bool = True
