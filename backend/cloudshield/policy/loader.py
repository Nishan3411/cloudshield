"""Loads the policy pack: YAML files under policies/<provider>/."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .expr import evaluate, failing_facts, validate
from .ternary import Tri

SEVERITIES = ("critical", "high", "medium", "low")
CATEGORIES = ("storage", "identity", "network", "compute", "database", "logging", "encryption")
REQUIRED = ("id", "title", "resource", "severity", "category", "rationale", "remediation", "check", "tests")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Policy:
    id: str
    title: str
    provider: str
    resource: str
    severity: str
    category: str
    rationale: str
    remediation: dict[str, str]
    check: dict[str, Any]
    when: dict[str, Any] | None = None
    frameworks: dict[str, list[str]] = field(default_factory=dict)
    tests: dict[str, Any] = field(default_factory=dict)

    def evaluate(self, config: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        """Returns (pass | fail | unknown | not_applicable, evidence)."""
        gate = Tri.TRUE if self.when is None else evaluate(self.when, config)
        if gate is Tri.FALSE:
            return "not_applicable", []
        result = evaluate(self.check, config)
        if result is Tri.TRUE:
            return "pass", []
        if gate is Tri.UNKNOWN or result is Tri.UNKNOWN:
            return "unknown", []
        return "fail", failing_facts(self.check, config)

    def public_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("id", "title", "provider", "resource", "severity", "category", "rationale", "remediation", "frameworks")}


def _build(raw: dict[str, Any], provider: str, source: Path) -> Policy:
    missing = [k for k in REQUIRED if k not in raw]
    if missing:
        raise PolicyError(f"{source.name}: {raw.get('id', '?')} is missing {', '.join(missing)}")
    if raw["severity"] not in SEVERITIES or raw["category"] not in CATEGORIES:
        raise PolicyError(f"{source.name}: {raw['id']} has an unknown severity or category")
    if not raw["resource"].startswith(provider + "."):
        raise PolicyError(f"{source.name}: {raw['id']} targets {raw['resource']}, which is not a {provider} type")
    if not {"pass", "fail"} <= set(raw["tests"]):
        raise PolicyError(f"{source.name}: {raw['id']} needs a passing and a failing test")
    if "summary" not in raw["remediation"]:
        raise PolicyError(f"{source.name}: {raw['id']} needs a remediation summary")
    try:
        validate(raw["check"])
        if raw.get("when"):
            validate(raw["when"])
    except ValueError as exc:
        raise PolicyError(f"{source.name}: {raw['id']}: {exc}") from exc
    known = {k: raw[k] for k in (*REQUIRED, "when", "frameworks") if k in raw}
    return Policy(provider=provider, **known)


@lru_cache(maxsize=4)
def load_policies(directory: Path) -> tuple[Policy, ...]:
    policies: list[Policy] = []
    for provider in ("aws", "azure", "gcp"):
        for path in sorted((directory / provider).glob("*.yaml")):
            for raw in yaml.safe_load(path.read_text())["policies"]:
                policies.append(_build(raw, provider, path))
    ids = [p.id for p in policies]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise PolicyError(f"duplicate policy ids: {sorted(duplicates)}")
    if not policies:
        raise PolicyError(f"no policies found under {directory}")
    return tuple(policies)
