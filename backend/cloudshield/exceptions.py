"""Accepted risks. Every exception has a reason and an end date; an expired one stops working by itself."""

from __future__ import annotations

from typing import Any

from .analysis.globs import covers
from .db import Database, stamp

MAX_DAYS = 365


def active_exceptions(db: Database, at: str | None = None) -> list[dict[str, Any]]:
    at = at or stamp()
    return db.all("SELECT * FROM exceptions WHERE revoked_at IS NULL AND created_at <= ? AND expires_at > ?", at, at)


def matching(exceptions: list[dict[str, Any]], policy: str, uid: str) -> dict[str, Any] | None:
    return next((e for e in exceptions if e["policy"] == policy and covers(e["resource_pattern"], uid)), None)
