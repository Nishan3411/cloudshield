"""Field-level difference between two configurations, for resource history and drift."""

from __future__ import annotations

from typing import Any


def diff(before: Any, after: Any, path: str = "") -> list[dict[str, Any]]:
    if isinstance(before, dict) and isinstance(after, dict):
        out = []
        for key in sorted(before.keys() | after.keys()):
            child = f"{path}.{key}" if path else key
            if key not in before:
                out.append({"path": child, "before": None, "after": after[key]})
            elif key not in after:
                out.append({"path": child, "before": before[key], "after": None})
            else:
                out += diff(before[key], after[key], child)
        return out
    return [] if before == after and type(before) is type(after) else [{"path": path, "before": before, "after": after}]
