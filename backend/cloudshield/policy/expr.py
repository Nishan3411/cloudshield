"""Evaluator for the check expressions in policies/*.yaml.

The Go IaC scanner implements the same language (scanner/internal/expr). Both are held to the
vectors in policies/conformance/expressions.json, so a rule means the same thing for a running
bucket and for the Terraform that would create one.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from ..model import is_unknown
from .ternary import Tri, all_of, any_of

MISSING = object()
COMPARISONS = {"eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "contains", "not_contains", "matches", "empty", "exists"}


class ExpressionError(ValueError):
    pass


def lookup(data: Any, path: str) -> Any:
    """Follows a dotted path. Returns MISSING when a step is absent or could not be read."""
    if path in (".", "@"):
        return MISSING if is_unknown(data) else data
    current = data
    for step in path.split("."):
        if is_unknown(current):
            return MISSING
        if current is None:
            return None  # the parent is known to be unset, so the child is known to be unset
        if not isinstance(current, dict) or step not in current:
            return MISSING
        current = current[step]
    return MISSING if is_unknown(current) else current


@lru_cache(maxsize=512)
def _regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False  # Python says True == 1; the policy language does not
    return a == b


def _compare(op: str, actual: Any, expected: Any) -> bool:
    match op:
        case "eq":
            return _equal(actual, expected)
        case "ne":
            return not _equal(actual, expected)
        case "in":
            return any(_equal(actual, e) for e in expected)
        case "not_in":
            return not any(_equal(actual, e) for e in expected)
        case "gt" | "gte" | "lt" | "lte":
            if not (_is_number(actual) and _is_number(expected)):
                return False
            return {"gt": actual > expected, "gte": actual >= expected, "lt": actual < expected, "lte": actual <= expected}[op]
        case "contains":
            if isinstance(actual, str):
                return isinstance(expected, str) and expected in actual
            return isinstance(actual, list) and any(_equal(a, expected) for a in actual)
        case "not_contains":
            return not _compare("contains", actual, expected)
        case "matches":
            return isinstance(actual, str) and _regex(expected).search(actual) is not None
        case "empty":
            return (actual is None or actual == "" or actual == [] or actual == {}) == expected
        case "exists":
            return (actual is not None) == expected
    raise ExpressionError(f"unknown operator {op!r}")


def evaluate(expr: dict[str, Any], data: Any) -> Tri:
    if "all" in expr:
        return all_of(evaluate(e, data) for e in expr["all"])
    if "any" in expr:
        return any_of(evaluate(e, data) for e in expr["any"])
    if "not" in expr:
        return evaluate(expr["not"], data).negate()

    value = lookup(data, expr["path"])
    if value is MISSING:
        return Tri.UNKNOWN
    if "every" in expr or "some" in expr:
        if value is None:
            value = []
        if not isinstance(value, list):
            return Tri.FALSE
        inner = expr.get("every") or expr["some"]
        results = [Tri.UNKNOWN if is_unknown(item) else evaluate(inner, item) for item in value]
        return all_of(results) if "every" in expr else any_of(results)

    op = next((k for k in expr if k != "path"), None)
    if op not in COMPARISONS:
        raise ExpressionError(f"unknown operator in {expr!r}")
    return Tri.of(_compare(op, value, expr[op]))


def validate(expr: Any) -> None:
    """Rejects malformed expressions when policies are loaded, not in the middle of a scan."""
    if not isinstance(expr, dict) or not expr:
        raise ExpressionError(f"expression must be a mapping, got {expr!r}")
    for combinator in ("all", "any"):
        if combinator in expr:
            if len(expr) != 1 or not isinstance(expr[combinator], list) or not expr[combinator]:
                raise ExpressionError(f"{combinator!r} needs a non-empty list and no sibling keys")
            for child in expr[combinator]:
                validate(child)
            return
    if "not" in expr:
        if len(expr) != 1:
            raise ExpressionError("'not' cannot have sibling keys")
        return validate(expr["not"])
    keys = set(expr) - {"path"}
    if "path" not in expr or len(keys) != 1:
        raise ExpressionError(f"expected a path and exactly one operator in {expr!r}")
    op = keys.pop()
    if op in ("every", "some"):
        return validate(expr[op])
    if op not in COMPARISONS:
        raise ExpressionError(f"unknown operator {op!r}")
    if op in ("in", "not_in") and not isinstance(expr[op], list):
        raise ExpressionError(f"{op!r} needs a list")
    if op in ("empty", "exists") and not isinstance(expr[op], bool):
        raise ExpressionError(f"{op!r} needs true or false")
    if op == "matches":
        _regex(expr[op])


def failing_facts(expr: dict[str, Any], data: Any) -> list[dict[str, Any]]:
    """The comparisons that made an expression false, used as evidence on a finding."""
    if evaluate(expr, data) is not Tri.FALSE:
        return []
    if "all" in expr:
        return [f for e in expr["all"] for f in failing_facts(e, data)]
    if "any" in expr:
        return [f for e in expr["any"] for f in failing_facts(e, data)]
    if "not" in expr:
        return _true_facts(expr["not"], data)
    value = lookup(data, expr["path"])
    if "every" in expr:
        out = []
        for item in value or []:
            if not is_unknown(item) and evaluate(expr["every"], item) is Tri.FALSE:
                out.append({"path": expr["path"], "expected": _describe(expr["every"]), "actual": item})
        return out
    return [{"path": expr["path"], "expected": _describe(expr), "actual": value}]


def _true_facts(expr: dict[str, Any], data: Any) -> list[dict[str, Any]]:
    if evaluate(expr, data) is not Tri.TRUE:
        return []
    for combinator in ("all", "any"):
        if combinator in expr:
            return [f for e in expr[combinator] for f in _true_facts(e, data)]
    if "not" in expr:
        return failing_facts(expr["not"], data)
    return [{"path": expr["path"], "expected": "not " + _describe(expr), "actual": lookup(data, expr["path"])}]


def _describe(expr: dict[str, Any]) -> str:
    if "path" not in expr:
        word = next(iter(expr))
        children = expr[word] if isinstance(expr[word], list) else [expr[word]]
        return f"{word}({', '.join(_describe(c) for c in children)})"
    op = next(k for k in expr if k != "path")
    if op in ("every", "some"):
        return f"{expr['path']} {op} ({_describe(expr[op])})"
    return f"{expr['path']} {op} {expr[op]!r}" if expr["path"] not in (".", "@") else f"{op} {expr[op]!r}"
