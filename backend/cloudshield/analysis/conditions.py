"""IAM condition evaluation against a possibly incomplete request context.

AWS evaluates a request with every key known. A static analyser does not have the request, so a key
that is absent from the supplied context gives UNKNOWN instead of AWS's "false". Callers then treat an
Allow as possible and a Deny as not proven, which errs towards reporting access.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from ..policy.ternary import Tri, all_of, any_of
from .globs import covers

Context = dict[str, Any]


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _text(value: Any) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


def _date(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _in_network(value: str, network: str) -> bool:
    address, net = ipaddress.ip_address(value), ipaddress.ip_network(network, strict=False)
    return address.version == net.version and address in net


_POSITIVE = {
    "stringequals": lambda a, e: a == e,
    "stringequalsignorecase": lambda a, e: a.lower() == e.lower(),
    "stringlike": lambda a, e: covers(e, a),
    "arnequals": lambda a, e: covers(e, a),
    "arnlike": lambda a, e: covers(e, a),
    "bool": lambda a, e: a.lower() == e.lower(),
    "ipaddress": _in_network,
    "numericequals": lambda a, e: float(a) == float(e),
    "numericlessthan": lambda a, e: float(a) < float(e),
    "numericlessthanequals": lambda a, e: float(a) <= float(e),
    "numericgreaterthan": lambda a, e: float(a) > float(e),
    "numericgreaterthanequals": lambda a, e: float(a) >= float(e),
    "dateequals": lambda a, e: _date(a) == _date(e),
    "datelessthan": lambda a, e: _date(a) < _date(e),
    "datelessthanequals": lambda a, e: _date(a) <= _date(e),
    "dategreaterthan": lambda a, e: _date(a) > _date(e),
    "dategreaterthanequals": lambda a, e: _date(a) >= _date(e),
}
_NEGATED = {
    "stringnotequals": "stringequals",
    "stringnotequalsignorecase": "stringequalsignorecase",
    "stringnotlike": "stringlike",
    "arnnotequals": "arnequals",
    "arnnotlike": "arnlike",
    "notipaddress": "ipaddress",
    "numericnotequals": "numericequals",
    "datenotequals": "dateequals",
}


def _evaluate_key(operator: str, key: str, expected: list[Any], context: Context) -> Tri:
    op = operator.lower()
    quantifier = ""
    if ":" in op:
        quantifier, op = op.split(":", 1)
    if op.endswith("ifexists"):
        op = op.removesuffix("ifexists")

    actual = context.get(key.lower())
    if actual is None:
        return Tri.UNKNOWN
    if op == "null":
        # The key is present, so Null:true is false and Null:false is true.
        return any_of(Tri.of(_text(e).lower() == "false") for e in expected)

    negated = op in _NEGATED
    compare = _POSITIVE.get(_NEGATED.get(op, op))
    if compare is None:
        return Tri.UNKNOWN  # an operator this evaluator does not implement

    def matches_any(value: Any) -> bool:
        return any(compare(_text(value), _text(e)) for e in expected)

    values = as_list(actual)
    try:
        if quantifier == "forallvalues":
            results = [matches_any(v) != negated for v in values]
            return Tri.of(all(results))
        results = [matches_any(v) for v in values]
        if negated and not quantifier:
            return Tri.of(not any(results))
        return Tri.of(any(r != negated for r in results))
    except ValueError:
        return Tri.UNKNOWN


def evaluate_condition(condition: dict[str, Any] | None, context: Context) -> Tri:
    """All operators and all keys must hold; the values of one key are alternatives."""
    if not condition:
        return Tri.TRUE
    lowered = {k.lower(): v for k, v in context.items()}
    return all_of(
        _evaluate_key(operator, key, as_list(expected), lowered)
        for operator, block in condition.items()
        for key, expected in block.items()
    )
