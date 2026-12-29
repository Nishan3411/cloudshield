"""Which ports does a set of firewall rules open to the internet?

One algorithm serves AWS security groups (allow only, no order), Azure network security groups and GCP
firewall rules (allow and deny, by priority). Collectors translate to this rule shape:

    {"access": "allow", "priority": 100, "protocol": "tcp", "from_port": 22, "to_port": 22,
     "sources": ["0.0.0.0/0"]}
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .exposure import is_world_cidr

ADMIN_PORTS = (22, 3389)
DATABASE_PORTS = {1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
MAX_PORT = 65535


def _family(source: str) -> str:
    return "ipv6" if ":" in source else "ipv4"


def open_ranges(rules: Iterable[dict[str, Any]], family: str | None = None) -> dict[str, list[list[int]]]:
    """Port ranges reachable from the internet, for tcp and udp.

    Rule boundaries cut the port space into intervals on which every rule is constant. The first rule by
    (priority, deny before allow) decides each interval. A deny only counts when it covers the internet.
    """
    relevant = []
    for rule in rules:
        world = [s for s in rule.get("sources") or [] if is_world_cidr(s) and (family is None or s in ("*", "Internet", "Any") or _family(s) == family)]
        if world:
            relevant.append(rule)
    relevant.sort(key=lambda r: (r.get("priority", 0), r.get("access", "allow") != "deny"))
    out: dict[str, list[list[int]]] = {}
    for protocol in ("tcp", "udp"):
        applicable = [r for r in relevant if str(r.get("protocol", "all")).lower() in (protocol, "all", "-1", "*")]
        cuts = {0, MAX_PORT + 1}
        for rule in applicable:
            low, high = _ports(rule)
            cuts |= {low, high + 1}
        points = sorted(cuts)
        ranges: list[list[int]] = []
        for start, end in zip(points, points[1:]):
            decision = next((r.get("access", "allow") for r in applicable if _ports(r)[0] <= start <= _ports(r)[1]), "deny")
            if decision == "allow":
                if ranges and ranges[-1][1] == start - 1:
                    ranges[-1][1] = end - 1
                else:
                    ranges.append([start, end - 1])
        if ranges:
            out[protocol] = ranges
    return out


def _ports(rule: dict[str, Any]) -> tuple[int, int]:
    low, high = rule.get("from_port"), rule.get("to_port")
    if low is None or low < 0 or str(rule.get("protocol")).lower() in ("-1", "all", "*") and low == 0 and high in (0, None):
        return 0, MAX_PORT
    return low, high if high is not None else low


def _contains(ranges: dict[str, list[list[int]]], port: int, protocol: str = "tcp") -> bool:
    return any(low <= port <= high for low, high in ranges.get(protocol, []))


def network_exposure(rules: list[dict[str, Any]]) -> dict[str, Any]:
    ranges = open_ranges(rules)
    v4, v6 = open_ranges(rules, "ipv4"), open_ranges(rules, "ipv6")
    return {
        "open_ranges": ranges,
        "ssh": _contains(ranges, 22),
        "rdp": _contains(ranges, 3389),
        "admin_ipv4": any(_contains(v4, p) for p in ADMIN_PORTS),
        "admin_ipv6": any(_contains(v6, p) for p in ADMIN_PORTS),
        "database_ports": [p for p in sorted(DATABASE_PORTS) if _contains(ranges, p)],
        "all_ports": any(low <= 1 and high >= MAX_PORT for spans in ranges.values() for low, high in spans),
        "any": bool(ranges),
    }
