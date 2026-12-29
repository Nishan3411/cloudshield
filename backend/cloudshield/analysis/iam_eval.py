"""AWS IAM policy evaluation.

Follows the documented decision order: explicit deny, service control policies, resource policy,
identity policy limited by the permissions boundary. The answer has four values because an auditor has
to tell "allowed" from "allowed if a condition we cannot check holds".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import IntEnum
from functools import lru_cache
from typing import Any

from ..policy.ternary import Tri
from .conditions import Context, as_list, evaluate_condition
from .globs import covers, intersects


class Decision(IntEnum):
    EXPLICIT_DENY = 0
    IMPLICIT_DENY = 1
    CONDITIONAL = 2
    ALLOWED = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def possible(self) -> bool:
        return self >= Decision.CONDITIONAL


class Match(IntEnum):
    NONE = 0
    PARTIAL = 1  # applies to some of the resources asked about
    FULL = 2


@dataclass(frozen=True, slots=True)
class Statement:
    effect: str
    sid: str
    policy: str
    actions: tuple[str, ...] | None
    not_actions: tuple[str, ...] | None
    resources: tuple[str, ...] | None
    not_resources: tuple[str, ...] | None
    principal: Any
    not_principal: Any
    condition: Any

    def describe(self) -> dict[str, Any]:
        out: dict[str, Any] = {"policy": self.policy, "sid": self.sid, "effect": self.effect}
        for key, value in (("Action", self.actions), ("NotAction", self.not_actions), ("Resource", self.resources), ("NotResource", self.not_resources)):
            if value is not None:
                out[key] = list(value)
        if self.condition:
            out["Condition"] = self.condition
        return out


def _strings(value: Any) -> tuple[str, ...] | None:
    return None if value is None else tuple(str(v) for v in as_list(value))


def parse_policy(document: Any, name: str = "") -> list[Statement]:
    if isinstance(document, str):
        document = json.loads(document)
    if not document:
        return []
    out = []
    for i, raw in enumerate(as_list(document.get("Statement"))):
        out.append(
            Statement(
                effect=raw.get("Effect", ""),
                sid=raw.get("Sid") or f"statement-{i + 1}",
                policy=name,
                actions=_lower(_strings(raw.get("Action"))),
                not_actions=_lower(_strings(raw.get("NotAction"))),
                resources=_strings(raw.get("Resource")),
                not_resources=_strings(raw.get("NotResource")),
                principal=raw.get("Principal"),
                not_principal=raw.get("NotPrincipal"),
                condition=raw.get("Condition"),
            )
        )
    return out


def _lower(values: tuple[str, ...] | None) -> tuple[str, ...] | None:
    return None if values is None else tuple(v.lower() for v in values)


_VARIABLE = re.compile(r"\$\{([^}]+)\}")


@lru_cache(maxsize=65536)
def _expand(pattern: str, username: str) -> tuple[str, bool]:
    """Replaces policy variables. Unresolvable ones become "*" and the result is marked inexact."""
    if "${" not in pattern:
        return pattern, True
    exact = True

    def replace(match: re.Match[str]) -> str:
        nonlocal exact
        name = match.group(1).split(",")[0].strip().lower()
        if name == "aws:username" and username:
            return username
        if name in ("*", "?", "$"):  # ${*} is a literal asterisk; "?" is the closest safe pattern
            exact = False
            return "?"
        exact = False
        return "*"

    return _VARIABLE.sub(replace, pattern), exact


def _action_match(st: Statement, action: str) -> bool:
    if st.actions is not None:
        return any(covers(p, action) for p in st.actions)
    if st.not_actions is not None:
        return not any(covers(p, action) for p in st.not_actions)
    return False


def _resource_match(st: Statement, resource: str, username: str) -> tuple[Match, bool]:
    """Returns how much of the resource pattern is matched, and whether the match is exact."""
    if st.resources is not None:
        best, best_exact = Match.NONE, True
        for raw in st.resources:
            pattern, exact = _expand(raw, username)
            if covers(pattern, resource):
                if exact:
                    return Match.FULL, True
                best, best_exact = Match.FULL, False
            elif best is Match.NONE and intersects(pattern, resource):
                best, best_exact = Match.PARTIAL, exact
        return best, best_exact
    if st.not_resources is not None:
        level, all_exact = Match.FULL, True
        for raw in st.not_resources:
            pattern, exact = _expand(raw, username)
            if covers(pattern, resource):
                if exact:
                    return Match.NONE, True
                level, all_exact = Match.PARTIAL, False
            elif intersects(pattern, resource):
                level, all_exact = Match.PARTIAL, all_exact and exact
        return level, all_exact
    return Match.FULL, True  # trust policies have no Resource element


@dataclass(slots=True)
class Principal:
    arn: str
    account_id: str
    kind: str = "user"  # user | role
    policies: list[Statement] = field(default_factory=list)
    boundary: list[Statement] | None = None
    scps: list[Statement] | None = None
    _allows: dict[str, list[Statement]] = field(default_factory=dict, repr=False)

    def may_allow(self, action: str, resource: str) -> bool:
        """Cheap test that rules out most questions before the full evaluation: is there any Allow to consider?"""
        candidates = self._allows.get(action)
        if candidates is None:
            lowered = action.lower()
            candidates = self._allows[action] = [st for st in self.policies if st.effect == "Allow" and _action_match(st, lowered)]
        username = self.name if self.kind == "user" else ""
        return any(_resource_match(st, resource, username)[0] is not Match.NONE for st in candidates)

    @property
    def name(self) -> str:
        return self.arn.rsplit("/", 1)[-1]


_ACCOUNT_ROOT = re.compile(r"^arn:aws[\w-]*:iam::(\d{12}):root$")


def _account_of(value: str) -> str | None:
    if re.fullmatch(r"\d{12}", value):
        return value
    found = _ACCOUNT_ROOT.match(value)
    return found.group(1) if found else None


def principal_match(element: Any, principal: Principal) -> str | None:
    """How a Principal element names this caller: direct, account, public, or not at all."""
    if element is None:
        return None
    if element == "*":
        return "public"
    best = None
    for value in as_list(element.get("AWS")) if isinstance(element, dict) else as_list(element):
        if value == "*":
            return "public"
        if value == principal.arn:
            best = "direct"
        elif _account_of(value) == principal.account_id and best is None:
            best = "account"
    return best


@dataclass(slots=True)
class Result:
    decision: Decision
    reasons: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # The only grant is a resource policy open to everyone, so it says nothing about this principal.
    through_public: bool = False


def _allow_level(statements: list[Statement], action: str, resource: str, username: str, context: Context, reasons: list, principal: Principal | None = None) -> dict[str, Decision]:
    """Best Allow per way of naming the caller. Identity policies use the key "identity"."""
    levels: dict[str, Decision] = {}
    for st in statements:
        if st.effect != "Allow" or not _action_match(st, action):
            continue
        how = "identity"
        if principal is not None:
            if st.not_principal is not None:
                # Allow + NotPrincipal means everyone except the listed principals.
                how = None if principal_match(st.not_principal, principal) else "public"
            else:
                how = principal_match(st.principal, principal)
            if how is None:
                continue
        match, exact = _resource_match(st, resource, username)
        if match is Match.NONE:
            continue
        condition = evaluate_condition(st.condition, context)
        if condition is Tri.FALSE:
            continue
        level = Decision.ALLOWED if condition is Tri.TRUE and exact else Decision.CONDITIONAL
        levels[how] = max(levels.get(how, Decision.IMPLICIT_DENY), level)
        reasons.append({**st.describe(), "scope": "all" if match is Match.FULL else "some resources"})
    return levels


def _deny(statements: list[Statement], action: str, resource: str, username: str, context: Context, principal: Principal | None = None) -> tuple[Statement | None, list[str]]:
    """Returns a proven deny, or notes about denies that may apply."""
    notes = []
    for st in statements:
        if st.effect != "Deny" or not _action_match(st, action):
            continue
        if principal is not None:
            if st.not_principal is not None:
                if principal_match(st.not_principal, principal):
                    continue
            elif principal_match(st.principal, principal) is None:
                continue
        match, exact = _resource_match(st, resource, username)
        condition = evaluate_condition(st.condition, context)
        if match is Match.NONE or condition is Tri.FALSE:
            continue
        if match is Match.FULL and exact and condition is Tri.TRUE:
            return st, notes
        why = "depends on a condition" if condition is Tri.UNKNOWN else "covers only part of the resource"
        notes.append(f"Deny {st.sid} in {st.policy or 'resource policy'} {why}")
    return None, notes


def evaluate_access(
    principal: Principal,
    action: str,
    resource: str,
    *,
    resource_policy: list[Statement] | None = None,
    resource_account: str | None = None,
    context: Context | None = None,
    resource_policy_required: bool = False,
) -> Result:
    """Can this principal perform this action on this resource (or resource pattern)?

    resource_policy_required models services where IAM alone is never enough, such as sts:AssumeRole
    (the trust policy must agree) and KMS (the key policy must agree).
    """
    action = action.lower()
    context = {
        "aws:SecureTransport": "true",  # anyone can use TLS, so a TLS-only rule restricts nobody
        "aws:PrincipalArn": principal.arn,
        "aws:PrincipalAccount": principal.account_id,
        **({"aws:username": principal.name} if principal.kind == "user" else {}),
        **(context or {}),
    }
    username = principal.name if principal.kind == "user" else ""
    resource_policy = resource_policy or []
    notes: list[str] = []

    for statements, named in ((principal.policies, None), (principal.boundary or [], None), (principal.scps or [], None), (resource_policy, principal)):
        denied, extra = _deny(statements, action, resource, username, context, named)
        notes += extra
        if denied:
            return Result(Decision.EXPLICIT_DENY, [denied.describe()], notes)

    ignored: list = []
    if principal.scps is not None:
        scp = _allow_level(principal.scps, action, resource, username, context, ignored).get("identity", Decision.IMPLICIT_DENY)
        if not scp.possible:
            return Result(Decision.IMPLICIT_DENY, [], [*notes, "No service control policy allows this action"])
    else:
        scp = Decision.ALLOWED

    reasons: list[dict[str, Any]] = []
    identity = _allow_level(principal.policies, action, resource, username, context, reasons).get("identity", Decision.IMPLICIT_DENY)
    boundary = Decision.ALLOWED
    if principal.boundary is not None:
        boundary = _allow_level(principal.boundary, action, resource, username, context, ignored).get("identity", Decision.IMPLICIT_DENY)
        if identity.possible and not boundary.possible:
            notes.append("The permissions boundary does not allow this action")
    limited = min(identity, boundary)

    named = _allow_level(resource_policy, action, resource, username, context, reasons, principal)
    direct = max(named.get("direct", Decision.IMPLICIT_DENY), named.get("public", Decision.IMPLICIT_DENY))
    delegated = max(direct, named.get("account", Decision.IMPLICIT_DENY))

    if resource_account and resource_account != principal.account_id:
        decision = min(limited, delegated)  # cross-account needs both sides
    else:
        # A resource policy that names a user is not limited by the user's boundary; a role is.
        granted = direct if principal.kind == "user" else min(direct, boundary)
        by_identity = min(limited, delegated) if resource_policy_required else limited
        decision = max(granted, by_identity)
    decision = min(decision, scp)
    named_directly = named.get("direct", Decision.IMPLICIT_DENY).possible
    through_public = decision.possible and not limited.possible and not named_directly

    if decision is Decision.ALLOWED and any("depends on a condition" in n for n in notes):
        decision = Decision.CONDITIONAL
    return Result(decision, reasons if decision.possible else [], notes, through_public)
