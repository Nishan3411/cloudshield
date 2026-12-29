"""Privilege escalation: which identities can become administrators, and how.

Every technique in policies/aws_escalation.yaml becomes edges "A can act as B". A breadth-first search
from each identity then finds the shortest chain to an administrator, so indirect routes (a developer who
can edit a function whose role can assume an admin role) come out of the same mechanism as direct ones.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ..model import Resource
from .access import IamModel, is_admin
from .conditions import as_list
from .iam_eval import Decision, Principal, evaluate_access, principal_match

ADMIN = "ADMIN"


@dataclass(frozen=True, slots=True)
class Step:
    src: str
    dst: str  # a principal ARN, or ADMIN
    technique: str
    title: str
    via: str  # the resource acted on
    conditional: bool

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}


@lru_cache(maxsize=2)
def load_techniques(path: Path) -> tuple[dict[str, Any], ...]:
    return tuple(yaml.safe_load(path.read_text())["techniques"])


def _trusts_service(model: IamModel, role: str, service: str) -> bool:
    return any(st.effect == "Allow" and isinstance(st.principal, dict) and service in as_list(st.principal.get("Service")) for st in model.trust[role])


class EscalationAnalyzer:
    def __init__(self, model: IamModel, resources: list[Resource], techniques: tuple[dict[str, Any], ...]):
        self.model = model
        self.techniques = techniques
        self.functions = [r for r in resources if r.type == "aws.lambda.function" and r.config.get("role") in model.principals]
        self.instances = [r for r in resources if r.type == "aws.ec2.instance" and r.config.get("role") in model.principals]
        # Roles that name AWS principals at all. Service-only trust is the common case and cannot match a user or role.
        self.assumable = [arn for arn, trust in model.trust.items() if any(st.effect == "Allow" and (st.not_principal is not None or not isinstance(st.principal, dict) or "AWS" in st.principal) for st in trust)]
        self.policies = {r.uid for r in resources if r.type == "aws.iam.policy" and not r.config.get("aws_managed")}

    def edges(self) -> list[Step]:
        out: list[Step] = []
        for arn, principal in self.model.principals.items():
            if arn in self.model.admins:
                continue
            for technique in self.techniques:
                if technique.get("applies_to") not in (None, principal.kind):
                    continue
                # A trust policy can grant sts:AssumeRole on its own. Everything else needs an identity Allow.
                if technique["kind"] == "assume_role" or all(principal.may_allow(a, "*") for a in technique["actions"]):
                    out += getattr(self, "_" + technique["kind"])(principal, technique)
        return _strongest(out)

    def _can(self, principal: Principal, actions: list[str], resource: str) -> Decision:
        return min(evaluate_access(principal, a, resource).decision for a in actions)

    def _step(self, principal: Principal, technique: dict, dst: str, via: str, decision: Decision) -> list[Step]:
        if not decision.possible or dst == principal.arn:
            return []
        return [Step(principal.arn, dst, technique["id"], technique["title"], via, decision is Decision.CONDITIONAL)]

    def _self_admin(self, p: Principal, t: dict) -> list[Step]:
        if p.boundary is not None:
            return []  # a new policy on yourself is still capped by the boundary
        return self._step(p, t, ADMIN, p.arn, self._can(p, t["actions"], p.arn))

    def _attached_policy(self, p: Principal, t: dict) -> list[Step]:
        if p.boundary is not None:
            return []
        resource = self.model.users.get(p.arn) or self.model.roles[p.arn]
        held = list(resource.config.get("attached_policies") or [])
        for group in self._groups_of(p):
            held += self.model.groups[group].config.get("attached_policies") or []
        for arn in held:
            if arn in self.policies:
                found = self._step(p, t, ADMIN, arn, self._can(p, t["actions"], arn))
                if found:
                    return found
        return []

    def _groups_of(self, p: Principal) -> list[str]:
        user = self.model.users.get(p.arn)
        names = (user.config.get("groups") or []) if user else []
        return [k for k in (f"{p.account_id}/{n}" for n in names) if k in self.model.groups]

    def _own_group(self, p: Principal, t: dict) -> list[Step]:
        if p.boundary is not None:
            return []
        for key in self._groups_of(p):
            group = self.model.groups[key]
            found = self._step(p, t, ADMIN, group.uid, self._can(p, t["actions"], group.uid))
            if found:
                return found
        return []

    def _join_group(self, p: Principal, t: dict) -> list[Step]:
        if p.boundary is not None:
            return []
        mine = set(self._groups_of(p))
        for key, group in self.model.groups.items():
            if key in mine or group.account_id != p.account_id:
                continue
            joined = Principal(p.arn, p.account_id, "user", p.policies + self.model.group_policies[key])
            if is_admin(joined):
                found = self._step(p, t, ADMIN, group.uid, self._can(p, t["actions"], group.uid))
                if found:
                    return found
        return []

    def _take_user(self, p: Principal, t: dict) -> list[Step]:
        out = []
        for arn, user in self.model.users.items():
            if user.account_id != p.account_id or "console" in t and bool(user.config.get("console_access")) != t["console"]:
                continue
            out += self._step(p, t, arn, arn, self._can(p, t["actions"], arn))
        return out

    def _take_role(self, p: Principal, t: dict) -> list[Step]:
        return [s for arn, role in self.model.roles.items() if role.account_id == p.account_id for s in self._step(p, t, arn, arn, self._can(p, t["actions"], arn))]

    def _assume_role(self, p: Principal, t: dict) -> list[Step]:
        out = []
        for arn in self.assumable:
            role, trust = self.model.roles[arn], self.model.trust[arn]
            if not any(st.effect == "Allow" and principal_match(st.principal, p) for st in trust):
                continue
            result = evaluate_access(p, "sts:AssumeRole", arn, resource_policy=trust, resource_account=role.account_id, resource_policy_required=True)
            out += self._step(p, t, arn, arn, result.decision)
        return out

    def _pass_role(self, p: Principal, t: dict) -> list[Step]:
        launch = self._can(p, t["actions"], "*")
        if not launch.possible:
            return []
        out = []
        for arn, role in self.model.roles.items():
            if role.account_id != p.account_id or not _trusts_service(self.model, arn, t["service"]):
                continue
            passed = evaluate_access(p, "iam:PassRole", arn, context={"iam:PassedToService": t["service"]}).decision
            out += self._step(p, t, arn, arn, min(launch, passed))
        return out

    def _function_code(self, p: Principal, t: dict) -> list[Step]:
        return [s for f in self.functions for s in self._step(p, t, f.config["role"], f.uid, self._can(p, t["actions"], f.uid))]

    def _instance_command(self, p: Principal, t: dict) -> list[Step]:
        return [s for i in self.instances if i.config.get("state") == "running" for s in self._step(p, t, i.config["role"], i.uid, self._can(p, t["actions"], i.uid))]


def _strongest(steps: list[Step]) -> list[Step]:
    """One edge per pair and technique, preferring an unconditional one."""
    best: dict[tuple[str, str, str], Step] = {}
    for step in steps:
        key = (step.src, step.dst, step.technique)
        if key not in best or best[key].conditional and not step.conditional:
            best[key] = step
    return list(best.values())


def paths_to_admin(model: IamModel, steps: list[Step], max_hops: int = 5) -> list[dict[str, Any]]:
    outgoing: dict[str, list[Step]] = {}
    for step in steps:
        outgoing.setdefault(step.src, []).append(step)
    for options in outgoing.values():
        options.sort(key=lambda s: (s.conditional, s.dst != ADMIN))
    found = []
    for start in model.principals:
        if start in model.admins or start not in outgoing:
            continue
        queue, seen = deque([(start, ())]), {start}
        while queue:
            node, path = queue.popleft()
            if len(path) >= max_hops:
                continue
            for step in outgoing.get(node, []):
                if step.dst in seen:
                    continue
                chain = (*path, step)
                if step.dst == ADMIN or step.dst in model.admins:
                    found.append({"principal": start, "target": step.dst, "hops": len(chain), "conditional": any(s.conditional for s in chain), "steps": [s.to_dict() for s in chain]})
                    queue.clear()
                    break
                seen.add(step.dst)
                queue.append((step.dst, chain))
    return sorted(found, key=lambda f: (f["conditional"], f["hops"], f["principal"]))
