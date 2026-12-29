"""Who can reach what: AWS principals against the data stores and control points in the inventory."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..model import Resource, is_unknown
from .iam_eval import Decision, Principal, Result, Statement, evaluate_access, parse_policy

# Representative actions. "admin" means able to change who has access.
ACCESS_LEVELS: dict[str, dict[str, tuple[str, str]]] = {
    "aws.s3.bucket": {"read": ("s3:GetObject", "{arn}/*"), "write": ("s3:PutObject", "{arn}/*"), "admin": ("s3:PutBucketPolicy", "{arn}")},
    "aws.secretsmanager.secret": {
        "read": ("secretsmanager:GetSecretValue", "{arn}"),
        "write": ("secretsmanager:PutSecretValue", "{arn}"),
        "admin": ("secretsmanager:PutResourcePolicy", "{arn}"),
    },
    # Taking a snapshot and sharing it copies the whole database without a database password.
    "aws.rds.instance": {"read": ("rds:CreateDBSnapshot", "{arn}"), "admin": ("rds:ModifyDBInstance", "{arn}")},
}

ADMIN_CANARIES = ("iam:CreatePolicyVersion", "iam:AttachRolePolicy", "iam:PutUserPolicy", "s3:GetObject", "ec2:RunInstances", "kms:Decrypt")


@dataclass(slots=True)
class IamModel:
    """Everything the access and escalation analyses need, resolved once per scan."""

    principals: dict[str, Principal] = field(default_factory=dict)
    users: dict[str, Resource] = field(default_factory=dict)
    roles: dict[str, Resource] = field(default_factory=dict)
    groups: dict[str, Resource] = field(default_factory=dict)  # by "account/name"
    group_policies: dict[str, list[Statement]] = field(default_factory=dict)
    trust: dict[str, list[Statement]] = field(default_factory=dict)
    admins: set[str] = field(default_factory=set)
    incomplete: list[str] = field(default_factory=list)  # principals whose policies could not all be read


def build_iam_model(resources: Iterable[Resource]) -> IamModel:
    resources = [r for r in resources if r.provider == "aws"]
    model = IamModel()
    documents = {r.uid: r.config.get("document") for r in resources if r.type == "aws.iam.policy"}
    parsed: dict[str, list[Statement]] = {}

    def managed(arn: str) -> list[Statement] | None:
        if arn not in parsed:
            document = documents.get(arn)
            if document is None or is_unknown(document):
                return None
            parsed[arn] = parse_policy(document, arn.rsplit("/", 1)[-1])
        return parsed[arn]

    def policies_of(resource: Resource, owner: str) -> list[Statement]:
        out: list[Statement] = []
        attached, inline = resource.config.get("attached_policies") or [], resource.config.get("inline_policies") or []
        if is_unknown(attached) or is_unknown(inline):
            model.incomplete.append(owner)
            return out
        for arn in attached:
            statements = managed(arn)
            if statements is None:
                model.incomplete.append(owner)
            else:
                out += statements
        for policy in inline:
            out += parse_policy(policy["document"], f"{resource.name}/{policy['name']}")
        return out

    for r in resources:
        if r.type == "aws.iam.group":
            key = f"{r.account_id}/{r.name}"
            model.groups[key] = r
            model.group_policies[key] = policies_of(r, r.uid)
    for r in resources:
        if r.type not in ("aws.iam.user", "aws.iam.role"):
            continue
        kind = r.type.rsplit(".", 1)[1]
        statements = policies_of(r, r.uid)
        if kind == "user":
            model.users[r.uid] = r
            for group in r.config.get("groups") or []:
                statements = statements + model.group_policies.get(f"{r.account_id}/{group}", [])
        else:
            model.roles[r.uid] = r
            trust = r.config.get("trust_policy")
            model.trust[r.uid] = [] if is_unknown(trust) else parse_policy(trust, "trust policy")
        boundary_arn = r.config.get("permissions_boundary")
        boundary = managed(boundary_arn) if boundary_arn else None
        if boundary_arn and boundary is None:
            model.incomplete.append(r.uid)
            boundary = []  # an unreadable boundary allows nothing we can prove
        model.principals[r.uid] = Principal(r.uid, r.account_id, kind, statements, boundary)
    model.admins = {arn for arn, p in model.principals.items() if is_admin(p)}
    return model


def is_admin(principal: Principal) -> bool:
    return all(evaluate_access(principal, action, "*").decision is Decision.ALLOWED for action in ADMIN_CANARIES)


def access_to(principal: Principal, resource: Resource, policy: list[Statement]) -> dict[str, Result]:
    """Results per access level. A level with nothing that could grant it is left out."""
    levels = ACCESS_LEVELS.get(resource.type)
    if not levels:
        return {}
    out = {}
    for level, (action, pattern) in levels.items():
        target = pattern.format(arn=resource.uid)
        if policy or principal.may_allow(action, target):
            out[level] = evaluate_access(principal, action, target, resource_policy=policy, resource_account=resource.account_id)
    return out


def access_matrix(model: IamModel, resources: Iterable[Resource]) -> list[dict[str, Any]]:
    """One row per principal and data store where some access is possible."""
    targets = [r for r in resources if r.type in ACCESS_LEVELS]
    policies = {r.uid: [] if is_unknown(r.config.get("policy")) else parse_policy(r.config.get("policy"), "resource policy") for r in targets}
    rows = []
    with_policy = [r for r in targets if policies[r.uid]]
    for arn, principal in model.principals.items():
        kinds = {kind for kind, levels in ACCESS_LEVELS.items() if any(principal.may_allow(action, "*") for action, _ in levels.values())}
        for resource in targets if kinds else with_policy:
            if resource.type not in kinds and not policies[resource.uid]:
                continue
            results = access_to(principal, resource, policies[resource.uid])
            granted = {level: r.decision.label for level, r in results.items() if r.decision.possible}
            if granted:
                rows.append({"principal": arn, "resource": resource.uid, "access": granted, "public": [level for level, r in results.items() if r.through_public], "notes": sorted({n for r in results.values() for n in r.notes})})
    return rows
