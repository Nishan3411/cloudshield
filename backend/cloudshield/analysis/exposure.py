"""Is a storage bucket, function or other policy-bearing resource open to the world?

The Go scanner has a port of this file (scanner/internal/exposure). policies/conformance/exposure.json
keeps the two in step.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from ..model import is_unknown
from .conditions import as_list
from .globs import covers, intersects
from .iam_eval import Statement, parse_policy

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"  # any AWS customer
PAB_KEYS = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")

# Keys that tie a request to a known caller or network when compared with a fixed value.
_RESTRICTING_KEYS = {
    "aws:sourcevpc", "aws:sourcevpce", "aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount",
    "aws:principalarn", "aws:sourceaccount", "aws:sourcearn", "aws:sourceowner", "aws:sourceorgid", "aws:userid",
    "s3:dataaccesspointaccount", "s3:dataaccesspointarn",
}
_POSITIVE_OPERATORS = {"stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike"}

_LIST = ("s3:listbucket", "s3:listbucketversions")
_READ = ("s3:getobject", "s3:getobjectversion")
_WRITE = ("s3:putobject", "s3:deleteobject", "s3:putobjectacl", "s3:putbucketpolicy", "s3:putbucketacl", "s3:deletebucket")


def is_world_cidr(cidr: str) -> bool:
    """0.0.0.0/0, ::/0, and prefixes so wide that they are the internet in disguise (0.0.0.0/1)."""
    if cidr in ("*", "Internet", "Any", "any", "internet"):
        return True
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return net.prefixlen < (8 if net.version == 4 else 16)


def condition_restricts(condition: Any) -> bool:
    """True when at least one condition pins the caller to a fixed identity or network."""
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        op = operator.lower().split(":")[-1]
        for key, values in block.items():
            fixed = [str(v) for v in as_list(values)]
            if not fixed:
                continue
            if op in _POSITIVE_OPERATORS and key.lower() in _RESTRICTING_KEYS and all(v.strip("*?") for v in fixed):
                return True
            if op == "ipaddress" and key.lower() == "aws:sourceip" and not any(is_world_cidr(v) for v in fixed):
                return True
    return False


def _names_everyone(st: Statement) -> bool:
    if st.not_principal is not None:
        return st.effect == "Allow"
    if st.principal == "*":
        return True
    return isinstance(st.principal, dict) and "*" in as_list(st.principal.get("AWS"))


def _covers_action(st: Statement, action: str) -> bool:
    if st.actions is not None:
        return any(covers(p, action) for p in st.actions)
    return st.not_actions is not None and not any(covers(p, action) for p in st.not_actions)


def public_actions(document: Any, actions: tuple[str, ...], resource: str | None = None) -> set[str]:
    """The given actions that anyone on the internet could perform under this resource policy."""
    statements = parse_policy(document)
    allowed: set[str] = set()
    for action in actions:
        if any(
            st.effect == "Deny" and _names_everyone(st) and st.not_principal is None and not st.condition
            and _covers_action(st, action) and _resource_applies(st, resource, covers)
            for st in statements
        ):
            continue
        if any(
            st.effect == "Allow" and _names_everyone(st) and not condition_restricts(st.condition)
            and _covers_action(st, action) and _resource_applies(st, resource, intersects)
            for st in statements
        ):
            allowed.add(action)
    return allowed


def _resource_applies(st: Statement, resource: str | None, relation) -> bool:
    if resource is None or st.resources is None:
        return True
    return any(relation(p, resource) for p in st.resources)


def requires_tls(document: Any) -> bool:
    """A Deny for everyone when aws:SecureTransport is false."""
    for st in parse_policy(document):
        if st.effect != "Deny" or not _names_everyone(st) or not isinstance(st.condition, dict):
            continue
        for operator, block in st.condition.items():
            if operator.lower().startswith("bool"):
                for key, value in block.items():
                    if key.lower() == "aws:securetransport" and [str(v).lower() for v in as_list(value)] == ["false"]:
                        if any(_covers_action(st, a) for a in _READ):
                            return True
    return False


def effective_public_access_block(bucket: Any, account: Any) -> dict[str, bool | None]:
    """S3 applies the union of the bucket and account settings. None means it could not be determined."""
    out: dict[str, bool | None] = {}
    for key in PAB_KEYS:
        values = []
        for block in (bucket, account):
            if is_unknown(block):
                values.append(None)
            else:
                value = (block or {}).get(key, False)
                values.append(None if is_unknown(value) else bool(value))
        out[key] = True if True in values else None if None in values else False
    return out


def s3_exposure(config: dict[str, Any]) -> dict[str, Any]:
    """Combines ACL, bucket policy and both levels of public access block.

    Two details that are easy to get wrong:
    * BlockPublicAcls and BlockPublicPolicy only stop new grants. An existing public grant stays live
      until IgnorePublicAcls or RestrictPublicBuckets is on.
    * READ on a bucket ACL lists the bucket. It does not by itself make the objects readable.
    """
    unread_value = {"$unknown": "not collected"}
    acl, policy, bucket_block, account_block = (config.get(k, unread_value) for k in ("acl", "policy", "public_access_block", "account_public_access_block"))
    block = effective_public_access_block(bucket_block, account_block)
    grants = {"list": set(), "read": set(), "write": set()}
    unread = [name for name, value in (("acl", acl), ("policy", policy)) if is_unknown(value)]

    if config.get("object_ownership") == "BucketOwnerEnforced":
        unread = [k for k in unread if k != "acl"]
    elif "acl" not in unread:
        for grant in acl or []:
            if grant.get("grantee") in (ALL_USERS, AUTHENTICATED_USERS):
                permission = grant.get("permission")
                if permission in ("READ", "FULL_CONTROL"):
                    grants["list"].add("acl")
                if permission in ("WRITE", "FULL_CONTROL", "WRITE_ACP"):
                    grants["write"].add("acl")
    if "policy" not in unread and policy:
        for kind, actions in (("list", _LIST), ("read", _READ), ("write", _WRITE)):
            if public_actions(policy, actions):
                grants[kind].add("policy")

    switch = {"acl": block["ignore_public_acls"], "policy": block["restrict_public_buckets"]}
    live = {kind: {via for via in vias if switch[via] is False} for kind, vias in grants.items()}
    undecided = {via for vias in grants.values() for via in vias if switch[via] is None}
    undecided |= {k for k in unread if switch[k] is not True}
    every_grant = set().union(*grants.values())
    via = sorted(set().union(*live.values()))

    result: dict[str, Any] = {
        "public_list": bool(live["list"]),
        "public_read": bool(live["read"]),
        "public_write": bool(live["write"]),
        "public": bool(via),
        "via": via,
        "blocked_grants": sorted(v for v in every_grant if switch[v] is True),
        "effective_block": {k: {"$unknown": "public access block not readable"} if v is None else v for k, v in block.items()},
    }
    if not via and undecided:
        reason = {"$unknown": "could not read " + ", ".join(sorted(undecided)) + " or the public access block"}
        for key in ("public", "public_list", "public_read", "public_write"):
            result[key] = reason
    return result
