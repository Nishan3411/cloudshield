"""Facts computed from raw configuration, which policies can then test like any other field.

Kept apart from the stored configuration on purpose: key ages change every day, and mixing them in would
make every scan look like drift.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import datetime
from typing import Any

from ..model import Resource, is_unknown, unknown
from .conditions import as_list
from .exposure import condition_restricts, is_world_cidr, public_actions, requires_tls, s3_exposure
from .iam_eval import parse_policy
from .network import network_exposure

Facts = dict[str, Any]
_REGISTRY: dict[str, Callable[[Resource, datetime], Facts]] = {}

GCP_ADMIN_ROLES = {"roles/owner", "roles/editor"}
GCP_PUBLIC = {"allUsers", "allAuthenticatedUsers"}
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


def derives(resource_type: str):
    def register(fn):
        _REGISTRY[resource_type] = fn
        return fn

    return register


def derive(resource: Resource, now: datetime) -> Facts:
    fn = _REGISTRY.get(resource.type)
    return fn(resource, now) if fn else {}


def facts_for(resource: Resource, now: datetime) -> Facts:
    """What policies are evaluated against."""
    return {**resource.config, **derive(resource, now)}


def days_since(timestamp: str | None, now: datetime) -> int | None:
    if not timestamp:
        return None
    return (now - datetime.fromisoformat(timestamp.replace("Z", "+00:00"))).days


def grants_admin(document: Any) -> bool:
    """Action "*" on resource "*" with no condition. NotAction with NotResource absent is close, but not equal."""
    for st in parse_policy(document):
        if st.effect == "Allow" and not st.condition and "*" in (st.actions or ()) and "*" in (st.resources or ()):
            return True
    return False


@derives("aws.s3.bucket")
def _bucket(r: Resource, _: datetime) -> Facts:
    policy = r.config.get("policy")
    facts: Facts = {"exposure": s3_exposure(r.config)}
    if "policy" in r.config:
        facts["requires_tls"] = policy if is_unknown(policy) else requires_tls(policy)
    return facts


@derives("aws.ec2.security_group")
def _security_group(r: Resource, _: datetime) -> Facts:
    ingress = r.config.get("ingress")
    return {} if ingress is None or is_unknown(ingress) else {"network": network_exposure(ingress)}


@derives("aws.iam.user")
def _user(r: Resource, now: datetime) -> Facts:
    keys = r.config.get("access_keys")
    if keys is None or is_unknown(keys):
        return {}
    ages = [days_since(k.get("created_at"), now) for k in keys if k.get("status") == "Active"]
    return {"active_key_count": len(ages), "oldest_active_key_days": max((a for a in ages if a is not None), default=None)}


@derives("aws.iam.policy")
def _policy(r: Resource, _: datetime) -> Facts:
    document = r.config.get("document")
    return {} if document is None or is_unknown(document) else {"grants_admin": grants_admin(document)}


@derives("aws.iam.role")
def _role(r: Resource, _: datetime) -> Facts:
    facts: Facts = {}
    trust = r.config.get("trust_policy")
    if trust is not None and not is_unknown(trust):
        facts["trust_public"] = bool(public_actions(trust, ("sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity")))
        facts["trust_external_unconditioned"] = external_trust(trust, r.config.get("account_id") or r.account_id)
    inline = r.config.get("inline_policies")
    if inline is not None and not is_unknown(inline):
        facts["inline_admin_policies"] = [p["name"] for p in inline if grants_admin(p["document"])]
    return facts


def external_trust(trust: Any, account_id: str) -> list[str]:
    """Whole external accounts that may assume the role with no condition attached."""
    out = set()
    for st in parse_policy(trust):
        if st.effect != "Allow" or not isinstance(st.principal, dict):
            continue
        conditioned = condition_restricts(st.condition) or "sts:externalid" in str(st.condition).lower()
        for value in as_list(st.principal.get("AWS")):
            other = value if value.isdigit() else value.split(":")[4] if value.startswith("arn:") and value.endswith(":root") else None
            if other and other != account_id and not conditioned:
                out.add(other)
    return sorted(out)


@derives("aws.lambda.function")
def _lambda(r: Resource, _: datetime) -> Facts:
    policy, url_auth = r.config.get("policy"), r.config.get("url_auth")
    if url_auth == "NONE":
        return {"public_invoke": True}
    if is_unknown(policy) or is_unknown(url_auth):
        return {"public_invoke": policy if is_unknown(policy) else url_auth}
    if "policy" not in r.config and "url_auth" not in r.config:
        return {}
    return {"public_invoke": bool(public_actions(policy, ("lambda:invokefunction", "lambda:invokefunctionurl")))}


@derives("aws.secretsmanager.secret")
def _secret(r: Resource, _: datetime) -> Facts:
    if "policy" not in r.config:
        return {}
    policy = r.config["policy"]
    return {"public": policy if is_unknown(policy) else bool(public_actions(policy, ("secretsmanager:getsecretvalue",)))}


@derives("azure.storage.account")
def _azure_storage(r: Resource, _: datetime) -> Facts:
    allowed, containers = r.config.get("allow_blob_public_access"), r.config.get("containers")
    if allowed is False:
        return {"exposure": {"public": False, "containers": []}}
    if allowed is None or containers is None or is_unknown(allowed) or is_unknown(containers):
        return {"exposure": {"public": unknown("container access levels could not be read")}}
    public = [c["name"] for c in containers if str(c.get("public_access") or "None").lower() != "none"]
    return {"exposure": {"public": bool(public), "containers": public}}


@derives("azure.network.nsg")
def _nsg(r: Resource, _: datetime) -> Facts:
    rules = r.config.get("rules")
    return {} if rules is None or is_unknown(rules) else {"network": network_exposure(rules)}


@derives("azure.sql.server")
def _azure_sql(r: Resource, _: datetime) -> Facts:
    if r.config.get("public_network_access") == "Disabled":
        return {"open_to_internet": False}
    rules = r.config.get("firewall_rules")
    if rules is None or is_unknown(rules):
        return {}
    # 0.0.0.0-0.0.0.0 is Azure's marker for "Azure services", not the internet. A rule wider than a /8 is.
    wide = [r_ for r_ in rules if int(ipaddress.ip_address(r_["end"])) - int(ipaddress.ip_address(r_["start"])) >= 2**24]
    return {"open_to_internet": bool(wide), "allows_azure_services": any(r_["start"] == r_["end"] == "0.0.0.0" for r_ in rules)}


@derives("azure.authorization.role_definition")
def _azure_role(r: Resource, _: datetime) -> Facts:
    c = r.config
    if not {"actions", "scopes"} <= c.keys():
        return {}
    wide = any(s == "/" or s.startswith("/subscriptions/") and s.count("/") == 2 for s in c["scopes"])
    return {"subscription_wide_admin": wide and "*" in c["actions"] and not c.get("not_actions")}


@derives("gcp.storage.bucket")
def _gcp_bucket(r: Resource, _: datetime) -> Facts:
    c = r.config
    if c.get("public_access_prevention") == "enforced":
        return {"exposure": {"public": False, "roles": []}}
    bindings, acl = c.get("iam_bindings"), c.get("acl")
    if bindings is None or is_unknown(bindings):
        return {"exposure": {"public": unknown("the bucket IAM policy could not be read")}}
    # A conditional binding is still reported: the condition may be time based and true right now.
    roles = {b["role"] for b in bindings if GCP_PUBLIC & set(b.get("members", []))}
    if not c.get("uniform_access") and isinstance(acl, list):
        roles |= {f"acl:{a['role']}" for a in acl if a.get("entity") in GCP_PUBLIC}
    return {"exposure": {"public": bool(roles), "roles": sorted(roles)}}


@derives("gcp.compute.firewall")
def _gcp_firewall(r: Resource, _: datetime) -> Facts:
    rules = r.config.get("rules")
    return {} if rules is None or is_unknown(rules) else {"network": network_exposure(rules)}


@derives("gcp.compute.instance")
def _gcp_instance(r: Resource, _: datetime) -> Facts:
    if "service_account" not in r.config:
        return {}
    email = r.config["service_account"] or ""
    default = email.endswith("-compute@developer.gserviceaccount.com")
    scopes = r.config.get("scopes") or []
    return {"uses_default_service_account": default, "default_account_full_access": default and any(s in ("cloud-platform", CLOUD_PLATFORM_SCOPE) for s in scopes)}


@derives("gcp.sql.instance")
def _gcp_sql(r: Resource, _: datetime) -> Facts:
    if r.config.get("public_ip") is False:
        return {"open_to_internet": False}
    networks = r.config.get("authorized_networks")
    if networks is None or is_unknown(networks):
        return {}
    return {"open_to_internet": any(is_world_cidr(n) for n in networks)}


@derives("gcp.iam.service_account")
def _gcp_sa(r: Resource, now: datetime) -> Facts:
    facts: Facts = {}
    keys, roles = r.config.get("user_managed_keys"), r.config.get("project_roles")
    if isinstance(keys, list):
        facts["oldest_key_days"] = max((days_since(k.get("created_at"), now) or 0 for k in keys), default=None)
    if isinstance(roles, list):
        facts["admin_roles"] = sorted(x for x in roles if x in GCP_ADMIN_ROLES or x.lower().endswith("admin"))
    return facts


