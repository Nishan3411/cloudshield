"""Turns an inventory into the architecture graph.

Two kinds of edges share the graph. Structural edges ("this instance is in that subnet") have likelihood 0
and are only drawn. Attack edges carry the likelihood used by the risk model, listed in LIKELIHOOD below.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from ..analysis.access import IamModel
from ..analysis.derive import CLOUD_PLATFORM_SCOPE, GCP_ADMIN_ROLES, facts_for
from ..analysis.escalation import ADMIN, Step
from ..analysis.network import ADMIN_PORTS, DATABASE_PORTS, MAX_PORT, open_ranges
from ..analysis.sensitivity import classify, is_data_store
from ..model import Resource, is_unknown
from .store import Edge, Node

INTERNET = "internet"
ADMIN_NODE = "admin"

# Judgement, not measurement: relative odds that a capable attacker completes the step. See docs/ARCHITECTURE.md.
LIKELIHOOD = {
    "public_data": 1.0,  # nothing to break
    "public_invoke": 0.7,  # code runs for strangers; taking it over needs a bug
    "reach_admin_port": 0.8,
    "reach_database": 0.7,
    "reach_other_port": 0.5,
    "phish_no_mfa": 0.3,
    "assume_public_role": 1.0,
    "role_imdsv1": 0.9,
    "role_imdsv2": 0.6,
    "role_attached": 0.8,  # function, VM identity or service account
    "act_as": 0.9,
    "act_as_conditional": 0.4,
    "read_data": 1.0,
    "read_data_conditional": 0.4,
}

LAYERS = {
    "aws.ec2.vpc": "network", "aws.ec2.subnet": "network", "aws.ec2.security_group": "network",
    "aws.ec2.instance": "compute", "aws.lambda.function": "compute", "aws.ec2.volume": "data",
    "aws.iam.user": "identity", "aws.iam.role": "identity", "aws.iam.group": "identity",
    "aws.s3.bucket": "data", "aws.rds.instance": "data", "aws.secretsmanager.secret": "data",
    "aws.kms.key": "control", "aws.cloudtrail.trail": "control",
    "azure.network.nsg": "network", "azure.compute.vm": "compute", "azure.identity.principal": "identity",
    "azure.storage.account": "data", "azure.sql.server": "data", "azure.keyvault.vault": "data",
    "gcp.compute.network": "network", "gcp.compute.firewall": "network", "gcp.compute.instance": "compute",
    "gcp.iam.service_account": "identity", "gcp.storage.bucket": "data", "gcp.sql.instance": "data", "gcp.kms.key": "control",
}

AZURE_DATA_ROLES = {
    "azure.storage.account": ("Storage Blob Data Reader", "Storage Blob Data Contributor", "Storage Blob Data Owner", "Storage Account Contributor"),
    "azure.keyvault.vault": ("Key Vault Administrator", "Key Vault Secrets User", "Key Vault Secrets Officer"),
    "azure.sql.server": ("SQL DB Contributor", "SQL Server Contributor"),
}
AZURE_BROAD_ROLES = ("Owner", "Contributor")
GCP_DATA_ROLES = {
    "gcp.storage.bucket": ("roles/storage.objectViewer", "roles/storage.objectUser", "roles/storage.objectAdmin", "roles/storage.admin", "roles/storage.legacyObjectReader"),
    "gcp.sql.instance": ("roles/cloudsql.admin", "roles/cloudsql.client", "roles/cloudsql.editor"),
}


class GraphBuilder:
    def __init__(self, resources: list[Resource], iam: IamModel, escalation: list[Step], access: list[dict[str, Any]], now: datetime):
        self.resources = resources
        self.iam = iam
        self.escalation = escalation
        self.access = access
        self.now = now
        self.by_uid = {r.uid: r for r in resources}
        self.by_type: dict[str, list[Resource]] = {}
        for r in resources:
            self.by_type.setdefault(r.type, []).append(r)
        self.facts = {r.uid: facts_for(r, now) for r in resources if r.type in LAYERS}
        self.nodes: dict[str, Node] = {INTERNET: Node(INTERNET, "internet", "Internet", "internet")}
        self.edges: dict[tuple[str, str, str], Edge] = {}

    def build(self) -> tuple[list[Node], list[Edge]]:
        for r in self.resources:
            if r.type in LAYERS:
                attrs: dict[str, Any] = {"type": r.type, "provider": r.provider, "account_id": r.account_id, "region": r.region}
                if is_data_store(r):
                    s = classify(r)
                    attrs["sensitivity"], attrs["sensitivity_reason"] = s.level, s.reason
                self.nodes[r.uid] = Node(r.uid, r.type, r.name, LAYERS[r.type], attrs)
        self._aws()
        self._azure()
        self._gcp()
        return list(self.nodes.values()), [e for e in self.edges.values() if e.src in self.nodes and e.dst in self.nodes]

    def _edge(self, src: str, dst: str, kind: str, likelihood: str | None = None, **attrs: Any) -> None:
        value = LIKELIHOOD[likelihood] if likelihood else 0.0
        existing = self.edges.get((src, dst, kind))
        if existing is None or value > existing.likelihood:
            if likelihood:
                attrs["basis"] = likelihood
            self.edges[src, dst, kind] = Edge(src, dst, kind, value, attrs)

    def _of(self, *types: str) -> Iterable[Resource]:
        return (r for t in types for r in self.by_type.get(t, []))

    def _public_data(self, r: Resource) -> None:
        exposure = self.facts[r.uid].get("exposure") or {}
        if exposure.get("public_read") is True or r.provider != "aws" and exposure.get("public") is True:
            self._edge(INTERNET, r.uid, "public access", "public_data", via=exposure.get("via") or exposure.get("containers") or exposure.get("roles"))

    def _reach(self, target: Resource, rules: list[dict[str, Any]], **attrs: Any) -> None:
        """Adds an internet edge to a machine whose combined firewall rules leave a port open."""
        ranges = open_ranges(rules)
        if not ranges:
            return
        tcp = ranges.get("tcp", [])
        opened = [p for p in ADMIN_PORTS if any(a <= p <= b for a, b in tcp)]
        ports = ", ".join(f"{proto}/{a}" if a == b else f"{proto}/{a}-{b}" if (a, b) != (0, MAX_PORT) else f"{proto}/all" for proto, spans in ranges.items() for a, b in spans)
        self._edge(INTERNET, target.uid, "network", "reach_admin_port" if opened else "reach_other_port", ports=ports, **attrs)

    # --- AWS ---------------------------------------------------------------------------------------------

    def _aws(self) -> None:
        groups = {r.config.get("group_id"): r for r in self._of("aws.ec2.security_group")}
        subnets = {r.config.get("subnet_id"): r for r in self._of("aws.ec2.subnet")}
        vpcs = {r.config.get("vpc_id"): r for r in self._of("aws.ec2.vpc")}

        for r in subnets.values():
            if r.config.get("vpc_id") in vpcs:
                self._edge(vpcs[r.config["vpc_id"]].uid, r.uid, "contains")
        for r in groups.values():
            if r.config.get("vpc_id") in vpcs:
                self._edge(vpcs[r.config["vpc_id"]].uid, r.uid, "contains")

        for r in self._of("aws.ec2.instance"):
            c = r.config
            subnet = subnets.get(c.get("subnet_id"))
            attached = [groups[g] for g in c.get("security_groups") or [] if g in groups]
            if subnet:
                self._edge(subnet.uid, r.uid, "contains")
            for group in attached:
                self._edge(group.uid, r.uid, "protects")
            # A public address is only reachable when the subnet routes to an internet gateway.
            routed = subnet is None or subnet.config.get("internet_route") is not False
            if c.get("state") == "running" and c.get("public_ip") and routed:
                self._reach(r, [rule for g in attached for rule in g.config.get("ingress") or []], security_groups=[g.name for g in attached])
            if c.get("role") in self.by_uid:
                strict = (c.get("imds") or {}).get("tokens_required")
                self._edge(r.uid, c["role"], "runs as", "role_imdsv2" if strict else "role_imdsv1")

        for r in self._of("aws.lambda.function"):
            if r.config.get("role") in self.by_uid:
                self._edge(r.uid, r.config["role"], "runs as", "role_attached")
            if self.facts[r.uid].get("public_invoke") is True:
                self._edge(INTERNET, r.uid, "invoke", "public_invoke")

        for r in self._of("aws.rds.instance"):
            attached = [groups[g] for g in r.config.get("security_groups") or [] if g in groups]
            for group in attached:
                self._edge(group.uid, r.uid, "protects")
            if r.config.get("publicly_accessible"):
                tcp = open_ranges([rule for g in attached for rule in g.config.get("ingress") or []]).get("tcp", [])
                if any(a <= r.config.get("port", 0) <= b for a, b in tcp) or any(a <= p <= b for p in DATABASE_PORTS for a, b in tcp):
                    self._edge(INTERNET, r.uid, "network", "reach_database", ports=f"tcp/{r.config.get('port')}")

        for r in self._of("aws.s3.bucket"):
            self._public_data(r)
            target = (r.config.get("logging") or {}).get("target_bucket")
            if target:
                self._edge(r.uid, f"arn:aws:s3:::{target}", "logs to")
        for r in self._of("aws.cloudtrail.trail"):
            self._edge(r.uid, f"arn:aws:s3:::{r.config.get('bucket')}", "logs to")
        for r in self._of("aws.s3.bucket", "aws.rds.instance", "aws.secretsmanager.secret", "aws.ec2.volume"):
            key = r.config.get("kms_key_id") or (r.config.get("encryption") or {}).get("kms_key_id")
            if key in self.by_uid:
                self._edge(key, r.uid, "encrypts")
        instances = {i.config.get("instance_id"): i.uid for i in self._of("aws.ec2.instance")}
        for r in self._of("aws.ec2.volume"):
            for instance in r.config.get("attached_to") or []:
                if instance in instances:
                    self._edge(instances[instance], r.uid, "mounts")

        for uid, user in self.iam.users.items():
            if user.config.get("console_access") and user.config.get("mfa_enabled") is False:
                self._edge(INTERNET, uid, "password login", "phish_no_mfa")
            for group in user.config.get("groups") or []:
                member_of = self.iam.groups.get(f"{user.account_id}/{group}")
                if member_of:
                    self._edge(uid, member_of.uid, "member of")
        for uid in self.iam.roles:
            if self.facts[uid].get("trust_public"):
                self._edge(INTERNET, uid, "assume role", "assume_public_role")

        for step in self.escalation:
            if step.dst == ADMIN:
                self.nodes.setdefault(ADMIN_NODE, Node(ADMIN_NODE, "admin", "Account administrator", "identity", {"provider": "aws"}))
            dst = ADMIN_NODE if step.dst == ADMIN else step.dst
            self._edge(step.src, dst, "can act as", "act_as_conditional" if step.conditional else "act_as", technique=step.technique, title=step.title)

        stores = list(self._of("aws.s3.bucket", "aws.secretsmanager.secret", "aws.rds.instance"))
        if ADMIN_NODE in self.nodes:
            for r in stores:
                self._edge(ADMIN_NODE, r.uid, "can read", "read_data")
        for row in self.access:
            if "read" in row["access"] and "read" not in row["public"]:
                certain = row["access"]["read"] == "allowed"
                self._edge(row["principal"], row["resource"], "can read", "read_data" if certain else "read_data_conditional")

    # --- Azure -------------------------------------------------------------------------------------------

    def _azure(self) -> None:
        nsgs = {r.uid.lower(): r for r in self._of("azure.network.nsg")}
        for r in self._of("azure.compute.vm"):
            attached = [nsgs[n.lower()] for n in r.config.get("nsgs") or [] if n.lower() in nsgs]
            for group in attached:
                self._edge(group.uid, r.uid, "protects")
            if r.config.get("public_ip") and attached:
                # Traffic has to pass every NSG on its way (subnet and interface), so each must be open.
                reach = [open_ranges(g.config.get("rules") or []) for g in attached]
                if all(reach):
                    tightest = min(attached, key=lambda g: sum(b - a for spans in open_ranges(g.config.get("rules") or []).values() for a, b in spans))
                    self._reach(r, tightest.config.get("rules") or [], security_groups=[g.name for g in attached])
            if r.config.get("principal_id"):
                self._edge(r.uid, f"azure-principal:{r.config['principal_id']}", "runs as", "role_attached")
        stores = list(self._of("azure.storage.account", "azure.sql.server", "azure.keyvault.vault"))
        for r in stores:
            self._public_data(r)
            if r.type == "azure.sql.server" and self.facts[r.uid].get("open_to_internet") is True:
                self._edge(INTERNET, r.uid, "network", "reach_database", ports="tcp/1433")
        for a in self._of("azure.authorization.role_assignment"):
            principal, scope, role = f"azure-principal:{a.config['principal_id']}", a.config["scope"].lower().rstrip("/"), a.config.get("role_name", "")
            if principal not in self.nodes:
                self.nodes[principal] = Node(principal, "azure.identity.principal", a.config.get("principal_name") or a.config["principal_id"][:8], "identity", {"type": a.config.get("principal_type", "principal"), "provider": "azure", "account_id": a.account_id})
            for r in stores:
                if (r.uid.lower() == scope or r.uid.lower().startswith(scope + "/")) and role in (*AZURE_BROAD_ROLES, *AZURE_DATA_ROLES[r.type]):
                    self._edge(principal, r.uid, "can read", "read_data", role=role)

    # --- GCP ---------------------------------------------------------------------------------------------

    def _gcp(self) -> None:
        firewalls = [r for r in self._of("gcp.compute.firewall") if r.config.get("direction") == "INGRESS" and not r.config.get("disabled")]
        accounts = {r.config.get("email"): r for r in self._of("gcp.iam.service_account")}
        for r in self._of("gcp.compute.instance"):
            applied = [f for f in firewalls if f.config.get("network") in (r.config.get("networks") or []) and _targets(f, r)]
            for f in applied:
                self._edge(f.uid, r.uid, "protects")
            if r.config.get("has_external_ip") and r.config.get("status") == "RUNNING":
                self._reach(r, [rule for f in applied for rule in f.config.get("rules") or []], security_groups=[f.name for f in applied])
            account = accounts.get(r.config.get("service_account"))
            if account and any(s in (CLOUD_PLATFORM_SCOPE, "cloud-platform") or "devstorage" in s for s in r.config.get("scopes") or []):
                self._edge(r.uid, account.uid, "runs as", "role_attached")
        for r in self._of("gcp.storage.bucket", "gcp.sql.instance"):
            self._public_data(r)
            if r.type == "gcp.sql.instance" and self.facts[r.uid].get("open_to_internet") is True:
                self._edge(INTERNET, r.uid, "network", "reach_database")
            bindings = r.config.get("iam_bindings")
            for email, account in accounts.items():
                if account.account_id != r.account_id:
                    continue
                roles = set(account.config.get("project_roles") or [])
                if isinstance(bindings, list) and not is_unknown(bindings):
                    roles |= {b["role"] for b in bindings if f"serviceAccount:{email}" in b.get("members", [])}
                useful = roles & (GCP_ADMIN_ROLES | set(GCP_DATA_ROLES[r.type]))
                if useful:
                    self._edge(account.uid, r.uid, "can read", "read_data", role=sorted(useful)[0])


def _targets(firewall: Resource, instance: Resource) -> bool:
    tags, accounts = firewall.config.get("target_tags") or [], firewall.config.get("target_service_accounts") or []
    if not tags and not accounts:
        return True
    return bool(set(tags) & set(instance.config.get("network_tags") or [])) or instance.config.get("service_account") in accounts

