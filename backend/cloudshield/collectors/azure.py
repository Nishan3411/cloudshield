"""Azure collector, built on the official management SDKs."""

from __future__ import annotations

from typing import Any

from azure.core.exceptions import AzureError, HttpResponseError
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.sql import SqlManagementClient
from azure.mgmt.storage import StorageManagementClient

from ..model import Resource, Snapshot
from .base import CollectorError, Reader
from .readonly import azure_guard_policy


def _error(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, HttpResponseError):
        return (exc.error.code if exc.error and exc.error.code else str(exc.status_code)), exc.message or ""
    return type(exc).__name__, str(exc)


def _text(value: Any) -> str | None:
    """SDK enums and strings alike, as the plain wire value."""
    return None if value is None else str(getattr(value, "value", value))


def _group(resource_id: str) -> str:
    parts = resource_id.split("/")
    return parts[[p.lower() for p in parts].index("resourcegroups") + 1]


class AzureCollector:
    def __init__(self, subscription_id: str, credential: Any = None, *, transport: Any = None, seen: list[str] | None = None):
        if credential is None:
            from azure.identity import DefaultAzureCredential

            credential = DefaultAzureCredential(exclude_interactive_browser_credential=True)
        self.subscription = subscription_id
        self.reader = Reader(_error)
        self.out: list[Resource] = []
        options: dict[str, Any] = {"per_call_policies": [azure_guard_policy(seen)]}
        if transport is not None:
            options["transport"] = transport
        make = lambda cls: cls(credential, subscription_id, **options)  # noqa: E731
        self.storage, self.network, self.compute = make(StorageManagementClient), make(NetworkManagementClient), make(ComputeManagementClient)
        self.sql, self.vaults, self.authorization = make(SqlManagementClient), make(KeyVaultManagementClient), make(AuthorizationManagementClient)

    def _add(self, item: Any, kind: str, config: dict[str, Any], uid: str | None = None, name: str | None = None) -> None:
        self.out.append(Resource(uid or item.id, "azure", f"azure.{kind}", name or item.name, self.subscription, getattr(item, "location", None) or "global", config, dict(getattr(item, "tags", None) or {})))

    def _list(self, what: str, fn: Any) -> list[Any]:
        return self.reader.listing(what, lambda: list(fn()))

    def collect(self) -> Snapshot:
        try:
            accounts = list(self.storage.storage_accounts.list())
        except HttpResponseError as exc:
            if exc.status_code in (401, 404):
                raise CollectorError(f"Azure rejected the request for subscription {self.subscription}: {_error(exc)[0]}") from exc
            self.reader.errors.append({"call": "storageAccounts/list", "code": _error(exc)[0], "message": exc.message or ""})
            self.reader.complete = False
            accounts = []
        except AzureError as exc:
            raise CollectorError(f"Azure could not be reached: {type(exc).__name__}") from exc
        for account in accounts:
            self._storage(account)
        self._networking()
        for server in self._list("sql/servers/list", self.sql.servers.list):
            self._sql(server)
        for vault in self._list("keyvault/vaults/list", self.vaults.vaults.list_by_subscription):
            p = vault.properties
            acls = p.network_acls
            self._add(vault, "keyvault.vault", {
                # The API omits soft delete when it is on by default, which it has been since 2020.
                "soft_delete": p.enable_soft_delete is not False, "purge_protection": bool(p.enable_purge_protection), "rbac": bool(p.enable_rbac_authorization),
                "network_default_action": _text(acls.default_action) if acls else "Allow", "public_network_access": _text(p.public_network_access) or "Enabled",
            })
        self._roles()
        return Snapshot(self.subscription, "azure", self.out, self.reader.errors, self.reader.complete)

    def _storage(self, a: Any) -> None:
        group = _group(a.id)
        containers = self.reader.read(f"blobContainers/list {a.name}", lambda: [{"name": c.name, "public_access": _text(c.public_access) or "None"} for c in self.storage.blob_containers.list(group, a.name)])

        def soft_delete() -> int:
            policy = self.storage.blob_services.get_service_properties(group, a.name).delete_retention_policy
            return (policy.days or 0) if policy and policy.enabled else 0

        self._add(a, "storage.account", {
            "https_only": a.enable_https_traffic_only, "min_tls": _text(a.minimum_tls_version) or "TLS1_0",
            "allow_blob_public_access": bool(a.allow_blob_public_access),
            "network_default_action": _text(a.network_rule_set.default_action) if a.network_rule_set else "Allow",
            "public_network_access": _text(a.public_network_access) or "Enabled",
            "containers": containers, "soft_delete_days": self.reader.read(f"blobServices/get {a.name}", soft_delete),
        })

    def _networking(self) -> None:
        for g in self._list("networkSecurityGroups/list", self.network.network_security_groups.list_all):
            rules = [r for rule in g.security_rules or [] if _text(rule.direction) == "Inbound" for r in nsg_rules(rule)]
            self._add(g, "network.nsg", {"rules": rules})
        subnet_nsg = {s.id.lower(): s.network_security_group.id for v in self._list("virtualNetworks/list", self.network.virtual_networks.list_all) for s in v.subnets or [] if s.network_security_group}
        addresses = {p.id.lower(): p.ip_address for p in self._list("publicIPAddresses/list", self.network.public_ip_addresses.list_all)}
        interfaces = {i.id.lower(): i for i in self._list("networkInterfaces/list", self.network.network_interfaces.list_all)}
        for vm in self._list("virtualMachines/list", self.compute.virtual_machines.list_all):
            nsgs, public_ip = set(), None
            for ref in (vm.network_profile.network_interfaces if vm.network_profile else None) or []:
                nic = interfaces.get(ref.id.lower())
                if nic is None:
                    continue
                if nic.network_security_group:
                    nsgs.add(nic.network_security_group.id)
                for ip in nic.ip_configurations or []:
                    if ip.public_ip_address:
                        public_ip = addresses.get(ip.public_ip_address.id.lower()) or "assigned"
                    if ip.subnet and ip.subnet.id.lower() in subnet_nsg:
                        nsgs.add(subnet_nsg[ip.subnet.id.lower()])
            disks = [vm.storage_profile.os_disk, *(vm.storage_profile.data_disks or [])] if vm.storage_profile else []
            self._add(vm, "compute.vm", {
                "public_ip": public_ip, "nsgs": sorted(nsgs), "principal_id": vm.identity.principal_id if vm.identity else None,
                "managed_disks": all(d.managed_disk is not None for d in disks if d is not None),
            })

    def _sql(self, s: Any) -> None:
        group = _group(s.id)
        rules = self.reader.read(f"sql/firewallRules/list {s.name}", lambda: [{"name": r.name, "start": r.start_ip_address, "end": r.end_ip_address} for r in self.sql.firewall_rules.list_by_server(group, s.name)])
        audit = self.reader.read(f"sql/auditingSettings/get {s.name}", lambda: _text(self.sql.server_blob_auditing_policies.get(group, s.name).state) == "Enabled")
        self._add(s, "sql.server", {"public_network_access": _text(s.public_network_access) or "Enabled", "firewall_rules": rules, "auditing_enabled": audit, "min_tls": s.minimal_tls_version})

    def _roles(self) -> None:
        names: dict[str, str] = {}
        for d in self._list("roleDefinitions/list", lambda: self.authorization.role_definitions.list(f"/subscriptions/{self.subscription}")):
            names[d.id.rsplit("/", 1)[-1].lower()] = d.role_name
            if d.role_type == "CustomRole":
                permissions = d.permissions or []
                self._add(d, "authorization.role_definition", {
                    "is_custom": True, "actions": [a for p in permissions for a in p.actions or []],
                    "not_actions": [a for p in permissions for a in p.not_actions or []], "scopes": list(d.assignable_scopes or []),
                }, name=d.role_name)
        for a in self._list("roleAssignments/list", self.authorization.role_assignments.list_for_subscription):
            role = names.get(a.role_definition_id.rsplit("/", 1)[-1].lower(), "unknown role")
            self._add(a, "authorization.role_assignment", {"principal_id": a.principal_id, "principal_type": _text(a.principal_type), "role_name": role, "scope": a.scope}, name=f"{role} for {a.principal_id[:8]}")


def nsg_rules(rule: Any) -> list[dict[str, Any]]:
    """Azure allows lists of prefixes and of port ranges in one rule; the analysis wants one range each."""
    sources = [*(rule.source_address_prefixes or []), *([rule.source_address_prefix] if rule.source_address_prefix else [])]
    ports = [*(rule.destination_port_ranges or []), *([rule.destination_port_range] if rule.destination_port_range else [])]
    out = []
    for port in ports:
        low, _, high = ("0-65535" if port == "*" else port).partition("-")
        out.append({
            "access": _text(rule.access).lower(), "priority": rule.priority, "protocol": _text(rule.protocol).lower(),
            "from_port": int(low), "to_port": int(high or low), "sources": sources,
        })
    return out
