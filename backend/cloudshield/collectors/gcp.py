"""GCP collector, built on google-api-python-client with its bundled discovery documents."""

from __future__ import annotations

from typing import Any

from google.auth.exceptions import GoogleAuthError
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from ..model import Resource, Snapshot, is_unknown
from .base import CollectorError, Reader
from .readonly import GuardedHttp

SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only"]


def _error(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, HttpError):
        return f"HTTP {exc.status_code}", exc.reason or ""
    return type(exc).__name__, str(exc)


def _short(url: str | None) -> str:
    return (url or "").rsplit("/", 1)[-1]


class GcpCollector:
    def __init__(self, project: str, *, http: Any = None, seen: list[str] | None = None):
        self.project = project
        self.reader = Reader(_error)
        self.out: list[Resource] = []
        if http is None:
            import google.auth
            import google_auth_httplib2
            import httplib2

            try:
                credentials, _ = google.auth.default(scopes=SCOPES)
            except GoogleAuthError as exc:
                raise CollectorError(f"No usable Google credentials: {exc}") from exc
            http = google_auth_httplib2.AuthorizedHttp(credentials, http=httplib2.Http(timeout=20))
        self.http = GuardedHttp(http, seen)

    def _api(self, name: str, version: str) -> Any:
        return build(name, version, http=self.http, static_discovery=True, cache_discovery=False)

    def _add(self, uid: str, kind: str, name: str, config: dict[str, Any], region: str = "global", tags: dict[str, str] | None = None) -> None:
        self.out.append(Resource(uid, "gcp", f"gcp.{kind}", name, self.project, region, config, tags or {}))

    def _pages(self, collection: Any, method: str, key: str, **kwargs: Any) -> list[Any]:
        request, out = getattr(collection, method)(**kwargs), []
        while request is not None:
            response = request.execute(num_retries=2)
            found = response.get(key, [])
            if isinstance(found, dict):  # aggregated lists are keyed by zone
                found = [item for scope in found.values() for item in scope.get("instances", [])]
            out += found
            request = getattr(collection, method + "_next")(request, response)
        return out

    def _list(self, what: str, fn: Any) -> list[Any]:
        got = self.reader.read(what, fn)
        return [] if is_unknown(got) else got

    def collect(self) -> Snapshot:
        projects = self._api("cloudresourcemanager", "v3").projects()
        try:
            bindings = projects.getIamPolicy(resource=f"projects/{self.project}", body={"options": {"requestedPolicyVersion": 3}}).execute(num_retries=2).get("bindings", [])
        except HttpError as exc:
            if exc.status_code in (401, 404):
                raise CollectorError(f"GCP rejected the request for project {self.project}: HTTP {exc.status_code}") from exc
            self.reader.errors.append({"call": "projects.getIamPolicy", "code": f"HTTP {exc.status_code}", "message": exc.reason or ""})
            bindings = None
        except (GoogleAuthError, OSError) as exc:
            raise CollectorError(f"GCP could not be reached: {type(exc).__name__}") from exc
        self._service_accounts(bindings)
        self._storage()
        self._compute()
        self._sql()
        self._kms()
        return Snapshot(self.project, "gcp", self.out, self.reader.errors)

    def _service_accounts(self, bindings: list[dict[str, Any]] | None) -> None:
        api = self._api("iam", "v1").projects().serviceAccounts()
        for a in self._list("iam.serviceAccounts.list", lambda: self._pages(api, "list", "accounts", name=f"projects/{self.project}")):
            keys = self.reader.read(f"iam.serviceAccounts.keys.list {a['email']}", lambda: api.keys().list(name=a["name"], keyTypes="USER_MANAGED").execute().get("keys", []))  # noqa: B023
            self._add(a["name"], "iam.service_account", a["email"], {
                "email": a["email"], "disabled": a.get("disabled", False),
                "user_managed_keys": keys if is_unknown(keys) else [{"id_suffix": k["name"][-6:], "created_at": k.get("validAfterTime")} for k in keys],
                "project_roles": {"$unknown": "projects.getIamPolicy"} if bindings is None else sorted(b["role"] for b in bindings if f"serviceAccount:{a['email']}" in b.get("members", [])),
            })

    def _storage(self) -> None:
        api = self._api("storage", "v1").buckets()
        for b in self._list("storage.buckets.list", lambda: self._pages(api, "list", "items", project=self.project, projection="full")):
            iam = b.get("iamConfiguration", {})
            bindings = self.reader.read(f"storage.buckets.getIamPolicy {b['name']}", lambda: api.getIamPolicy(bucket=b["name"], optionsRequestedPolicyVersion=3).execute().get("bindings", []))  # noqa: B023
            self._add(f"//storage.googleapis.com/{b['name']}", "storage.bucket", b["name"], {
                "iam_bindings": bindings, "acl": [{"entity": a.get("entity"), "role": a.get("role")} for a in b.get("acl", [])],
                "uniform_access": iam.get("uniformBucketLevelAccess", {}).get("enabled", False), "public_access_prevention": iam.get("publicAccessPrevention", "inherited"),
                "versioning": b.get("versioning", {}).get("enabled", False), "logging": bool(b.get("logging")), "kms_key": b.get("encryption", {}).get("defaultKmsKeyName"),
            }, b.get("location", "global").lower(), b.get("labels"))

    def _compute(self) -> None:
        api, project = self._api("compute", "v1"), self.project
        for n in self._list("compute.networks.list", lambda: self._pages(api.networks(), "list", "items", project=project)):
            self._add(f"//compute.googleapis.com/projects/{project}/global/networks/{n['name']}", "compute.network", n["name"], {"name": n["name"], "auto_subnets": n.get("autoCreateSubnetworks", False)})
        for f in self._list("compute.firewalls.list", lambda: self._pages(api.firewalls(), "list", "items", project=project)):
            self._add(f"//compute.googleapis.com/projects/{project}/global/firewalls/{f['name']}", "compute.firewall", f["name"], {
                "network": _short(f.get("network")), "direction": f.get("direction", "INGRESS"), "disabled": f.get("disabled", False),
                "target_tags": sorted(f.get("targetTags", [])), "target_service_accounts": sorted(f.get("targetServiceAccounts", [])), "rules": firewall_rules(f),
            })
        for i in self._list("compute.instances.aggregatedList", lambda: self._pages(api.instances(), "aggregatedList", "items", project=project)):
            zone, metadata = _short(i.get("zone")), {m["key"]: str(m.get("value", "")).lower() for m in i.get("metadata", {}).get("items", [])}
            account = next(iter(i.get("serviceAccounts", [])), {})
            self._add(f"//compute.googleapis.com/projects/{project}/zones/{zone}/instances/{i['name']}", "compute.instance", i["name"], {
                "status": i.get("status"), "networks": sorted({_short(n.get("network")) for n in i.get("networkInterfaces", [])}),
                "has_external_ip": any(n.get("accessConfigs") or n.get("ipv6AccessConfigs") for n in i.get("networkInterfaces", [])),
                "service_account": account.get("email"), "scopes": sorted(account.get("scopes", [])),
                "network_tags": sorted(i.get("tags", {}).get("items", [])), "serial_port_enabled": metadata.get("serial-port-enable") in ("true", "1"),
            }, zone, i.get("labels"))

    def _sql(self) -> None:
        api = self._api("sqladmin", "v1").instances()
        for i in self._list("sql.instances.list", lambda: self._pages(api, "list", "items", project=self.project)):
            settings = i.get("settings", {})
            ip = settings.get("ipConfiguration", {})
            self._add(f"//cloudsql.googleapis.com/projects/{self.project}/instances/{i['name']}", "sql.instance", i["name"], {
                "engine": i.get("databaseVersion"), "public_ip": ip.get("ipv4Enabled", True), "authorized_networks": [n["value"] for n in ip.get("authorizedNetworks", [])],
                "require_tls": ip.get("sslMode") in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED") or ip.get("requireSsl", False),
                "backups_enabled": settings.get("backupConfiguration", {}).get("enabled", False),
            }, i.get("region", "global"), settings.get("userLabels"))

    def _kms(self) -> None:
        locations = self._api("cloudkms", "v1").projects().locations()
        for place in self._list("cloudkms.locations.list", lambda: self._pages(locations, "list", "locations", name=f"projects/{self.project}")):
            for ring in self._list(f"cloudkms.keyRings.list {place['locationId']}", lambda: self._pages(locations.keyRings(), "list", "keyRings", parent=place["name"])):  # noqa: B023
                for k in self._list(f"cloudkms.cryptoKeys.list {_short(ring['name'])}", lambda: self._pages(locations.keyRings().cryptoKeys(), "list", "cryptoKeys", parent=ring["name"])):  # noqa: B023
                    period = k.get("rotationPeriod")
                    self._add(f"//cloudkms.googleapis.com/{k['name']}", "kms.key", _short(k["name"]), {"purpose": k.get("purpose"), "rotation_period_days": float(period.rstrip("s")) / 86400 if period else None}, place["locationId"], k.get("labels"))


def firewall_rules(f: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    # Without a source range the rule matches by tag or service account, which the internet cannot satisfy.
    sources = f.get("sourceRanges") or ([] if f.get("sourceTags") or f.get("sourceServiceAccounts") else ["0.0.0.0/0"])
    for access, entries in (("allow", f.get("allowed", [])), ("deny", f.get("denied", []))):
        for entry in entries:
            for port in entry.get("ports") or ["0-65535"]:
                low, _, high = port.partition("-")
                protocol = {"6": "tcp", "17": "udp"}.get(entry["IPProtocol"], entry["IPProtocol"])
                out.append({"access": access, "priority": f.get("priority", 1000), "protocol": protocol, "from_port": int(low), "to_port": int(high or low), "sources": sources})
    return out
