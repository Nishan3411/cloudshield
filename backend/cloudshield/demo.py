"""Halden Freight: an invented logistics company used as demonstration data.

The resources are written in the same normalised form the collectors produce and go through the same scan
pipeline. Nothing here was read from a real cloud account. "Fixes" change this demo inventory only.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from .db import Database, stamp, utcnow
from .model import Resource, Snapshot
from .scanner import Scanner

AWS, AZURE, GCP = "111122223333", "7d1f0c52-0000-4000-8000-00000000da7a", "halden-ml-demo"
REGION = "eu-west-1"
LABEL = "Demonstration data. Halden Freight is not a real company."
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
BLOCKED = {"block_public_acls": True, "ignore_public_acls": True, "block_public_policy": True, "restrict_public_buckets": True}
WORLD = ["0.0.0.0/0"]
DOCUMENTS = "arn:aws:s3:::halden-customer-documents"


def _arn(service: str, rest: str, region: str = REGION) -> str:
    return f"arn:aws:{service}:{region}:{AWS}:{rest}"


def _iam(rest: str) -> str:
    return f"arn:aws:iam::{AWS}:{rest}"


def _doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _allow(action: str | list[str], resource: str | list[str] = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def _trust(service: str) -> dict[str, Any]:
    return _doc({"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"})


def _tls(bucket: str) -> dict[str, Any]:
    return {"Sid": "RequireTLS", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}


def _aws() -> list[Resource]:
    out: list[Resource] = []

    def add(uid: str, kind: str, name: str, config: dict[str, Any], region: str = REGION, **tags: str) -> str:
        out.append(Resource(uid, "aws", "aws." + kind, name, AWS, region, config, {k.replace("_", "-"): v for k, v in tags.items()}))
        return uid

    add(_iam("root"), "account", AWS, {
        "root_access_keys": False, "root_mfa": True, "password_policy": {"min_length": 8, "reuse_prevention": 0},
        "s3_public_access_block": None, "multi_region_trail_logging": True,
    }, "global")
    add(_arn("ec2", "settings"), "ec2.region_settings", REGION, {"ebs_encryption_by_default": False})

    # Network
    vpc = "vpc-0a1b2c3d4e5f60001"
    add(_arn("ec2", f"vpc/{vpc}"), "ec2.vpc", "production", {"vpc_id": vpc, "cidr": "10.20.0.0/16", "is_default": False, "flow_logs_enabled": False})
    add(_arn("ec2", "subnet/subnet-0public"), "ec2.subnet", "public-a", {"subnet_id": "subnet-0public", "vpc_id": vpc, "cidr": "10.20.1.0/24", "internet_route": True})
    add(_arn("ec2", "subnet/subnet-0private"), "ec2.subnet", "private-a", {"subnet_id": "subnet-0private", "vpc_id": vpc, "cidr": "10.20.2.0/24", "internet_route": False})

    def rule(port: int, sources: list[str] | None = None, groups: list[str] | None = None) -> dict[str, Any]:
        return {"protocol": "tcp", "from_port": port, "to_port": port, "sources": sources or [], "source_groups": groups or []}

    out_all = [{"protocol": "-1", "from_port": None, "to_port": None, "sources": WORLD, "source_groups": []}]
    for gid, name, ingress in (
        ("sg-0web", "tracking-web", [rule(443, WORLD), rule(80, WORLD)]),
        ("sg-0bastion", "bastion", [rule(22, WORLD)]),
        ("sg-0worker", "order-workers", [rule(8080, groups=["sg-0web"])]),
        ("sg-0db", "orders-db", [rule(5432, groups=["sg-0web", "sg-0worker"])]),
        ("sg-0legacy", "legacy-reporting", [rule(3306, WORLD)]),
        ("sg-0default", "default", [{"protocol": "-1", "from_port": None, "to_port": None, "sources": [], "source_groups": ["sg-0default"]}]),
    ):
        add(_arn("ec2", f"security-group/{gid}"), "ec2.security_group", name, {"group_id": gid, "vpc_id": vpc, "is_default": name == "default", "ingress": ingress, "egress": out_all})

    # Identity
    def role(name: str, trust: dict[str, Any], inline: list[dict[str, Any]], attached: list[str] | None = None, profile: bool = False) -> str:
        return add(_iam(f"role/{name}"), "iam.role", name, {
            "trust_policy": trust, "attached_policies": attached or [], "inline_policies": inline,
            "instance_profiles": [_iam(f"instance-profile/{name}")] if profile else [], "permissions_boundary": None,
        }, "global")

    admin = _iam("policy/HaldenPlatformAdmin")
    add(admin, "iam.policy", "HaldenPlatformAdmin", {"document": _doc(_allow("*")), "aws_managed": False, "attached_count": 2}, "global")
    dev_policy = _iam("policy/HaldenDeveloper")
    add(dev_policy, "iam.policy", "HaldenDeveloper", {
        "document": _doc(_allow(["ec2:Describe*", "logs:*", "s3:ListAllMyBuckets", "iam:Get*", "iam:List*"]), _allow("iam:CreatePolicyVersion", _iam("policy/Halden*"))),
        "aws_managed": False, "attached_count": 1,
    }, "global")
    web_role = role("tracking-web", _trust("ec2.amazonaws.com"), [{"name": "data", "document": _doc(
        _allow("s3:GetObject", [DOCUMENTS + "/*", "arn:aws:s3:::halden-shipment-labels/*"]), _allow("secretsmanager:GetSecretValue", _arn("secretsmanager", "secret:prod/orders-db-*")))}], profile=True)
    worker_role = role("order-worker", _trust("ec2.amazonaws.com"), [{"name": "storage", "document": _doc(_allow("s3:*"))}], profile=True)
    bastion_role = role("bastion", _trust("ec2.amazonaws.com"), [{"name": "session", "document": _doc(_allow(["ssmmessages:*", "ec2:DescribeInstances"]), _allow("sts:AssumeRole", _iam("role/break-glass")))}], profile=True)
    role("break-glass", _doc({"Effect": "Allow", "Principal": {"AWS": _iam("root")}, "Action": "sts:AssumeRole"}), [], [admin])
    export_role = role("payroll-export", _trust("lambda.amazonaws.com"), [{"name": "payroll", "document": _doc(_allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::halden-payroll-exports/*"), _allow("logs:*"))}])
    webhook_role = role("carrier-webhook", _trust("lambda.amazonaws.com"), [{"name": "labels", "document": _doc(_allow("s3:PutObject", "arn:aws:s3:::halden-shipment-labels/*"))}])
    role("vendor-audit", _doc({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"}, "Action": "sts:AssumeRole"}), [{"name": "read", "document": _doc(_allow(["s3:ListAllMyBuckets", "ec2:Describe*"]))}])
    role("deploy", _doc({"Effect": "Allow", "Principal": {"AWS": _iam("user/ci-deploy")}, "Action": "sts:AssumeRole"}), [{"name": "deploy", "document": _doc(_allow(["lambda:*", "cloudformation:*", "ec2:*"]), _allow("iam:PassRole", _iam("role/*")))}])
    add(_iam("group/platform"), "iam.group", "platform", {"attached_policies": [admin], "inline_policies": []}, "global")

    def user(name: str, *, console: bool, mfa: bool, keys: list[str], groups: list[str] | None = None, attached: list[str] | None = None, inline: list[dict[str, Any]] | None = None) -> None:
        add(_iam(f"user/{name}"), "iam.user", name, {
            "console_access": console, "mfa_enabled": mfa, "attached_policies": attached or [], "inline_policies": inline or [], "groups": groups or [], "permissions_boundary": None,
            "access_keys": [{"id_suffix": name[:4].upper(), "status": "Active", "created_at": created} for created in keys],
        }, "global")

    user("maja.berg", console=True, mfa=True, keys=[], groups=["platform"])
    user("tomas.lind", console=True, mfa=False, keys=["2025-02-11T09:00:00Z"], attached=[dev_policy])
    user("ingrid.holm", console=True, mfa=True, keys=[], inline=[{"name": "functions", "document": _doc(_allow(["lambda:UpdateFunctionCode", "lambda:GetFunction", "lambda:InvokeFunction"], _arn("lambda", "function:*")))}])
    user("ci-deploy", console=False, mfa=False, keys=["2024-06-03T09:00:00Z"], inline=[{"name": "assume", "document": _doc(_allow("sts:AssumeRole", _iam("role/deploy")))}])

    # Compute
    def instance(iid: str, name: str, subnet: str, group: str, role_arn: str, public_ip: str | None, strict: bool) -> None:
        add(_arn("ec2", f"instance/{iid}"), "ec2.instance", name, {
            "instance_id": iid, "state": "running", "instance_type": "t4g.small", "public_ip": public_ip, "subnet_id": subnet, "vpc_id": vpc,
            "security_groups": [group], "instance_profile": role_arn.replace(":role/", ":instance-profile/"), "role": role_arn, "imds": {"enabled": True, "tokens_required": strict},
        })

    instance("i-0tracking", "tracking-web", "subnet-0public", "sg-0web", web_role, "203.0.113.21", False)
    instance("i-0bastion", "bastion", "subnet-0public", "sg-0bastion", bastion_role, "203.0.113.22", True)
    instance("i-0worker", "order-worker", "subnet-0private", "sg-0worker", worker_role, None, True)
    key = _arn("kms", "key/5b0e7c1a-0000-4000-8000-000000000001")
    add(key, "kms.key", "halden application data", {"manager": "CUSTOMER", "spec": "SYMMETRIC_DEFAULT", "rotation_enabled": False})
    for vid, name, encrypted, attached in (("vol-0tracking", "tracking-web-root", True, ["i-0tracking"]), ("vol-0worker", "order-worker-data", False, ["i-0worker"])):
        add(_arn("ec2", f"volume/{vid}"), "ec2.volume", name, {"encrypted": encrypted, "size_gb": 40, "kms_key_id": key if encrypted else None, "attached_to": attached})
    add(_arn("lambda", "function:payroll-export"), "lambda.function", "payroll-export", {"role": export_role, "runtime": "python3.12", "policy": None, "url_auth": None, "environment_names": ["TARGET_BUCKET"]})
    add(_arn("lambda", "function:carrier-webhook"), "lambda.function", "carrier-webhook", {"role": webhook_role, "runtime": "nodejs22.x", "policy": None, "url_auth": "NONE", "environment_names": ["CARRIER_ID"]})

    # Data
    def bucket(name: str, *, acl: list | None = None, statements: list | None = None, block: dict | None = None, algorithm: str = "AES256", versioning: str = "Enabled", logging: bool = True, tls: bool = True, **tags: str) -> None:
        policy = [*(statements or []), *([_tls(name)] if tls else [])]
        add(f"arn:aws:s3:::{name}", "s3.bucket", name, {
            "acl": [{"grantee": "owner", "permission": "FULL_CONTROL"}, *(acl or [])], "policy": _doc(*policy) if policy else None,
            "public_access_block": block, "account_public_access_block": None, "object_ownership": "ObjectWriter" if acl else "BucketOwnerEnforced",
            "encryption": {"algorithm": algorithm, "kms_key_id": key if algorithm == "aws:kms" else None}, "versioning": {"status": versioning, "mfa_delete": False},
            "logging": {"enabled": logging, "target_bucket": "halden-access-logs" if logging else None},
        }, **tags)

    public_read = lambda name: {"Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{name}/*"}  # noqa: E731
    bucket("halden-customer-documents", statements=[public_read("halden-customer-documents")], versioning="Off", logging=False, tls=False, data_classification="confidential", contents="signed contracts and identity documents", owner="customer-onboarding")
    bucket("halden-website-assets", statements=[public_read("halden-website-assets")], data_classification="public", owner="web")
    bucket("halden-shipment-labels", acl=[{"grantee": ALL_USERS, "permission": "READ"}], block=BLOCKED, data_classification="internal", owner="operations")
    bucket("halden-payroll-exports", block=BLOCKED, algorithm="aws:kms", data_classification="restricted", owner="finance")
    bucket("halden-db-backups", block=BLOCKED, versioning="Off", owner="platform")
    bucket("halden-access-logs", block=BLOCKED, logging=False, owner="platform")
    for name, engine, port, public, encrypted, group, days, classification in (
        ("orders", "postgres", 5432, False, True, "sg-0db", 14, "confidential"),
        ("legacy-reporting", "mysql", 3306, True, False, "sg-0legacy", 1, "internal"),
    ):
        add(_arn("rds", f"db:{name}"), "rds.instance", name, {
            "engine": engine, "port": port, "publicly_accessible": public, "storage_encrypted": encrypted, "kms_key_id": key if encrypted else None,
            "backup_retention_days": days, "auto_minor_version_upgrade": not public, "multi_az": not public, "security_groups": [group],
        }, data_classification=classification)
    for name, suffix, rotated in (("prod/orders-db", "a1B2c3", True), ("prod/payment-gateway", "d4E5f6", False)):
        add(_arn("secretsmanager", f"secret:{name}-{suffix}"), "secretsmanager.secret", name, {"rotation_enabled": rotated, "kms_key_id": None, "policy": None})
    add(_arn("cloudtrail", "trail/organisation"), "cloudtrail.trail", "organisation", {"multi_region": True, "log_file_validation": False, "kms_key_id": None, "bucket": "halden-access-logs", "is_logging": True})
    return out


def _azure() -> list[Resource]:
    base = f"/subscriptions/{AZURE}/resourceGroups/analytics/providers"
    out: list[Resource] = []

    def add(kind: str, path: str, config: dict[str, Any], **tags: str) -> str:
        uid = f"{base}/{path}"
        out.append(Resource(uid, "azure", "azure." + kind, path.rsplit("/", 1)[-1], AZURE, "westeurope", config, {k.replace("_", "-"): v for k, v in tags.items()}))
        return uid

    def storage(name: str, containers: list[dict[str, str]], public: bool, action: str, days: int, **tags: str) -> str:
        return add("storage.account", f"Microsoft.Storage/storageAccounts/{name}", {
            "https_only": True, "min_tls": "TLS1_2", "allow_blob_public_access": public, "network_default_action": action,
            "public_network_access": "Enabled", "containers": containers, "soft_delete_days": days,
        }, **tags)

    lake = storage("haldenlake", [{"name": "customer-events", "public_access": "None"}], False, "Deny", 14, data_classification="confidential")
    storage("haldenpartners", [{"name": "price-lists", "public_access": "Blob"}, {"name": "drafts", "public_access": "None"}], True, "Allow", 0, data_classification="internal")
    nsg = add("network.nsg", "Microsoft.Network/networkSecurityGroups/analytics-vm", {"rules": [
        {"access": "allow", "priority": 200, "protocol": "tcp", "from_port": 3389, "to_port": 3389, "sources": ["Internet"]},
        {"access": "deny", "priority": 100, "protocol": "tcp", "from_port": 22, "to_port": 22, "sources": ["Internet"]},
        {"access": "allow", "priority": 300, "protocol": "tcp", "from_port": 22, "to_port": 22, "sources": ["Internet"]},
    ]})
    principal = "3c9a7e10-0000-4000-8000-0000000000aa"
    add("compute.vm", "Microsoft.Compute/virtualMachines/analytics-workbench", {"public_ip": "203.0.113.40", "nsgs": [nsg], "principal_id": principal, "managed_disks": True})
    add("sql.server", "Microsoft.Sql/servers/halden-analytics", {"public_network_access": "Enabled", "firewall_rules": [{"name": "office", "start": "198.51.100.10", "end": "198.51.100.20"}], "auditing_enabled": False, "min_tls": "1.2"}, data_classification="confidential")
    add("keyvault.vault", "Microsoft.KeyVault/vaults/halden-analytics", {"soft_delete": True, "purge_protection": False, "rbac": True, "network_default_action": "Allow", "public_network_access": "Enabled"})
    add("authorization.role_assignment", "Microsoft.Authorization/roleAssignments/workbench-lake", {"principal_id": principal, "principal_name": "analytics-workbench identity", "principal_type": "ServicePrincipal", "role_name": "Storage Blob Data Contributor", "scope": lake})
    return out


def _gcp() -> list[Resource]:
    out: list[Resource] = []

    def add(kind: str, uid: str, name: str, config: dict[str, Any], region: str = "global", **tags: str) -> None:
        out.append(Resource(uid, "gcp", "gcp." + kind, name, GCP, region, config, {k.replace("_", "-"): v for k, v in tags.items()}))

    compute = f"//compute.googleapis.com/projects/{GCP}"
    default = "123456789012-compute@developer.gserviceaccount.com"
    add("compute.network", f"{compute}/global/networks/default", "default", {"name": "default", "auto_subnets": True})
    add("compute.firewall", f"{compute}/global/firewalls/default-allow-ssh", "default-allow-ssh", {
        "network": "default", "direction": "INGRESS", "disabled": False, "target_tags": [], "target_service_accounts": [],
        "rules": [{"access": "allow", "priority": 65534, "protocol": "tcp", "from_port": 22, "to_port": 22, "sources": WORLD}],
    })
    scope = "https://www.googleapis.com/auth/cloud-platform"
    trainer = f"trainer@{GCP}.iam.gserviceaccount.com"
    for name, external, account in (("notebook-1", True, default), ("trainer-1", False, trainer)):
        add("compute.instance", f"{compute}/zones/europe-west1-b/instances/{name}", name, {
            "status": "RUNNING", "networks": ["default"], "has_external_ip": external, "service_account": account, "scopes": [scope], "network_tags": [], "serial_port_enabled": external,
        }, "europe-west1-b")
    for email, keys, roles in ((default, [], ["roles/editor"]), (trainer, [{"id_suffix": "9f31c2", "created_at": "2025-03-01T00:00:00Z"}], ["roles/storage.objectViewer"])):
        add("iam.service_account", f"projects/{GCP}/serviceAccounts/{email}", email, {"email": email, "disabled": False, "user_managed_keys": keys, "project_roles": roles})

    def bucket(name: str, bindings: list[dict[str, Any]], uniform: bool, prevention: str, versioning: bool, **tags: str) -> None:
        add("storage.bucket", f"//storage.googleapis.com/{name}", name, {"iam_bindings": bindings, "acl": [], "uniform_access": uniform, "public_access_prevention": prevention, "versioning": versioning, "logging": False, "kms_key": None}, "eu", **tags)

    bucket("halden-training-data", [], False, "inherited", False, data_classification="confidential")
    bucket("halden-model-artifacts", [], True, "enforced", True, data_classification="internal")
    add("sql.instance", f"//cloudsql.googleapis.com/projects/{GCP}/instances/feature-store", "feature-store", {"engine": "POSTGRES_16", "public_ip": False, "authorized_networks": [], "require_tls": True, "backups_enabled": True}, "europe-west1")
    add("kms.key", f"//cloudkms.googleapis.com/projects/{GCP}/locations/europe-west1/keyRings/ml/cryptoKeys/models", "models", {"purpose": "ENCRYPT_DECRYPT", "rotation_period_days": 90.0}, "europe-west1")
    return out


def _set(**values: Any) -> Callable[[dict[str, Any]], None]:
    return lambda c: c.update(copy.deepcopy(values))


def _nested(key: str, **values: Any) -> Callable[[dict[str, Any]], None]:
    return lambda c: c.__setitem__(key, {**(c.get(key) or {}), **values})


def _close_ports(*ports: int) -> Callable[[dict[str, Any]], None]:
    def fix(c: dict[str, Any]) -> None:
        for rule in c.get("ingress") or c.get("rules") or []:
            if rule.get("access", "allow") == "allow" and rule["from_port"] is not None and any(rule["from_port"] <= p <= rule["to_port"] for p in ports):
                rule["sources"] = ["10.20.0.0/16"]

    return fix


def _require_tls(c: dict[str, Any]) -> None:
    c["policy"] = _doc(*(c["policy"] or {}).get("Statement", []), _tls("example"))


def _trust_external_id(c: dict[str, Any]) -> None:
    for statement in c["trust_policy"]["Statement"]:
        statement["Condition"] = {"StringEquals": {"sts:ExternalId": "halden-7f3a"}}


# What following the remediation would change. Only demo resources ever pass through these functions.
FIXES: dict[str, Callable[[dict[str, Any]], None]] = {
    "CS-AWS-S3-001": _set(public_access_block=BLOCKED), "CS-AWS-S3-002": _set(public_access_block=BLOCKED), "CS-AWS-S3-003": _set(public_access_block=BLOCKED),
    "CS-AWS-S3-004": _set(encryption={"algorithm": "aws:kms", "kms_key_id": None}), "CS-AWS-S3-005": _nested("versioning", status="Enabled"),
    "CS-AWS-S3-006": _set(logging={"enabled": True, "target_bucket": "halden-access-logs"}), "CS-AWS-S3-007": _require_tls,
    "CS-AWS-EBS-001": _set(encrypted=True), "CS-AWS-EBS-002": _set(ebs_encryption_by_default=True),
    "CS-AWS-RDS-001": _set(publicly_accessible=False), "CS-AWS-RDS-002": _set(storage_encrypted=True), "CS-AWS-RDS-003": _set(backup_retention_days=7), "CS-AWS-RDS-004": _set(auto_minor_version_upgrade=True),
    "CS-AWS-SEC-002": _set(rotation_enabled=True),
    "CS-AWS-IAM-003": _set(password_policy={"min_length": 14, "reuse_prevention": 24}), "CS-AWS-IAM-004": _set(mfa_enabled=True), "CS-AWS-IAM-005": _set(access_keys=[]),
    "CS-AWS-IAM-006": _set(attached_policies=[], inline_policies=[]), "CS-AWS-IAM-007": _set(document=_doc(_allow(["ec2:*", "rds:*", "s3:ListAllMyBuckets"]))), "CS-AWS-IAM-009": _trust_external_id,
    "CS-AWS-KMS-001": _set(rotation_enabled=True), "CS-AWS-LAM-001": _set(url_auth="AWS_IAM"),
    "CS-AWS-EC2-001": _close_ports(22, 3389), "CS-AWS-EC2-002": _close_ports(3306, 5432), "CS-AWS-EC2-004": _set(ingress=[], egress=[]), "CS-AWS-EC2-005": _nested("imds", tokens_required=True),
    "CS-AWS-VPC-001": _set(flow_logs_enabled=True), "CS-AWS-LOG-002": _set(log_file_validation=True), "CS-AWS-LOG-003": _set(kms_key_id=_arn("kms", "key/5b0e7c1a-0000-4000-8000-000000000001")),
    "CS-AZ-STG-001": _set(allow_blob_public_access=False), "CS-AZ-STG-004": _set(network_default_action="Deny"), "CS-AZ-STG-005": _set(soft_delete_days=7),
    "CS-AZ-NET-002": _close_ports(3389), "CS-AZ-SQL-002": _set(auditing_enabled=True), "CS-AZ-KV-001": _set(purge_protection=True), "CS-AZ-KV-002": _set(network_default_action="Deny"),
    "CS-GCP-GCS-002": _set(uniform_access=True), "CS-GCP-GCS-003": _set(versioning=True), "CS-GCP-NET-001": _close_ports(22),
    "CS-GCP-VM-001": _set(service_account=f"trainer@{GCP}.iam.gserviceaccount.com"), "CS-GCP-VM-002": _set(service_account=f"trainer@{GCP}.iam.gserviceaccount.com"),
    "CS-GCP-VM-003": _set(has_external_ip=False), "CS-GCP-VM-004": _set(serial_port_enabled=False), "CS-GCP-IAM-001": _set(user_managed_keys=[]), "CS-GCP-IAM-002": _set(project_roles=["roles/logging.logWriter"]),
}

BUILDERS = {"aws": (AWS, _aws), "azure": (AZURE, _azure), "gcp": (GCP, _gcp)}
ACCOUNTS = (("aws", "Halden Freight production (demo)"), ("azure", "Halden analytics (demo)"), ("gcp", "Halden machine learning (demo)"))


def demo_snapshot(provider: str, fixes: list[tuple[str, str]] = (), changes: Callable[[list[Resource]], list[Resource]] | None = None) -> Snapshot:
    account_id, build = BUILDERS[provider]
    resources = build()
    if changes:
        resources = changes(resources)
    by_uid = {r.uid: r for r in resources}
    for uid, policy in fixes:
        if uid in by_uid and policy in FIXES:
            FIXES[policy](by_uid[uid].config)
    return Snapshot(account_id, provider, resources)


def _days_ago(day: int) -> Callable[[list[Resource]], list[Resource]]:
    """The invented past: which resources existed, and how they were configured, some days ago."""

    def rewind(resources: list[Resource]) -> list[Resource]:
        out = []
        for r in resources:
            c = r.config
            if r.name == "halden-customer-documents" and day >= 6:
                c["public_access_block"] = dict(BLOCKED)  # switched off "temporarily" six days ago
            if r.name == "legacy-reporting" and day >= 20:
                continue  # restored from a snapshot later on
            if r.name == "analytics-workbench" and day >= 13:
                c["public_ip"] = None
            if r.name == "carrier-webhook" and day >= 13:
                c["url_auth"] = "AWS_IAM"
            if r.name == "orders" and r.type == "aws.rds.instance" and day >= 13:
                c["backup_retention_days"] = 1
            if r.name == "maja.berg" and day >= 27:
                c["mfa_enabled"] = False
            if r.name == "halden-payroll-exports" and day >= 20:
                c["versioning"]["status"] = "Off"
            out.append(r)
        return out

    return rewind


TIMELINE = (27, 20, 13, 6, 2)


def seed_demo(db: Database, scanner: Scanner) -> None:
    """Creates the demo accounts and runs the real scan engine over a few invented past states."""
    if db.value("SELECT value FROM meta WHERE key = 'demo_seeded'"):
        return
    now = utcnow()
    for provider, name in ACCOUNTS:
        db.run("INSERT INTO accounts (provider, name, mode, created_at) VALUES (?, ?, 'demo', ?)", provider, name, stamp(now))
    for policy, uid, reason, created, expires in (
        ("CS-AWS-S3-001", "arn:aws:s3:::halden-website-assets", "Serves the public website. Contains no customer data.", 28, -60),
        ("CS-AWS-RDS-001", _arn("rds", "db:legacy-reporting"), "Temporary access for the reporting vendor during migration.", 19, 3),
    ):
        db.run("INSERT INTO exceptions (policy, resource_pattern, reason, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)", policy, uid, reason, "maja.berg (demo)", stamp(now - timedelta(days=created)), stamp(now - timedelta(days=expires)))
    for day in TIMELINE:
        scanner.run("demo timeline", now=now - timedelta(days=day), demo_timeline=True, collect=lambda account, day=day: demo_snapshot(account["provider"], changes=_days_ago(day)))
    db.run("INSERT INTO meta VALUES ('demo_seeded', ?)", stamp(now))
