"""AWS collector. Reads configuration only: no object contents, secret values or environment variable values."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from ..model import Resource, Snapshot, is_unknown
from .base import CollectorError, Reader
from .readonly import guard_boto_session

_GRANTEE_FALLBACK = ("URI", "ID", "EmailAddress")


def _error(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, ClientError):
        return exc.response["Error"].get("Code", "ClientError"), exc.response["Error"].get("Message", "")
    return type(exc).__name__, str(exc)


def _tags(items: list[dict[str, str]] | None) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in items or []}


def _document(value: Any) -> Any:
    if isinstance(value, str):
        return json.loads(unquote(value))
    return value


def _iso(value: Any) -> str | None:
    return value.isoformat().replace("+00:00", "Z") if value is not None else None


class AwsCollector:
    def __init__(self, regions: list[str], *, profile: str | None = None, role_arn: str | None = None, external_id: str | None = None, endpoint_url: str | None = None, seen: list[str] | None = None):
        self.regions = regions
        self.endpoint_url = endpoint_url
        self.config = Config(connect_timeout=5, read_timeout=20, retries={"mode": "standard", "max_attempts": 4}, user_agent_extra="cloudshield-readonly")
        self.reader = Reader(_error)
        base = boto3.Session(profile_name=profile, region_name=regions[0])
        guard_boto_session(base, seen)
        if role_arn:
            args = {"RoleArn": role_arn, "RoleSessionName": "cloudshield", **({"ExternalId": external_id} if external_id else {})}
            try:
                got = base.client("sts", config=self.config, endpoint_url=endpoint_url).assume_role(**args)["Credentials"]
            except (ClientError, BotoCoreError) as exc:
                raise CollectorError(f"Could not assume {role_arn}: {_error(exc)[0]}") from exc
            base = boto3.Session(aws_access_key_id=got["AccessKeyId"], aws_secret_access_key=got["SecretAccessKey"], aws_session_token=got["SessionToken"], region_name=regions[0])
            guard_boto_session(base, seen)
        self.session = base
        self.account = ""
        self.out: list[Resource] = []

    def _client(self, service: str, region: str | None = None) -> Any:
        client = self.session.client(service, region_name=region or self.regions[0], config=self.config, endpoint_url=self.endpoint_url)
        if service == "s3control" and self.endpoint_url:
            # The SDK puts the account number in front of the host name, which a local test endpoint does not have.
            def plain_host(request: Any, **_: Any) -> None:
                request.url = request.url.replace(f"//{self.account}.", "//", 1)

            client.meta.events.register("before-sign.s3-control", plain_host)
        return client

    def _pages(self, client: Any, operation: str, key: str, **kwargs: Any) -> list[dict[str, Any]]:
        return [item for page in client.get_paginator(operation).paginate(**kwargs) for item in page.get(key, [])]

    def _add(self, uid: str, kind: str, name: str, config: dict[str, Any], region: str = "global", tags: dict[str, str] | None = None) -> None:
        self.out.append(Resource(uid, "aws", f"aws.{kind}", name, self.account, region, config, tags or {}))

    def _list(self, what: str, fn: Any) -> list[Any]:
        return self.reader.listing(what, fn)

    def collect(self) -> Snapshot:
        try:
            self.account = self._client("sts").get_caller_identity()["Account"]
        except (ClientError, BotoCoreError) as exc:
            raise CollectorError(f"AWS rejected the credentials or could not be reached: {_error(exc)[0]}") from exc
        self._iam()
        self._s3()
        for region in self.regions:
            self._ec2(region)
            self._rds(region)
            self._kms(region)
            self._lambda(region)
            self._secrets(region)
        self._cloudtrail()
        return Snapshot(self.account, "aws", self.out, self.reader.errors, self.reader.complete)

    # --- IAM ---------------------------------------------------------------------------------------------

    def _iam(self) -> None:
        iam, read = self._client("iam"), self.reader.read
        details: dict[str, list[dict[str, Any]]] = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}

        def load() -> bool:
            for page in iam.get_paginator("get_account_authorization_details").paginate():
                for key in details:
                    details[key] += page.get(key, [])
            return True

        if is_unknown(read("iam:GetAccountAuthorizationDetails", load)):
            self.reader.complete = False
        inline = lambda items: [{"name": p["PolicyName"], "document": _document(p["PolicyDocument"])} for p in items or []]  # noqa: E731
        arns = lambda items: sorted(p["PolicyArn"] for p in items or [])  # noqa: E731
        used = {arn for key in ("UserDetailList", "GroupDetailList", "RoleDetailList") for d in details[key] for arn in arns(d.get("AttachedManagedPolicies"))}
        used |= {d["PermissionsBoundary"]["PermissionsBoundaryArn"] for key in ("UserDetailList", "RoleDetailList") for d in details[key] if d.get("PermissionsBoundary")}

        for p in details["Policies"]:
            aws_managed = p["Arn"].split(":")[4] == "aws"
            if aws_managed and p["Arn"] not in used:
                continue
            document = next((_document(v["Document"]) for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
            self._add(p["Arn"], "iam.policy", p["Arn"].rsplit("/", 1)[-1], {"document": document, "aws_managed": aws_managed, "attached_count": p.get("AttachmentCount", 0)})
        for g in details["GroupDetailList"]:
            self._add(g["Arn"], "iam.group", g["GroupName"], {"attached_policies": arns(g.get("AttachedManagedPolicies")), "inline_policies": inline(g.get("GroupPolicyList"))})
        for r in details["RoleDetailList"]:
            self._add(r["Arn"], "iam.role", r["RoleName"], {
                "trust_policy": _document(r["AssumeRolePolicyDocument"]),
                "attached_policies": arns(r.get("AttachedManagedPolicies")),
                "inline_policies": inline(r.get("RolePolicyList")),
                "instance_profiles": sorted(i["Arn"] for i in r.get("InstanceProfileList", [])),
                "permissions_boundary": (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
            }, tags=_tags(r.get("Tags")))
        for u in details["UserDetailList"]:
            name = u["UserName"]
            keys = read(f"iam:ListAccessKeys {name}", lambda: iam.list_access_keys(UserName=name)["AccessKeyMetadata"])  # noqa: B023
            mfa = read(f"iam:ListMFADevices {name}", lambda: iam.list_mfa_devices(UserName=name)["MFADevices"])  # noqa: B023
            login = read(f"iam:GetLoginProfile {name}", lambda: bool(iam.get_login_profile(UserName=name)), absent={"NoSuchEntity": False})  # noqa: B023
            self._add(u["Arn"], "iam.user", name, {
                "console_access": login,
                "mfa_enabled": mfa if is_unknown(mfa) else bool(mfa),
                "access_keys": keys if is_unknown(keys) else [{"id_suffix": k["AccessKeyId"][-4:], "status": k["Status"], "created_at": _iso(k.get("CreateDate"))} for k in keys],
                "attached_policies": arns(u.get("AttachedManagedPolicies")),
                "inline_policies": inline(u.get("UserPolicyList")),
                "groups": sorted(u.get("GroupList", [])),
                "permissions_boundary": (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
            }, tags=_tags(u.get("Tags")))

        summary = read("iam:GetAccountSummary", lambda: iam.get_account_summary()["SummaryMap"])
        password = read("iam:GetAccountPasswordPolicy", lambda: iam.get_account_password_policy()["PasswordPolicy"], absent={"NoSuchEntity": None})
        flag = lambda key: summary if is_unknown(summary) else bool(summary.get(key))  # noqa: E731
        block = read("s3:GetAccountPublicAccessBlock", lambda: _pab(self._client("s3control").get_public_access_block(AccountId=self.account)), absent={"NoSuchPublicAccessBlockConfiguration": None})
        self.account_block = block
        self._add(f"arn:aws:iam::{self.account}:root", "account", self.account, {
            "root_access_keys": flag("AccountAccessKeysPresent"),
            "root_mfa": flag("AccountMFAEnabled"),
            "password_policy": password if password is None or is_unknown(password) else {"min_length": password.get("MinimumPasswordLength", 0), "reuse_prevention": password.get("PasswordReusePrevention", 0)},
            "s3_public_access_block": block,
        })

    # --- S3 ----------------------------------------------------------------------------------------------

    def _s3(self) -> None:
        s3 = self._client("s3")
        for bucket in self._list("s3:ListBuckets", lambda: s3.list_buckets()["Buckets"]):
            self._bucket(s3, bucket["Name"])

    def _bucket(self, s3: Any, name: str) -> None:
        read = self.reader.read
        region = read(f"s3:GetBucketLocation {name}", lambda: s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1")
        region = "unknown" if is_unknown(region) else region
        client = self._client("s3", region) if region not in ("unknown", self.regions[0]) else s3
        acl = read(f"s3:GetBucketAcl {name}", lambda: client.get_bucket_acl(Bucket=name)["Grants"])
        policy = read(f"s3:GetBucketPolicy {name}", lambda: json.loads(client.get_bucket_policy(Bucket=name)["Policy"]), absent={"NoSuchBucketPolicy": None})
        block = read(f"s3:GetBucketPublicAccessBlock {name}", lambda: _pab(client.get_public_access_block(Bucket=name)), absent={"NoSuchPublicAccessBlockConfiguration": None})
        encryption = read(
            f"s3:GetEncryptionConfiguration {name}",
            lambda: client.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"],
            absent={"ServerSideEncryptionConfigurationNotFoundError": {"SSEAlgorithm": "AES256"}},  # S3 always applies at least SSE-S3
        )
        versioning = read(f"s3:GetBucketVersioning {name}", lambda: client.get_bucket_versioning(Bucket=name))
        logging = read(f"s3:GetBucketLogging {name}", lambda: client.get_bucket_logging(Bucket=name).get("LoggingEnabled"))
        ownership = read(f"s3:GetBucketOwnershipControls {name}", lambda: client.get_bucket_ownership_controls(Bucket=name)["OwnershipControls"]["Rules"][0]["ObjectOwnership"], absent={"OwnershipControlsNotFoundError": None})
        tags = read(f"s3:GetBucketTagging {name}", lambda: _tags(client.get_bucket_tagging(Bucket=name)["TagSet"]), absent={"NoSuchTagSet": {}})
        grants = acl if is_unknown(acl) else [
            {"grantee": next((g["Grantee"][k] for k in _GRANTEE_FALLBACK if g["Grantee"].get(k)), "unknown"), "permission": g["Permission"]} for g in acl
        ]
        self._add(f"arn:aws:s3:::{name}", "s3.bucket", name, {
            "acl": grants,
            "policy": policy,
            "public_access_block": block,
            "account_public_access_block": self.account_block,
            "object_ownership": ownership,
            "encryption": encryption if is_unknown(encryption) else {"algorithm": encryption.get("SSEAlgorithm"), "kms_key_id": encryption.get("KMSMasterKeyID")},
            "versioning": versioning if is_unknown(versioning) else {"status": versioning.get("Status", "Off"), "mfa_delete": versioning.get("MFADelete") == "Enabled"},
            "logging": logging if is_unknown(logging) else {"enabled": bool(logging), "target_bucket": (logging or {}).get("TargetBucket")},
        }, region, {} if is_unknown(tags) else tags)

    # --- EC2 and networking ------------------------------------------------------------------------------

    def _arn(self, service: str, region: str, rest: str) -> str:
        return f"arn:aws:{service}:{region}:{self.account}:{rest}"

    def _ec2(self, region: str) -> None:
        ec2 = self._client("ec2", region)
        default = self.reader.read(f"ec2:GetEbsEncryptionByDefault {region}", lambda: ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"])
        self._add(self._arn("ec2", region, "settings"), "ec2.region_settings", region, {"ebs_encryption_by_default": default}, region)

        flow = self.reader.read(f"ec2:DescribeFlowLogs {region}", lambda: {f["ResourceId"] for f in self._pages(ec2, "describe_flow_logs", "FlowLogs") if f.get("FlowLogStatus", "ACTIVE") == "ACTIVE"})
        for v in self._list(f"ec2:DescribeVpcs {region}", lambda: self._pages(ec2, "describe_vpcs", "Vpcs")):
            tags = _tags(v.get("Tags"))
            self._add(self._arn("ec2", region, f"vpc/{v['VpcId']}"), "ec2.vpc", tags.get("Name", v["VpcId"]), {
                "vpc_id": v["VpcId"], "cidr": v.get("CidrBlock"), "is_default": v.get("IsDefault", False),
                "flow_logs_enabled": flow if is_unknown(flow) else v["VpcId"] in flow,
            }, region, tags)

        tables = self.reader.read(f"ec2:DescribeRouteTables {region}", lambda: self._pages(ec2, "describe_route_tables", "RouteTables"))
        for s in self._list(f"ec2:DescribeSubnets {region}", lambda: self._pages(ec2, "describe_subnets", "Subnets")):
            tags = _tags(s.get("Tags"))
            self._add(self._arn("ec2", region, f"subnet/{s['SubnetId']}"), "ec2.subnet", tags.get("Name", s["SubnetId"]), {
                "subnet_id": s["SubnetId"], "vpc_id": s["VpcId"], "cidr": s.get("CidrBlock"),
                "internet_route": tables if is_unknown(tables) else _routes_to_internet(tables, s["SubnetId"], s["VpcId"]),
            }, region, tags)

        for g in self._list(f"ec2:DescribeSecurityGroups {region}", lambda: self._pages(ec2, "describe_security_groups", "SecurityGroups")):
            self._add(self._arn("ec2", region, f"security-group/{g['GroupId']}"), "ec2.security_group", g["GroupName"], {
                "group_id": g["GroupId"], "vpc_id": g.get("VpcId"), "is_default": g["GroupName"] == "default",
                "ingress": [_rule(p) for p in g.get("IpPermissions", [])], "egress": [_rule(p) for p in g.get("IpPermissionsEgress", [])],
            }, region, _tags(g.get("Tags")))

        roles = {p: r.uid for r in self.out if r.type == "aws.iam.role" for p in r.config["instance_profiles"]}
        for reservation in self._list(f"ec2:DescribeInstances {region}", lambda: self._pages(ec2, "describe_instances", "Reservations")):
            for i in reservation["Instances"]:
                if i["State"]["Name"] == "terminated":
                    continue
                tags, options = _tags(i.get("Tags")), i.get("MetadataOptions") or {}
                # Instance level groups are those of the first network interface only. Further interfaces bring their own.
                groups = {g["GroupId"] for holder in (i, *i.get("NetworkInterfaces", [])) for g in holder.get("SecurityGroups", holder.get("Groups", []))}
                profile = (i.get("IamInstanceProfile") or {}).get("Arn")
                self._add(self._arn("ec2", region, f"instance/{i['InstanceId']}"), "ec2.instance", tags.get("Name", i["InstanceId"]), {
                    "instance_id": i["InstanceId"], "state": i["State"]["Name"], "instance_type": i.get("InstanceType"),
                    "public_ip": i.get("PublicIpAddress"), "subnet_id": i.get("SubnetId"), "vpc_id": i.get("VpcId"),
                    "security_groups": sorted(groups),
                    "instance_profile": profile, "role": roles.get(profile),
                    "imds": {"enabled": options.get("HttpEndpoint", "enabled") == "enabled", "tokens_required": options.get("HttpTokens", "optional") == "required"},
                }, region, tags)

        for v in self._list(f"ec2:DescribeVolumes {region}", lambda: self._pages(ec2, "describe_volumes", "Volumes")):
            tags = _tags(v.get("Tags"))
            self._add(self._arn("ec2", region, f"volume/{v['VolumeId']}"), "ec2.volume", tags.get("Name", v["VolumeId"]), {
                "encrypted": v.get("Encrypted", False), "size_gb": v.get("Size"), "kms_key_id": v.get("KmsKeyId"),
                "attached_to": sorted(a["InstanceId"] for a in v.get("Attachments", [])),
            }, region, tags)

    # --- Other regional services -------------------------------------------------------------------------

    def _rds(self, region: str) -> None:
        rds = self._client("rds", region)
        for d in self._list(f"rds:DescribeDBInstances {region}", lambda: self._pages(rds, "describe_db_instances", "DBInstances")):
            self._add(d["DBInstanceArn"], "rds.instance", d["DBInstanceIdentifier"], {
                "engine": d.get("Engine"), "port": (d.get("Endpoint") or {}).get("Port"),
                "publicly_accessible": d.get("PubliclyAccessible", False), "storage_encrypted": d.get("StorageEncrypted", False),
                "kms_key_id": d.get("KmsKeyId"), "backup_retention_days": d.get("BackupRetentionPeriod", 0),
                "auto_minor_version_upgrade": d.get("AutoMinorVersionUpgrade", False), "multi_az": d.get("MultiAZ", False),
                "security_groups": sorted(g["VpcSecurityGroupId"] for g in d.get("VpcSecurityGroups", [])),
            }, region, _tags(d.get("TagList")))

    def _kms(self, region: str) -> None:
        kms, read = self._client("kms", region), self.reader.read
        for k in self._list(f"kms:ListKeys {region}", lambda: self._pages(kms, "list_keys", "Keys")):
            key_id = k["KeyId"]
            meta = read(f"kms:DescribeKey {key_id}", lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"])  # noqa: B023
            if is_unknown(meta) or meta.get("KeyState") in ("PendingDeletion", "PendingImport"):
                continue
            rotation = None
            if meta.get("KeyManager") == "CUSTOMER" and meta.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT":
                rotation = read(f"kms:GetKeyRotationStatus {key_id}", lambda: kms.get_key_rotation_status(KeyId=key_id)["KeyRotationEnabled"])  # noqa: B023
            self._add(k["KeyArn"], "kms.key", meta.get("Description") or key_id, {"manager": meta.get("KeyManager"), "spec": meta.get("KeySpec", "SYMMETRIC_DEFAULT"), "rotation_enabled": rotation}, region)

    def _lambda(self, region: str) -> None:
        client, read = self._client("lambda", region), self.reader.read
        for f in self._list(f"lambda:ListFunctions {region}", lambda: self._pages(client, "list_functions", "Functions")):
            name = f["FunctionName"]
            policy = read(f"lambda:GetPolicy {name}", lambda: json.loads(client.get_policy(FunctionName=name)["Policy"]), absent={"ResourceNotFoundException": None})  # noqa: B023
            url = read(f"lambda:GetFunctionUrlConfig {name}", lambda: client.get_function_url_config(FunctionName=name)["AuthType"], absent={"ResourceNotFoundException": None})  # noqa: B023
            self._add(f["FunctionArn"], "lambda.function", name, {
                "role": f.get("Role"), "runtime": f.get("Runtime"), "policy": policy, "url_auth": url,
                "environment_names": sorted((f.get("Environment") or {}).get("Variables", {})),
            }, region)

    def _secrets(self, region: str) -> None:
        client = self._client("secretsmanager", region)
        for s in self._list(f"secretsmanager:ListSecrets {region}", lambda: self._pages(client, "list_secrets", "SecretList")):
            arn = s["ARN"]
            raw = self.reader.read(f"secretsmanager:GetResourcePolicy {s['Name']}", lambda: client.get_resource_policy(SecretId=arn).get("ResourcePolicy"))  # noqa: B023
            self._add(arn, "secretsmanager.secret", s["Name"], {
                "rotation_enabled": s.get("RotationEnabled", False), "kms_key_id": s.get("KmsKeyId"),
                "policy": raw if raw is None or is_unknown(raw) else json.loads(raw),
            }, region, _tags(s.get("Tags")))

    def _cloudtrail(self) -> None:
        client = self._client("cloudtrail")
        trails = self.reader.read("cloudtrail:DescribeTrails", lambda: client.describe_trails()["trailList"])
        account = next(r for r in self.out if r.type == "aws.account")
        if is_unknown(trails):
            account.config["multi_region_trail_logging"] = trails
            return
        active: Any = False
        for t in trails:
            logging = self.reader.read(f"cloudtrail:GetTrailStatus {t['Name']}", lambda: client.get_trail_status(Name=t["TrailARN"])["IsLogging"])  # noqa: B023
            self._add(t["TrailARN"], "cloudtrail.trail", t["Name"], {
                "multi_region": t.get("IsMultiRegionTrail", False), "log_file_validation": t.get("LogFileValidationEnabled", False),
                "kms_key_id": t.get("KmsKeyId"), "bucket": t.get("S3BucketName"), "is_logging": logging,
            }, t.get("HomeRegion", "global"))
            if t.get("IsMultiRegionTrail"):
                active = True if active is True or logging is True else logging if is_unknown(logging) else active
        account.config["multi_region_trail_logging"] = active


def _pab(response: dict[str, Any]) -> dict[str, bool]:
    c = response["PublicAccessBlockConfiguration"]
    return {
        "block_public_acls": c.get("BlockPublicAcls", False), "ignore_public_acls": c.get("IgnorePublicAcls", False),
        "block_public_policy": c.get("BlockPublicPolicy", False), "restrict_public_buckets": c.get("RestrictPublicBuckets", False),
    }


def _rule(p: dict[str, Any]) -> dict[str, Any]:
    return {
        "protocol": p.get("IpProtocol", "-1"), "from_port": p.get("FromPort"), "to_port": p.get("ToPort"),
        "sources": [r["CidrIp"] for r in p.get("IpRanges", [])] + [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])],
        "source_groups": sorted(g["GroupId"] for g in p.get("UserIdGroupPairs", []) if g.get("GroupId")),
    }


def _routes_to_internet(tables: list[dict[str, Any]], subnet: str, vpc: str) -> bool:
    explicit = [t for t in tables if any(a.get("SubnetId") == subnet for a in t.get("Associations", []))]
    main = [t for t in tables if t.get("VpcId") == vpc and any(a.get("Main") for a in t.get("Associations", []))]
    return any(
        str(r.get("GatewayId", "")).startswith("igw-") and (r.get("DestinationCidrBlock") == "0.0.0.0/0" or r.get("DestinationIpv6CidrBlock") == "::/0")
        for t in (explicit or main) for r in t.get("Routes", [])
    )
