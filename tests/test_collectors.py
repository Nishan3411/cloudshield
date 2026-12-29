import json

import pytest
from moto import mock_aws

from clouds import PROJECT, REGION, SUBSCRIPTION, FakeAzureCredential, FakeGcpHttp, azure_transport, seed_aws
from cloudshield.analysis.derive import facts_for
from cloudshield.collectors.aws import AwsCollector
from cloudshield.collectors.azure import AzureCollector
from cloudshield.collectors.base import CollectorError
from cloudshield.collectors.gcp import GcpCollector
from cloudshield.model import is_unknown
from conftest import NOW


def find(snapshot, kind, name):
    return next(r for r in snapshot.resources if r.type == kind and r.name == name)


@pytest.fixture(scope="module")
def aws():
    with mock_aws():
        seed_aws()
        return AwsCollector([REGION]).collect()


def test_aws_inventory(aws):
    assert aws.errors == []
    types = {r.type for r in aws.resources}
    assert types >= {"aws.account", "aws.s3.bucket", "aws.iam.user", "aws.iam.role", "aws.iam.policy", "aws.ec2.instance", "aws.ec2.security_group", "aws.ec2.vpc", "aws.ec2.subnet", "aws.ec2.volume", "aws.ec2.region_settings", "aws.rds.instance", "aws.kms.key", "aws.lambda.function", "aws.secretsmanager.secret", "aws.cloudtrail.trail"}
    assert len({r.uid for r in aws.resources}) == len(aws.resources)


def test_aws_bucket_exposure(aws):
    open_bucket = facts_for(find(aws, "aws.s3.bucket", "acme-customer-contracts"), NOW)
    assert open_bucket["exposure"]["public_read"] is True
    assert open_bucket["exposure"]["via"] == ["policy"]
    closed = facts_for(find(aws, "aws.s3.bucket", "acme-payroll"), NOW)
    assert closed["exposure"]["public"] is False
    assert closed["versioning"]["status"] == "Enabled"


def test_aws_relationships(aws):
    instance = find(aws, "aws.ec2.instance", "web-1")
    assert instance.config["role"] == find(aws, "aws.iam.role", "web").uid
    assert instance.config["public_ip"]
    subnet = next(r for r in aws.resources if r.type == "aws.ec2.subnet" and r.config["subnet_id"] == instance.config["subnet_id"])
    assert subnet.config["internet_route"] is True


def test_aws_user_details(aws):
    dana = find(aws, "aws.iam.user", "dana")
    assert dana.config["console_access"] is True
    assert dana.config["mfa_enabled"] is False
    assert len(dana.config["access_keys"]) == 1


def test_aws_secrets_and_variable_values_are_not_collected(aws):
    text = json.dumps([r.to_dict() for r in aws.resources])
    assert "never-read-by-the-collector" not in text
    assert "value-must-not-be-stored" not in text
    assert find(aws, "aws.lambda.function", "resize").config["environment_names"] == ["API_TOKEN"]
    assert "testing" not in text


def test_aws_missing_permission_becomes_unknown_not_pass():
    with mock_aws():
        seed_aws()
        collector = AwsCollector([REGION])
        denied = {"Error": {"Code": "AccessDenied", "Message": "not allowed"}, "ResponseMetadata": {}}
        response = type("R", (), {"status_code": 403, "headers": {}})()
        collector.session.events.register("before-call.s3.GetBucketPolicy", lambda **_: (response, denied))
        snapshot = collector.collect()
    bucket = find(snapshot, "aws.s3.bucket", "acme-customer-contracts")
    assert is_unknown(bucket.config["policy"])
    assert is_unknown(facts_for(bucket, NOW)["exposure"]["public"])
    assert {e["code"] for e in snapshot.errors} == {"AccessDenied"}


def azure(**responses):
    return AzureCollector(SUBSCRIPTION, FakeAzureCredential(), transport=azure_transport(responses=responses)).collect()


def test_azure_inventory():
    snapshot = azure()
    assert snapshot.errors == []
    exposed, safe = find(snapshot, "azure.storage.account", "stopen"), find(snapshot, "azure.storage.account", "stsafe")  # second page
    assert facts_for(exposed, NOW)["exposure"] == {"public": True, "containers": ["contracts"]}
    assert exposed.config["min_tls"] == "TLS1_0" and exposed.config["soft_delete_days"] == 0
    assert safe.config["soft_delete_days"] == 14 and safe.config["network_default_action"] == "Deny"
    network = facts_for(find(snapshot, "azure.network.nsg", "nsg-web"), NOW)["network"]
    assert network["ssh"] is True
    assert network["open_ranges"]["tcp"] == [[22, 22], [80, 80], [8000, 8100]]
    vm = find(snapshot, "azure.compute.vm", "vm-web")
    assert vm.config["public_ip"] == "203.0.113.10" and len(vm.config["nsgs"]) == 1 and vm.config["managed_disks"] is True
    assert facts_for(find(snapshot, "azure.sql.server", "sql-main"), NOW)["open_to_internet"] is True
    assert find(snapshot, "azure.sql.server", "sql-main").config["auditing_enabled"] is False
    assert find(snapshot, "azure.keyvault.vault", "kv-app").config["purge_protection"] is False
    assert facts_for(find(snapshot, "azure.authorization.role_definition", "Break glass"), NOW)["subscription_wide_admin"] is True
    assignment = next(r for r in snapshot.resources if r.type == "azure.authorization.role_assignment")
    assert assignment.config["role_name"] == "Storage Blob Data Reader"


def test_azure_refused_read_is_unknown():
    snapshot = azure(**{"/stopen/blobServices/default/containers": (403, {"error": {"code": "AuthorizationFailed", "message": "no"}})})
    assert is_unknown(facts_for(find(snapshot, "azure.storage.account", "stopen"), NOW)["exposure"]["public"])
    assert snapshot.errors[0]["code"] == "AuthorizationFailed"


def test_azure_bad_subscription_stops_the_scan():
    with pytest.raises(CollectorError):
        azure(**{"Microsoft.Storage/storageAccounts": (404, {"error": {"code": "SubscriptionNotFound", "message": "no"}})})


def test_gcp_inventory():
    snapshot = GcpCollector(PROJECT, http=FakeGcpHttp()).collect()
    assert snapshot.errors == []
    assert facts_for(find(snapshot, "gcp.storage.bucket", "larch-exports"), NOW)["exposure"]["public"] is True
    assert facts_for(find(snapshot, "gcp.storage.bucket", "larch-logs"), NOW)["exposure"]["public"] is False  # second page
    assert facts_for(find(snapshot, "gcp.compute.firewall", "allow-ssh"), NOW)["network"]["ssh"] is True
    assert facts_for(find(snapshot, "gcp.compute.firewall", "internal"), NOW)["network"]["any"] is False
    vm = find(snapshot, "gcp.compute.instance", "web-1")
    assert vm.config["has_external_ip"] and vm.config["serial_port_enabled"]
    account = find(snapshot, "gcp.iam.service_account", f"web@{PROJECT}.iam.gserviceaccount.com")
    assert facts_for(account, NOW)["admin_roles"] == ["roles/editor"]
    assert facts_for(find(snapshot, "gcp.sql.instance", "orders"), NOW)["open_to_internet"] is True
    assert find(snapshot, "gcp.kms.key", "data").config["rotation_period_days"] == 365


def test_gcp_refused_read_is_unknown():
    snapshot = GcpCollector(PROJECT, http=FakeGcpHttp({"/b/larch-exports/iam": (403, {"error": {"code": 403, "message": "denied"}})})).collect()
    assert is_unknown(facts_for(find(snapshot, "gcp.storage.bucket", "larch-exports"), NOW)["exposure"]["public"])
    assert snapshot.errors[0]["code"] == "HTTP 403"
