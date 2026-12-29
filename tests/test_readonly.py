"""The read-only promise: observed calls, the allow-list and the documented role must agree."""

import json
import re

import boto3
import pytest
from moto import mock_aws

from clouds import PROJECT, REGION, SUBSCRIPTION, FakeAzureCredential, FakeGcpHttp, azure_transport, seed_aws
from cloudshield.collectors.aws import AwsCollector
from cloudshield.collectors.azure import AzureCollector
from cloudshield.collectors.gcp import GcpCollector
from cloudshield.collectors.readonly import AWS_ALLOWED, GuardedHttp, MutationBlocked, azure_guard_policy, guard_boto_session
from conftest import ROOT

# IAM action names differ from API operation names in a few places.
IAM_ACTION = {
    "s3:ListBuckets": "s3:ListAllMyBuckets", "s3:GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock", "s3:GetBucketEncryption": "s3:GetEncryptionConfiguration",
    "s3control:GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock",
}


def test_every_aws_call_of_a_full_scan_is_allowed_and_a_read():
    seen = []
    with mock_aws():
        seed_aws()
        AwsCollector([REGION], seen=seen).collect()
    assert len(set(seen)) >= 30
    for call in set(seen):
        service, operation = call.split(":")
        assert operation in AWS_ALLOWED[service]
        assert re.match(r"(Get|List|Describe)", operation), call


def test_the_allow_list_has_no_unused_entries():
    seen = []
    with mock_aws():
        seed_aws()
        AwsCollector([REGION], seen=seen).collect()
        AwsCollector([REGION], role_arn="arn:aws:iam::123456789012:role/audit", seen=seen)
    allowed = {f"{s}:{o}" for s, ops in AWS_ALLOWED.items() for o in ops}
    assert allowed - set(seen) == set()


def test_allow_list_never_contains_a_mutation_or_a_data_read():
    for service, operations in AWS_ALLOWED.items():
        for operation in operations:
            assert re.match(r"(Get|List|Describe|AssumeRole$)", operation), f"{service}:{operation}"
    flat = {o for ops in AWS_ALLOWED.values() for o in ops}
    assert not flat & {"GetObject", "GetSecretValue", "GetParameter", "GetFunction", "Decrypt"}


@pytest.mark.parametrize(
    "service,call",
    [
        ("s3", lambda c: c.put_bucket_acl(Bucket="b", ACL="private")),
        ("s3", lambda c: c.get_object(Bucket="b", Key="k")),
        ("secretsmanager", lambda c: c.get_secret_value(SecretId="x")),
        ("iam", lambda c: c.create_user(UserName="x")),
        ("ec2", lambda c: c.terminate_instances(InstanceIds=["i-1"])),
        ("sqs", lambda c: c.list_queues()),
    ],
)
def test_guard_stops_aws_calls_before_they_are_sent(service, call):
    with mock_aws():
        session = boto3.Session(region_name=REGION)
        guard_boto_session(session)
        with pytest.raises(MutationBlocked):
            call(session.client(service))


def test_documented_aws_policy_matches_the_allow_list():
    document = json.loads((ROOT / "docs/permissions/aws-policy.json").read_text())
    granted = {a for st in document["Statement"] for a in st["Action"]}
    needed = set()
    for service, operations in AWS_ALLOWED.items():
        for operation in operations:
            if service != "sts":
                call = f"{service}:{operation}"
                needed.add(IAM_ACTION.get(call, call))
    assert granted == needed


def test_azure_scan_uses_get_only():
    seen = []
    AzureCollector(SUBSCRIPTION, FakeAzureCredential(), transport=azure_transport(), seen=seen).collect()
    assert len(seen) > 10
    assert all(s.startswith("GET https://management.azure.com/") for s in seen)


def test_azure_guard_stops_a_mutation_and_key_listing():
    collector = AzureCollector(SUBSCRIPTION, FakeAzureCredential(), transport=azure_transport())
    with pytest.raises(MutationBlocked):
        collector.storage.storage_accounts.delete("rg-app", "stopen")
    with pytest.raises(MutationBlocked):
        collector.storage.storage_accounts.list_keys("rg-app", "stopen")  # a POST that returns credentials
    assert azure_guard_policy() is not None


def test_gcp_scan_uses_reads_only():
    seen = []
    GcpCollector(PROJECT, http=FakeGcpHttp(), seen=seen).collect()
    posts = [s for s in seen if not s.startswith("GET ")]
    assert len(seen) > 10
    assert len(posts) == 1 and ":getIamPolicy" in posts[0]


@pytest.mark.parametrize("method,uri", [
    ("POST", "https://storage.googleapis.com/storage/v1/b"),
    ("DELETE", "https://storage.googleapis.com/storage/v1/b/x"),
    ("POST", "https://cloudresourcemanager.googleapis.com/v3/projects/x:setIamPolicy"),
    ("POST", "https://evil.example/v3/projects/x:getIamPolicy"),
    ("PATCH", "https://sqladmin.googleapis.com/v1/projects/x/instances/y"),
])
def test_gcp_guard_stops_everything_else(method, uri):
    with pytest.raises(MutationBlocked):
        GuardedHttp(FakeGcpHttp()).request(uri, method)


def test_no_collector_source_names_a_mutating_call():
    """A cheap second opinion that does not depend on running the code."""
    verbs = re.compile(r"\.(put|create|delete|update|modify|attach|detach|set|insert|patch|begin|authorize|revoke|terminate|start|stop)_\w+\(")
    for path in (ROOT / "backend/cloudshield/collectors").glob("*.py"):
        assert not verbs.search(path.read_text()), path.name
