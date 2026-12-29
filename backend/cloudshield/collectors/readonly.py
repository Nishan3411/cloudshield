"""The read-only guarantee, enforced where requests leave the process.

Each SDK gets a guard at its transport boundary that refuses anything not on an allow-list. A collector
bug, or an SDK that calls something unexpected, raises MutationBlocked before a byte is sent. The guards
do not replace a least-privilege role (docs/permissions/); they make the promise testable.
"""

from __future__ import annotations

import re
from typing import Any

# Every AWS operation a collector may use. docs/permissions/aws-policy.json grants exactly these, and
# tests/test_readonly.py keeps code, document and observed calls in step.
AWS_ALLOWED: dict[str, frozenset[str]] = {
    "sts": frozenset({"GetCallerIdentity", "AssumeRole"}),
    "s3": frozenset({
        "ListBuckets", "GetBucketLocation", "GetBucketAcl", "GetBucketPolicy", "GetPublicAccessBlock", "GetBucketEncryption",
        "GetBucketVersioning", "GetBucketLogging", "GetBucketTagging", "GetBucketOwnershipControls",
    }),
    "s3control": frozenset({"GetPublicAccessBlock"}),
    "iam": frozenset({
        "GetAccountAuthorizationDetails", "GetAccountSummary", "GetAccountPasswordPolicy", "ListAccessKeys", "ListMFADevices",
        "GetLoginProfile",
    }),
    "ec2": frozenset({
        "DescribeInstances", "DescribeSecurityGroups", "DescribeVpcs", "DescribeSubnets", "DescribeRouteTables", "DescribeVolumes",
        "DescribeFlowLogs", "GetEbsEncryptionByDefault",
    }),
    "rds": frozenset({"DescribeDBInstances"}),
    "cloudtrail": frozenset({"DescribeTrails", "GetTrailStatus"}),
    "kms": frozenset({"ListKeys", "DescribeKey", "GetKeyRotationStatus"}),
    "lambda": frozenset({"ListFunctions", "GetPolicy", "GetFunctionUrlConfig"}),
    "secretsmanager": frozenset({"ListSecrets", "GetResourcePolicy"}),
}

# GCP uses POST for a few pure reads. Only these are let through.
_GCP_READ_POST = re.compile(r"^https://cloudresourcemanager\.googleapis\.com/v3/projects/[^/:]+:getIamPolicy(\?|$)")


class MutationBlocked(RuntimeError):
    pass


def guard_boto_session(session: Any, seen: list[str] | None = None) -> None:
    """Checks every API call of every client made from this session."""

    def before_call(model: Any, **_: Any) -> None:
        service, operation = model.service_model.service_name, model.name
        if operation not in AWS_ALLOWED.get(service, frozenset()):
            raise MutationBlocked(f"{service}:{operation} is not on the read-only allow-list")
        if seen is not None:
            seen.append(f"{service}:{operation}")

    session.events.register_first("before-call", before_call)


def azure_guard_policy(seen: list[str] | None = None) -> Any:
    """An azure-core pipeline policy. Azure Resource Manager reads are GET requests, without exception here."""
    from azure.core.pipeline.policies import SansIOHTTPPolicy

    class ReadOnlyPolicy(SansIOHTTPPolicy):
        def on_request(self, request: Any) -> None:
            method, url = request.http_request.method.upper(), request.http_request.url
            if method != "GET":
                raise MutationBlocked(f"{method} {url} is not a read")
            if seen is not None:
                seen.append(f"{method} {url}")

    return ReadOnlyPolicy()


class GuardedHttp:
    """Wraps the httplib2-style transport used by google-api-python-client."""

    def __init__(self, inner: Any, seen: list[str] | None = None):
        self._inner = inner
        self._seen = seen

    def request(self, uri: str, method: str = "GET", *args: Any, **kwargs: Any) -> Any:
        if method.upper() != "GET" and not (method.upper() == "POST" and _GCP_READ_POST.match(uri)):
            raise MutationBlocked(f"{method} {uri} is not a read")
        if self._seen is not None:
            self._seen.append(f"{method} {uri}")
        return self._inner.request(uri, method, *args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)
