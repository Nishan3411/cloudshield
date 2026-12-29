import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

# Nothing in this suite may find real cloud credentials. This runs before boto3 or google-auth is imported.
os.environ.update(
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_SESSION_TOKEN="testing",
    AWS_DEFAULT_REGION="eu-west-1",
    AWS_SHARED_CREDENTIALS_FILE=os.devnull,
    AWS_CONFIG_FILE=os.devnull,
    AWS_EC2_METADATA_DISABLED="true",
    GOOGLE_APPLICATION_CREDENTIALS=os.devnull,
    NO_GCE_CHECK="true",
)
for name in ("AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "ANTHROPIC_API_KEY"):
    os.environ.pop(name, None)

ROOT = Path(__file__).resolve().parent.parent
POLICIES = ROOT / "policies"
NOW = datetime(2026, 6, 1, tzinfo=UTC)


@pytest.fixture
def now():
    return NOW
