"""How much would it matter if this data store leaked?

Order of trust: an explicit classification tag, then hints in the name, then a default per type.
CloudShield never opens objects, rows or secret values, so an untagged store can be misjudged. The reason
is shown next to the number wherever it is used.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..model import Resource

TAG_KEYS = ("data-classification", "dataclassification", "classification", "sensitivity", "data_classification")
TAG_LEVELS = {
    "restricted": 1.0, "secret": 1.0, "pii": 1.0, "phi": 1.0, "confidential": 0.9, "sensitive": 0.9,
    "internal": 0.5, "private": 0.7, "public": 0.1,
}
NAME_HINT = re.compile(
    r"customer|client|personal|pii|payroll|salary|invoice|contract|medical|patient|passport|identity|kyc|legal"
    r"|private|confidential|secret|credential|backup|dump|export|finance|tax|hr-", re.I,
)
DEFAULTS = {
    "aws.s3.bucket": 0.4, "aws.rds.instance": 0.7, "aws.secretsmanager.secret": 0.9,
    "azure.storage.account": 0.4, "azure.sql.server": 0.7, "azure.keyvault.vault": 0.9,
    "gcp.storage.bucket": 0.4, "gcp.sql.instance": 0.7,
}
SENSITIVE = 0.7  # stores at or above this level are targets for attack path search


@dataclass(frozen=True, slots=True)
class Sensitivity:
    level: float
    reason: str


def is_data_store(resource: Resource) -> bool:
    return resource.type in DEFAULTS


def classify(resource: Resource) -> Sensitivity:
    for key, value in resource.tags.items():
        if key.lower() in TAG_KEYS and str(value).lower() in TAG_LEVELS:
            return Sensitivity(TAG_LEVELS[str(value).lower()], f"tag {key}={value}")
    hint = NAME_HINT.search(resource.name)
    default = DEFAULTS.get(resource.type, 0.0)
    if hint and default:
        return Sensitivity(max(0.7, default), f'name contains "{hint.group(0).lower()}"')
    return Sensitivity(default, "default for this resource type")
