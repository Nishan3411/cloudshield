"""The demo inventory must keep telling its story, and every simulated fix must do what it says."""

import pytest

from cloudshield.analysis.derive import facts_for
from cloudshield.analysis.escalation import load_techniques
from cloudshield.demo import ACCOUNTS, DOCUMENTS, FIXES, demo_snapshot
from cloudshield.policy.loader import load_policies
from cloudshield.scanner import analyse
from conftest import NOW, POLICIES

PACK = load_policies(POLICIES)


def failing(provider, fixes=()):
    return {(r.uid, p.id) for r in demo_snapshot(provider, list(fixes)).resources for p in PACK if p.resource == r.type and p.evaluate(facts_for(r, NOW))[0] == "fail"}


CASES = sorted((provider, uid, policy) for provider, _ in ACCOUNTS for uid, policy in failing(provider) if policy in FIXES)


@pytest.mark.parametrize(("provider", "uid", "policy"), CASES, ids=[f"{p}-{u.rsplit('/', 1)[-1].rsplit(':', 1)[-1]}" for _, u, p in CASES])
def test_simulated_fix_resolves_the_finding_without_opening_another(provider, uid, policy):
    before, after = failing(provider), failing(provider, [(uid, policy)])
    assert (uid, policy) not in after
    assert after <= before


def test_all_three_clouds_have_findings():
    assert {c[0] for c in CASES} == {"aws", "azure", "gcp"}
    assert len(CASES) >= 40


def test_the_worst_path_leads_from_the_internet_to_the_customer_documents():
    resources = [(i, r) for i, (p, _) in enumerate(ACCOUNTS, 1) for r in demo_snapshot(p).resources]
    result = analyse(resources, PACK, load_techniques(POLICIES / "aws_escalation.yaml"), NOW)
    assert result.paths[0]["target"] == DOCUMENTS
    assert result.paths[0]["level"] == "critical"
    assert any(len(p["steps"]) >= 3 for p in result.paths), "a longer chain through compute and a role should be there too"


def test_demo_uses_documentation_account_numbers():
    assert {r.account_id for r in demo_snapshot("aws").resources} == {"111122223333"}
