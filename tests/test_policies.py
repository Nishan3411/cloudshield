"""Every policy ships with a passing and a failing configuration; both are run here and again by the Go scanner."""

import json
import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cloudshield.analysis.derive import facts_for
from cloudshield.model import Resource, unknown
from cloudshield.policy.expr import ExpressionError, evaluate, validate
from cloudshield.policy.loader import PolicyError, _build, load_policies
from cloudshield.policy.ternary import Tri, all_of, any_of
from conftest import NOW, POLICIES

PACK = load_policies(POLICIES)


def resource(policy, config):
    return Resource(uid="test", provider=policy.provider, type=policy.resource, name="test", account_id=config.get("account_id", "111122223333"), config=config)


@pytest.mark.parametrize("policy", PACK, ids=lambda p: p.id)
def test_policy_accepts_its_passing_example(policy):
    assert policy.evaluate(facts_for(resource(policy, policy.tests["pass"]), NOW))[0] == "pass"


@pytest.mark.parametrize("policy", PACK, ids=lambda p: p.id)
def test_policy_rejects_its_failing_example_with_evidence(policy):
    outcome, evidence = policy.evaluate(facts_for(resource(policy, policy.tests["fail"]), NOW))
    assert outcome == "fail"
    assert evidence


@pytest.mark.parametrize("policy", PACK, ids=lambda p: p.id)
def test_policy_is_unknown_when_nothing_could_be_read(policy):
    outcome, _ = policy.evaluate(facts_for(resource(policy, {}), NOW))
    assert outcome in ("unknown", "not_applicable")


def test_pack_size_and_spread():
    providers = [p.provider for p in PACK]
    assert len(PACK) >= 40
    assert min(providers.count(p) for p in ("aws", "azure", "gcp")) >= 10


def test_cis_references_are_identifiers_only():
    for policy in PACK:
        for framework, controls in policy.frameworks.items():
            assert framework in {"cis_aws_3_0", "cis_azure_2_0", "cis_gcp_2_0"}
            assert all(re.fullmatch(r"\d+(\.\d+)+", c) for c in controls)


def test_shared_expression_vectors():
    vectors = json.loads((POLICIES / "conformance/expressions.json").read_text())
    for v in vectors:
        validate(v["expr"])
        assert evaluate(v["expr"], v["data"]).name == v["want"], v["name"]


@pytest.mark.parametrize("bad", [{}, {"path": "a"}, {"path": "a", "eq": 1, "ne": 2}, {"path": "a", "equals": 1}, {"all": []}, {"any": [], "path": "a"}, {"path": "a", "in": "x"}, [], {"path": "a", "exists": "yes"}])
def test_malformed_expressions_are_rejected(bad):
    with pytest.raises(ExpressionError):
        validate(bad)


def test_policy_without_a_failing_test_is_rejected(tmp_path):
    good = {"id": "X", "title": "t", "resource": "aws.x", "severity": "low", "category": "storage", "rationale": "r", "remediation": {"summary": "s"}, "check": {"path": "a", "eq": 1}, "tests": {"pass": {"a": 1}}}
    with pytest.raises(PolicyError, match="passing and a failing"):
        _build(good, "aws", tmp_path / "x.yaml")


tri = st.sampled_from(list(Tri))


@given(st.lists(tri), st.lists(tri))
def test_de_morgan_holds_with_unknowns(a, b):
    assert all_of(a + b).negate() == any_of([x.negate() for x in a + b])


@given(st.recursive(st.fixed_dictionaries({"path": st.sampled_from("abc"), "eq": st.booleans()}), lambda c: st.one_of(st.fixed_dictionaries({"all": st.lists(c, min_size=1, max_size=3)}), st.fixed_dictionaries({"any": st.lists(c, min_size=1, max_size=3)}), st.fixed_dictionaries({"not": c})), max_leaves=8), st.dictionaries(st.sampled_from("abc"), st.booleans()))
def test_unknown_is_sound(expr, partial):
    """If the answer is definite with fields missing, filling them in cannot change it."""
    verdict = evaluate(expr, partial)
    if verdict is Tri.UNKNOWN:
        return
    for fill in (True, False):
        assert evaluate(expr, {**dict.fromkeys("abc", fill), **partial}) is verdict


def test_unknown_marker_reaches_the_policy():
    policy = next(p for p in PACK if p.id == "CS-AWS-S3-001")
    config = {"acl": [], "policy": unknown("AccessDenied: s3:GetBucketPolicy"), "public_access_block": None, "account_public_access_block": None}
    assert policy.evaluate(facts_for(resource(policy, config), NOW))[0] == "unknown"
    config["public_access_block"] = {"restrict_public_buckets": True}
    assert policy.evaluate(facts_for(resource(policy, config), NOW))[0] == "pass", "with the block on, the unread policy cannot matter"
