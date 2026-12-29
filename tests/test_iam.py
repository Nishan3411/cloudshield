import itertools
import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from cloudshield.analysis.conditions import evaluate_condition
from cloudshield.analysis.globs import covers, intersects
from cloudshield.analysis.iam_eval import Decision, Principal, evaluate_access, parse_policy
from cloudshield.policy.ternary import Tri

ACCOUNT = "111122223333"
BUCKET = "arn:aws:s3:::docs"
D = Decision


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource="*", **extra):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def user(*statements, boundary=None, scps=None, name="alice"):
    parse = lambda s: None if s is None else parse_policy({"Statement": s}, "p")  # noqa: E731
    return Principal(f"arn:aws:iam::{ACCOUNT}:user/{name}", ACCOUNT, "user", parse(list(statements)), parse(boundary), parse(scps))


def role(*statements, boundary=None, name="app"):
    return Principal(f"arn:aws:iam::{ACCOUNT}:role/{name}", ACCOUNT, "role", parse_policy({"Statement": list(statements)}, "p"), None if boundary is None else parse_policy({"Statement": boundary}))


def decide(principal, action="s3:GetObject", resource=BUCKET + "/*", **kw):
    if "resource_policy" in kw:
        kw["resource_policy"] = parse_policy({"Statement": kw["resource_policy"]}, "bucket policy")
    return evaluate_access(principal, action, resource, **kw).decision


# --- glob relations, checked against brute force ---

patterns = st.text(alphabet="ab*?", max_size=5)
words = ["".join(w) for n in range(5) for w in itertools.product("ab", repeat=n)]


def matches(pattern, word):
    return re.fullmatch(pattern.replace("*", ".*").replace("?", "."), word) is not None


@settings(max_examples=400)
@given(patterns, patterns)
def test_glob_relations_agree_with_brute_force(a, b):
    in_b = [w for w in words if matches(b, w)]
    if covers(a, b):
        assert all(matches(a, w) for w in in_b)
    if any(matches(a, w) for w in in_b):
        assert intersects(a, b)
    if intersects(a, b) and len(a) + len(b) <= 4:
        assert any(matches(a, w) and matches(b, w) for w in words)


# --- the decision order ---

@pytest.mark.parametrize(
    "statements,action,want",
    [
        ([], "s3:GetObject", D.IMPLICIT_DENY),
        ([allow("s3:Get*")], "s3:GetObject", D.ALLOWED),
        ([allow("S3:GETOBJECT")], "s3:GetObject", D.ALLOWED),
        ([allow("s3:GetObjec?")], "s3:GetObject", D.ALLOWED),
        ([allow("*"), deny("s3:*")], "s3:GetObject", D.EXPLICIT_DENY),
        ([allow("s3:*", BUCKET + "/public/*")], "s3:GetObject", D.ALLOWED),  # some of the objects
        ([allow("s3:*", BUCKET)], "s3:GetObject", D.IMPLICIT_DENY),  # the bucket, not its objects
        ([allow("s3:*"), deny("s3:*", BUCKET + "/private/*")], "s3:GetObject", D.ALLOWED),  # other prefixes remain
        ([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}], "s3:GetObject", D.ALLOWED),
        ([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}], "iam:CreateUser", D.IMPLICIT_DENY),
        ([{"Effect": "Allow", "NotAction": ["s3:Put*", "s3:Get*"], "Resource": "*"}], "s3:GetObject", D.IMPLICIT_DENY),
        ([allow("*"), {"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"}], "ec2:RunInstances", D.EXPLICIT_DENY),
        ([{"Effect": "Allow", "Action": "s3:*", "NotResource": BUCKET + "/*"}], "s3:GetObject", D.IMPLICIT_DENY),
        ([{"Effect": "Allow", "Action": "s3:*", "NotResource": BUCKET + "/hr/*"}], "s3:GetObject", D.ALLOWED),
        ([allow("*"), {"Effect": "Deny", "Action": "*", "NotResource": "arn:aws:s3:::logs/*"}], "s3:GetObject", D.EXPLICIT_DENY),
    ],
)
def test_identity_policies(statements, action, want):
    assert decide(user(*statements), action) is want


def test_unknown_condition_on_allow_is_conditional_and_on_deny_is_not_proof():
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    assert decide(user(allow("s3:*", Condition=mfa))) is D.CONDITIONAL
    no_mfa = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    result = evaluate_access(user(allow("s3:*"), deny("*", Condition=no_mfa)), "s3:GetObject", BUCKET + "/*")
    assert result.decision is D.CONDITIONAL
    assert "depends on a condition" in result.notes[0]


def test_supplied_context_settles_the_condition():
    p = user(allow("s3:*", Condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}))
    assert decide(p, context={"aws:SourceIp": "10.1.2.3"}) is D.ALLOWED
    assert decide(p, context={"aws:SourceIp": "8.8.8.8"}) is D.IMPLICIT_DENY


def test_username_variable():
    p = user(allow("s3:*", BUCKET + "/home/${aws:username}/*"))
    assert decide(p, resource=BUCKET + "/home/alice/x") is D.ALLOWED
    assert decide(p, resource=BUCKET + "/home/bob/x") is D.IMPLICIT_DENY
    tagged = user(allow("s3:*", "arn:aws:s3:::${aws:PrincipalTag/team}/*"))
    assert decide(tagged) is D.CONDITIONAL


def test_permissions_boundary_and_scp_limit_but_do_not_grant():
    assert decide(user(allow("*"), boundary=[allow("ec2:*")])) is D.IMPLICIT_DENY
    assert decide(user(boundary=[allow("*")])) is D.IMPLICIT_DENY
    assert decide(user(allow("*"), scps=[allow("ec2:*")])) is D.IMPLICIT_DENY
    assert decide(user(allow("*"), scps=[allow("*"), deny("s3:*")])) is D.EXPLICIT_DENY
    assert decide(user(allow("*"), boundary=[allow("s3:*")], scps=[allow("*")])) is D.ALLOWED


def test_resource_policy_same_account():
    named = [allow("s3:GetObject", BUCKET + "/*", Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:user/alice"})]
    assert decide(user(), resource_policy=named) is D.ALLOWED
    assert decide(user(name="bob"), resource_policy=named) is D.IMPLICIT_DENY
    # Naming the account only delegates to IAM; it does not grant alice anything by itself.
    delegated = [allow("s3:GetObject", Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})]
    assert decide(user(), resource_policy=delegated) is D.IMPLICIT_DENY
    assert decide(user(allow("*")), resource_policy=[deny("s3:*", Principal="*")]) is D.EXPLICIT_DENY


def test_boundary_limits_a_role_named_in_a_resource_policy_but_not_a_user():
    statement = lambda arn: [allow("s3:GetObject", Principal={"AWS": arn})]  # noqa: E731
    u, r = user(boundary=[allow("ec2:*")]), role(boundary=[allow("ec2:*")])
    assert decide(u, resource_policy=statement(u.arn)) is D.ALLOWED
    assert decide(r, resource_policy=statement(r.arn)) is D.IMPLICIT_DENY


def test_cross_account_needs_both_sides():
    other = "999988887777"
    grant = [allow("s3:GetObject", Principal={"AWS": ACCOUNT})]
    assert decide(user(allow("s3:*")), resource_account=other) is D.IMPLICIT_DENY
    assert decide(user(), resource_account=other, resource_policy=grant) is D.IMPLICIT_DENY
    assert decide(user(allow("s3:*")), resource_account=other, resource_policy=grant) is D.ALLOWED


def test_deny_with_not_principal_spares_the_listed_principal():
    policy = [{"Effect": "Deny", "NotPrincipal": {"AWS": f"arn:aws:iam::{ACCOUNT}:user/alice"}, "Action": "s3:*", "Resource": "*"}]
    assert decide(user(allow("s3:*")), resource_policy=policy) is D.ALLOWED
    assert decide(user(allow("s3:*"), name="bob"), resource_policy=policy) is D.EXPLICIT_DENY


@pytest.mark.parametrize(
    "condition,context,want",
    [
        (None, {}, Tri.TRUE),
        ({"StringEquals": {"a": ["x", "y"]}}, {"a": "y"}, Tri.TRUE),
        ({"StringEquals": {"a": "x"}, "Bool": {"b": "true"}}, {"a": "x", "b": False}, Tri.FALSE),
        ({"StringEquals": {"a": "x"}, "Bool": {"b": "true"}}, {"a": "x"}, Tri.UNKNOWN),
        ({"StringEquals": {"a": "x"}, "Bool": {"b": "true"}}, {"a": "z"}, Tri.FALSE),
        ({"StringNotEquals": {"a": ["x", "y"]}}, {"a": "y"}, Tri.FALSE),
        ({"StringLike": {"a": "pre*"}}, {"a": "prefix"}, Tri.TRUE),
        ({"ForAllValues:StringEquals": {"a": ["x", "y"]}}, {"a": ["x", "z"]}, Tri.FALSE),
        ({"ForAnyValue:StringEquals": {"a": ["x", "y"]}}, {"a": ["x", "z"]}, Tri.TRUE),
        ({"NumericLessThan": {"a": "10"}}, {"a": 9}, Tri.TRUE),
        ({"DateGreaterThan": {"aws:CurrentTime": "2026-01-01T00:00:00Z"}}, {"aws:currenttime": "2026-06-01T00:00:00Z"}, Tri.TRUE),
        ({"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, {"aws:SourceIp": "10.0.0.1"}, Tri.FALSE),
        ({"Null": {"a": "true"}}, {"a": "x"}, Tri.FALSE),
        ({"MadeUpOperator": {"a": "x"}}, {"a": "x"}, Tri.UNKNOWN),
        ({"NumericEquals": {"a": "not a number"}}, {"a": 1}, Tri.UNKNOWN),
    ],
)
def test_conditions(condition, context, want):
    assert evaluate_condition(condition, context) is want


actions = st.sampled_from(["s3:GetObject", "s3:*", "s3:Get*", "*", "iam:*"])
resources = st.sampled_from([BUCKET + "/*", BUCKET + "/a/*", "*", "arn:aws:s3:::other/*"])
statements = st.lists(st.builds(lambda e, a, r: {"Effect": e, "Action": a, "Resource": r}, st.sampled_from(["Allow", "Deny"]), actions, resources), max_size=4)


@given(statements, actions, resources)
def test_adding_a_deny_never_increases_access(base, action, resource):
    assert decide(user(*base, deny(action, resource))) <= decide(user(*base))


@given(statements, actions, resources)
def test_adding_an_allow_never_reduces_access(base, action, resource):
    assert decide(user(*base, allow(action, resource))) >= decide(user(*base))
