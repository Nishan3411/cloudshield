"""Privilege escalation: every technique with a positive case, and the controls that stop it."""

import pytest

from cloudshield.analysis.access import access_matrix, build_iam_model
from cloudshield.analysis.escalation import EscalationAnalyzer, load_techniques, paths_to_admin
from cloudshield.model import Resource, unknown
from conftest import POLICIES

ACCOUNT = "111122223333"
TECHNIQUES = load_techniques(POLICIES / "aws_escalation.yaml")
ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def arn(rest):
    return f"arn:aws:iam::{ACCOUNT}:{rest}"


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def trust(principal):
    return doc({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"})


def res(kind, uid, **config):
    return Resource(uid, "aws", "aws." + kind, uid.rsplit("/", 1)[-1].rsplit(":", 1)[-1], ACCOUNT, config=config)


def user(name, *statements, **extra):
    return res("iam.user", arn(f"user/{name}"), attached_policies=[], inline_policies=[{"name": "p", "document": doc(*statements)}] if statements else [], groups=[], **extra)


def role(name, *statements, trusts=None, **extra):
    return res("iam.role", arn(f"role/{name}"), trust_policy=trusts or trust({"Service": "ec2.amazonaws.com"}), attached_policies=[], inline_policies=[{"name": "p", "document": doc(*statements)}] if statements else [], **extra)


def analyse(*resources):
    model = build_iam_model(resources)
    steps = EscalationAnalyzer(model, list(resources), TECHNIQUES).edges()
    return model, steps, paths_to_admin(model, steps)


ADMIN_ROLE = role("admin", allow("*"))
FOR = lambda service: role("admin", allow("*"), trusts=trust({"Service": service}))  # noqa: E731
SELF = arn("user/dev")

CASES = {
    "attach-user-policy": [user("dev", allow("iam:AttachUserPolicy"))],
    "put-user-policy": [user("dev", allow("iam:Put*"))],
    "attach-role-policy": [role("dev", allow("iam:AttachRolePolicy"))],
    "put-role-policy": [role("dev", allow("iam:PutRolePolicy"))],
    "create-policy-version": [
        res("iam.policy", arn("policy/held"), document=doc(allow("iam:CreatePolicyVersion")), aws_managed=False),
        res("iam.user", SELF, attached_policies=[arn("policy/held")], inline_policies=[], groups=[]),
    ],
    "attach-group-policy": [res("iam.group", arn("group/devs"), attached_policies=[], inline_policies=[]), user("dev", allow("iam:AttachGroupPolicy")) ],
    "put-group-policy": [res("iam.group", arn("group/devs"), attached_policies=[], inline_policies=[]), user("dev", allow("iam:PutGroupPolicy"))],
    "add-user-to-group": [res("iam.group", arn("group/admins"), attached_policies=[], inline_policies=[{"name": "a", "document": ADMIN_DOC}]), user("dev", allow("iam:AddUserToGroup"))],
    "create-access-key": [user("boss", allow("*")), user("dev", allow("iam:CreateAccessKey"))],
    "create-login-profile": [user("boss", allow("*"), console_access=False), user("dev", allow("iam:CreateLoginProfile"))],
    "update-login-profile": [user("boss", allow("*"), console_access=True), user("dev", allow("iam:UpdateLoginProfile"))],
    "update-assume-role-policy": [ADMIN_ROLE, user("dev", allow(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"]))],
    "assume-role": [role("admin", allow("*"), trusts=trust({"AWS": SELF})), user("dev", allow("sts:AssumeRole"))],
}
for case in ("attach-group-policy", "put-group-policy"):
    CASES[case][1].config["groups"] = ["devs"]


@pytest.mark.parametrize("technique", CASES)
def test_technique_is_found(technique):
    _, steps, paths = analyse(*CASES[technique])
    assert technique in {s.technique for s in steps}
    assert any(p["principal"] in (SELF, arn("role/dev")) for p in paths), "the chain must end at an administrator"


@pytest.mark.parametrize("technique", [t for t in TECHNIQUES if t["kind"] == "pass_role"], ids=lambda t: t["id"])
def test_passing_a_role_to_a_service(technique):
    dev = user("dev", allow([*technique["actions"], "iam:PassRole"]))
    _, steps, paths = analyse(FOR(technique["service"]), dev)
    assert technique["id"] in {s.technique for s in steps}
    assert paths
    _, steps, _ = analyse(FOR("backup.amazonaws.com"), dev)
    assert not steps, "a role the service may not assume is of no use"
    _, steps, _ = analyse(FOR(technique["service"]), user("dev", allow(technique["actions"])))
    assert not steps, "without iam:PassRole the launch gets no role"


@pytest.mark.parametrize("technique", [t for t in TECHNIQUES if t["kind"] in ("function_code", "instance_command")], ids=lambda t: t["id"])
def test_running_code_on_something_that_already_has_a_role(technique):
    dev = user("dev", allow(technique["actions"]))
    owner = res("lambda.function", f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:f", role=arn("role/admin")) if technique["kind"] == "function_code" else res("ec2.instance", f"arn:aws:ec2:eu-west-1:{ACCOUNT}:instance/i-1", role=arn("role/admin"), state="running")
    _, steps, paths = analyse(ADMIN_ROLE, owner, dev)
    assert technique["id"] in {s.technique for s in steps} and paths


def test_every_technique_is_covered_here():
    by_kind = {t["id"] for t in TECHNIQUES if t["kind"] in ("pass_role", "function_code", "instance_command")}
    assert {t["id"] for t in TECHNIQUES} == by_kind | set(CASES)


def test_pass_role_condition_is_respected():
    only_lambda = allow("iam:PassRole", Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}})
    _, steps, _ = analyse(FOR("ec2.amazonaws.com"), user("dev", allow("ec2:RunInstances"), only_lambda))
    assert not steps


def test_boundary_stops_self_escalation():
    boundary = res("iam.policy", arn("policy/boundary"), document=doc(allow(["s3:*", "iam:AttachUserPolicy"])), aws_managed=False)
    dev = user("dev", allow("iam:AttachUserPolicy"), permissions_boundary=arn("policy/boundary"))
    assert analyse(boundary, dev)[2] == []


def test_explicit_deny_stops_it():
    assert analyse(user("dev", allow("iam:*"), {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}))[1] == []


def test_indirect_chain_is_found_and_ordered():
    """dev edits a function, whose role may assume the admin role."""
    pipeline = role("pipeline", allow("sts:AssumeRole", arn("role/admin")), trusts=trust({"Service": "lambda.amazonaws.com"}))
    admin = role("admin", allow("*"), trusts=trust({"AWS": arn("role/pipeline")}))
    f = res("lambda.function", f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:f", role=arn("role/pipeline"))
    _, _, paths = analyse(pipeline, admin, f, user("dev", allow("lambda:UpdateFunctionCode", f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:f")))
    chain = next(p for p in paths if p["principal"] == SELF)
    assert chain["hops"] == 2
    assert [s["dst"] for s in chain["steps"]] == [arn("role/pipeline"), arn("role/admin")]


def test_mfa_condition_makes_the_step_conditional():
    dev = user("dev", allow("iam:AttachUserPolicy", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))
    _, steps, paths = analyse(dev)
    assert steps[0].conditional and paths[0]["conditional"]


def test_administrators_are_not_listed_as_escalating():
    model, steps, paths = analyse(user("boss", allow("*")))
    assert model.admins == {arn("user/boss")} and not steps and not paths


def test_unreadable_policies_are_reported_not_guessed():
    model, _, _ = analyse(res("iam.user", SELF, attached_policies=[arn("policy/gone")], inline_policies=[], groups=[]))
    assert model.incomplete == [SELF]


def test_access_matrix_combines_identity_and_resource_policies():
    bucket = res("s3.bucket", "arn:aws:s3:::docs", policy=doc({"Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::docs/*"}))
    reader, editor = user("reader", allow("s3:GetObject", "arn:aws:s3:::docs/*")), user("editor", allow("s3:*"))
    nobody = user("nobody", allow("ec2:DescribeInstances"))
    rows = {r["principal"]: r["access"] for r in access_matrix(build_iam_model([bucket, reader, editor, nobody]), [bucket])}
    assert rows == {reader.uid: {"read": "allowed"}, editor.uid: {"read": "allowed", "admin": "allowed"}}


def test_an_unknown_bucket_policy_does_not_crash_the_matrix():
    bucket = res("s3.bucket", "arn:aws:s3:::docs", policy=unknown("AccessDenied"))
    assert access_matrix(build_iam_model([user("reader", allow("s3:*"))]), [bucket])
