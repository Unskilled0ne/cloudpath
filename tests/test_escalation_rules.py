"""Each escalation method on a minimal account, plus the cases that must NOT
be reported: resource scoping, explicit denies, boundaries, and roles that do
not trust the service a role would be passed to."""
import pytest

from cloudpath.analyzer import CloudPathAnalyzer

ACCT = "111122223333"
ADMIN_DOC = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def user(name, statements, groups=(), boundary=None, managed=()):
    u = {"UserName": name, "Arn": f"arn:aws:iam::{ACCT}:user/{name}", "GroupList": list(groups),
         "AttachedManagedPolicies": [{"PolicyArn": a} for a in managed],
         "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": statements}}] if statements else []}
    if boundary:
        u["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
    return u


def role(name, trust, statements=None, admin=False, profile=False):
    principal = {"Service": trust} if trust.endswith(".amazonaws.com") else {"AWS": trust}
    r = {"RoleName": name, "Arn": f"arn:aws:iam::{ACCT}:role/{name}",
         "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]},
         "AttachedManagedPolicies": [], "RolePolicyList": []}
    docs = ([ADMIN_DOC] if admin else []) + ([{"Statement": statements}] if statements else [])
    r["RolePolicyList"] = [{"PolicyName": f"p{i}", "PolicyDocument": d} for i, d in enumerate(docs)]
    if profile:
        r["InstanceProfileList"] = [{"Arn": f"arn:aws:iam::{ACCT}:instance-profile/{name}"}]
    return r


def allow(*actions, resource="*", condition=None):
    s = {"Effect": "Allow", "Action": list(actions), "Resource": resource}
    if condition:
        s["Condition"] = condition
    return s


def analyze(users=(), roles=(), groups=(), policies=(), **inventory):
    data = {"UserDetailList": list(users), "RoleDetailList": list(roles), "GroupDetailList": list(groups),
            "Policies": list(policies), **inventory}
    return CloudPathAnalyzer(data).analyze()["escalation_paths"]


def rules_for(findings, source):
    return {f["rule_id"] for f in findings if f["source_identity"].endswith("/" + source)}


ADMIN_USER = user("boss", [{"Effect": "Allow", "Action": "*", "Resource": "*"}])


@pytest.mark.parametrize("rule,service,actions,extra", [
    ("CP-ESC-01", "lambda.amazonaws.com", ["lambda:CreateFunction", "lambda:InvokeFunction"], {}),
    ("CP-ESC-09", "ec2.amazonaws.com", ["ec2:RunInstances"], {"profile": True}),
    ("CP-ESC-10", "ecs-tasks.amazonaws.com", ["ecs:RunTask"], {}),
    ("CP-ESC-11", "glue.amazonaws.com", ["glue:CreateDevEndpoint"], {}),
    ("CP-ESC-12", "cloudformation.amazonaws.com", ["cloudformation:CreateStack"], {}),
    ("CP-ESC-13", "datapipeline.amazonaws.com",
     ["datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition", "datapipeline:ActivatePipeline"], {}),
    ("CP-ESC-14", "sagemaker.amazonaws.com", ["sagemaker:CreateTrainingJob"], {}),
    ("CP-ESC-15", "codebuild.amazonaws.com", ["codebuild:CreateProject", "codebuild:StartBuild"], {}),
])
def test_passrole_to_each_service(rule, service, actions, extra):
    found = analyze([user("dev", [allow("iam:PassRole", *actions)])], [role("svc-admin", service, admin=True, **extra)])
    assert rules_for(found, "dev") == {rule}
    # the same permissions, but the admin role trusts a different service
    other = "lambda.amazonaws.com" if service != "lambda.amazonaws.com" else "ec2.amazonaws.com"
    assert analyze([user("dev", [allow("iam:PassRole", *actions)])], [role("svc-admin", other, admin=True, profile=True)]) == []


def test_passrole_scoped_to_another_role_is_not_a_path():
    found = analyze([user("dev", [allow("lambda:CreateFunction", "lambda:InvokeFunction"),
                                  allow("iam:PassRole", resource=f"arn:aws:iam::{ACCT}:role/app-*")])],
                    [role("admin-fn", "lambda.amazonaws.com", admin=True)])
    assert found == []


def test_ec2_needs_an_instance_profile_or_the_rights_to_make_one():
    stmts = [allow("iam:PassRole", "ec2:RunInstances")]
    assert analyze([user("dev", stmts)], [role("r", "ec2.amazonaws.com", admin=True)]) == []
    stmts.append(allow("iam:CreateInstanceProfile", "iam:AddRoleToInstanceProfile"))
    assert rules_for(analyze([user("dev", stmts)], [role("r", "ec2.amazonaws.com", admin=True)]), "dev") == {"CP-ESC-09"}


def test_create_access_key_and_login_profile():
    found = analyze([ADMIN_USER, user("helpdesk", [allow("iam:CreateAccessKey", "iam:UpdateLoginProfile")])])
    assert rules_for(found, "helpdesk") == {"CP-ESC-02", "CP-ESC-06"}


def test_create_access_key_on_own_user_only_is_safe():
    own = allow("iam:CreateAccessKey", resource=f"arn:aws:iam::{ACCT}:user/${{aws:username}}")
    assert analyze([ADMIN_USER, user("dev", [own])]) == []


def test_explicit_deny_removes_the_path():
    stmts = [allow("iam:CreateAccessKey"), {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]
    assert analyze([ADMIN_USER, user("dev", stmts)]) == []


def test_permissions_boundary_removes_the_path():
    boundary = {"Arn": f"arn:aws:iam::{ACCT}:policy/boundary", "PolicyVersionList": [
        {"VersionId": "v1", "IsDefaultVersion": True, "Document": {"Statement": [allow("s3:*")]}}]}
    found = analyze([ADMIN_USER, user("dev", [allow("iam:CreateAccessKey")], boundary=boundary["Arn"])], policies=[boundary])
    assert found == []


def test_self_attach_and_group_and_add_to_group():
    admins = {"GroupName": "admins", "Arn": f"arn:aws:iam::{ACCT}:group/admins", "GroupPolicyList": [
        {"PolicyName": "a", "PolicyDocument": ADMIN_DOC}], "AttachedManagedPolicies": []}
    devs = {"GroupName": "devs", "Arn": f"arn:aws:iam::{ACCT}:group/devs", "GroupPolicyList": [
        {"PolicyName": "d", "PolicyDocument": {"Statement": [allow("iam:PutGroupPolicy", resource=f"arn:aws:iam::{ACCT}:group/devs")]}}],
        "AttachedManagedPolicies": []}
    found = analyze([
        user("a", [allow("iam:PutUserPolicy", resource=f"arn:aws:iam::{ACCT}:user/${{aws:username}}")]),
        user("b", [], groups=["devs"]),
        user("c", [allow("iam:AddUserToGroup", resource=f"arn:aws:iam::{ACCT}:group/admins")]),
    ], groups=[admins, devs])
    assert rules_for(found, "a") == {"CP-ESC-03"}
    assert rules_for(found, "b") == {"CP-ESC-17"}
    assert rules_for(found, "c") == {"CP-ESC-16"}


def test_policy_versions():
    arn = f"arn:aws:iam::{ACCT}:policy/dev-policy"
    pol = {"Arn": arn, "PolicyVersionList": [
        {"VersionId": "v2", "IsDefaultVersion": True,
         "Document": {"Statement": [allow("iam:SetDefaultPolicyVersion", resource=arn)]}},
        {"VersionId": "v1", "IsDefaultVersion": False, "Document": ADMIN_DOC}]}
    assert rules_for(analyze([user("dev", [], managed=[arn])], policies=[pol]), "dev") == {"CP-ESC-08"}
    pol["PolicyVersionList"].pop()  # no admin version to roll back to
    assert analyze([user("dev", [], managed=[arn])], policies=[pol]) == []


def test_role_rewrites_itself_and_user_rewrites_assumable_role():
    me = f"arn:aws:iam::{ACCT}:role/worker"
    worker = role("worker", "lambda.amazonaws.com", [allow("iam:PutRolePolicy", resource=me)])
    assert rules_for(analyze(roles=[worker]), "worker") == {"CP-ESC-18"}

    support = role("support", f"arn:aws:iam::{ACCT}:user/dev")
    found = analyze([user("dev", [allow("iam:AttachRolePolicy", resource=f"arn:aws:iam::{ACCT}:role/support")])], [support])
    assert rules_for(found, "dev") == {"CP-ESC-18"}


def test_update_trust_and_assume_chain():
    found = analyze([user("dev", [allow("iam:UpdateAssumeRolePolicy")])], [role("admin", f"arn:aws:iam::{ACCT}:root", admin=True)])
    assert rules_for(found, "dev") == {"CP-ESC-07"}

    # account-root trust needs an identity grant; a named ARN does not
    assert analyze([user("dev", [])], [role("admin", f"arn:aws:iam::{ACCT}:root", admin=True)]) == []
    found = analyze([user("dev", [])], [role("admin", f"arn:aws:iam::{ACCT}:user/dev", admin=True)])
    assert rules_for(found, "dev") == {"CP-ESC-04"}


def test_inventory_lambda_code_and_ssm():
    fn_role = role("fn-admin", "lambda.amazonaws.com", admin=True)
    fn = {"FunctionName": "billing", "FunctionArn": f"arn:aws:lambda:eu-west-1:{ACCT}:function:billing", "Role": fn_role["Arn"]}
    found = analyze([user("dev", [allow("lambda:UpdateFunctionCode")])], [fn_role], LambdaFunctions=[fn])
    assert rules_for(found, "dev") == {"CP-ESC-19"}

    ec2_role = role("box-admin", "ec2.amazonaws.com", admin=True, profile=True)
    inst = {"InstanceId": "i-1", "Arn": f"arn:aws:ec2:eu-west-1:{ACCT}:instance/i-1",
            "IamInstanceProfile": {"Arn": f"arn:aws:iam::{ACCT}:instance-profile/box-admin"}}
    found = analyze([user("ops", [allow("ssm:SendCommand")])], [ec2_role], Instances=[inst])
    assert rules_for(found, "ops") == {"CP-ESC-20"}


def test_conditional_grant_is_reported_but_flagged():
    stmt = allow("iam:CreateAccessKey", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})
    [f] = analyze([ADMIN_USER, user("dev", [stmt])])
    assert f["conditional"] and f["severity"] == "HIGH"


def test_multi_hop_chain_through_another_user():
    found = analyze([user("intern", [allow("iam:CreateAccessKey")]),
                     user("deployer", [allow("iam:PutUserPolicy")])])
    [f] = [f for f in found if f["source_identity"].endswith("/intern")]
    assert f["hop_count"] == 2 and f["target_identity"].endswith("/deployer")


def test_every_rule_has_a_test():
    from cloudpath.rules.escalation import RULES
    src = open(__file__).read()
    untested = [r for r in RULES if r not in src and r not in ("CP-ESC-05",)]
    assert not untested, untested
