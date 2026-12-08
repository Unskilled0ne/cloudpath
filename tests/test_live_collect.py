"""--live against moto's emulation of the AWS APIs: the same boto3 calls a
real account gets, on a seeded account with known escalation paths."""
import io
import json
import zipfile

import pytest

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")

from cloudpath.analyzer import CloudPathAnalyzer  # noqa: E402
from cloudpath.live import collect  # noqa: E402

REGION = "eu-west-1"


def _trust(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(e, c):\n    return 1\n")
    return buf.getvalue()


@pytest.fixture
def seeded(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    with moto.mock_aws():
        s = boto3.Session(region_name=REGION)
        iam = s.client("iam")
        admin_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})

        iam.create_role(RoleName="fn-admin", AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"))
        iam.put_role_policy(RoleName="fn-admin", PolicyName="admin", PolicyDocument=admin_doc)
        iam.create_role(RoleName="box-admin", AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"))
        iam.put_role_policy(RoleName="box-admin", PolicyName="admin", PolicyDocument=admin_doc)
        iam.create_instance_profile(InstanceProfileName="box-admin")
        iam.add_role_to_instance_profile(InstanceProfileName="box-admin", RoleName="box-admin")

        def user(name, actions, resource="*"):
            iam.create_user(UserName=name)
            iam.put_user_policy(UserName=name, PolicyName="p", PolicyDocument=json.dumps({
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}))

        user("lambda-dev", ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])
        user("code-editor", ["lambda:UpdateFunctionCode"])
        user("ops", ["ssm:SendCommand"])
        user("reader", ["s3:GetObject"])

        role_arn = iam.get_role(RoleName="fn-admin")["Role"]["Arn"]
        s.client("lambda").create_function(FunctionName="billing", Runtime="python3.12", Role=role_arn,
                                           Handler="index.handler", Code={"ZipFile": _zip()})
        ec2 = s.client("ec2")
        ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, IamInstanceProfile={"Name": "box-admin"})
        yield s


def test_live_collection_finds_the_seeded_paths(seeded):
    data, report, notes = collect(session=seeded, report_wait=5)
    assert notes == []
    assert report and "lambda-dev" in report
    assert {u["UserName"] for u in data["UserDetailList"]} >= {"lambda-dev", "code-editor", "ops", "reader"}
    assert [f["FunctionName"] for f in data["LambdaFunctions"]] == ["billing"]
    assert len(data["Instances"]) == 1

    found = CloudPathAnalyzer(data, credential_report=report).analyze()["escalation_paths"]
    by_source = {}
    for f in found:
        by_source.setdefault(f["source_identity"].split("/")[-1], set()).add(f["rule_id"])
    assert by_source == {"lambda-dev": {"CP-ESC-01"}, "code-editor": {"CP-ESC-19"}, "ops": {"CP-ESC-20"}}


def test_live_without_a_region_says_what_it_skipped(seeded, monkeypatch):
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    s = boto3.Session()
    assert s.region_name is None
    data, _, notes = collect(session=s, report_wait=5)
    assert data["LambdaFunctions"] == [] and any("no region" in n for n in notes)
