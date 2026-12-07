"""Collect the analyzer's input straight from an AWS account.

Read-only calls, all covered by the AWS-managed SecurityAudit policy:
  iam:GetAccountAuthorizationDetails         users, groups, roles, policies
  iam:GenerateCredentialReport / Get...      MFA and access-key age
  lambda:ListFunctions, ec2:DescribeInstances  for CP-ESC-19 and CP-ESC-20,
                                              in the session's region only
Anything the credentials may not read is skipped and listed in `notes`, so a
partial collection is never mistaken for a clean account.
"""
import time
from typing import Any, Dict, List, Optional, Tuple

LIST_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")


def collect(session=None, profile: Optional[str] = None, region: Optional[str] = None,
            report_wait: float = 60.0) -> Tuple[Dict[str, Any], Optional[str], List[str]]:
    """Returns (authorization details plus inventory, credential report CSV or
    None, notes about what could not be collected)."""
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    session = session or boto3.Session(profile_name=profile, region_name=region)
    iam = session.client("iam")
    notes: List[str] = []

    data: Dict[str, Any] = {k: [] for k in LIST_KEYS}
    for page in iam.get_paginator("get_account_authorization_details").paginate():
        for k in LIST_KEYS:
            data[k].extend(page.get(k, []))

    report = None
    try:
        deadline = time.monotonic() + report_wait
        while iam.generate_credential_report()["State"] != "COMPLETE":
            if time.monotonic() > deadline:
                raise TimeoutError("credential report not ready")
            time.sleep(2)
        report = iam.get_credential_report()["Content"].decode("utf-8")
    except (ClientError, BotoCoreError, TimeoutError) as e:
        notes.append(f"credential report not collected ({type(e).__name__}): MFA and key-age checks are incomplete")

    data["LambdaFunctions"] = []
    data["Instances"] = []
    region_name = session.region_name
    if not region_name:
        notes.append("no region set: Lambda functions and EC2 instances were not collected (CP-ESC-19, CP-ESC-20)")
        return data, report, notes

    try:
        for page in session.client("lambda").get_paginator("list_functions").paginate():
            for fn in page.get("Functions", []):
                data["LambdaFunctions"].append({k: fn.get(k) for k in ("FunctionName", "FunctionArn", "Role")})
    except (ClientError, BotoCoreError) as e:
        notes.append(f"Lambda functions not collected in {region_name} ({type(e).__name__})")

    try:
        account = session.client("sts").get_caller_identity()["Account"]
        for page in session.client("ec2").get_paginator("describe_instances").paginate():
            for res in page.get("Reservations", []):
                for inst in res.get("Instances", []):
                    if inst.get("State", {}).get("Name") == "terminated":
                        continue
                    data["Instances"].append({
                        "InstanceId": inst["InstanceId"],
                        "Arn": f"arn:aws:ec2:{region_name}:{account}:instance/{inst['InstanceId']}",
                        "IamInstanceProfile": {"Arn": (inst.get("IamInstanceProfile") or {}).get("Arn", "")},
                    })
    except (ClientError, BotoCoreError) as e:
        notes.append(f"EC2 instances not collected in {region_name} ({type(e).__name__})")

    return data, report, notes
