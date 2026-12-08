"""Inputs shaped like a real account, not the enriched fixture: a plain
get-account-authorization-details export, optionally with a credential report."""
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from cloudpath.analyzer import CloudPathAnalyzer
from cloudpath.parser import IAMAuthorizationDetails

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)
ADMIN_ARN = "arn:aws:iam::111122223333:user/ops-admin"
DEV_ARN = "arn:aws:iam::111122223333:user/dev"


def _user(name, arn, actions):
    return {
        "UserName": name,
        "Arn": arn,
        "UserId": name.upper(),
        "Path": "/",
        "CreateDate": "2022-01-10T09:00:00Z",
        "GroupList": [],
        "AttachedManagedPolicies": [],
        "UserPolicyList": [{
            "PolicyName": f"{name}-inline",
            "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": actions, "Resource": "*"}
            ]},
        }],
    }


# The real export has no MFADevices and no AccessKeyMetadata on users.
EXPORT = {
    "UserDetailList": [
        _user("ops-admin", ADMIN_ARN, "*"),
        _user("dev", DEV_ARN, ["s3:GetObject"]),
    ],
    "GroupDetailList": [],
    "RoleDetailList": [],
    "Policies": [],
}

HEADER = ("user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
          "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
          "access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,"
          "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
          "access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,"
          "cert_1_last_rotated,cert_2_active,cert_2_last_rotated")


def _row(user, arn, mfa, key1_rotated=None, key2_rotated=None):
    k1 = ("true", key1_rotated) if key1_rotated else ("false", "N/A")
    k2 = ("true", key2_rotated) if key2_rotated else ("false", "N/A")
    return (f"{user},{arn},2022-01-10T09:00:00+00:00,true,N/A,N/A,N/A,{mfa},"
            f"{k1[0]},{k1[1]},N/A,N/A,N/A,{k2[0]},{k2[1]},N/A,N/A,N/A,false,N/A,false,N/A")


def _rules(results, rule_id):
    return [f for f in results["hygiene_findings"] if f["rule_id"] == rule_id]


def test_plain_export_does_not_invent_missing_mfa():
    results = CloudPathAnalyzer(EXPORT, now=NOW).analyze()
    assert _rules(results, "CP-HYG-01") == [], "MFA state is unknown in this export, not disabled"
    assert _rules(results, "CP-HYG-02") == []


def test_credential_report_supplies_mfa_and_key_age():
    report = "\n".join([
        HEADER,
        _row("ops-admin", ADMIN_ARN, "false", key1_rotated="2025-10-01T00:00:00+00:00",
             key2_rotated="2026-11-30T00:00:00+00:00"),
        _row("dev", DEV_ARN, "true", key1_rotated="2026-01-01T00:00:00+00:00"),
    ])
    results = CloudPathAnalyzer(EXPORT, credential_report=report, now=NOW).analyze()

    mfa = _rules(results, "CP-HYG-01")
    assert [f["identity"] for f in mfa] == [ADMIN_ARN]
    assert mfa[0]["severity"] == "HIGH"

    stale = _rules(results, "CP-HYG-02")
    assert [f["identity"] for f in stale] == [ADMIN_ARN, DEV_ARN]
    assert "1 active" in stale[0]["description"], "the key rotated a week ago is not stale"


def test_staleness_is_by_age_not_by_year():
    def stale(created, now):
        raw = {"UserDetailList": [dict(_user("u", DEV_ARN, ["s3:GetObject"]), AccessKeyMetadata=[
            {"AccessKeyId": "AKIAEXAMPLE", "Status": "Active", "CreateDate": created}
        ])]}
        return IAMAuthorizationDetails(raw, now=now).users[DEV_ARN].stale_keys

    assert stale("2024-03-01T00:00:00Z", NOW) == ["AKIAEXAMPLE"]
    assert stale("2026-11-20T00:00:00Z", NOW) == []
    assert stale("2023-12-01T00:00:00Z", datetime(2023, 12, 15, tzinfo=timezone.utc)) == []


def test_cli_accepts_a_credential_report(tmp_path):
    export = tmp_path / "account_iam.json"
    export.write_text(json.dumps(EXPORT))
    report = tmp_path / "credential_report.csv"
    report.write_text("\n".join([HEADER, _row("ops-admin", ADMIN_ARN, "false")]))
    proc = subprocess.run(
        [sys.executable, str(ROOT / "run_cloudpath.py"), "--input", str(export), "--credential-report", str(report)],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert "CP-HYG-01" in proc.stdout or "MFA" in proc.stdout


def test_cli_writes_results_json(tmp_path):
    out = tmp_path / "cloudpath.json"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "run_cloudpath.py"), "--json", str(out)],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text())
    assert data["summary"]["total_escalation_paths"] == len(data["escalation_paths"]) > 0
    assert {"rule_id", "severity", "source_identity"} <= set(data["escalation_paths"][0])
