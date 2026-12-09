> **Moved.** This project now lives in [`offensive/cloudpath`](https://github.com/Unskilled0ne/offensive/tree/main/cloudpath) with its full history. This repository is archived.

# cloudpath

Finds privilege-escalation paths in an AWS account's IAM configuration by
turning users, roles and trust relationships into a graph and searching it for
routes to administrator. Reads the account live with read-only credentials, or
works offline from an IAM export.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Latest run

Against `fixtures/cloudgoat_iam_privesc.json` (5 users, 4 roles):

| | Count |
|---|---:|
| Escalation paths to admin | 9 |
| of which one step (critical) | 5 |
| Hygiene findings | 3 |

```
CP-ESC-01  CRITICAL  dev-lambda-runner     iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction -> admin-compute-role
CP-ESC-02  CRITICAL  intern-security       iam:CreateAccessKey -> admin-executive
CP-ESC-03  CRITICAL  ci-deployer           iam:AttachUserPolicy / iam:PutUserPolicy on itself
CP-ESC-04  CRITICAL  staging-support-role  sts:AssumeRole -> admin-breakglass-role
CP-ESC-05  CRITICAL  any AWS identity      sts:AssumeRole -> vendor-data-sync
CP-ESC-04  HIGH      intern-security       iam:CreateAccessKey -> audit-contractor
                                           sts:AssumeRole -> staging-support-role
                                           sts:AssumeRole -> admin-breakglass-role
...
```

Earlier versions reported 33 paths here. Most of them were impossible, such as
passing `admin-breakglass-role` to Lambda when that role does not trust
Lambda, or "attaching a policy" to users who were already admins.

## How it decides

Every user and role is a node; an edge means "with these permissions you can
act as that identity", labelled with the method. A path that ends in
rewriting your own permissions ends at a node standing for administrator
access. Each finding is the shortest path from a non-admin identity to an
admin, so `intern-security` above is reported with its three-step route.
Roles are starting points too, since a compromised instance or function holds
its role.

Permissions are evaluated per statement, not as a bag of action names:
`Resource` and `NotResource` (with wildcards and `${aws:username}`), `Action`
and `NotAction`, explicit `Deny`, and permission boundaries. `iam:PassRole`
counts only for roles whose trust policy names the service the role would be
passed to, and for EC2 only if the role has an instance profile or the
attacker can make one. An `sts:AssumeRole` edge needs either a trust policy
naming the identity or the account root plus an identity grant.

What it does not evaluate: `Condition` blocks (an Allow with one still counts
but the finding is marked conditional and capped at HIGH; a Deny with one is
ignored), service control policies, session policies, and resource policies
other than role trust. Results lean towards reporting a path.

## What it detects

| Rule | Method |
|---|---|
| CP-ESC-01 | `iam:PassRole` to a new Lambda function (`CreateFunction` + `InvokeFunction` or an event source mapping) |
| CP-ESC-02 | `iam:CreateAccessKey` for another user |
| CP-ESC-03 | `iam:AttachUserPolicy` / `PutUserPolicy` on yourself |
| CP-ESC-04 | `sts:AssumeRole` into an admin role, directly or through a chain |
| CP-ESC-05 | a role trust policy with `Principal: *` |
| CP-ESC-06 | `iam:CreateLoginProfile` / `UpdateLoginProfile` on another user |
| CP-ESC-07 | `iam:UpdateAssumeRolePolicy` on an admin role |
| CP-ESC-08 | `iam:CreatePolicyVersion` on a policy that applies to you, or `SetDefaultPolicyVersion` back to an admin version |
| CP-ESC-09 | `iam:PassRole` to a new EC2 instance |
| CP-ESC-10 | `iam:PassRole` to an ECS task |
| CP-ESC-11 | `iam:PassRole` to a Glue dev endpoint or job |
| CP-ESC-12 | `iam:PassRole` to a CloudFormation stack |
| CP-ESC-13 | `iam:PassRole` to a Data Pipeline |
| CP-ESC-14 | `iam:PassRole` to a SageMaker notebook, training or processing job |
| CP-ESC-15 | `iam:PassRole` to a CodeBuild project |
| CP-ESC-16 | `iam:AddUserToGroup` into an admin group |
| CP-ESC-17 | `iam:AttachGroupPolicy` / `PutGroupPolicy` on your own group |
| CP-ESC-18 | `iam:AttachRolePolicy` / `PutRolePolicy` on your own role or one you can assume |
| CP-ESC-19 | `lambda:UpdateFunctionCode` on a function running as an admin role (needs inventory) |
| CP-ESC-20 | `ssm:SendCommand` / `StartSession` on an instance with an admin profile (needs inventory) |

Hygiene:

| Rule | Check | Needs |
|---|---|---|
| CP-HYG-01 | privileged user without MFA | credential report |
| CP-HYG-02 | active access key older than 90 days | credential report |
| CP-HYG-03 | trust in an account outside your own | export only |
| CP-HYG-04 | `Action: *` on `Resource: *` | export only |

Every rule has a test on a minimal account, and so does each case that must
not be reported (a resource-scoped grant, a `Deny`, a boundary, a role trusting
a different service).

## Audit a real account

Live, with any read-only credentials (the AWS-managed `SecurityAudit` policy
covers every call):

```bash
./run_cloudpath.py --live --region eu-west-1 --report
./run_cloudpath.py --live --profile audit --save account.json   # keep a copy for offline runs
```

`--live` pages through `GetAccountAuthorizationDetails`, generates and reads
the credential report, and lists Lambda functions and EC2 instances in the
given region for CP-ESC-19 and CP-ESC-20. Anything the credentials may not
read is skipped and printed as a warning, so a partial collection is never
taken for a clean account. CI runs the collector against
[moto](https://github.com/getmoto/moto)'s emulation of these APIs on a seeded
account and checks it finds exactly the planted paths.

Offline, from exports:

```bash
aws iam get-account-authorization-details > account_iam.json

aws iam generate-credential-report
aws iam get-credential-report --query Content --output text | base64 -d > credential_report.csv

./run_cloudpath.py --input account_iam.json --credential-report credential_report.csv --report
```

The authorization-details export has policies and trust relationships but no
MFA devices or access-key dates. Without a credential report, cloudpath
treats MFA as unknown and skips CP-HYG-01 and CP-HYG-02 instead of guessing.
An export can also carry `LambdaFunctions` and `Instances` lists (the shape
`--save` writes) for the inventory rules.

## Run it

```bash
git clone https://github.com/Unskilled0ne/cloudpath.git
cd cloudpath
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run_cloudpath.py                    # the bundled fixture
./run_cloudpath.py --report           # also write reports/ Markdown
./run_cloudpath.py --soar             # send critical paths to aegis-soar
./run_cloudpath.py --serve            # JSON API on 127.0.0.1:8083
pytest                                # 34 tests
```

`--serve` exposes `/api/analysis`, `/api/paths` and `/api/hygiene`. `--soar`
posts critical paths to [aegis-soar](https://github.com/Unskilled0ne/aegis-soar).

## Layout

```
run_cloudpath.py        CLI
cloudpath/live.py       read-only collection with boto3
cloudpath/parser.py     IAM export and credential report parsing
cloudpath/policy.py     statement evaluation: resources, denies, boundaries
cloudpath/graph.py      who can become whom, one edge per escalation method
cloudpath/analyzer.py   runs the rule engines
cloudpath/rules/        escalation.py, hygiene.py
cloudpath/reporter.py   terminal tables and Markdown
fixtures/               CloudGoat-style vulnerable account
tests/                  rule tests and real-input-shape tests
```

## Author

Vasilis Tsiamouras · [LinkedIn](https://www.linkedin.com/in/vasilis-tsiamouras/)
