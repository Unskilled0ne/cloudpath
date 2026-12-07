# cloudpath

Finds privilege-escalation paths in an AWS account's IAM configuration by
turning users, roles and trust relationships into a graph and searching it for
routes to administrator. Works offline from an IAM export; it never needs
credentials for the account it is auditing.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Latest run

Against `fixtures/cloudgoat_iam_privesc.json` (5 users, 4 roles, 48 trust and
permission edges):

| | Count |
|---|---:|
| Escalation paths to admin | 33 |
| of which critical (one hop) | 12 |
| Hygiene findings | 3 |

```
CP-ESC-03  Direct Policy Self-Attachment    CRITICAL  ci-deployer        -> ci-deployer
CP-ESC-05  Wildcard Principal Trust Policy  CRITICAL  * (any identity)   -> vendor-data-sync
CP-ESC-01  PassRole with Compute Execution  CRITICAL  dev-lambda-runner  -> admin-compute-role
CP-ESC-02  CreateAccessKey on Privileged    CRITICAL  intern-security    -> admin-executive
CP-ESC-04  Multi-Hop AssumeRole Chain       HIGH      audit-contractor   -> admin-breakglass-role (2 hops)
...
```

## What it detects

Escalation (each mapped to MITRE ATT&CK):

| Rule | Path |
|---|---|
| CP-ESC-01 | `iam:PassRole` plus `ec2:RunInstances` or `lambda:CreateFunction` onto an admin role |
| CP-ESC-02 | `iam:CreateAccessKey` on a more privileged user |
| CP-ESC-03 | attaching or writing a policy onto yourself (`Attach*Policy`, `Put*Policy`) |
| CP-ESC-04 | multi-hop `sts:AssumeRole` chains ending at an admin role |
| CP-ESC-05 | role trust policies with `Principal: *` |
| CP-ESC-06 | `iam:CreateLoginProfile` / `UpdateLoginProfile` on a privileged user |
| CP-ESC-07 | `iam:UpdateAssumeRolePolicy`: rewriting who may assume an admin role |
| CP-ESC-08 | `iam:CreatePolicyVersion` / `SetDefaultPolicyVersion` on a managed policy |

Hygiene:

| Rule | Check | Needs |
|---|---|---|
| CP-HYG-01 | privileged user without MFA | credential report |
| CP-HYG-02 | active access key older than 90 days | credential report |
| CP-HYG-03 | trust in an account outside your own | export only |
| CP-HYG-04 | `Action: *` on `Resource: *` | export only |

The bundled fixture exercises rules 01 to 05; 06 to 08 are implemented but have
no fixture case yet.

## Audit a real account

```bash
aws iam get-account-authorization-details > account_iam.json

aws iam generate-credential-report
aws iam get-credential-report --query Content --output text | base64 -d > credential_report.csv

./run_cloudpath.py --input account_iam.json --credential-report credential_report.csv --report
```

The authorization-details export has policies and trust relationships but no
MFA devices or access-key dates. Without `--credential-report`, cloudpath
treats MFA as unknown and skips CP-HYG-01 and CP-HYG-02 instead of guessing.
With it, MFA status comes from `mfa_active` and key age from
`access_key_N_last_rotated`.

Only read access is needed: `iam:GetAccountAuthorizationDetails`,
`iam:GenerateCredentialReport` and `iam:GetCredentialReport`.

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
pytest                                # 10 tests
```

`--serve` exposes `/api/analysis`, `/api/paths` and `/api/hygiene`. `--soar`
posts critical paths to [aegis-soar](https://github.com/Unskilled0ne/aegis-soar).

## Layout

```
run_cloudpath.py        CLI
cloudpath/parser.py     IAM export and credential report parsing
cloudpath/graph.py      NetworkX graph of identities and trust edges
cloudpath/analyzer.py   runs the rule engines
cloudpath/rules/        escalation.py, hygiene.py
cloudpath/reporter.py   terminal tables and Markdown
fixtures/               CloudGoat-style vulnerable account
tests/                  rule tests and real-input-shape tests
```

## Author

Vasilis Tsiamouras · [LinkedIn](https://www.linkedin.com/in/vasilis-tsiamouras/)
