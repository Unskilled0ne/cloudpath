from typing import List, Literal

from pydantic import BaseModel

from cloudpath.graph import ADMIN, IAMAttackGraph, short
from cloudpath.parser import IAMAuthorizationDetails

# rule id -> (name, MITRE ATT&CK, remediation)
RULES = {
    "CP-ESC-01": ("PassRole to a new Lambda function", "T1548 / T1078.004",
                  "Scope iam:PassRole to the specific non-admin roles each team deploys with, or add an iam:PassedToService condition."),
    "CP-ESC-02": ("CreateAccessKey for another user", "T1098.001",
                  "Restrict iam:CreateAccessKey to the caller's own user: Resource arn:aws:iam::*:user/${aws:username}."),
    "CP-ESC-03": ("Attach or put a policy on itself", "T1098.003",
                  "Remove iam:AttachUserPolicy / iam:PutUserPolicy, or set a permissions boundary that excludes IAM writes."),
    "CP-ESC-04": ("AssumeRole into an admin role", "T1078.004",
                  "Narrow the admin role's trust policy and the sts:AssumeRole grants that reach it."),
    "CP-ESC-05": ("Wildcard principal in a trust policy", "T1199",
                  "Name explicit account IDs or role ARNs in the trust policy, with an sts:ExternalId condition for third parties."),
    "CP-ESC-06": ("Set another user's console password", "T1098",
                  "Restrict iam:CreateLoginProfile / iam:UpdateLoginProfile to the caller's own user."),
    "CP-ESC-07": ("Rewrite an admin role's trust policy", "T1098",
                  "Reserve iam:UpdateAssumeRolePolicy for IAM administrators."),
    "CP-ESC-08": ("Create or restore a policy version", "T1098.003",
                  "Remove iam:CreatePolicyVersion / iam:SetDefaultPolicyVersion on policies that apply to the caller, and delete old admin versions."),
    "CP-ESC-09": ("PassRole to a new EC2 instance", "T1548 / T1078.004",
                  "Scope iam:PassRole and ec2:RunInstances; do not give admin roles an instance profile."),
    "CP-ESC-10": ("PassRole to an ECS task", "T1548 / T1078.004",
                  "Scope iam:PassRole and ecs:RunTask to the task roles each service needs."),
    "CP-ESC-11": ("PassRole to a Glue job or dev endpoint", "T1548 / T1078.004",
                  "Scope iam:PassRole to Glue's own service role; restrict glue:CreateDevEndpoint and glue:CreateJob."),
    "CP-ESC-12": ("PassRole to a CloudFormation stack", "T1548 / T1078.004",
                  "Scope iam:PassRole for CloudFormation to a deployment role without IAM write access."),
    "CP-ESC-13": ("PassRole to a Data Pipeline", "T1548 / T1078.004",
                  "Scope iam:PassRole for Data Pipeline; the service is closed to new customers, so remove access."),
    "CP-ESC-14": ("PassRole to SageMaker", "T1548 / T1078.004",
                  "Scope iam:PassRole for SageMaker to execution roles without admin rights."),
    "CP-ESC-15": ("PassRole to a CodeBuild project", "T1548 / T1078.004",
                  "Scope iam:PassRole and codebuild:CreateProject to the build roles each pipeline needs."),
    "CP-ESC-16": ("Add itself to an admin group", "T1098",
                  "Reserve iam:AddUserToGroup for IAM administrators, or scope it to non-admin groups."),
    "CP-ESC-17": ("Attach or put a policy on its own group", "T1098.003",
                  "Remove iam:AttachGroupPolicy / iam:PutGroupPolicy on groups the caller belongs to."),
    "CP-ESC-18": ("Attach or put a policy on a role it controls", "T1098.003",
                  "Remove iam:AttachRolePolicy / iam:PutRolePolicy on the caller's own role and on roles it can assume."),
    "CP-ESC-19": ("Replace an admin Lambda function's code", "T1525",
                  "Scope lambda:UpdateFunctionCode to functions whose execution roles are not privileged."),
    "CP-ESC-20": ("Run commands on an instance with an admin profile", "T1651",
                  "Scope ssm:SendCommand / ssm:StartSession by instance tag, and keep admin roles off instance profiles."),
}


class EscalationFinding(BaseModel):
    rule_id: str
    name: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    source_identity: str
    target_identity: str
    mitre_attack_id: str
    description: str
    hop_count: int
    attack_chain: List[str]
    remediation: str
    conditional: bool = False


class EscalationRuleEngine:
    def __init__(self, auth: IAMAuthorizationDetails, attack_graph: IAMAttackGraph):
        self.auth = auth
        self.attack_graph = attack_graph

    def evaluate_all(self) -> List[EscalationFinding]:
        findings = self.detect_graph_paths() + self.detect_wildcard_trust()
        return sorted(findings, key=lambda f: (0 if f.severity == "CRITICAL" else 1, f.hop_count, f.rule_id, f.source_identity))

    def detect_graph_paths(self) -> List[EscalationFinding]:
        findings = []
        # A role that trusts "*" is reported once by CP-ESC-05, not once per principal.
        open_roles = {f.target_identity for f in self.detect_wildcard_trust()}
        for src_arn, src in self.attack_graph.principals.items():
            for hops in self.attack_graph.find_paths_to_admin(src_arn):
                if hops[-1][2] in open_roles:
                    continue
                last = hops[-1][1]
                all_assume = all(t["rule_id"] == "CP-ESC-04" for _, t, _ in hops)
                rule_id = "CP-ESC-04" if all_assume else last["rule_id"]
                name, mitre, fix = RULES[rule_id]
                conditional = any(t["conditional"] for _, t, _ in hops)
                target = hops[-1][2]
                chain = [f"{short(a)} [{t['label']}{' (' + t['detail'] + ')' if t['detail'] else ''}] -> {short(b)}"
                         for a, t, b in hops]
                what = "gain administrator access" if target == ADMIN else f"act as admin {short(target)}"
                desc = f"{src.identity_type} {src.name} can {what} in {len(hops)} step{'s' if len(hops) > 1 else ''}: {name.lower()}."
                if conditional:
                    desc += " At least one step depends on a policy condition that was not evaluated."
                findings.append(EscalationFinding(
                    rule_id=rule_id, name=name,
                    severity="CRITICAL" if len(hops) == 1 and not conditional else "HIGH",
                    source_identity=src_arn,
                    target_identity=hops[-1][0] if target == ADMIN else target,
                    mitre_attack_id=mitre, description=desc, hop_count=len(hops),
                    attack_chain=chain, remediation=fix, conditional=conditional,
                ))
        return findings

    def detect_wildcard_trust(self) -> List[EscalationFinding]:
        findings = []
        for r_arn, r in self.auth.roles.items():
            stmts = (r.trust_policy or {}).get("Statement", [])
            if isinstance(stmts, dict):
                stmts = [stmts]
            for stmt in stmts:
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal", {})
                aws_p = principal.get("AWS", []) if isinstance(principal, dict) else []
                aws_p = [aws_p] if isinstance(aws_p, str) else aws_p
                if principal == "*" or "*" in aws_p:
                    name, mitre, fix = RULES["CP-ESC-05"]
                    conditional = bool(stmt.get("Condition"))
                    findings.append(EscalationFinding(
                        rule_id="CP-ESC-05", name=name,
                        severity="CRITICAL" if r.admin_privileges and not conditional else "HIGH",
                        source_identity="* (any AWS identity)", target_identity=r_arn, mitre_attack_id=mitre,
                        description=f"Role {r.name} trusts Principal \"*\", so identities in any AWS account can assume it"
                                    + (" (subject to a condition that was not evaluated)." if conditional else "."),
                        hop_count=1, attack_chain=[f"any AWS identity [sts:AssumeRole] -> {r.name}"],
                        remediation=fix, conditional=conditional,
                    ))
                    break
        return findings
