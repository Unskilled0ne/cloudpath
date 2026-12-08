"""Who can become whom.

Nodes are users and roles, plus ADMIN, which stands for "has administrator
access" reached by rewriting one's own permissions. An edge A -> B means a
principal holding A's permissions can act as B, and records how (the rule).
Edges start only from non-admin principals: an admin has nothing to gain.
"""
import re
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx

from cloudpath.parser import IAMAuthorizationDetails, IAMIdentity
from cloudpath.policy import explicitly_denied

ADMIN = "ADMIN"

# rule id -> (service principal, label, alternative sets of actions that let
# the attacker run code as the passed role)
PASSROLE_SERVICES = {
    "CP-ESC-01": ("lambda.amazonaws.com", "Lambda", [["lambda:CreateFunction", "lambda:InvokeFunction"],
                                                      ["lambda:CreateFunction", "lambda:CreateEventSourceMapping"]]),
    "CP-ESC-09": ("ec2.amazonaws.com", "EC2", [["ec2:RunInstances"]]),
    "CP-ESC-10": ("ecs-tasks.amazonaws.com", "ECS", [["ecs:RunTask"]]),
    "CP-ESC-11": ("glue.amazonaws.com", "Glue", [["glue:CreateDevEndpoint"], ["glue:CreateJob", "glue:StartJobRun"]]),
    "CP-ESC-12": ("cloudformation.amazonaws.com", "CloudFormation", [["cloudformation:CreateStack"]]),
    "CP-ESC-13": ("datapipeline.amazonaws.com", "Data Pipeline",
                  [["datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition", "datapipeline:ActivatePipeline"]]),
    "CP-ESC-14": ("sagemaker.amazonaws.com", "SageMaker",
                  [["sagemaker:CreateNotebookInstance", "sagemaker:CreatePresignedNotebookInstanceUrl"],
                   ["sagemaker:CreateTrainingJob"], ["sagemaker:CreateProcessingJob"]]),
    "CP-ESC-15": ("codebuild.amazonaws.com", "CodeBuild", [["codebuild:CreateProject", "codebuild:StartBuild"]]),
}


def account_of(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


def _principals(stmt: Dict[str, Any], key: str) -> List[str]:
    p = stmt.get("Principal", {})
    if p == "*":
        return ["*"]
    if not isinstance(p, dict):
        return []
    v = p.get(key, [])
    return [v] if isinstance(v, str) else list(v)


def _trust_statements(role: IAMIdentity) -> List[Dict[str, Any]]:
    stmts = (role.trust_policy or {}).get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    return [s for s in stmts if s.get("Effect") == "Allow"]


def trusted_services(role: IAMIdentity) -> List[str]:
    return [svc for s in _trust_statements(role) for svc in _principals(s, "Service")]


def trust_for(role: IAMIdentity, principal_arn: str) -> Optional[Tuple[str, bool]]:
    """("direct" | "account", conditional) if the trust policy lets this
    principal in. "direct" (its ARN or *) needs no identity permission in the
    same account; "account" (the account root) does."""
    best = None
    acct = account_of(principal_arn)
    for s in _trust_statements(role):
        cond = bool(s.get("Condition"))
        for p in _principals(s, "AWS"):
            if p == "*" or p == principal_arn:
                kind = "direct"
            elif p in (acct, f"arn:aws:iam::{acct}:root"):
                kind = "account"
            else:
                continue
            if best is None or (kind == "direct" and best[0] != "direct") or (not cond and best[1]):
                best = (kind, cond)
    return best


class IAMAttackGraph:
    def __init__(self, auth_details: IAMAuthorizationDetails):
        self.auth = auth_details
        self.graph = nx.DiGraph()
        self.principals: Dict[str, IAMIdentity] = {**self.auth.users, **self.auth.roles}
        self._build_graph()

    # construction

    def _edge(self, src: str, dst: str, rule_id: str, label: str, conditional: bool, detail: str = ""):
        tech = {"rule_id": rule_id, "label": label, "conditional": conditional, "detail": detail}
        if self.graph.has_edge(src, dst):
            self.graph[src][dst]["techniques"].append(tech)
        else:
            self.graph.add_edge(src, dst, techniques=[tech], relation=label)

    def _can(self, who: IAMIdentity, action: str, resource: Optional[str]) -> Optional[str]:
        return who.can(action, resource)

    def _build_graph(self):
        for arn, p in self.principals.items():
            self.graph.add_node(arn, name=p.name, type=p.identity_type, is_admin=p.admin_privileges,
                                has_mfa=p.has_mfa, stale_keys=p.stale_keys)
        self.graph.add_node(ADMIN, name="administrator access", type="Virtual", is_admin=True)

        for src_arn, src in self.principals.items():
            if src.admin_privileges:
                continue
            self._role_edges(src)
            if src.identity_type == "User":
                self._user_target_edges(src)
            self._self_edges(src)
            self._inventory_edges(src)
        # Rewriting a role one can already assume needs the assume edges first.
        for src_arn, src in self.principals.items():
            if not src.admin_privileges:
                self._assumable_role_rewrite_edges(src)

    def _role_edges(self, src: IAMIdentity):
        uname = src.name if src.identity_type == "User" else ""
        for r_arn, role in self.auth.roles.items():
            if r_arn == src.arn:
                continue
            t = trust_for(role, src.arn)
            if t and not explicitly_denied(src.statements, "sts:AssumeRole", r_arn, uname):
                kind, cond = t
                if kind == "direct":
                    self._edge(src.arn, r_arn, "CP-ESC-04", "sts:AssumeRole", cond)
                else:
                    c = self._can(src, "sts:AssumeRole", r_arn)
                    if c:
                        self._edge(src.arn, r_arn, "CP-ESC-04", "sts:AssumeRole", cond or c == "conditional")

            c = self._can(src, "iam:UpdateAssumeRolePolicy", r_arn)
            if c:
                self._edge(src.arn, r_arn, "CP-ESC-07", "iam:UpdateAssumeRolePolicy", c == "conditional",
                           "rewrite the trust policy to name itself, then assume the role")

            pass_c = self._can(src, "iam:PassRole", r_arn)
            if not pass_c:
                continue
            services = trusted_services(role)
            for rule_id, (svc, label, combos) in PASSROLE_SERVICES.items():
                if svc not in services:
                    continue
                if svc == "ec2.amazonaws.com" and not role.instance_profile_arns and not (
                        self._can(src, "iam:CreateInstanceProfile", None)
                        and self._can(src, "iam:AddRoleToInstanceProfile", None)):
                    continue
                for combo in combos:
                    results = [self._can(src, a, None) for a in combo]
                    if all(results):
                        cond = pass_c == "conditional" or "conditional" in results
                        self._edge(src.arn, r_arn, rule_id, f"iam:PassRole + {' + '.join(combo)}", cond,
                                   f"run code on {label} as the role")
                        break

    def _user_target_edges(self, src: IAMIdentity):
        for u_arn in self.auth.users:
            if u_arn == src.arn:
                continue
            c = self._can(src, "iam:CreateAccessKey", u_arn)
            if c:
                self._edge(src.arn, u_arn, "CP-ESC-02", "iam:CreateAccessKey", c == "conditional")
            for action in ("iam:CreateLoginProfile", "iam:UpdateLoginProfile"):
                c = self._can(src, action, u_arn)
                if c:
                    self._edge(src.arn, u_arn, "CP-ESC-06", action, c == "conditional")
                    break

    def _self_edges(self, src: IAMIdentity):
        if src.identity_type == "User":
            for action in ("iam:AttachUserPolicy", "iam:PutUserPolicy"):
                c = self._can(src, action, src.arn)
                if c:
                    self._edge(src.arn, ADMIN, "CP-ESC-03", action, c == "conditional", "on itself")
            for g_name in src.groups:
                group = self.auth.groups.get(g_name)
                if not group:
                    continue
                for action in ("iam:AttachGroupPolicy", "iam:PutGroupPolicy"):
                    c = self._can(src, action, group.arn)
                    if c:
                        self._edge(src.arn, ADMIN, "CP-ESC-17", action, c == "conditional", f"on its group {g_name}")
            for g_name, group in self.auth.groups.items():
                if group.admin_privileges and g_name not in src.groups:
                    c = self._can(src, "iam:AddUserToGroup", group.arn)
                    if c:
                        self._edge(src.arn, ADMIN, "CP-ESC-16", "iam:AddUserToGroup", c == "conditional",
                                   f"join admin group {g_name}")
        else:
            for action in ("iam:AttachRolePolicy", "iam:PutRolePolicy"):
                c = self._can(src, action, src.arn)
                if c:
                    self._edge(src.arn, ADMIN, "CP-ESC-18", action, c == "conditional", "on itself")

        for pol_arn in sorted(set(src.policy_arns)):
            if ":aws:policy/" in pol_arn:
                continue  # AWS-managed policies cannot be versioned by customers
            c = self._can(src, "iam:CreatePolicyVersion", pol_arn)
            if c:
                self._edge(src.arn, ADMIN, "CP-ESC-08", "iam:CreatePolicyVersion", c == "conditional",
                           f"new default version of {pol_arn.split('/')[-1]}, which applies to it")
                continue
            c = self._can(src, "iam:SetDefaultPolicyVersion", pol_arn)
            if c:
                from cloudpath.policy import grants_full_admin, parse_statements
                for ver in self.auth.policy_versions.get(pol_arn, []):
                    if not ver["IsDefaultVersion"] and grants_full_admin(parse_statements([{"Statement": ver["Statement"]}])):
                        self._edge(src.arn, ADMIN, "CP-ESC-08", "iam:SetDefaultPolicyVersion", c == "conditional",
                                   f"restore admin version {ver['VersionId']} of {pol_arn.split('/')[-1]}")
                        break

    def _assumable_role_rewrite_edges(self, src: IAMIdentity):
        for _, r_arn, data in list(self.graph.out_edges(src.arn, data=True)):
            if r_arn == ADMIN or not any(t["rule_id"] == "CP-ESC-04" for t in data["techniques"]):
                continue
            for action in ("iam:AttachRolePolicy", "iam:PutRolePolicy"):
                c = self._can(src, action, r_arn)
                if c:
                    self._edge(src.arn, ADMIN, "CP-ESC-18", action, c == "conditional",
                               f"on role {r_arn.split('/')[-1]}, which it can assume")
                    break

    def _inventory_edges(self, src: IAMIdentity):
        for fn in self.auth.inventory.get("LambdaFunctions", []):
            role = fn.get("Role", "")
            if role in self.auth.roles and role != src.arn:
                c = self._can(src, "lambda:UpdateFunctionCode", fn.get("FunctionArn"))
                if c:
                    self._edge(src.arn, role, "CP-ESC-19", "lambda:UpdateFunctionCode", c == "conditional",
                               f"replace the code of {fn.get('FunctionName')}, which runs as the role")
        profile_roles = {ip: arn for arn, r in self.auth.roles.items() for ip in r.instance_profile_arns}
        for inst in self.auth.inventory.get("Instances", []):
            role = profile_roles.get((inst.get("IamInstanceProfile") or {}).get("Arn", ""))
            if not role or role == src.arn:
                continue
            for action in ("ssm:SendCommand", "ssm:StartSession"):
                c = self._can(src, action, inst.get("Arn"))
                if c:
                    self._edge(src.arn, role, "CP-ESC-20", action, c == "conditional",
                               f"run commands on {inst.get('InstanceId')}, whose instance profile is the role")
                    break

    # queries

    def find_paths_to_admin(self, source_arn: str) -> List[List[Tuple[str, Dict[str, Any], str]]]:
        """Shortest path from source to each admin principal and to ADMIN, as
        (from, technique, to) hops. Paths never pass through an admin."""
        if source_arn not in self.graph or self.graph.nodes[source_arn].get("is_admin"):
            return []
        paths = []
        for target, data in self.graph.nodes(data=True):
            if not data.get("is_admin") or target == source_arn:
                continue
            try:
                p = nx.shortest_path(self.graph, source_arn, target)
            except nx.NetworkXNoPath:
                continue
            if any(self.graph.nodes[n].get("is_admin") for n in p[1:-1]):
                continue
            last = len(p) - 2
            # One path per escalation method on the last step, not per API call.
            by_rule = {}
            for t in self.graph[p[last]][p[last + 1]]["techniques"]:
                by_rule.setdefault(t["rule_id"], []).append(t)
            finals = [{"rule_id": r, "label": " / ".join(dict.fromkeys(t["label"] for t in ts)),
                       "conditional": all(t["conditional"] for t in ts), "detail": ts[0]["detail"]}
                      for r, ts in by_rule.items()]
            for tech in finals:
                hops = []
                for i in range(len(p) - 1):
                    techs = self.graph[p[i]][p[i + 1]]["techniques"]
                    t = tech if i == last else sorted(techs, key=lambda t: t["conditional"])[0]
                    hops.append((p[i], t, p[i + 1]))
                paths.append(hops)
        return paths


def short(arn: str) -> str:
    return "administrator access" if arn == ADMIN else re.split(r"[/:]", arn)[-1]
