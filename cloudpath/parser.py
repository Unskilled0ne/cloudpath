import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Set, Optional, Literal
from pydantic import BaseModel, Field

from cloudpath.policy import Statement, evaluate, grants_full_admin, parse_statements

# Used when an export references this policy without including its document.
KNOWN_AWS_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    "arn:aws:iam::aws:policy/IAMFullAccess": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
}

class IAMIdentity(BaseModel):
    arn: str
    name: str
    identity_type: Literal["User", "Role", "Group"]
    permissions: Set[str] = Field(default_factory=set)
    admin_privileges: bool = False
    trust_policy: Optional[Dict[str, Any]] = None
    attached_policies: List[str] = Field(default_factory=list)
    has_mfa: Optional[bool] = None
    access_keys: List[Dict[str, Any]] = Field(default_factory=list)
    stale_keys: List[str] = Field(default_factory=list)
    statements: List[Statement] = Field(default_factory=list)
    boundary: Optional[List[Statement]] = None
    groups: List[str] = Field(default_factory=list)          # group names (users)
    policy_arns: List[str] = Field(default_factory=list)     # managed policies, direct and via groups
    instance_profile_arns: List[str] = Field(default_factory=list)  # roles

    def can(self, action: str, resource: Optional[str] = None) -> Optional[str]:
        """None, "allow" or "conditional"; see cloudpath.policy.evaluate."""
        username = self.name if self.identity_type == "User" else ""
        return evaluate(self.statements, action, resource, username, self.boundary)

STALE_KEY_AGE = timedelta(days=90)


def _parse_time(value: Any) -> Optional[datetime]:
    if not value or str(value).upper() in {"N/A", "NOT_SUPPORTED", "NO_INFORMATION"}:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class IAMAuthorizationDetails:
    def __init__(self, raw_data: Dict[str, Any], now: Optional[datetime] = None):
        self.raw = raw_data
        self.now = now or datetime.now(timezone.utc)
        self.users: Dict[str, IAMIdentity] = {}
        self.roles: Dict[str, IAMIdentity] = {}
        self.groups: Dict[str, IAMIdentity] = {}
        self.managed_policies: Dict[str, List[Dict[str, Any]]] = {}
        # arn -> [{"VersionId", "IsDefaultVersion", "Statement": [...]}]
        self.policy_versions: Dict[str, List[Dict[str, Any]]] = {}
        self.inventory = {
            "LambdaFunctions": raw_data.get("LambdaFunctions", []),
            "Instances": raw_data.get("Instances", []),
        }
        self._parse()

    def _is_stale(self, created: Any) -> bool:
        ts = _parse_time(created)
        return ts is not None and self.now - ts > STALE_KEY_AGE

    def apply_credential_report(self, report_csv: str) -> int:
        """Merge `aws iam get-credential-report` output, which holds the MFA and
        key-rotation data the authorization-details export lacks. Returns the
        number of users matched."""
        by_arn = {u.arn: u for u in self.users.values()}
        matched = 0
        for row in csv.DictReader(io.StringIO(report_csv)):
            user = by_arn.get(row.get("arn", ""))
            if user is None:
                continue
            matched += 1
            user.has_mfa = row.get("mfa_active", "").lower() == "true"
            keys, stale = [], []
            for n in (1, 2):
                if row.get(f"access_key_{n}_active", "").lower() != "true":
                    continue
                rotated = row.get(f"access_key_{n}_last_rotated")
                key_id = f"access_key_{n}"
                keys.append({"AccessKeyId": key_id, "Status": "Active", "CreateDate": rotated})
                if self._is_stale(rotated):
                    stale.append(key_id)
            user.access_keys = keys
            user.stale_keys = stale
        return matched

    def _parse(self):
        for pol in self.raw.get("Policies", []):
            arn = pol.get("Arn", "")
            versions = []
            for ver in pol.get("PolicyVersionList", []):
                statements = ver.get("Document", {}).get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                versions.append({"VersionId": ver.get("VersionId"), "IsDefaultVersion": ver.get("IsDefaultVersion", False),
                                 "Statement": statements})
                if ver.get("IsDefaultVersion", False):
                    self.managed_policies[arn] = statements
            self.policy_versions[arn] = versions
        for arn, stmts in KNOWN_AWS_POLICIES.items():
            self.managed_policies.setdefault(arn, stmts)

        group_docs: Dict[str, List[Dict[str, Any]]] = {}
        group_policy_arns: Dict[str, List[str]] = {}
        for g in self.raw.get("GroupDetailList", []):
            arn = g.get("Arn", "")
            name = g.get("GroupName", "")
            docs = self._documents(g.get("GroupPolicyList", []), g.get("AttachedManagedPolicies", []))
            group_docs[name] = docs
            group_policy_arns[name] = [p.get("PolicyArn", "") for p in g.get("AttachedManagedPolicies", [])]
            stmts = parse_statements(docs)
            self.groups[name] = IAMIdentity(
                arn=arn, name=name, identity_type="Group",
                permissions=self._allowed_actions(stmts), statements=stmts,
                admin_privileges=grants_full_admin(stmts),
                policy_arns=group_policy_arns[name],
            )

        for u in self.raw.get("UserDetailList", []):
            arn = u.get("Arn", "")
            name = u.get("UserName", "")
            groups = [g for g in u.get("GroupList", []) if isinstance(g, str)]
            docs = self._documents(u.get("UserPolicyList", []), u.get("AttachedManagedPolicies", []))
            policy_arns = [p.get("PolicyArn", "") for p in u.get("AttachedManagedPolicies", [])]
            for g_name in groups:
                docs.extend(group_docs.get(g_name, []))
                policy_arns.extend(group_policy_arns.get(g_name, []))
            stmts = parse_statements(docs)
            boundary = self._boundary(u)

            # get-account-authorization-details carries neither MFA devices nor
            # access keys. Unless the input was enriched (or a credential report
            # is applied), MFA state stays unknown rather than defaulting to "off".
            if "MFADevices" in u or "MFAActive" in u:
                has_mfa = len(u.get("MFADevices", [])) > 0 or bool(u.get("MFAActive", False))
            else:
                has_mfa = None
            access_keys = u.get("AccessKeyMetadata", [])
            stale_keys = [
                k.get("AccessKeyId", "")
                for k in access_keys
                if k.get("Status") == "Active" and self._is_stale(k.get("CreateDate"))
            ]

            self.users[arn] = IAMIdentity(
                arn=arn,
                name=name,
                identity_type="User",
                permissions=self._allowed_actions(stmts),
                statements=stmts,
                boundary=boundary,
                admin_privileges=grants_full_admin(stmts, boundary),
                has_mfa=has_mfa,
                access_keys=access_keys,
                stale_keys=stale_keys,
                groups=groups,
                policy_arns=policy_arns,
                attached_policies=[p.get("PolicyArn", "") for p in u.get("AttachedManagedPolicies", [])]
            )

        for r in self.raw.get("RoleDetailList", []):
            arn = r.get("Arn", "")
            name = r.get("RoleName", "")
            stmts = parse_statements(self._documents(r.get("RolePolicyList", []), r.get("AttachedManagedPolicies", [])))
            boundary = self._boundary(r)
            trust_policy = r.get("AssumeRolePolicyDocument", {})
            if isinstance(trust_policy, str):  # boto3 returns it URL-encoded in some versions
                import json
                from urllib.parse import unquote
                trust_policy = json.loads(unquote(trust_policy))

            self.roles[arn] = IAMIdentity(
                arn=arn,
                name=name,
                identity_type="Role",
                permissions=self._allowed_actions(stmts),
                statements=stmts,
                boundary=boundary,
                admin_privileges=grants_full_admin(stmts, boundary),
                trust_policy=trust_policy,
                policy_arns=[p.get("PolicyArn", "") for p in r.get("AttachedManagedPolicies", [])],
                instance_profile_arns=[ip.get("Arn", "") for ip in r.get("InstanceProfileList", [])],
                attached_policies=[p.get("PolicyArn", "") for p in r.get("AttachedManagedPolicies", [])]
            )

    def _documents(self, inline_policies, attached_managed) -> List[Dict[str, Any]]:
        docs = []
        for inline in inline_policies:
            doc = inline.get("PolicyDocument", {})
            if isinstance(doc, str):
                import json
                from urllib.parse import unquote
                doc = json.loads(unquote(doc))
            docs.append(doc)
        for managed in attached_managed:
            docs.append({"Statement": self.managed_policies.get(managed.get("PolicyArn", ""), [])})
        return docs

    def _boundary(self, entity: Dict[str, Any]) -> Optional[List[Statement]]:
        b = entity.get("PermissionsBoundary") or {}
        arn = b.get("PermissionsBoundaryArn")
        if not arn:
            return None
        return parse_statements([{"Statement": self.managed_policies.get(arn, [])}])

    @staticmethod
    def _allowed_actions(stmts: List[Statement]) -> Set[str]:
        return {a for s in stmts if s.effect == "Allow" for a in s.actions}
