import csv
import fnmatch
import io
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Set, Optional, Literal
from pydantic import BaseModel, Field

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
            for ver in pol.get("PolicyVersionList", []):
                if ver.get("IsDefaultVersion", False):
                    statements = ver.get("Document", {}).get("Statement", [])
                    if isinstance(statements, dict):
                        statements = [statements]
                    self.managed_policies[arn] = statements
                    break

        for g in self.raw.get("GroupDetailList", []):
            arn = g.get("Arn", "")
            name = g.get("GroupName", "")
            perms = self._extract_statements_permissions(
                g.get("GroupPolicyList", []),
                g.get("AttachedManagedPolicies", [])
            )
            self.groups[name] = IAMIdentity(
                arn=arn,
                name=name,
                identity_type="Group",
                permissions=perms,
                admin_privileges=self._has_admin(perms)
            )

        for u in self.raw.get("UserDetailList", []):
            arn = u.get("Arn", "")
            name = u.get("UserName", "")
            perms = self._extract_statements_permissions(
                u.get("UserPolicyList", []),
                u.get("AttachedManagedPolicies", [])
            )
            for g_name in u.get("GroupList", []):
                if g_name in self.groups:
                    perms.update(self.groups[g_name].permissions)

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
                permissions=perms,
                admin_privileges=self._has_admin(perms),
                has_mfa=has_mfa,
                access_keys=access_keys,
                stale_keys=stale_keys,
                attached_policies=[p.get("PolicyArn", "") for p in u.get("AttachedManagedPolicies", [])]
            )

        for r in self.raw.get("RoleDetailList", []):
            arn = r.get("Arn", "")
            name = r.get("RoleName", "")
            perms = self._extract_statements_permissions(
                r.get("RolePolicyList", []),
                r.get("AttachedManagedPolicies", [])
            )
            trust_policy = r.get("AssumeRolePolicyDocument", {})

            self.roles[arn] = IAMIdentity(
                arn=arn,
                name=name,
                identity_type="Role",
                permissions=perms,
                admin_privileges=self._has_admin(perms),
                trust_policy=trust_policy,
                attached_policies=[p.get("PolicyArn", "") for p in r.get("AttachedManagedPolicies", [])]
            )

    def _extract_statements_permissions(
        self,
        inline_policies: List[Dict[str, Any]],
        attached_managed: List[Dict[str, Any]]
    ) -> Set[str]:
        permissions: Set[str] = set()

        for inline in inline_policies:
            doc = inline.get("PolicyDocument", {})
            stmts = doc.get("Statement", [])
            if isinstance(stmts, dict):
                stmts = [stmts]
            self._accumulate_actions(stmts, permissions)

        for managed in attached_managed:
            arn = managed.get("PolicyArn", "")
            stmts = self.managed_policies.get(arn, [])
            self._accumulate_actions(stmts, permissions)

        return permissions

    def _accumulate_actions(self, statements: List[Dict[str, Any]], target_set: Set[str]):
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            for act in actions:
                target_set.add(act.lower())

    def _has_admin(self, permissions: Set[str]) -> bool:
        if "*" in permissions or "*:*" in permissions:
            return True
        admin_actions = {
            "iam:*",
            "administratoraccess"
        }
        return any(act in permissions for act in admin_actions)

def match_permission(permissions: Set[str], action: str) -> bool:
    action_lower = action.lower()
    if "*" in permissions or "*:*" in permissions:
        return True
    for p in permissions:
        if fnmatch.fnmatch(action_lower, p):
            return True
    return False
