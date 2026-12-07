"""IAM identity-policy evaluation, close enough to AWS's for path finding.

Covered: Allow and explicit Deny, Action / NotAction, Resource / NotResource
with wildcards and ${aws:username}, and permission boundaries. Conditions are
not evaluated: an Allow that carries one counts as allowed but marks the
result "conditional", and a Deny that carries one is ignored, so results lean
towards reporting a path. Service control policies and session policies are
not seen at all.
"""
from fnmatch import fnmatchcase
from typing import Any, Dict, Iterable, List, Optional

from pydantic import BaseModel

ANY = None  # "some resource": the caller creates it or does not know it yet


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


class Statement(BaseModel):
    effect: str
    actions: List[str] = []
    not_actions: List[str] = []
    resources: List[str] = []
    not_resources: List[str] = []
    conditional: bool = False

    @classmethod
    def parse(cls, raw: Dict[str, Any]) -> "Statement":
        return cls(
            effect=raw.get("Effect", "Deny"),
            actions=[a.lower() for a in _as_list(raw.get("Action"))],
            not_actions=[a.lower() for a in _as_list(raw.get("NotAction"))],
            resources=_as_list(raw.get("Resource")),
            not_resources=_as_list(raw.get("NotResource")),
            conditional=bool(raw.get("Condition")),
        )

    def matches_action(self, action: str) -> bool:
        if self.actions:
            return any(fnmatchcase(action, p) for p in self.actions)
        if self.not_actions:
            return not any(fnmatchcase(action, p) for p in self.not_actions)
        return False

    def matches_resource(self, resource: Optional[str], username: str) -> bool:
        def sub(p):
            return p.replace("${aws:username}", username)

        if resource is ANY:
            if self.effect == "Allow":
                return bool(self.resources) or bool(self.not_resources)
            return "*" in self.resources  # a Deny only rules out "anything" if it covers everything
        if self.resources:
            return any(fnmatchcase(resource, sub(p)) for p in self.resources)
        if self.not_resources:
            return not any(fnmatchcase(resource, sub(p)) for p in self.not_resources)
        return False


def parse_statements(documents: Iterable[Dict[str, Any]]) -> List[Statement]:
    out = []
    for doc in documents:
        stmts = (doc or {}).get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]
        out.extend(Statement.parse(s) for s in stmts if isinstance(s, dict))
    return out


def evaluate(statements: List[Statement], action: str, resource: Optional[str], username: str = "",
             boundary: Optional[List[Statement]] = None) -> Optional[str]:
    """None (not allowed), "allow" or "conditional"."""
    action = action.lower()

    def decide(stmts):
        hits = [s for s in stmts if s.matches_action(action) and s.matches_resource(resource, username)]
        if any(s.effect == "Deny" and not s.conditional for s in hits):
            return None
        allows = [s for s in hits if s.effect == "Allow"]
        if not allows:
            return None
        return "allow" if any(not s.conditional for s in allows) else "conditional"

    result = decide(statements)
    if result is None or boundary is None:
        return result
    bounded = decide(boundary)
    if bounded is None:
        return None
    return "conditional" if "conditional" in (result, bounded) else "allow"


def grants_full_admin(statements: List[Statement], boundary: Optional[List[Statement]] = None) -> bool:
    """An unconditional Allow of * or iam:* on every resource, not cut down
    by a Deny or a boundary. iam:* counts: it can grant itself the rest."""
    def full(stmts):
        has = any(
            s.effect == "Allow" and not s.conditional and "*" in s.resources
            and any(a in ("*", "iam:*") for a in s.actions)
            for s in stmts
        )
        denied = any(
            s.effect == "Deny" and not s.conditional and "*" in s.resources
            and any(fnmatchcase("iam:putuserpolicy", a) or fnmatchcase("iam:attachrolepolicy", a) for a in s.actions)
            for s in stmts
        )
        return has and not denied

    return full(statements) and (boundary is None or full(boundary))


def explicitly_denied(statements: List[Statement], action: str, resource: Optional[str], username: str = "") -> bool:
    action = action.lower()
    return any(
        s.effect == "Deny" and not s.conditional and s.matches_action(action) and s.matches_resource(resource, username)
        for s in statements
    )
