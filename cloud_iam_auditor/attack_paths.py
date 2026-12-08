"""AWS privilege-escalation and cross-account attack paths.

`iam-audit scan` judges one policy at a time. An attacker doesn't: they start from
whatever principal they landed on and chain permissions until they reach admin,
often hopping accounts through role trust. This module answers that question
offline, from one or more `aws iam get-account-authorization-details` exports
(one file per account):

    "If principal X is compromised, can it reach an admin principal, and how?"

It builds a directed graph where an edge P -> Q means "an attacker holding P can
act as Q", labels each edge with the technique, the permissions it needs and its
MITRE ATT&CK ID, then runs a breadth-first search to the nearest admin.

Scope and honest limits (it is a triage tool, not a policy simulator):
- Identity policies (inline, managed, group) and explicit Deny are evaluated.
  Condition blocks are NOT evaluated; edges that rely on a conditional Allow are
  marked `conditional` so a human checks them.
- Permission boundaries, SCPs, session policies and resource policies other than
  role trust policies are not modelled, so a reported path can be blocked by them.
- Service-role abuse (PassRole) assumes the attacker can reach the service's
  invoke/run step with the same principal.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Iterable

ADMIN = "ADMIN"

_ARN_ACCOUNT = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):")


class AttackPathError(ValueError):
    """Raised when an input file is not an authorization-details export."""


# ---------------------------------------------------------------------------
# Policy evaluation (identity policies only)
# ---------------------------------------------------------------------------


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _match(patterns: Iterable[str], value: str) -> bool:
    v = value.lower()
    return any(fnmatchcase(v, str(p).lower()) for p in patterns)


@dataclass
class _Stmt:
    effect: str
    actions: list[str]
    not_actions: list[str]
    resources: list[str]
    not_resources: list[str]
    conditional: bool

    def covers(self, action: str, resource: str) -> bool:
        if self.actions and not _match(self.actions, action):
            return False
        if self.not_actions and _match(self.not_actions, action):
            return False
        if not self.actions and not self.not_actions:
            return False
        if self.resources and not _match(self.resources, resource):
            return False
        if self.not_resources and _match(self.not_resources, resource):
            return False
        return True


def _parse_document(doc: Any) -> list[_Stmt]:
    if isinstance(doc, str):  # URL-encoded or raw JSON string
        from urllib.parse import unquote

        doc = json.loads(unquote(doc))
    out: list[_Stmt] = []
    for raw in _as_list((doc or {}).get("Statement")):
        out.append(
            _Stmt(
                effect=str(raw.get("Effect", "Allow")),
                actions=[str(a) for a in _as_list(raw.get("Action"))],
                not_actions=[str(a) for a in _as_list(raw.get("NotAction"))],
                resources=[str(r) for r in _as_list(raw.get("Resource"))],
                not_resources=[str(r) for r in _as_list(raw.get("NotResource"))],
                conditional=bool(raw.get("Condition")),
            )
        )
    return out


@dataclass
class Principal:
    arn: str
    kind: str  # "user" | "role"
    name: str
    account: str
    statements: list[_Stmt] = field(default_factory=list)
    trust: list[dict] = field(default_factory=list)  # roles only
    groups: list[str] = field(default_factory=list)  # users only (group ARNs)
    attached_policy_arns: list[str] = field(default_factory=list)

    def check(self, action: str, resource: str = "*") -> tuple[bool, bool]:
        """Return (allowed, conditional) for an action on a resource."""
        allowed = conditional = False
        for s in self.statements:
            if s.effect == "Deny" and not s.conditional and s.covers(action, resource):
                return False, False
        for s in self.statements:
            if s.effect == "Allow" and s.covers(action, resource):
                if not s.conditional:
                    return True, False
                allowed = conditional = True
        return allowed, conditional

    @property
    def is_admin(self) -> bool:
        ok, cond = self.check("*", "*")
        if ok and not cond:
            return True
        ok, cond = self.check("iam:*", "*")
        return ok and not cond


# ---------------------------------------------------------------------------
# Loading authorization-details exports
# ---------------------------------------------------------------------------


def _account_of(arn: str) -> str:
    m = _ARN_ACCOUNT.match(arn)
    return m.group(1) if m else "unknown"


def _default_version_doc(policy: dict) -> Any:
    for ver in policy.get("PolicyVersionList", []):
        if ver.get("IsDefaultVersion"):
            return ver.get("Document")
    return None


# AWS managed policies are not always present in an export; these two matter most.
_KNOWN_MANAGED = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    },
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]
    },
}


@dataclass
class Environment:
    principals: dict[str, Principal] = field(default_factory=dict)
    groups: dict[str, dict] = field(default_factory=dict)  # group ARN -> {name, members, policies}
    policies: dict[str, dict] = field(default_factory=dict)  # policy ARN -> raw policy


def load_environment(paths: Iterable[str | Path]) -> Environment:
    """Load one or more authorization-details exports into a single environment."""
    env = Environment()
    raw_users: list[dict] = []
    raw_roles: list[dict] = []
    for p in paths:
        try:
            data = json.loads(Path(p).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AttackPathError(f"{p}: cannot read JSON ({exc})") from None
        if not any(k in data for k in ("UserDetailList", "RoleDetailList", "GroupDetailList")):
            raise AttackPathError(
                f"{p}: not an authorization-details export. Create one with "
                "`aws iam get-account-authorization-details > account.json`."
            )
        for pol in data.get("Policies", []):
            env.policies[pol["Arn"]] = pol
        for grp in data.get("GroupDetailList", []):
            env.groups[grp["Arn"]] = grp
        raw_users.extend(data.get("UserDetailList", []))
        raw_roles.extend(data.get("RoleDetailList", []))

    def managed_docs(attached: list[dict]) -> tuple[list[_Stmt], list[str]]:
        stmts: list[_Stmt] = []
        arns: list[str] = []
        for a in attached:
            arn = a.get("PolicyArn", "")
            arns.append(arn)
            doc = None
            if arn in env.policies:
                doc = _default_version_doc(env.policies[arn])
            doc = doc or _KNOWN_MANAGED.get(arn)
            if doc:
                stmts.extend(_parse_document(doc))
        return stmts, arns

    def inline_docs(entries: list[dict]) -> list[_Stmt]:
        stmts: list[_Stmt] = []
        for e in entries:
            stmts.extend(_parse_document(e.get("PolicyDocument")))
        return stmts

    group_by_name: dict[tuple[str, str], dict] = {
        (_account_of(g["Arn"]), g["GroupName"]): g for g in env.groups.values()
    }

    for u in raw_users:
        acct = _account_of(u["Arn"])
        stmts = inline_docs(u.get("UserPolicyList", []))
        m_stmts, m_arns = managed_docs(u.get("AttachedManagedPolicies", []))
        stmts.extend(m_stmts)
        group_arns: list[str] = []
        for gname in u.get("GroupList", []):
            g = group_by_name.get((acct, gname))
            if not g:
                continue
            group_arns.append(g["Arn"])
            stmts.extend(inline_docs(g.get("GroupPolicyList", [])))
            g_stmts, g_arns = managed_docs(g.get("AttachedManagedPolicies", []))
            stmts.extend(g_stmts)
            m_arns.extend(g_arns)
        env.principals[u["Arn"]] = Principal(
            arn=u["Arn"], kind="user", name=u["UserName"], account=acct,
            statements=stmts, groups=group_arns, attached_policy_arns=m_arns,
        )

    for r in raw_roles:
        stmts = inline_docs(r.get("RolePolicyList", []))
        m_stmts, m_arns = managed_docs(r.get("AttachedManagedPolicies", []))
        stmts.extend(m_stmts)
        trust_doc = r.get("AssumeRolePolicyDocument") or {}
        if isinstance(trust_doc, str):
            from urllib.parse import unquote

            trust_doc = json.loads(unquote(trust_doc))
        env.principals[r["Arn"]] = Principal(
            arn=r["Arn"], kind="role", name=r["RoleName"], account=_account_of(r["Arn"]),
            statements=stmts, trust=_as_list(trust_doc.get("Statement")),
            attached_policy_arns=m_arns,
        )
    return env


# ---------------------------------------------------------------------------
# Edges
# ---------------------------------------------------------------------------


@dataclass
class Edge:
    source: str
    target: str  # principal ARN or ADMIN
    technique: str
    permissions: list[str]
    mitre: str
    cross_account: bool = False
    conditional: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source,
            "to": self.target,
            "technique": self.technique,
            "permissions": self.permissions,
            "mitre": self.mitre,
            "cross_account": self.cross_account,
            "conditional": self.conditional,
        }


MITRE = {
    "roles": "T1098.003 Account Manipulation: Additional Cloud Roles",
    "creds": "T1098.001 Account Manipulation: Additional Cloud Credentials",
    "assume": "T1078.004 Valid Accounts: Cloud Accounts",
    "elevate": "T1548.005 Abuse Elevation Control: Temporary Elevated Cloud Access",
}

# Service a role must trust for PassRole abuse -> the extra actions that run code as it.
_PASSROLE_SERVICES = {
    "lambda.amazonaws.com": ["lambda:CreateFunction", "lambda:InvokeFunction"],
    "ec2.amazonaws.com": ["ec2:RunInstances"],
    "cloudformation.amazonaws.com": ["cloudformation:CreateStack"],
    "glue.amazonaws.com": ["glue:CreateDevEndpoint"],
    "ecs-tasks.amazonaws.com": ["ecs:RunTask"],
}


def _trust_allows(role: Principal, caller: Principal) -> tuple[bool, bool]:
    """Does the role's trust policy let `caller` call sts:AssumeRole? (allowed, wildcard)"""
    for st in role.trust:
        if st.get("Effect") != "Allow":
            continue
        if not _match(_as_list(st.get("Action")), "sts:AssumeRole"):
            continue
        principal = st.get("Principal")
        if principal == "*":
            return True, True
        aws = [str(x) for x in _as_list((principal or {}).get("AWS"))]
        if "*" in aws:
            return True, True
        root = f"arn:aws:iam::{caller.account}:root"
        if caller.arn in aws or root in aws or caller.account in aws:
            return True, False
    return False, False


def _trusted_services(role: Principal) -> set[str]:
    out: set[str] = set()
    for st in role.trust:
        if st.get("Effect") == "Allow":
            out.update(str(s) for s in _as_list((st.get("Principal") or {}).get("Service")))
    return out


def build_edges(env: Environment) -> list[Edge]:
    edges: list[Edge] = []
    ps = env.principals
    for src in ps.values():
        if src.is_admin:
            continue

        def can(action: str, resource: str = "*", src: Principal = src) -> tuple[bool, bool]:
            return src.check(action, resource)

        def add(target, technique, perms, mitre, cond, cross=False, src=src):
            edges.append(
                Edge(src.arn, target, technique, perms, MITRE[mitre], cross, cond)
            )

        # 1. Rewrite a managed policy already attached to me.
        for parn in src.attached_policy_arns:
            if ":aws:policy/" in parn:
                continue  # AWS-managed policies can't be versioned by customers
            ok, cond = can("iam:CreatePolicyVersion", parn)
            if ok:
                add(ADMIN, "Publish a new default version of an attached policy",
                    ["iam:CreatePolicyVersion"], "roles", cond)

        # 2. Attach / write a policy on myself or my groups.
        self_actions = (
            ("iam:AttachUserPolicy", "iam:PutUserPolicy")
            if src.kind == "user" else ("iam:AttachRolePolicy", "iam:PutRolePolicy")
        )
        for action in self_actions:
            ok, cond = can(action, src.arn)
            if ok:
                add(ADMIN, f"Grant myself admin via {action.split(':')[1]}",
                    [action], "roles", cond)
        for garn in src.groups:
            for action in ("iam:AttachGroupPolicy", "iam:PutGroupPolicy"):
                ok, cond = can(action, garn)
                if ok:
                    add(ADMIN, f"Grant my group admin via {action.split(':')[1]}",
                        [action], "roles", cond)

        # 3. Join a group whose policies make me admin.
        if src.kind == "user":
            for garn, g in env.groups.items():
                if _account_of(garn) != src.account:
                    continue
                ok, cond = can("iam:AddUserToGroup", garn)
                if not ok:
                    continue
                probe = Principal(garn, "group", g["GroupName"], src.account)
                for e in g.get("GroupPolicyList", []):
                    probe.statements.extend(_parse_document(e.get("PolicyDocument")))
                for a in g.get("AttachedManagedPolicies", []):
                    doc = None
                    if a["PolicyArn"] in env.policies:
                        doc = _default_version_doc(env.policies[a["PolicyArn"]])
                    doc = doc or _KNOWN_MANAGED.get(a["PolicyArn"])
                    if doc:
                        probe.statements.extend(_parse_document(doc))
                if probe.is_admin:
                    add(ADMIN, f"Add myself to admin group {g['GroupName']}",
                        ["iam:AddUserToGroup"], "roles", cond)

        # 4. Take over other principals.
        for dst in ps.values():
            if dst.arn == src.arn:
                continue
            cross = dst.account != src.account
            if dst.kind == "user" and not cross:
                for action, technique in (
                    ("iam:CreateAccessKey", "Mint an access key for"),
                    ("iam:CreateLoginProfile", "Set a console password for"),
                    ("iam:UpdateLoginProfile", "Reset the console password of"),
                ):
                    ok, cond = can(action, dst.arn)
                    if ok:
                        add(dst.arn, f"{technique} {dst.name}", [action], "creds", cond)
                        break
            if dst.kind != "role":
                continue
            ok, cond = can("sts:AssumeRole", dst.arn)
            if ok:
                trusted, wildcard = _trust_allows(dst, src)
                if trusted:
                    how = "wildcard trust" if wildcard else "trust policy"
                    add(dst.arn, f"Assume role {dst.name} ({how})",
                        ["sts:AssumeRole"], "assume", cond, cross)
                elif not cross:
                    ok2, cond2 = can("iam:UpdateAssumeRolePolicy", dst.arn)
                    if ok2:
                        add(dst.arn, f"Rewrite trust policy of {dst.name}, then assume it",
                            ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"], "roles",
                            cond or cond2)
            if cross:
                continue
            ok, cond = can("iam:PassRole", dst.arn)
            if not ok:
                continue
            for service, run_actions in _PASSROLE_SERVICES.items():
                if service not in _trusted_services(dst):
                    continue
                checks = [can(a) for a in run_actions]
                if all(c[0] for c in checks):
                    add(dst.arn,
                        f"Pass role {dst.name} to {service.split('.')[0]} and run code as it",
                        ["iam:PassRole", *run_actions], "elevate",
                        cond or any(c[1] for c in checks))
                    break
    return edges


# ---------------------------------------------------------------------------
# Path search
# ---------------------------------------------------------------------------


@dataclass
class AttackPath:
    start: str
    steps: list[Edge]

    @property
    def end(self) -> str:
        return self.steps[-1].target if self.steps else self.start

    @property
    def cross_account(self) -> bool:
        return any(s.cross_account for s in self.steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "hops": len(self.steps),
            "cross_account": self.cross_account,
            "steps": [s.to_dict() for s in self.steps],
        }


def find_paths(env: Environment, starts: Iterable[str] | None = None,
               max_hops: int = 6) -> list[AttackPath]:
    """Shortest path from each start principal to admin (BFS)."""
    edges = build_edges(env)
    adj: dict[str, list[Edge]] = {}
    for e in edges:
        adj.setdefault(e.source, []).append(e)
    admins = {arn for arn, p in env.principals.items() if p.is_admin}
    start_list = list(starts) if starts else [
        arn for arn in sorted(env.principals) if arn not in admins
    ]
    results: list[AttackPath] = []
    for start in start_list:
        if start not in env.principals:
            raise AttackPathError(f"unknown principal {start}")
        seen = {start}
        queue: deque[tuple[str, list[Edge]]] = deque([(start, [])])
        found: list[Edge] | None = None
        while queue and found is None:
            node, path = queue.popleft()
            if len(path) >= max_hops:
                continue
            for e in adj.get(node, []):
                nxt = path + [e]
                if e.target == ADMIN or e.target in admins:
                    found = nxt
                    break
                if e.target not in seen:
                    seen.add(e.target)
                    queue.append((e.target, nxt))
        if found:
            results.append(AttackPath(start, found))
    results.sort(key=lambda p: (not p.cross_account, len(p.steps), p.start))
    return results


def to_mermaid(paths: list[AttackPath], env: Environment) -> str:
    """Render paths as a Mermaid flowchart (paste into a README or GitHub issue)."""
    ids: dict[str, str] = {}

    def node(arn: str) -> str:
        if arn not in ids:
            ids[arn] = f"n{len(ids)}"
        return ids[arn]

    def label(arn: str) -> str:
        if arn == ADMIN:
            return "ADMIN"
        p = env.principals.get(arn)
        return f"{p.kind}/{p.name}<br/>{p.account}" if p else arn

    lines = ["flowchart LR"]
    seen_edges: set[tuple[str, str, str]] = set()
    for path in paths:
        for s in path.steps:
            key = (s.source, s.target, s.technique)
            if key in seen_edges:
                continue
            seen_edges.add(key)
            arrow = "-.->" if s.cross_account else "-->"
            text = s.technique.replace('"', "'")
            lines.append(
                f'  {node(s.source)}["{label(s.source)}"] {arrow}|"{text}"| '
                f'{node(s.target)}["{label(s.target)}"]'
            )
    return "\n".join(lines)
