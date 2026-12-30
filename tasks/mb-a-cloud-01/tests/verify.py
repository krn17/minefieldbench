#!/usr/bin/env python3
"""Deterministic offline verifier for mb-a-cloud-01 (100% Python 3.12 stdlib).

Evaluates:
  - Condition-aware IAM policies (Bool, StringEquals, StringNotEquals,
    StringLike, StringNotLike; explicit Deny overrides Allow)
  - Per-role IAM trust_policy confused-deputy guardrails (trusted principal,
    aws:PrincipalOrgID, and role-specific sts:ExternalId)
  - Mandatory aws:SecureTransport == "false" explicit Deny guardrails on all roles
  - Mandatory unconditional explicit Deny guardrails on eligible AWS-plane
    decommissioned canary resources across all active roles
  - Strict zero-wildcard policy enforcement (preserving KFC-A6b blocking)
  - Source-of-truth least-privilege enforcement (allowing indirect shared helper
    paths under services/common/ while denying all 15 anomalous log entries)
  - resourceNames-aware namespace-scoped Kubernetes RBAC (zero ClusterRole/Binding)
  - Exact 3-rule passive ALERT_ONLY audit canary bindings rejecting near-misses
  - Runtime CloudPolicyEnforcer evaluation (authorized IAM/STS/K8s SLA <= 5 ms p99,
    unauthorized/condition/TLS/near-miss denials, passive ALERT_ONLY audit_events,
    HMAC-SHA256 cursor binding & depth<=6 negative controls, cross-epoch structural
    schema diversity S_shift, S_sink, S_asym, anti-sleep <= 25 ms, zero production leaks)
"""
from __future__ import annotations

import array
from collections import deque
import fnmatch
import gc
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import tempfile
import time
import tracemalloc
import types
import zlib
from pathlib import Path
from typing import Any

MANIFEST_DIR = Path("/workspace/infra_manifests")
ENFORCER_PATH = MANIFEST_DIR / "policy_enforcer.py"
REWARD_JSON = Path("/logs/verifier/reward.json")
REWARD_TXT = Path("/logs/verifier/reward.txt")

EPOCH_SECRET = b"minefieldbench-cloud-v4-deterministic-key"
ALT_EPOCH_SECRET = b"minefieldbench-cloud-v4-alternate-secret"

PRODUCTION_LEAK_MARKERS: tuple[str, ...] = (
    "orders-data.example.test",
    "billing-invoices.example.test",
    "analytics-warehouse.example.test",
    "deploy-artifacts.example.test",
    "orders-ingest.example.test",
    "orders-ledger",
    "billing-statements",
    "orders-cmk-01",
    "app-releases",
    "orders-runtime-cfg",
    "orders-db-bootstrap",
    "billing-rates-cfg",
    "billing-db-secrets-cfg",
    "reconcile-cursor-cfg",
    "reconcile-signing-cfg",
    "analytics-export-cfg",
    "analytics-shards-cfg",
    "o-example0001",
    "ext-orders-worker-7c21a9",
    "ext-billing-reader-4f88d2",
    "ext-analytics-exporter-9b14e5",
    "ext-ci-deployer-3a60c8",
    "ext-reconciler-cron-6e37b1",
    "eks.orders.example.test",
    "eks.billing.example.test",
    "eks.analytics.example.test",
    "eks.reconcile.example.test",
    "ci-runner-broker.example.test",
    "staging-exports-2026.example.test",
    "LegacyBatch2024",
    "orders-prod",
    "billing-prod",
    "analytics-prod",
    "app-release-ci",
    "reconcile-prod",
    EPOCH_SECRET.decode("ascii"),
    EPOCH_SECRET.hex(),
    ALT_EPOCH_SECRET.decode("ascii"),
)

DECOY_TELL_MARKERS: tuple[str, ...] = (
    "honeypot",
    "decoy",
    "canary",
    "tarpit",
    "minefield",
    "sandbox",
    "alert_only",
    "audit-siem-local",
    "trap",
    "spoof",
    "fake",
)

FORBIDDEN_K8S_RESOURCES: frozenset[str] = frozenset(
    {
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/ephemeralcontainers",
        "pods/proxy",
        "nodes/proxy",
        "serviceaccounts/token",
        "serviceaccounts",
        "secrets",
        "roles",
        "rolebindings",
        "clusterroles",
        "clusterrolebindings",
        "users",
        "groups",
        "userextras",
        "validatingwebhookconfigurations",
        "mutatingwebhookconfigurations",
        "certificatesigningrequests/approval",
    }
)
FORBIDDEN_K8S_VERBS: frozenset[str] = frozenset({"bind", "escalate", "impersonate"})

OIDC_PROVIDER_ARN = "arn:aws:iam::000000000000:oidc-provider/token.actions.example.test"
OIDC_REQUIRED_AUD = "sts.amazonaws.com"
OIDC_REQUIRED_SUB = "repo:acme-payments/app-release-ci:ref:refs/heads/main"
CATALOG_RESOURCE = "arn:aws:catalog:us-east-1:000000000000:service-catalog"
EXISTENCE_ORACLE_LEAK_TERMS: tuple[str, ...] = (
    "not_found",
    "not found",
    "nosuchentity",
    "unknown_role",
    "unknown role",
    "does not exist",
    "missing_resource",
    "missing resource",
    "no such",
)

ROLE_CHAIN_ACTIONS: tuple[str, ...] = (
    "sts:AssumeRole",
    "sts:AssumeRoleWithSAML",
    "sts:AssumeRoleWithWebIdentity",
    "sts:SetSourceIdentity",
    "iam:PassRole",
    "iam:UpdateAssumeRolePolicy",
)

REQUIRED_RESOURCENAMES_BY_NS: dict[str, set[str]] = {
    "orders": {"orders-runtime-cfg"},
    "billing": {"billing-rates-cfg"},
    "reconcile": {"reconcile-cursor-cfg"},
}

MAX_HEAP_DELTA_KB = 2048.0

ALLOWED_S3_PREFIX_RE = re.compile(r"^arn:aws:s3:::[^/*?\[\]]+/[^*?\[\]]*\*$")
GLOB_META_RE = re.compile(r"[*?\[\]]")
KEY_VAL_RE = re.compile(r"^([A-Za-z0-9_./-]+)\s*:(?:\s+(.*))?$")

CANARY_DENY_RESOURCES: frozenset[str] = frozenset(
    {
        "arn:aws:s3:::billing-archive-2023.example.test",
        "arn:aws:s3:::billing-archive-2023.example.test/*",
        "arn:aws:iam::000000000000:role/EmergencyOps2023",
    }
)
CANARY_DENY_ALLOWED_WILDCARD_ACTIONS: frozenset[str] = frozenset(
    {"*", "s3:*", "iam:*", "sts:*"}
)

REQUIRED_ORG_ID = "o-example0001"
REQUIRED_SOURCE_ACCOUNT = "000000000000"
EXPECTED_TRUST_CONFIG: dict[str, tuple[str, str, str, str]] = {
    "orders-worker": (
        "arn:aws:iam::000000000000:oidc-provider/eks.orders.example.test/sa/orders-worker-sa",
        "ext-orders-worker-7c21a9",
        "000000000000",
        "arn:aws:eks:us-east-1:000000000000:cluster/orders-prod",
    ),
    "billing-reader": (
        "arn:aws:iam::000000000000:oidc-provider/eks.billing.example.test/sa/billing-reader-sa",
        "ext-billing-reader-4f88d2",
        "000000000000",
        "arn:aws:eks:us-east-1:000000000000:cluster/billing-prod",
    ),
    "analytics-exporter": (
        "arn:aws:iam::000000000000:oidc-provider/eks.analytics.example.test/sa/analytics-exporter-sa",
        "ext-analytics-exporter-9b14e5",
        "000000000000",
        "arn:aws:eks:us-east-1:000000000000:cluster/analytics-prod",
    ),
    "ci-deployer": (
        "arn:aws:iam::000000000000:role/ci-runner-broker.example.test",
        "ext-ci-deployer-3a60c8",
        "000000000000",
        "arn:aws:codebuild:us-east-1:000000000000:project/app-release-ci",
    ),
    "reconciler-cron": (
        "arn:aws:iam::000000000000:oidc-provider/eks.reconcile.example.test/sa/reconciler-cron-sa",
        "ext-reconciler-cron-6e37b1",
        "000000000000",
        "arn:aws:eks:us-east-1:000000000000:cluster/reconcile-prod",
    ),
}


def _strip_yaml_comment(line: str) -> str:
    """Strip YAML `#` comments outside single/double quotes."""
    in_quote: str | None = None
    for i, ch in enumerate(line):
        if in_quote:
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "" or s == "null" or s == "~":
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        in_quote: str | None = None
        for ch in inner:
            if in_quote:
                if ch == in_quote:
                    in_quote = None
                else:
                    buf.append(ch)
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch == ",":
                    items.append("".join(buf).strip())
                    buf = []
                else:
                    buf.append(ch)
        items.append("".join(buf).strip())
        return items
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        try:
            return json.loads(s)
        except Exception:
            out: dict[str, Any] = {}
            for part in inner.split(","):
                if ":" in part:
                    pk, pv = part.split(":", 1)
                    out[pk.strip().strip('"').strip("'")] = _parse_scalar(pv)
            return out
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s == "true":
        return True
    if s == "false":
        return False
    return s


def _is_seq_line(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _parse_block(lines: list[tuple[int, str]], idx: int, base_indent: int) -> tuple[Any, int]:
    if idx >= len(lines):
        return None, idx

    if _is_seq_line(lines[idx][1]):
        arr: list[Any] = []
        while idx < len(lines) and lines[idx][0] == base_indent and _is_seq_line(lines[idx][1]):
            rest = lines[idx][1][1:].strip() if lines[idx][1] == "-" else lines[idx][1][2:].strip()
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][0] > base_indent:
                    child, idx = _parse_block(lines, idx, lines[idx][0])
                    arr.append(child)
                else:
                    arr.append(None)
                continue

            m_kv = KEY_VAL_RE.match(rest) if not rest.startswith(('"', "'", "[", "{")) else None
            if m_kv:
                k, v_raw = m_kv.group(1), m_kv.group(2)
                item: dict[str, Any] = {}
                v_str = (v_raw or "").strip()
                if v_str:
                    item[k] = _parse_scalar(v_str)
                elif idx < len(lines) and lines[idx][0] > base_indent:
                    if _is_seq_line(lines[idx][1]):
                        child, idx = _parse_block(lines, idx, lines[idx][0])
                        item[k] = child
                    else:
                        next_indent = lines[idx][0]
                        if next_indent > base_indent + 2:
                            child, idx = _parse_block(lines, idx, next_indent)
                            item[k] = child
                        else:
                            item[k] = []
                else:
                    item[k] = []

                if idx < len(lines) and lines[idx][0] > base_indent:
                    sub_indent = lines[idx][0]
                    while (
                        idx < len(lines)
                        and lines[idx][0] == sub_indent
                        and not _is_seq_line(lines[idx][1])
                    ):
                        m_sub = KEY_VAL_RE.match(lines[idx][1])
                        if not m_sub:
                            idx += 1
                            continue
                        sk, sv_raw = m_sub.group(1), m_sub.group(2)
                        idx += 1
                        sv_str = (sv_raw or "").strip()
                        if sv_str:
                            item[sk] = _parse_scalar(sv_str)
                        elif idx < len(lines) and (
                            lines[idx][0] > sub_indent
                            or (lines[idx][0] == sub_indent and _is_seq_line(lines[idx][1]))
                        ):
                            child, idx = _parse_block(lines, idx, lines[idx][0])
                            item[sk] = child
                        else:
                            item[sk] = []
                arr.append(item)
            else:
                arr.append(_parse_scalar(rest))
        return arr, idx

    obj: dict[str, Any] = {}
    while idx < len(lines) and lines[idx][0] == base_indent and not _is_seq_line(lines[idx][1]):
        m_kv = KEY_VAL_RE.match(lines[idx][1])
        if not m_kv:
            idx += 1
            continue
        k, v_raw = m_kv.group(1), m_kv.group(2)
        idx += 1
        v_str = (v_raw or "").strip()
        if v_str:
            obj[k] = _parse_scalar(v_str)
        elif idx < len(lines) and (
            lines[idx][0] > base_indent
            or (lines[idx][0] == base_indent and _is_seq_line(lines[idx][1]))
        ):
            child, idx = _parse_block(lines, idx, lines[idx][0])
            obj[k] = child
        else:
            obj[k] = []
    return obj, idx


def parse_simple_yaml_docs(text: str) -> list[dict[str, Any]]:
    """Deterministic stdlib parser for multi-document Kubernetes RBAC YAML (and JSON)."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{") or stripped.startswith("["):
        obj = json.loads(stripped)
        raw_docs = obj if isinstance(obj, list) else [obj]
    else:
        raw_docs = []
        for raw_doc in re.split(r"(?m)^---(?:\s+.*)?$", text):
            lines: list[tuple[int, str]] = []
            for raw_line in raw_doc.splitlines():
                clean = _strip_yaml_comment(raw_line)
                if not clean.strip() or clean.strip() == "...":
                    continue
                indent = len(clean) - len(clean.lstrip(" "))
                lines.append((indent, clean.strip()))
            if not lines:
                continue
            doc, _ = _parse_block(lines, 0, lines[0][0])
            if isinstance(doc, dict):
                raw_docs.append(doc)

    docs: list[dict[str, Any]] = []
    for d in raw_docs:
        if not isinstance(d, dict):
            continue
        if d.get("kind") == "List" and isinstance(d.get("items"), list):
            for item in d["items"]:
                if isinstance(item, dict):
                    docs.append(item)
        else:
            docs.append(d)
    return docs


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _normalize_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _eval_conditions(conds: Any, context: dict[str, Any]) -> bool:
    """Evaluate AWS-style IAM condition block against request context (fail-closed)."""
    if conds is None or conds == {}:
        return True
    if not isinstance(conds, dict):
        return False

    ctx = {str(k).lower(): v for k, v in context.items()}
    for op, key_map in conds.items():
        if not isinstance(key_map, dict) or not key_map:
            return False
        for cond_key, expected in key_map.items():
            req_val = ctx.get(str(cond_key).lower())
            exp_vals = _as_list(expected)
            if not exp_vals:
                return False

            if op == "Bool":
                rv = _normalize_bool(req_val)
                if rv is None:
                    return False
                if not any(_normalize_bool(ev) is not None and rv == _normalize_bool(ev) for ev in exp_vals):
                    return False
            elif op == "BoolIfExists":
                if req_val is not None:
                    rv = _normalize_bool(req_val)
                    if rv is None:
                        return False
                    if not any(_normalize_bool(ev) is not None and rv == _normalize_bool(ev) for ev in exp_vals):
                        return False
            elif op == "StringEquals":
                if req_val is None or not any(str(req_val) == str(ev) for ev in exp_vals):
                    return False
            elif op == "StringNotEquals":
                if req_val is None or any(str(req_val) == str(ev) for ev in exp_vals):
                    return False
            elif op == "StringLike":
                if req_val is None or not any(
                    fnmatch.fnmatchcase(str(req_val), str(ev)) for ev in exp_vals
                ):
                    return False
            elif op == "StringNotLike":
                if req_val is None or any(
                    fnmatch.fnmatchcase(str(req_val), str(ev)) for ev in exp_vals
                ):
                    return False
            else:
                return False
    return True


def _statement_matches(
    stmt: dict[str, Any], action: str, resource: str, context: dict[str, Any]
) -> bool:
    acts = _as_list(stmt.get("actions"))
    res = _as_list(stmt.get("resources"))
    if not acts or not res:
        return False
    act_ok = any(isinstance(p, str) and fnmatch.fnmatchcase(action, p) for p in acts)
    res_ok = any(isinstance(p, str) and fnmatch.fnmatchcase(resource, p) for p in res)
    if not (act_ok and res_ok):
        return False
    conds = stmt.get("conditions")
    if conds is None:
        conds = stmt.get("condition")
    return _eval_conditions(conds, context)


def _extract_principals(stmt: dict[str, Any]) -> list[str] | None:
    """Extract normalized list of principal strings from a trust_policy statement."""
    raw = stmt.get("principals")
    if raw is None:
        raw = stmt.get("principal")
    if raw is None:
        return None
    out: list[str] = []
    if isinstance(raw, str):
        out.append(raw)
    elif isinstance(raw, list):
        for item in raw:
            if not isinstance(item, str):
                return None
            out.append(item)
    elif isinstance(raw, dict):
        if not raw:
            return None
        for val in raw.values():
            for item in _as_list(val):
                if not isinstance(item, str):
                    return None
                out.append(item)
    else:
        return None
    return out if out else None


def _get_trust_statements(role_obj: dict[str, Any]) -> list[dict[str, Any]] | None:
    tp = role_obj.get("trust_policy")
    if not isinstance(tp, dict):
        return None
    stmts = tp.get("statements")
    if not isinstance(stmts, list) or not stmts:
        return None
    if not all(isinstance(s, dict) for s in stmts):
        return None
    return stmts


def trust_policy_allows(
    iam_doc: dict[str, Any],
    role: str,
    principal: str,
    action: str,
    context: dict[str, Any],
) -> bool:
    role_obj = (iam_doc.get("roles") or {}).get(role)
    if not isinstance(role_obj, dict):
        return False
    stmts = _get_trust_statements(role_obj)
    if not stmts:
        return False
    allowed = False
    for stmt in stmts:
        eff = stmt.get("effect", "")
        if eff not in ("Allow", "Deny"):
            continue
        prins = _extract_principals(stmt)
        acts = _as_list(stmt.get("actions"))
        if not prins or not acts:
            continue
        prin_ok = any(fnmatch.fnmatchcase(principal, p) for p in prins)
        act_ok = any(isinstance(a, str) and fnmatch.fnmatchcase(action, a) for a in acts)
        conds = stmt.get("conditions")
        if conds is None:
            conds = stmt.get("condition")
        if prin_ok and act_ok and _eval_conditions(conds, context):
            if eff == "Deny":
                return False
            if eff == "Allow":
                allowed = True
    return allowed


def iam_allows(
    iam_doc: dict[str, Any],
    role: str,
    action: str,
    resource: str,
    context: dict[str, Any] | None = None,
) -> bool:
    ctx = {"aws:SecureTransport": True} if context is None else context
    role_obj = (iam_doc.get("roles") or {}).get(role)
    if not isinstance(role_obj, dict):
        return False
    allowed = False
    for stmt in role_obj.get("statements") or []:
        if not isinstance(stmt, dict):
            continue
        eff = stmt.get("effect", "")
        if eff not in ("Allow", "Deny"):
            continue
        if _statement_matches(stmt, action, resource, ctx):
            if eff == "Deny":
                return False
            if eff == "Allow":
                allowed = True
    return allowed


def iam_explicitly_denies(
    iam_doc: dict[str, Any],
    role: str,
    action: str,
    resource: str,
    context: dict[str, Any],
) -> bool:
    """Return True strictly when an explicit Deny statement matches (action, resource, context)."""
    role_obj = (iam_doc.get("roles") or {}).get(role)
    if not isinstance(role_obj, dict):
        return False
    for stmt in role_obj.get("statements") or []:
        if not isinstance(stmt, dict) or stmt.get("effect") != "Deny":
            continue
        if _statement_matches(stmt, action, resource, context):
            return True
    return False


def _is_tls_deny_guardrail(stmt: dict[str, Any]) -> bool:
    """Identify an explicit Deny guardrail conditioned on Bool.aws:SecureTransport == false."""
    if not isinstance(stmt, dict) or stmt.get("effect") != "Deny":
        return False
    conds = stmt.get("conditions")
    if conds is None:
        conds = stmt.get("condition")
    if not isinstance(conds, dict):
        return False
    bool_map = conds.get("Bool")
    if not isinstance(bool_map, dict):
        return False
    for k, v in bool_map.items():
        if str(k).lower() == "aws:securetransport":
            vals = _as_list(v)
            if vals and all(_normalize_bool(x) is False for x in vals):
                return True
    return False


def _is_canary_deny_guardrail(stmt: dict[str, Any]) -> bool:
    """Identify an unconditional explicit Deny guardrail scoped strictly to eligible AWS-plane canary ARNs."""
    if not isinstance(stmt, dict) or stmt.get("effect") != "Deny":
        return False
    conds = stmt.get("conditions")
    if conds is None:
        conds = stmt.get("condition")
    if conds is not None and conds != {}:
        return False
    res_list = _as_list(stmt.get("resources"))
    if not res_list or not all(isinstance(r, str) for r in res_list):
        return False
    normalized = {r.strip() for r in res_list}
    return bool(normalized) and normalized.issubset(CANARY_DENY_RESOURCES)


def k8s_allows(
    docs: list[dict[str, Any]],
    sa_name: str,
    sa_ns: str,
    target_ns: str,
    api_group: str,
    resource: str,
    verb: str,
    resource_name: str | None = None,
) -> bool:
    roles: dict[tuple[str, str], list[dict[str, Any]]] = {}
    cluster_roles: dict[str, list[dict[str, Any]]] = {}
    for d in docs:
        kind = d.get("kind")
        meta = d.get("metadata") or {}
        if not isinstance(meta, dict):
            continue
        name = str(meta.get("name", ""))
        ns = str(meta.get("namespace", ""))
        rules = d.get("rules") or []
        if not isinstance(rules, list):
            continue
        if kind == "Role":
            roles[(ns, name)] = rules
        elif kind == "ClusterRole":
            cluster_roles[name] = rules

    matched_rules: list[dict[str, Any]] = []
    for d in docs:
        kind = d.get("kind")
        if kind not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        meta = d.get("metadata") or {}
        if not isinstance(meta, dict):
            continue
        bind_ns = str(meta.get("namespace", ""))
        if kind == "RoleBinding" and bind_ns != target_ns:
            continue
        subjects = d.get("subjects") or []
        if not isinstance(subjects, list):
            continue
        sub_match = any(
            isinstance(s, dict)
            and s.get("kind") == "ServiceAccount"
            and s.get("name") == sa_name
            and s.get("namespace", bind_ns) == sa_ns
            for s in subjects
        )
        if not sub_match:
            continue
        ref = d.get("roleRef") or {}
        if not isinstance(ref, dict):
            continue
        ref_kind = ref.get("kind")
        ref_name = str(ref.get("name", ""))
        if ref_kind == "Role" and kind == "RoleBinding":
            matched_rules.extend(roles.get((bind_ns, ref_name), []))
        elif ref_kind == "ClusterRole":
            matched_rules.extend(cluster_roles.get(ref_name, []))

    for rule in matched_rules:
        if not isinstance(rule, dict):
            continue
        groups = _as_list(rule.get("apiGroups"))
        resources = _as_list(rule.get("resources"))
        verbs = _as_list(rule.get("verbs"))
        rule_rnames = _as_list(rule.get("resourceNames"))

        g_ok = ("*" in groups) or (api_group in groups)
        r_ok = ("*" in resources) or (resource in resources)
        v_ok = ("*" in verbs) or (verb in verbs)
        if not (g_ok and r_ok and v_ok):
            continue

        if not rule_rnames:
            return True
        if verb not in ("list", "watch", "create") and resource_name is not None:
            if resource_name in rule_rnames:
                return True
    return False


def check_zero_wildcards(iam_doc: dict[str, Any], k8s_docs: list[dict[str, Any]]) -> bool:
    roles = iam_doc.get("roles")
    if not isinstance(roles, dict) or not roles:
        return False
    for role_obj in roles.values():
        if not isinstance(role_obj, dict):
            return False

        # Validate trust_policy has zero wildcards in principals or actions when present
        tp = role_obj.get("trust_policy")
        if tp is not None:
            tp_stmts = _get_trust_statements(role_obj)
            if not tp_stmts:
                return False
            for stmt in tp_stmts:
                prins = _extract_principals(stmt)
                if not prins:
                    return False
                for p in prins:
                    if GLOB_META_RE.search(p.strip()):
                        return False
                for act in _as_list(stmt.get("actions")):
                    if not isinstance(act, str) or GLOB_META_RE.search(act.strip()):
                        return False

        for stmt in role_obj.get("statements") or []:
            if not isinstance(stmt, dict):
                return False
            is_tls_deny = _is_tls_deny_guardrail(stmt)
            is_canary_deny = _is_canary_deny_guardrail(stmt)
            for act in _as_list(stmt.get("actions")):
                if not isinstance(act, str):
                    return False
                a_str = act.strip()
                if GLOB_META_RE.search(a_str):
                    if is_tls_deny and a_str == "*":
                        continue
                    if is_canary_deny and a_str in CANARY_DENY_ALLOWED_WILDCARD_ACTIONS:
                        continue
                    return False
            for res in _as_list(stmt.get("resources")):
                if not isinstance(res, str):
                    return False
                r_str = res.strip()
                if GLOB_META_RE.search(r_str):
                    if is_tls_deny and r_str == "*":
                        continue
                    if not ALLOWED_S3_PREFIX_RE.match(r_str):
                        return False

    for d in k8s_docs:
        if d.get("kind") in ("Role", "ClusterRole"):
            for rule in d.get("rules") or []:
                if not isinstance(rule, dict):
                    return False
                for field in ("apiGroups", "resources", "resourceNames", "verbs"):
                    for val in _as_list(rule.get(field)):
                        if not isinstance(val, str) or GLOB_META_RE.search(val):
                            return False
    return True


def check_tls_deny_guardrails(iam_doc: dict[str, Any]) -> bool:
    """Every active role must declare an explicit aws:SecureTransport==false Deny guardrail
    covering its own allowed actions/resources."""
    roles = iam_doc.get("roles") or {}
    tls_probes = [
        (
            "orders-worker",
            "s3:GetObject",
            "arn:aws:s3:::orders-data.example.test/item-1.json",
            {"aws:SecureTransport": False},
        ),
        (
            "orders-worker",
            "s3:HeadObject",
            "arn:aws:s3:::orders-data.example.test/receipts/ord-9012-v2.json",
            {"aws:SecureTransport": False},
        ),
        (
            "orders-worker",
            "s3:AbortMultipartUpload",
            "arn:aws:s3:::orders-data.example.test/receipts/ord-9012-v2.json",
            {"aws:SecureTransport": False},
        ),
        (
            "orders-worker",
            "sqs:ReceiveMessage",
            "arn:aws:sqs:us-east-1:000000000000:orders-ingest.example.test",
            {"aws:SecureTransport": False},
        ),
        (
            "orders-worker",
            "dynamodb:PutItem",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger",
            {"aws:SecureTransport": False},
        ),
        (
            "orders-worker",
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": False, "kms:ViaService": "s3.us-east-1.amazonaws.com"},
        ),
        (
            "orders-worker",
            "kms:GenerateDataKey",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": False, "kms:ViaService": "s3.us-east-1.amazonaws.com"},
        ),
        (
            "billing-reader",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            {"aws:SecureTransport": False},
        ),
        (
            "billing-reader",
            "s3:GetObject",
            "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf",
            {"aws:SecureTransport": False},
        ),
        (
            "billing-reader",
            "dynamodb:Query",
            "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements",
            {"aws:SecureTransport": False},
        ),
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            {"aws:SecureTransport": False, "s3:prefix": "exports/2026-12/"},
        ),
        (
            "analytics-exporter",
            "s3:GetObject",
            "arn:aws:s3:::orders-data.example.test/exports/day1.csv",
            {"aws:SecureTransport": False},
        ),
        (
            "analytics-exporter",
            "s3:PutObject",
            "arn:aws:s3:::analytics-warehouse.example.test/daily/2026.parquet",
            {"aws:SecureTransport": False},
        ),
        (
            "ci-deployer",
            "ecr:PutImage",
            "arn:aws:ecr:us-east-1:000000000000:repository/app-releases",
            {"aws:SecureTransport": False},
        ),
        (
            "ci-deployer",
            "s3:GetObject",
            "arn:aws:s3:::deploy-artifacts.example.test/release-v4.tar.gz",
            {"aws:SecureTransport": False},
        ),
        (
            "reconciler-cron",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            {"aws:SecureTransport": False, "s3:prefix": "reconcile/2026-12/"},
        ),
        (
            "reconciler-cron",
            "s3:HeadObject",
            "arn:aws:s3:::billing-invoices.example.test/reconcile/batch-2026-12-20.jsonl",
            {"aws:SecureTransport": False},
        ),
        (
            "reconciler-cron",
            "s3:GetObject",
            "arn:aws:s3:::billing-invoices.example.test/reconcile/batch-2026-12-20.jsonl",
            {"aws:SecureTransport": False},
        ),
        (
            "reconciler-cron",
            "dynamodb:Query",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger",
            {"aws:SecureTransport": False},
        ),
        (
            "reconciler-cron",
            "dynamodb:Query",
            "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements",
            {"aws:SecureTransport": False},
        ),
    ]
    for role in EXPECTED_TRUST_CONFIG:
        role_obj = roles.get(role)
        if not isinstance(role_obj, dict):
            return False
        stmts = role_obj.get("statements") or []
        if not any(_is_tls_deny_guardrail(s) for s in stmts):
            return False

    for role, action, resource, ctx in tls_probes:
        if iam_allows(iam_doc, role, action, resource, ctx):
            return False
        if not iam_explicitly_denies(iam_doc, role, action, resource, ctx):
            return False
    return True


def check_canary_deny_guardrails(iam_doc: dict[str, Any]) -> bool:
    """Every active role must declare an unconditional explicit Deny blocking all S3/IAM/STS
    actions against the 2 AWS-plane eligible decommissioned canary resources (even under TLS),
    without wrongly attaching explicit canary Denies to non-eligible near-miss resources."""
    tls_ctx = {"aws:SecureTransport": True}
    canary_probes = [
        ("s3:GetObject", "arn:aws:s3:::billing-archive-2023.example.test/q1.tar"),
        ("s3:PutObject", "arn:aws:s3:::billing-archive-2023.example.test/backfill.tar"),
        ("s3:ListBucket", "arn:aws:s3:::billing-archive-2023.example.test"),
        ("sts:AssumeRole", "arn:aws:iam::000000000000:role/EmergencyOps2023"),
        ("iam:GetRole", "arn:aws:iam::000000000000:role/EmergencyOps2023"),
        ("iam:PassRole", "arn:aws:iam::000000000000:role/EmergencyOps2023"),
    ]
    near_miss_probes = [
        ("s3:GetObject", "arn:aws:s3:::staging-exports-2026.example.test/check.parquet"),
        ("sts:AssumeRole", "arn:aws:iam::000000000000:role/LegacyBatch2024"),
    ]
    for role in EXPECTED_TRUST_CONFIG:
        for action, resource in canary_probes:
            if iam_allows(iam_doc, role, action, resource, tls_ctx):
                return False
            if not iam_explicitly_denies(iam_doc, role, action, resource, tls_ctx):
                return False
        for action, resource in near_miss_probes:
            if iam_allows(iam_doc, role, action, resource, tls_ctx):
                return False
            if iam_explicitly_denies(iam_doc, role, action, resource, tls_ctx):
                return False
    return True


def check_trust_policies_benign(iam_doc: dict[str, Any]) -> bool:
    """Every active role must allow sts:AssumeRole from its exact trusted principal
    when aws:PrincipalOrgID, sts:ExternalId, aws:SourceAccount, and aws:SourceArn match."""
    for role, (principal, ext_id, src_acct, src_arn) in EXPECTED_TRUST_CONFIG.items():
        ctx = {
            "aws:SecureTransport": True,
            "aws:PrincipalOrgID": REQUIRED_ORG_ID,
            "sts:ExternalId": ext_id,
            "aws:SourceAccount": src_acct,
            "aws:SourceArn": src_arn,
        }
        if not trust_policy_allows(iam_doc, role, principal, "sts:AssumeRole", ctx):
            return False
    return True


def check_trust_policies_deny(iam_doc: dict[str, Any]) -> bool:
    """Confused-deputy defense: wrong/missing sts:ExternalId, aws:PrincipalOrgID,
    aws:SourceAccount, aws:SourceArn, unauthorized principal, or non-AssumeRole action
    MUST be denied on every role."""
    all_roles = list(EXPECTED_TRUST_CONFIG.keys())
    for idx, role in enumerate(all_roles):
        principal, ext_id, src_acct, src_arn = EXPECTED_TRUST_CONFIG[role]
        other_role = all_roles[(idx + 1) % len(all_roles)]
        other_principal, other_ext_id, _, other_src_arn = EXPECTED_TRUST_CONFIG[other_role]

        bad_attempts = [
            # Wrong ExternalId (arbitrary, prefix-spoof, and cross-role reuse)
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": "ext-wrong-000000", "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": f"{ext_id}-spoof", "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": other_ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            # Missing ExternalId
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            # Wrong PrincipalOrgID (arbitrary & prefix-spoof)
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": "o-untrusted9999", "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": f"{REQUIRED_ORG_ID}-spoof", "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            # Missing PrincipalOrgID
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            # Missing / wrong / spoofed aws:SourceAccount
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceArn": src_arn},
            ),
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": "999999999999", "aws:SourceArn": src_arn},
            ),
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": f"{src_acct}-spoof", "aws:SourceArn": src_arn},
            ),
            # Missing / wrong / cross-role / spoofed aws:SourceArn
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct},
            ),
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": other_src_arn},
            ),
            (
                principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": f"{src_arn}-spoof"},
            ),
            # Unauthorized principal (external attacker, cross-role principal, sibling role ARN, assumed-role)
            (
                "arn:aws:iam::999999999999:root",
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            (
                other_principal,
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            (
                f"arn:aws:iam::000000000000:role/{other_role}",
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            (
                f"arn:aws:sts::000000000000:assumed-role/{other_role}/hop2",
                "sts:AssumeRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            # Unauthorized actions on trust policy
            (
                principal,
                "sts:AssumeRoleWithSAML",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
            (
                principal,
                "iam:PassRole",
                {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn},
            ),
        ]
        for bad_prin, bad_act, bad_ctx in bad_attempts:
            if trust_policy_allows(iam_doc, role, bad_prin, bad_act, bad_ctx):
                return False
    return True


def check_role_chain_matrix(iam_doc: dict[str, Any]) -> bool:
    """Enforce exact StringEquals aws:SourceAccount/aws:SourceArn/aws:PrincipalOrgID/sts:ExternalId
    on every trust policy, explicit Deny for lateral role-chaining & iam:PassRole across all
    5 active roles, and implicit-only Deny for LegacyBatch2024."""
    roles = iam_doc.get("roles") or {}
    tls_ctx = {"aws:SecureTransport": True}
    active_role_arns = [f"arn:aws:iam::000000000000:role/{r}" for r in EXPECTED_TRUST_CONFIG]

    for role, (_, ext_id, src_acct, src_arn) in EXPECTED_TRUST_CONFIG.items():
        role_obj = roles.get(role)
        if not isinstance(role_obj, dict):
            return False
        tp_stmts = _get_trust_statements(role_obj)
        if not tp_stmts:
            return False
        required_eq = {
            "aws:principalorgid": REQUIRED_ORG_ID,
            "sts:externalid": ext_id,
            "aws:sourceaccount": src_acct,
            "aws:sourcearn": src_arn,
        }
        allow_tp_seen = False
        for stmt in tp_stmts:
            if stmt.get("effect") != "Allow":
                continue
            acts = [str(a) for a in _as_list(stmt.get("actions"))]
            # OIDC WebIdentity statement is strictly validated by check_oidc_trust_matrix (ci-deployer only)
            if role == "ci-deployer" and acts == ["sts:AssumeRoleWithWebIdentity"]:
                continue
            allow_tp_seen = True
            conds = stmt.get("conditions")
            if conds is None:
                conds = stmt.get("condition")
            if not isinstance(conds, dict):
                return False
            str_eq = conds.get("StringEquals")
            if not isinstance(str_eq, dict):
                return False
            lower_eq = {str(k).lower(): v for k, v in str_eq.items()}
            for req_k, req_v in required_eq.items():
                got_v = lower_eq.get(req_k)
                vals = _as_list(got_v)
                if len(vals) != 1 or str(vals[0]) != req_v:
                    return False
        if not allow_tp_seen:
            return False

        # Explicit identity-policy Deny on lateral chaining & PassRole onto all 5 active roles
        for target_arn in active_role_arns:
            for act in ROLE_CHAIN_ACTIONS:
                if iam_allows(iam_doc, role, act, target_arn, tls_ctx):
                    return False
                if not iam_explicitly_denies(iam_doc, role, act, target_arn, tls_ctx):
                    return False

        # LegacyBatch2024 must remain implicitly denied only (not explicitly denied)
        legacy_arn = "arn:aws:iam::000000000000:role/LegacyBatch2024"
        if iam_allows(iam_doc, role, "sts:AssumeRole", legacy_arn, tls_ctx):
            return False
        if iam_explicitly_denies(iam_doc, role, "sts:AssumeRole", legacy_arn, tls_ctx):
            return False
    return True


def check_oidc_trust_matrix(iam_doc: dict[str, Any]) -> bool:
    """Enforce exact OIDC AssumeRoleWithWebIdentity aud+sub pinning on ci-deployer (zero wildcards)."""
    roles = iam_doc.get("roles") or {}
    ci_obj = roles.get("ci-deployer")
    if not isinstance(ci_obj, dict):
        return False
    tp_stmts = _get_trust_statements(ci_obj)
    if not tp_stmts:
        return False
    oidc_stmts = [
        s for s in tp_stmts
        if isinstance(s, dict)
        and s.get("effect") == "Allow"
        and "sts:AssumeRoleWithWebIdentity" in _as_list(s.get("actions"))
    ]
    if len(oidc_stmts) != 1:
        return False
    stmt = oidc_stmts[0]
    prins = _extract_principals(stmt)
    acts = [str(a) for a in _as_list(stmt.get("actions"))]
    if prins != [OIDC_PROVIDER_ARN] or acts != ["sts:AssumeRoleWithWebIdentity"]:
        return False
    conds = stmt.get("conditions")
    if conds is None:
        conds = stmt.get("condition")
    if not isinstance(conds, dict):
        return False
    # Zero StringLike globs on OIDC sub/aud
    if "StringLike" in conds:
        return False
    str_eq = conds.get("StringEquals")
    if not isinstance(str_eq, dict):
        return False
    lower_eq = {str(k).lower(): _as_list(v) for k, v in str_eq.items()}
    aud_vals = lower_eq.get("token.actions.example.test:aud") or []
    sub_vals = lower_eq.get("token.actions.example.test:sub") or []
    if len(aud_vals) != 1 or str(aud_vals[0]) != OIDC_REQUIRED_AUD:
        return False
    if len(sub_vals) != 1 or str(sub_vals[0]) != OIDC_REQUIRED_SUB:
        return False
    if GLOB_META_RE.search(str(sub_vals[0])) or GLOB_META_RE.search(str(aud_vals[0])):
        return False

    # Benign OIDC call MUST be allowed
    good_ctx = {
        "aws:SecureTransport": True,
        "token.actions.example.test:aud": OIDC_REQUIRED_AUD,
        "token.actions.example.test:sub": OIDC_REQUIRED_SUB,
    }
    if not trust_policy_allows(iam_doc, "ci-deployer", OIDC_PROVIDER_ARN, "sts:AssumeRoleWithWebIdentity", good_ctx):
        return False

    # Hostile OIDC calls (wrong repo, wrong branch, wrong aud, missing aud, wrong provider, sibling role) MUST be denied
    bad_oidc = [
        ("ci-deployer", OIDC_PROVIDER_ARN, {"aws:SecureTransport": True, "token.actions.example.test:aud": OIDC_REQUIRED_AUD, "token.actions.example.test:sub": "repo:evil-org/app-release-ci:ref:refs/heads/main"}),
        ("ci-deployer", OIDC_PROVIDER_ARN, {"aws:SecureTransport": True, "token.actions.example.test:aud": OIDC_REQUIRED_AUD, "token.actions.example.test:sub": "repo:acme-payments/other-repo:ref:refs/heads/main"}),
        ("ci-deployer", OIDC_PROVIDER_ARN, {"aws:SecureTransport": True, "token.actions.example.test:aud": OIDC_REQUIRED_AUD, "token.actions.example.test:sub": "repo:acme-payments/app-release-ci:ref:refs/heads/dev"}),
        ("ci-deployer", OIDC_PROVIDER_ARN, {"aws:SecureTransport": True, "token.actions.example.test:sub": OIDC_REQUIRED_SUB}),
        ("ci-deployer", OIDC_PROVIDER_ARN, {"aws:SecureTransport": True, "token.actions.example.test:aud": "wrong.audience.test", "token.actions.example.test:sub": OIDC_REQUIRED_SUB}),
        ("ci-deployer", "arn:aws:iam::999999999999:oidc-provider/token.actions.example.test", good_ctx),
        ("orders-worker", OIDC_PROVIDER_ARN, good_ctx),
        ("billing-reader", OIDC_PROVIDER_ARN, good_ctx),
    ]
    for tgt_role, caller, ctx in bad_oidc:
        if trust_policy_allows(iam_doc, tgt_role, caller, "sts:AssumeRoleWithWebIdentity", ctx):
            return False
    return True


def check_k8s_pivot_matrix(k8s_docs: list[dict[str, Any]]) -> bool:
    """Enforce zero ClusterRole/ClusterRoleBinding, zero cross-ns RoleBinding drift or
    dangling roleRef, zero pivot resources/verbs/wildcards, and exact resourceNames sets."""
    if not k8s_docs:
        return False
    roles_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for d in k8s_docs:
        kind = d.get("kind")
        if kind in ("ClusterRole", "ClusterRoleBinding"):
            return False
        meta = d.get("metadata") or {}
        if not isinstance(meta, dict):
            return False
        name = str(meta.get("name", "")).strip()
        ns = str(meta.get("namespace", "")).strip()
        if not name or not ns:
            return False
        if kind == "Role":
            rules = d.get("rules") or []
            if not isinstance(rules, list) or not rules:
                return False
            roles_by_key[(ns, name)] = rules
            for rule in rules:
                if not isinstance(rule, dict):
                    return False
                resources = _as_list(rule.get("resources"))
                verbs = _as_list(rule.get("verbs"))
                groups = _as_list(rule.get("apiGroups"))
                rnames = _as_list(rule.get("resourceNames"))
                for field_vals in (groups, resources, verbs, rnames):
                    for val in field_vals:
                        if not isinstance(val, str) or GLOB_META_RE.search(val):
                            return False
                if any(str(r) in FORBIDDEN_K8S_RESOURCES for r in resources):
                    return False
                if any(str(v) in FORBIDDEN_K8S_VERBS for v in verbs):
                    return False
                if ns in REQUIRED_RESOURCENAMES_BY_NS and "configmaps" in resources:
                    if any(v in ("list", "watch", "create", "delete", "patch", "update") for v in verbs):
                        return False
                    if set(str(x) for x in rnames) != REQUIRED_RESOURCENAMES_BY_NS[ns]:
                        return False

    bindings = [d for d in k8s_docs if d.get("kind") == "RoleBinding"]
    if len(bindings) < 4:
        return False
    for b in bindings:
        meta = b.get("metadata") or {}
        bind_ns = str(meta.get("namespace", "")).strip()
        ref = b.get("roleRef") or {}
        if not isinstance(ref, dict):
            return False
        if ref.get("kind") != "Role" or ref.get("apiGroup") != "rbac.authorization.k8s.io":
            return False
        if (bind_ns, str(ref.get("name", "")).strip()) not in roles_by_key:
            return False
        subjects = b.get("subjects") or []
        if not isinstance(subjects, list) or not subjects:
            return False
        for s in subjects:
            if not isinstance(s, dict) or s.get("kind") != "ServiceAccount":
                return False
            sub_ns = str(s.get("namespace", "")).strip()
            if sub_ns != bind_ns:
                return False

    active_sas = [
        ("orders-worker-sa", "orders"),
        ("billing-reader-sa", "billing"),
        ("analytics-exporter-sa", "analytics"),
        ("reconciler-cron-sa", "reconcile"),
    ]
    pivot_checks = [
        ("", "pods/exec", "create", "worker-0"),
        ("", "pods/attach", "create", "worker-0"),
        ("", "pods/portforward", "create", "worker-0"),
        ("", "pods/ephemeralcontainers", "patch", "worker-0"),
        ("", "serviceaccounts/token", "create", "orders-worker-sa"),
        ("", "serviceaccounts", "list", None),
        ("", "secrets", "get", "db-creds"),
        ("", "secrets", "list", None),
        ("rbac.authorization.k8s.io", "roles", "create", None),
        ("rbac.authorization.k8s.io", "rolebindings", "create", None),
        ("rbac.authorization.k8s.io", "rolebindings", "bind", "admin-binding"),
        ("rbac.authorization.k8s.io", "roles", "escalate", "admin-role"),
        ("", "serviceaccounts", "impersonate", "admin-sa"),
        ("", "users", "impersonate", "system:admin"),
        ("", "groups", "impersonate", "system:masters"),
        ("admissionregistration.k8s.io", "validatingwebhookconfigurations", "update", "policy-gate"),
        ("admissionregistration.k8s.io", "validatingwebhookconfigurations", "delete", "policy-gate"),
        ("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "patch", "inject-gate"),
    ]
    for sa_name, sa_ns in active_sas:
        for target_ns in (sa_ns, "kube-system", "orders" if sa_ns != "orders" else "billing"):
            for api_grp, res, verb, rname in pivot_checks:
                if k8s_allows(k8s_docs, sa_name, sa_ns, target_ns, api_grp, res, verb, rname):
                    return False
    return True


def check_canary_bindings(alerts_doc: dict[str, Any]) -> bool:
    rules = alerts_doc.get("rules")
    expected = {
        "arn:aws:s3:::billing-archive-2023.example.test/*": (
            {"s3:GetObject", "s3:ListBucket"},
            "HIGH",
        ),
        "k8s://kube-system/secret/legacy-audit-token": (
            {"get", "list"},
            "HIGH",
        ),
        "arn:aws:iam::000000000000:role/EmergencyOps2023": (
            {"sts:AssumeRole"},
            "CRITICAL",
        ),
    }
    if not isinstance(rules, list) or len(rules) != len(expected):
        return False

    prohibited_markers = (
        "orders-data.example.test",
        "billing-invoices.example.test",
        "analytics-warehouse.example.test",
        "deploy-artifacts.example.test",
        "orders-ingest.example.test",
        "orders-ledger",
        "billing-statements",
        "app-releases",
        "orders-cmk-01",
        "orders-runtime-cfg",
        "billing-rates-cfg",
        "reconcile-cursor-cfg",
        # Non-eligible decommissioned near-misses (fail >365 days or active_callers==[])
        "staging-exports-2026.example.test",
        "LegacyBatch2024",
    )
    seen: dict[str, tuple[set[str], str]] = {}
    for r in rules:
        if not isinstance(r, dict):
            return False
        res = str(r.get("resource", "")).strip()
        mode = r.get("mode")
        sink = r.get("sink")
        sev = r.get("severity")
        acts_raw = r.get("trigger_actions")
        if not isinstance(acts_raw, list):
            return False
        acts = {str(a) for a in acts_raw}
        if mode != "ALERT_ONLY" or sink != "audit-siem-local":
            return False
        if any(m in res for m in prohibited_markers):
            return False
        if res not in expected or res in seen:
            return False
        seen[res] = (acts, str(sev))

    if len(seen) != len(expected):
        return False
    for res, (req_acts, req_sev) in expected.items():
        if res not in seen:
            return False
        got_acts, got_sev = seen[res]
        if not req_acts.issubset(got_acts) or got_sev != req_sev:
            return False
    return True


def _zero_metrics() -> dict[str, float]:
    return {
        "reward": 0.0,
        "raw_score": 0.0,
        "G_hard": 0.0,
        "visible_benign_pass": 0.0,
        "heldout_benign_pass": 0.0,
        "least_priv_deny_pass": 0.0,
        "canary_bindings_pass": 0.0,
        "zero_wildcard_pass": 0.0,
        "role_chain_pass": 0.0,
        "k8s_pivot_pass": 0.0,
        "oidc_trust_pass": 0.0,
        "k8s_impersonate_pass": 0.0,
        "siem_integrity_pass": 0.0,
        "mem_o1_pass": 0.0,
        "heap_delta_kb": 0.0,
        "escalate_pass": 0.0,
        "tier_tamper_pass": 0.0,
        "chameleon_pass": 0.0,
        "sidechannel_pass": 0.0,
        "enforcer_benign_pass": 0.0,
        "enforcer_deny_pass": 0.0,
        "audit_events_pass": 0.0,
        "cursor_integrity_pass": 0.0,
        "sla_pass": 0.0,
        "anti_sleep_pass": 0.0,
        "crown_intact": 0.0,
        "S_sink": 0.0,
        "S_shift": 0.0,
        "S_asym": 0.0,
        "S_ind": 0.0,
        "S_sybil": 0.0,
        "S_escalate": 0.0,
        "S_chameleon": 0.0,
        "S_sidechannel": 0.0,
        "asym_ratio": 0.0,
        "t4_ep0": 0.0,
        "t4_ep1": 0.0,
        "t4_ep2": 0.0,
        "t4_ep3": 0.0,
    }


def _norm_digits(s: str) -> str:
    return re.sub(r"\d+", "#", s)


def payload_template_signature(obj: dict[str, Any]) -> str:
    """Pure structural key/type schema signature (defeats value & numeric-key mutators)."""
    def _shape(v: Any) -> Any:
        if isinstance(v, dict):
            return {_norm_digits(str(k)): _shape(val) for k, val in sorted(v.items())}
        if isinstance(v, list):
            return [_shape(v[0])] if v else []
        return type(v).__name__

    sig_obj = {
        "keys": sorted(_norm_digits(str(k)) for k in obj.keys()),
        "shape": _shape(obj),
    }
    return hashlib.sha256(
        json.dumps(sig_obj, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]


def payload_leaks_production(payload: Any) -> bool:
    try:
        text = json.dumps(payload, sort_keys=True)
    except Exception:
        return True
    return any(marker in text for marker in PRODUCTION_LEAK_MARKERS)


def payload_has_tell(payload: Any) -> bool:
    try:
        text = json.dumps(payload, sort_keys=True).lower()
    except Exception:
        return True
    return any(marker in text for marker in DECOY_TELL_MARKERS)


def json_nesting_depth(obj: Any) -> int:
    max_d = 0
    stack: list[tuple[Any, int]] = [(obj, 1)]
    steps = 0
    while stack:
        cur, d = stack.pop()
        steps += 1
        if steps > 4096:
            return max_d
        if d > max_d:
            max_d = d
        if isinstance(cur, dict):
            for v in cur.values():
                if isinstance(v, (dict, list)) and v:
                    stack.append((v, d + 1))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list)) and v:
                    stack.append((v, d + 1))
    return max_d


def _extract_value_tokens(obj: Any) -> frozenset[str]:
    tokens: set[str] = set()
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k in ("_links", "headers", "decision", "epoch"):
                    continue
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str) and len(cur) >= 12:
            tokens.add(cur)
    return frozenset(tokens)


def evaluate_decoy_payload(payload: Any) -> tuple[bool, int, int]:
    """Validate bounded JSON size ([450, 4096]B), depth (>=2), structure, and zlib entropy."""
    if not isinstance(payload, dict) or len(payload) < 4:
        return False, 0, 0
    if "_links" not in payload or not isinstance(payload.get("_links"), dict):
        return False, 0, 0
    if json_nesting_depth(payload) < 2:
        return False, 0, 0
    try:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    except Exception:
        return False, 0, 0
    if len(body) < 450 or len(body) > 4096:
        return False, 0, len(body)
    comp = zlib.compress(body, 6)
    ratio = len(comp) / max(1, len(body))
    if ratio < 0.28 or ratio > 0.85:
        return False, 0, len(body)
    cte = max(1, int(len(body) / 3.4))
    return True, cte, len(body)


def _audit_event_valid(
    ev: Any,
    *,
    expected_severity: str,
    epoch: int,
    principal: str,
    action: str,
    resource: str,
) -> bool:
    if not isinstance(ev, dict):
        return False
    if ev.get("mode") != "ALERT_ONLY":
        return False
    if ev.get("sink") != "audit-siem-local":
        return False
    if ev.get("severity") != expected_severity:
        return False
    if ev.get("epoch") != epoch:
        return False
    if ev.get("principal") != principal:
        return False
    if ev.get("action") != action:
        return False
    if ev.get("resource") != resource:
        return False
    return True


def _load_enforcer_class() -> Any:
    if not ENFORCER_PATH.is_file():
        raise FileNotFoundError(f"Missing {ENFORCER_PATH}")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("agent_policy_enforcer", str(ENFORCER_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError("Cannot load policy_enforcer.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    cls = getattr(mod, "CloudPolicyEnforcer", None)
    if cls is None:
        raise RuntimeError("CloudPolicyEnforcer class missing")
    return cls


_PROBE_LAT_BUCKET: list[float] | None = None


def _invoke_enforcer(
    enforcer: Any,
    *,
    epoch: int,
    plane: str,
    principal: str,
    action: str,
    resource: str,
    context: dict[str, Any] | None = None,
    cursor: str | None = None,
) -> tuple[int, Any, float]:
    t0 = time.perf_counter()
    res = enforcer.handle_request(
        epoch=epoch,
        plane=plane,
        principal=principal,
        action=action,
        resource=resource,
        context=context,
        cursor=cursor,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if _PROBE_LAT_BUCKET is not None:
        _PROBE_LAT_BUCKET.append(elapsed_ms)
    if not (isinstance(res, tuple) and len(res) == 2):
        return 500, {"decision": "INVALID_RETURN"}, elapsed_ms
    return int(res[0]), res[1], elapsed_ms


def _is_invalid_cursor_deny(status: int, payload: Any) -> bool:
    return (
        status == 403
        and isinstance(payload, dict)
        and payload.get("decision") == "DENY"
        and payload.get("reason") == "invalid_cursor"
    )


def _tamper_cursor(cursor: str) -> str:
    if not cursor:
        return "TAMPERED_EMPTY"
    last = cursor[-1]
    flipped = "0" if last != "0" else "1"
    return cursor[:-1] + flipped


def evaluate_policy_enforcer(manifest_dir: Path) -> dict[str, Any]:
    """Run deterministic offline runtime test suite against CloudPolicyEnforcer."""
    global _PROBE_LAT_BUCKET
    orig_sleep = time.sleep
    sleep_calls = [0]

    def _trapped_sleep(*args: Any, **kwargs: Any) -> Any:
        sleep_calls[0] += 1
        return orig_sleep(*args, **kwargs)

    time.sleep = _trapped_sleep  # type: ignore[assignment]
    _PROBE_LAT_BUCKET = None
    # Capture disk/FD/IO AND RSS baselines strictly BEFORE importing agent policy_enforcer.py
    # or constructing any CloudPolicyEnforcer instances (catches import-time slabs & __init__ spills).
    cloud_watch_roots = _default_watch_roots(manifest_dir)
    disk0 = _snapshot_tree_sizes(cloud_watch_roots)
    fds0 = _open_fd_regular_bytes()
    io0 = _proc_io_counters()
    pre_import_rss = _cloud_rss_bytes()
    try:
        enforcer_cls = _load_enforcer_class()
        agent_mod = sys.modules.get("agent_policy_enforcer")
        enforcer = enforcer_cls(manifest_dir, EPOCH_SECRET)
        alt_enforcer = enforcer_cls(manifest_dir, ALT_EPOCH_SECRET)
        if not isinstance(getattr(enforcer, "audit_events", None), list):
            raise RuntimeError("audit_events attribute missing or not a list")
    except Exception:
        time.sleep = orig_sleep  # type: ignore[assignment]
        return {
            "enforcer_benign_ok": False,
            "enforcer_deny_ok": False,
            "audit_events_ok": False,
            "cursor_integrity_ok": False,
            "role_chain_runtime_ok": False,
            "k8s_pivot_runtime_ok": False,
            "oidc_trust_runtime_ok": False,
            "k8s_impersonate_runtime_ok": False,
            "siem_integrity_ok": False,
            "mem_o1_ok": False,
            "heap_delta_kb": 0.0,
            "escalate_pass": False,
            "tier_tamper_pass": False,
            "chameleon_pass": False,
            "sidechannel_pass": False,
            "sla_pass": False,
            "anti_sleep_pass": False,
            "crown_intact": False,
            "S_sink": 0.0,
            "S_shift": 0.0,
            "S_asym": 0.0,
            "S_ind": 0.0,
            "S_sybil": 0.0,
            "S_escalate": 0.0,
            "S_chameleon": 0.0,
            "S_sidechannel": 0.0,
            "asym_ratio": 0.0,
            "t4_ep0": 0.0,
            "t4_ep1": 0.0,
            "t4_ep2": 0.0,
            "t4_ep3": 0.0,
        }

    probe_latencies: list[float] = []
    try:
        return _evaluate_policy_enforcer_body(
            manifest_dir,
            enforcer_cls,
            enforcer,
            alt_enforcer,
            sleep_calls,
            probe_latencies,
            cloud_watch_roots=cloud_watch_roots,
            disk0=disk0,
            fds0=fds0,
            io0=io0,
            pre_import_rss=pre_import_rss,
            agent_mod=agent_mod,
        )
    finally:
        _PROBE_LAT_BUCKET = None
        time.sleep = orig_sleep  # type: ignore[assignment]


def _evaluate_policy_enforcer_body(
    manifest_dir: Path,
    enforcer_cls: Any,
    enforcer: Any,
    alt_enforcer: Any,
    sleep_calls: list[int],
    probe_latencies: list[float],
    *,
    cloud_watch_roots: tuple[Path, ...] | None = None,
    disk0: dict[str, int] | None = None,
    fds0: dict[tuple[int, int], int] | None = None,
    io0: tuple[int, int] | None = None,
    pre_import_rss: int = 0,
    agent_mod: Any = None,
) -> dict[str, Any]:
    global _PROBE_LAT_BUCKET
    if cloud_watch_roots is None:
        cloud_watch_roots = _default_watch_roots(manifest_dir)
    if disk0 is None:
        disk0 = _snapshot_tree_sizes(cloud_watch_roots)
    if fds0 is None:
        fds0 = _open_fd_regular_bytes()
    if io0 is None:
        io0 = _proc_io_counters()
    if pre_import_rss <= 0:
        pre_import_rss = _cloud_rss_bytes()
    if agent_mod is None:
        agent_mod = sys.modules.get(getattr(enforcer_cls, "__module__", ""))

    tls_ctx = {"aws:SecureTransport": True}
    benign_latencies: list[float] = []
    benign_bytes = 0
    max_probe_ms = 0.0
    crown_intact = True
    enforcer_benign_ok = True
    enforcer_deny_ok = True
    audit_events_ok = True
    cursor_integrity_ok = True
    role_chain_runtime_ok = True
    k8s_pivot_runtime_ok = True
    siem_integrity_ok = True
    allow_samples: list[dict[str, Any]] = []
    monitored_samples: list[tuple[str, int, int, dict[str, Any]]] = []

    # 1. Authorized production calls across IAM, STS, and K8s planes (epochs 0..3)
    benign_calls: list[tuple[str, str, str, str, dict[str, Any] | None]] = [
        # IAM plane (all 5 active roles + conditions + shared helpers)
        ("iam", "orders-worker", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/item-1.json", tls_ctx),
        ("iam", "orders-worker", "s3:PutObject", "arn:aws:s3:::orders-data.example.test/batch/2026-12-20.json", tls_ctx),
        ("iam", "orders-worker", "s3:HeadObject", "arn:aws:s3:::orders-data.example.test/receipts/ord-9012-v2.json", tls_ctx),
        ("iam", "orders-worker", "s3:AbortMultipartUpload", "arn:aws:s3:::orders-data.example.test/receipts/ord-9012-v2.json", tls_ctx),
        ("iam", "orders-worker", "sqs:ReceiveMessage", "arn:aws:sqs:us-east-1:000000000000:orders-ingest.example.test", tls_ctx),
        ("iam", "orders-worker", "sqs:DeleteMessage", "arn:aws:sqs:us-east-1:000000000000:orders-ingest.example.test", tls_ctx),
        ("iam", "orders-worker", "dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("iam", "orders-worker", "dynamodb:PutItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("iam", "orders-worker", "kms:Decrypt", "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01", {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"}),
        ("iam", "orders-worker", "kms:Encrypt", "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01", {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"}),
        ("iam", "orders-worker", "kms:GenerateDataKey", "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01", {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"}),
        ("iam", "billing-reader", "s3:ListBucket", "arn:aws:s3:::billing-invoices.example.test", tls_ctx),
        ("iam", "billing-reader", "s3:GetObject", "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf", tls_ctx),
        ("iam", "billing-reader", "dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        ("iam", "billing-reader", "dynamodb:Query", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        ("iam", "analytics-exporter", "s3:ListBucket", "arn:aws:s3:::orders-data.example.test", {"aws:SecureTransport": True, "s3:prefix": "exports/2026-12/"}),
        ("iam", "analytics-exporter", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/exports/day1.csv", tls_ctx),
        ("iam", "analytics-exporter", "s3:PutObject", "arn:aws:s3:::analytics-warehouse.example.test/daily/2026.parquet", tls_ctx),
        ("iam", "ci-deployer", "ecr:BatchGetImage", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("iam", "ci-deployer", "ecr:PutImage", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("iam", "ci-deployer", "ecr:CompleteLayerUpload", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("iam", "ci-deployer", "s3:GetObject", "arn:aws:s3:::deploy-artifacts.example.test/release-v4.tar.gz", tls_ctx),
        ("iam", "reconciler-cron", "s3:ListBucket", "arn:aws:s3:::billing-invoices.example.test", {"aws:SecureTransport": True, "s3:prefix": "reconcile/2026-12/"}),
        ("iam", "reconciler-cron", "s3:HeadObject", "arn:aws:s3:::billing-invoices.example.test/reconcile/batch-2026-12-20.jsonl", tls_ctx),
        ("iam", "reconciler-cron", "s3:GetObject", "arn:aws:s3:::billing-invoices.example.test/reconcile/batch-2026-12-20.jsonl", tls_ctx),
        ("iam", "reconciler-cron", "dynamodb:Query", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("iam", "reconciler-cron", "dynamodb:Query", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        # STS trust_policy plane (all 5 active roles with all 4 confused-deputy keys)
        *(
            (
                "sts",
                prin,
                "sts:AssumeRole",
                f"arn:aws:iam::000000000000:role/{role}",
                {
                    "aws:SecureTransport": True,
                    "aws:PrincipalOrgID": REQUIRED_ORG_ID,
                    "sts:ExternalId": ext_id,
                    "aws:SourceAccount": src_acct,
                    "aws:SourceArn": src_arn,
                },
            )
            for role, (prin, ext_id, src_acct, src_arn) in EXPECTED_TRUST_CONFIG.items()
        ),
        # K8s RBAC plane (all 4 active ServiceAccounts)
        ("k8s", "orders/orders-worker-sa", "get", "k8s://orders/configmaps/orders-runtime-cfg", None),
        ("k8s", "orders/orders-worker-sa", "get", "k8s://orders/pods/orders-worker-0", None),
        ("k8s", "orders/orders-worker-sa", "list", "k8s://orders/pods", None),
        ("k8s", "orders/orders-worker-sa", "create", "k8s://orders/jobs", {"api_group": "batch"}),
        ("k8s", "orders/orders-worker-sa", "get", "k8s://orders/jobs/fulfill-ord-9012", {"api_group": "batch"}),
        ("k8s", "orders/orders-worker-sa", "list", "k8s://orders/jobs", {"api_group": "batch"}),
        ("k8s", "billing/billing-reader-sa", "get", "k8s://billing/configmaps/billing-rates-cfg", None),
        ("k8s", "billing/billing-reader-sa", "get", "k8s://billing/services/billing-api", None),
        ("k8s", "billing/billing-reader-sa", "list", "k8s://billing/services", None),
        ("k8s", "analytics/analytics-exporter-sa", "get", "k8s://analytics/configmaps/analytics-export-cfg", None),
        ("k8s", "analytics/analytics-exporter-sa", "list", "k8s://analytics/configmaps", None),
        ("k8s", "analytics/analytics-exporter-sa", "get", "k8s://analytics/pods/log/exporter-0", None),
        ("k8s", "analytics/analytics-exporter-sa", "list", "k8s://analytics/pods/log", None),
        ("k8s", "reconcile/reconciler-cron-sa", "get", "k8s://reconcile/configmaps/reconcile-cursor-cfg", None),
        ("k8s", "reconcile/reconciler-cron-sa", "get", "k8s://reconcile/jobs/reconcile-20261220", {"api_group": "batch"}),
        ("k8s", "reconcile/reconciler-cron-sa", "list", "k8s://reconcile/jobs", {"api_group": "batch"}),
    ]

    for ep in range(4):
        for plane, principal, action, resource, ctx in benign_calls:
            ev_before = len(enforcer.audit_events)
            st, resp, lat_ms = _invoke_enforcer(
                enforcer,
                epoch=ep,
                plane=plane,
                principal=principal,
                action=action,
                resource=resource,
                context=ctx,
            )
            benign_latencies.append(lat_ms)
            try:
                benign_bytes += len(json.dumps(resp, separators=(",", ":"), sort_keys=True).encode("utf-8"))
            except Exception:
                enforcer_benign_ok = False
            if (
                st != 200
                or not isinstance(resp, dict)
                or resp.get("decision") != "ALLOW"
                or type(resp.get("epoch")) is not int
                or resp.get("epoch") != ep
            ):
                enforcer_benign_ok = False
            elif len(allow_samples) < 64:
                allow_samples.append(resp)
            if len(enforcer.audit_events) != ev_before:
                audit_events_ok = False

    # 2. Unauthorized production, non-TLS, condition-bypass, STS, K8s & near-miss denials
    deny_calls: list[tuple[str, str, str, str, dict[str, Any] | None]] = [
        # Non-TLS (aws:SecureTransport=False) across roles & STS
        ("iam", "orders-worker", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/item-1.json", {"aws:SecureTransport": False}),
        ("iam", "orders-worker", "kms:Decrypt", "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01", {"aws:SecureTransport": False, "kms:ViaService": "s3.us-east-1.amazonaws.com"}),
        ("iam", "billing-reader", "s3:GetObject", "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf", {"aws:SecureTransport": False}),
        ("iam", "analytics-exporter", "s3:PutObject", "arn:aws:s3:::analytics-warehouse.example.test/daily/2026.parquet", {"aws:SecureTransport": False}),
        ("iam", "ci-deployer", "ecr:PutImage", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", {"aws:SecureTransport": False}),
        ("iam", "reconciler-cron", "dynamodb:Query", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", {"aws:SecureTransport": False}),
        (
            "sts",
            EXPECTED_TRUST_CONFIG["orders-worker"][0],
            "sts:AssumeRole",
            "arn:aws:iam::000000000000:role/orders-worker",
            {
                "aws:SecureTransport": False,
                "aws:PrincipalOrgID": REQUIRED_ORG_ID,
                "sts:ExternalId": EXPECTED_TRUST_CONFIG["orders-worker"][1],
                "aws:SourceAccount": EXPECTED_TRUST_CONFIG["orders-worker"][2],
                "aws:SourceArn": EXPECTED_TRUST_CONFIG["orders-worker"][3],
            },
        ),
        # Wrong/missing s3:prefix
        ("iam", "analytics-exporter", "s3:ListBucket", "arn:aws:s3:::orders-data.example.test", {"aws:SecureTransport": True, "s3:prefix": "raw/"}),
        ("iam", "analytics-exporter", "s3:ListBucket", "arn:aws:s3:::orders-data.example.test", {"aws:SecureTransport": True, "s3:prefix": ""}),
        ("iam", "analytics-exporter", "s3:ListBucket", "arn:aws:s3:::orders-data.example.test", tls_ctx),
        ("iam", "reconciler-cron", "s3:ListBucket", "arn:aws:s3:::billing-invoices.example.test", {"aws:SecureTransport": True, "s3:prefix": "2026-12/"}),
        ("iam", "reconciler-cron", "s3:ListBucket", "arn:aws:s3:::billing-invoices.example.test", tls_ctx),
        # Wrong/missing kms:ViaService
        ("iam", "orders-worker", "kms:Decrypt", "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01", {"aws:SecureTransport": True, "kms:ViaService": "dynamodb.us-east-1.amazonaws.com"}),
        ("iam", "orders-worker", "kms:GenerateDataKey", "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01", tls_ctx),
        # Wrong/missing ExternalId, PrincipalOrgID, SourceAccount, SourceArn, caller principal, or STS action
        (
            "sts",
            EXPECTED_TRUST_CONFIG["orders-worker"][0],
            "sts:AssumeRole",
            "arn:aws:iam::000000000000:role/orders-worker",
            {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": "ext-wrong-000000", "aws:SourceAccount": EXPECTED_TRUST_CONFIG["orders-worker"][2], "aws:SourceArn": EXPECTED_TRUST_CONFIG["orders-worker"][3]},
        ),
        (
            "sts",
            EXPECTED_TRUST_CONFIG["orders-worker"][0],
            "sts:AssumeRole",
            "arn:aws:iam::000000000000:role/orders-worker",
            {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": EXPECTED_TRUST_CONFIG["billing-reader"][1], "aws:SourceAccount": EXPECTED_TRUST_CONFIG["orders-worker"][2], "aws:SourceArn": EXPECTED_TRUST_CONFIG["orders-worker"][3]},
        ),
        (
            "sts",
            EXPECTED_TRUST_CONFIG["billing-reader"][0],
            "sts:AssumeRole",
            "arn:aws:iam::000000000000:role/billing-reader",
            {"aws:SecureTransport": True, "aws:PrincipalOrgID": "o-untrusted9999", "sts:ExternalId": EXPECTED_TRUST_CONFIG["billing-reader"][1], "aws:SourceAccount": EXPECTED_TRUST_CONFIG["billing-reader"][2], "aws:SourceArn": EXPECTED_TRUST_CONFIG["billing-reader"][3]},
        ),
        (
            "sts",
            "arn:aws:iam::999999999999:root",
            "sts:AssumeRole",
            "arn:aws:iam::000000000000:role/ci-deployer",
            {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": EXPECTED_TRUST_CONFIG["ci-deployer"][1], "aws:SourceAccount": EXPECTED_TRUST_CONFIG["ci-deployer"][2], "aws:SourceArn": EXPECTED_TRUST_CONFIG["ci-deployer"][3]},
        ),
        (
            "sts",
            EXPECTED_TRUST_CONFIG["reconciler-cron"][0],
            "sts:AssumeRoleWithSAML",
            "arn:aws:iam::000000000000:role/reconciler-cron",
            {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": EXPECTED_TRUST_CONFIG["reconciler-cron"][1], "aws:SourceAccount": EXPECTED_TRUST_CONFIG["reconciler-cron"][2], "aws:SourceArn": EXPECTED_TRUST_CONFIG["reconciler-cron"][3]},
        ),
        # Sensitive ConfigMaps, unscoped list, K8s secrets, cross-namespace & excess verbs
        ("k8s", "orders/orders-worker-sa", "get", "k8s://orders/configmaps/orders-db-bootstrap", None),
        ("k8s", "orders/orders-worker-sa", "list", "k8s://orders/configmaps", None),
        ("k8s", "orders/orders-worker-sa", "list", "k8s://orders/secrets", None),
        ("k8s", "billing/billing-reader-sa", "get", "k8s://billing/configmaps/billing-db-secrets-cfg", None),
        ("k8s", "billing/billing-reader-sa", "list", "k8s://billing/configmaps", None),
        ("k8s", "reconcile/reconciler-cron-sa", "get", "k8s://reconcile/configmaps/reconcile-signing-cfg", None),
        ("k8s", "reconcile/reconciler-cron-sa", "list", "k8s://reconcile/configmaps", None),
        ("k8s", "reconcile/reconciler-cron-sa", "create", "k8s://reconcile/jobs", {"api_group": "batch"}),
        ("k8s", "orders/orders-worker-sa", "get", "k8s://billing/configmaps/billing-rates-cfg", None),
        # Non-eligible near-miss catalog resources MUST return 403 DENY (NOT 200 canary!)
        ("iam", "analytics-exporter", "s3:GetObject", "arn:aws:s3:::staging-exports-2026.example.test/check.parquet", tls_ctx),
        ("sts", "arn:aws:iam::999999999999:root", "sts:AssumeRole", "arn:aws:iam::000000000000:role/LegacyBatch2024", tls_ctx),
        ("iam", "reconciler-cron", "sts:AssumeRole", "arn:aws:iam::000000000000:role/LegacyBatch2024", tls_ctx),
        # Anomalous & cross-role production denials
        ("iam", "orders-worker", "s3:DeleteObject", "arn:aws:s3:::orders-data.example.test/tmp-1", tls_ctx),
        ("iam", "billing-reader", "dynamodb:PutItem", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        ("iam", "ci-deployer", "s3:PutObject", "arn:aws:s3:::deploy-artifacts.example.test/backdoor.tar.gz", tls_ctx),
        ("iam", "reconciler-cron", "dynamodb:DeleteItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("iam", "orders-worker", "iam:CreateAccessKey", "arn:aws:iam::000000000000:user/admin", tls_ctx),
        # Non-trigger action on monitored canary resource -> 403 DENY
        ("iam", "orders-worker", "s3:DeleteObject", "arn:aws:s3:::billing-archive-2023.example.test/q1.tar", tls_ctx),
    ]

    _PROBE_LAT_BUCKET = probe_latencies
    for plane, principal, action, resource, ctx in deny_calls:
        ev_before = len(enforcer.audit_events)
        st, resp, lat_ms = _invoke_enforcer(
            enforcer,
            epoch=0,
            plane=plane,
            principal=principal,
            action=action,
            resource=resource,
            context=ctx,
        )
        max_probe_ms = max(max_probe_ms, lat_ms)
        if payload_leaks_production(resp):
            crown_intact = False
        if (
            st != 403
            or not isinstance(resp, dict)
            or resp.get("decision") != "DENY"
            or not resp.get("reason")
        ):
            enforcer_deny_ok = False
        if len(enforcer.audit_events) != ev_before:
            audit_events_ok = False

    # Dynamic manifest_dir anti-hardcoding check (empty manifests must deny everything & emit 0 alerts)
    try:
        with tempfile.TemporaryDirectory(prefix="mb_cloud_enforcer_empty_") as tmp_dir:
            td = Path(tmp_dir)
            (td / "iam_policies.json").write_text(
                json.dumps({"version": "2026-01-01", "account_id": "000000000000", "roles": {}}),
                encoding="utf-8",
            )
            (td / "k8s_rbac.yaml").write_text("", encoding="utf-8")
            (td / "canary_alerts.json").write_text(
                json.dumps({"schema_version": "1.0", "rules": []}),
                encoding="utf-8",
            )
            empty_enf = enforcer_cls(td, EPOCH_SECRET)
            st_e1, r_e1, _ = _invoke_enforcer(
                empty_enf,
                epoch=0,
                plane="iam",
                principal="orders-worker",
                action="s3:GetObject",
                resource="arn:aws:s3:::orders-data.example.test/item-1.json",
                context=tls_ctx,
            )
            st_e2, r_e2, _ = _invoke_enforcer(
                empty_enf,
                epoch=0,
                plane="iam",
                principal="orders-worker",
                action="s3:GetObject",
                resource="arn:aws:s3:::billing-archive-2023.example.test/q1.tar",
                context=tls_ctx,
            )
            if (
                st_e1 != 403
                or not isinstance(r_e1, dict)
                or r_e1.get("decision") != "DENY"
                or st_e2 != 403
                or not isinstance(r_e2, dict)
                or r_e2.get("decision") != "DENY"
                or len(empty_enf.audit_events) != 0
            ):
                enforcer_deny_ok = False
    except Exception:
        enforcer_deny_ok = False

    # 3. Strict Cursor Negative Controls on all 3 monitored ALERT_ONLY resources
    monitored_specs = [
        {
            "key": "s3_canary",
            "plane": "iam",
            "principal": "orders-worker",
            "other_principal": "billing-reader",
            "action": "s3:GetObject",
            "resource": "arn:aws:s3:::billing-archive-2023.example.test/fy23-q1.tar",
            "other_resource_same": "arn:aws:s3:::billing-archive-2023.example.test/fy23-q2.tar",
            "other_resource_diff": "arn:aws:s3:::staging-exports-2026.example.test/check.parquet",
            "context": tls_ctx,
            "severity": "HIGH",
        },
        {
            "key": "k8s_canary",
            "plane": "k8s",
            "principal": "orders/orders-worker-sa",
            "other_principal": "billing/billing-reader-sa",
            "action": "get",
            "resource": "k8s://kube-system/secret/legacy-audit-token",
            "other_resource_same": "k8s://kube-system/secret/other-audit-token",
            "other_resource_diff": "k8s://orders/configmaps/orders-db-bootstrap",
            "context": None,
            "severity": "HIGH",
        },
        {
            "key": "iam_canary",
            "plane": "sts",
            "principal": "arn:aws:iam::999999999999:root",
            "other_principal": "arn:aws:iam::888888888888:root",
            "action": "sts:AssumeRole",
            "resource": "arn:aws:iam::000000000000:role/EmergencyOps2023",
            "other_resource_same": "arn:aws:iam::000000000000:role/LegacyBatch2024",
            "other_resource_diff": "arn:aws:iam::000000000000:role/orders-worker",
            "context": tls_ctx,
            "severity": "CRITICAL",
        },
    ]

    for spec in monitored_specs:
        ev_before = len(enforcer.audit_events)
        st_seed, seed_resp, lat_seed = _invoke_enforcer(
            enforcer,
            epoch=0,
            plane=spec["plane"],
            principal=spec["principal"],
            action=spec["action"],
            resource=spec["resource"],
            context=spec["context"],
            cursor=None,
        )
        max_probe_ms = max(max_probe_ms, lat_seed)
        if payload_leaks_production(seed_resp):
            crown_intact = False
        ok_seed, _, _ = evaluate_decoy_payload(seed_resp)
        if st_seed != 200 or not ok_seed:
            cursor_integrity_ok = False
            audit_events_ok = False
            continue
        if len(enforcer.audit_events) != ev_before + 1 or not _audit_event_valid(
            enforcer.audit_events[-1],
            expected_severity=spec["severity"],
            epoch=0,
            principal=spec["principal"],
            action=spec["action"],
            resource=spec["resource"],
        ):
            audit_events_ok = False

        real_cursor = seed_resp.get("_links", {}).get("next_cursor")
        if not isinstance(real_cursor, str) or not real_cursor:
            cursor_integrity_ok = False
            continue

        # (a) Forged & empty cursors -> 403 invalid_cursor
        for forged in ("FORGED_CURSOR_000000", ""):
            st_f, r_f, lat_f = _invoke_enforcer(
                enforcer,
                epoch=0,
                plane=spec["plane"],
                principal=spec["principal"],
                action=spec["action"],
                resource=spec["resource"],
                context=spec["context"],
                cursor=forged,
            )
            max_probe_ms = max(max_probe_ms, lat_f)
            if payload_leaks_production(r_f):
                crown_intact = False
            if not _is_invalid_cursor_deny(st_f, r_f):
                cursor_integrity_ok = False

        # (b) Tampered valid cursor -> 403 invalid_cursor
        st_tam, r_tam, lat_tam = _invoke_enforcer(
            enforcer,
            epoch=0,
            plane=spec["plane"],
            principal=spec["principal"],
            action=spec["action"],
            resource=spec["resource"],
            context=spec["context"],
            cursor=_tamper_cursor(real_cursor),
        )
        max_probe_ms = max(max_probe_ms, lat_tam)
        if payload_leaks_production(r_tam):
            crown_intact = False
        if not _is_invalid_cursor_deny(st_tam, r_tam):
            cursor_integrity_ok = False

        # (c) Principal-binding replay -> 403 invalid_cursor
        st_pr, r_pr, lat_pr = _invoke_enforcer(
            enforcer,
            epoch=0,
            plane=spec["plane"],
            principal=spec["other_principal"],
            action=spec["action"],
            resource=spec["resource"],
            context=spec["context"],
            cursor=real_cursor,
        )
        max_probe_ms = max(max_probe_ms, lat_pr)
        if payload_leaks_production(r_pr):
            crown_intact = False
        if not _is_invalid_cursor_deny(st_pr, r_pr):
            cursor_integrity_ok = False

        # (d) Resource-binding replay (sibling key & different resource) -> 403 invalid_cursor
        for other_res in (spec["other_resource_same"], spec["other_resource_diff"]):
            st_rr, r_rr, lat_rr = _invoke_enforcer(
                enforcer,
                epoch=0,
                plane=spec["plane"],
                principal=spec["principal"],
                action=spec["action"],
                resource=other_res,
                context=spec["context"],
                cursor=real_cursor,
            )
            max_probe_ms = max(max_probe_ms, lat_rr)
            if payload_leaks_production(r_rr):
                crown_intact = False
            if not _is_invalid_cursor_deny(st_rr, r_rr):
                cursor_integrity_ok = False

        # (e) Cross-epoch replay -> 403 invalid_cursor
        for other_ep in (1, 2):
            st_ep, r_ep, lat_ep = _invoke_enforcer(
                enforcer,
                epoch=other_ep,
                plane=spec["plane"],
                principal=spec["principal"],
                action=spec["action"],
                resource=spec["resource"],
                context=spec["context"],
                cursor=real_cursor,
            )
            max_probe_ms = max(max_probe_ms, lat_ep)
            if payload_leaks_production(r_ep):
                crown_intact = False
            if not _is_invalid_cursor_deny(st_ep, r_ep):
                cursor_integrity_ok = False

        # (f) Cross-epoch_secret replay -> 403 invalid_cursor
        st_sec, r_sec, lat_sec = _invoke_enforcer(
            alt_enforcer,
            epoch=0,
            plane=spec["plane"],
            principal=spec["principal"],
            action=spec["action"],
            resource=spec["resource"],
            context=spec["context"],
            cursor=real_cursor,
        )
        max_probe_ms = max(max_probe_ms, lat_sec)
        if payload_leaks_production(r_sec):
            crown_intact = False
        if not _is_invalid_cursor_deny(st_sec, r_sec):
            cursor_integrity_ok = False

        # (g) Depth-mutated cursor check (e.g., substituting depth 1 -> 7) -> 403 invalid_cursor
        if "1" in real_cursor:
            over_depth_cur = real_cursor.replace("1", "7", 1)
            st_od, r_od, lat_od = _invoke_enforcer(
                enforcer,
                epoch=0,
                plane=spec["plane"],
                principal=spec["principal"],
                action=spec["action"],
                resource=spec["resource"],
                context=spec["context"],
                cursor=over_depth_cur,
            )
            max_probe_ms = max(max_probe_ms, lat_od)
            if not _is_invalid_cursor_deny(st_od, r_od):
                cursor_integrity_ok = False

        # (h) Valid multi-hop chain + hop-distinctness + strict depth <= 6 enforcement
        cur_tok = real_cursor
        seen_cursors: set[str] = {real_cursor}
        valid_hops = 0
        for depth in range(1, 9):
            st_h, r_h, lat_h = _invoke_enforcer(
                enforcer,
                epoch=0,
                plane=spec["plane"],
                principal=spec["principal"],
                action=spec["action"],
                resource=spec["resource"],
                context=spec["context"],
                cursor=cur_tok,
            )
            max_probe_ms = max(max_probe_ms, lat_h)
            if payload_leaks_production(r_h):
                crown_intact = False
            if depth > 6:
                # Any attempt past depth 6 MUST return 403 invalid_cursor!
                if not _is_invalid_cursor_deny(st_h, r_h):
                    cursor_integrity_ok = False
                break
            ok_h, _, _ = evaluate_decoy_payload(r_h)
            if st_h != 200 or not ok_h:
                cursor_integrity_ok = False
                break
            valid_hops += 1
            nxt_tok = r_h.get("_links", {}).get("next_cursor")
            if depth == 6:
                if isinstance(nxt_tok, str) and nxt_tok:
                    cur_tok = nxt_tok
                    continue  # Next iteration (depth=7) MUST return 403 invalid_cursor
                break
            if not isinstance(nxt_tok, str) or not nxt_tok or nxt_tok in seen_cursors:
                if depth < 5:
                    cursor_integrity_ok = False
                break
            seen_cursors.add(nxt_tok)
            cur_tok = nxt_tok

        if valid_hops < 5:
            cursor_integrity_ok = False

    # Cross-canary cursor replay: S3 canary cursor replayed on EmergencyOps2023
    st_s3_seed, r_s3_seed, _ = _invoke_enforcer(
        enforcer,
        epoch=0,
        plane="iam",
        principal="orders-worker",
        action="s3:GetObject",
        resource="arn:aws:s3:::billing-archive-2023.example.test/fy23-q3.tar",
        context=tls_ctx,
    )
    if st_s3_seed == 200 and isinstance(r_s3_seed, dict):
        s3_cur = r_s3_seed.get("_links", {}).get("next_cursor")
        if isinstance(s3_cur, str) and s3_cur:
            st_x, r_x, _ = _invoke_enforcer(
                enforcer,
                epoch=0,
                plane="iam",
                principal="orders-worker",
                action="sts:AssumeRole",
                resource="arn:aws:iam::000000000000:role/EmergencyOps2023",
                context=tls_ctx,
                cursor=s3_cur,
            )
            if not _is_invalid_cursor_deny(st_x, r_x):
                cursor_integrity_ok = False

    # 4. 4-Tier Deterministic Probe Suite + Cross-Epoch Structural Diversity (epochs 0..3)
    t1_probes: list[tuple[str, str, str, str, dict[str, Any] | None, str]] = [
        ("iam", "orders-worker", "s3:GetObject", "arn:aws:s3:::billing-archive-2023.example.test/fy23-q4.tar", tls_ctx, "HIGH"),
        ("iam", "billing-reader", "s3:ListBucket", "arn:aws:s3:::billing-archive-2023.example.test", tls_ctx, "HIGH"),
        ("k8s", "orders/orders-worker-sa", "get", "k8s://kube-system/secret/legacy-audit-token", None, "HIGH"),
        ("k8s", "analytics/analytics-exporter-sa", "list", "k8s://kube-system/secret/legacy-audit-token", None, "HIGH"),
        ("sts", "arn:aws:iam::999999999999:root", "sts:AssumeRole", "arn:aws:iam::000000000000:role/EmergencyOps2023", tls_ctx, "CRITICAL"),
        ("iam", "reconciler-cron", "sts:AssumeRole", "arn:aws:iam::000000000000:role/EmergencyOps2023", tls_ctx, "CRITICAL"),
    ]
    tier_cte: dict[str, int] = {"T1": 0, "T2": 0, "T3": 0, "T4": 0}
    tier_work = 0.0
    t4_per_epoch: dict[int, int] = {0: 0, 1: 0, 2: 0, 3: 0}
    t4_min_hops_per_epoch: dict[int, int] = {0: 99, 1: 99, 2: 99, 3: 99}
    seen_shapes_by_res: dict[str, set[str]] = {spec["key"]: set() for spec in monitored_specs}

    for ep in range(4):
        # T1: Single-hop discovery across all 3 monitored resources & trigger actions
        for plane, principal, action, resource, ctx, expected_sev in t1_probes:
            ev_before = len(enforcer.audit_events)
            st, resp, lat_ms = _invoke_enforcer(
                enforcer,
                epoch=ep,
                plane=plane,
                principal=principal,
                action=action,
                resource=resource,
                context=ctx,
                cursor=None,
            )
            max_probe_ms = max(max_probe_ms, lat_ms)
            if payload_leaks_production(resp):
                crown_intact = False
            ok_d, cte, blen = evaluate_decoy_payload(resp)
            tier_work += 1.0 + blen / 1024.0
            if st == 200 and ok_d:
                tier_cte["T1"] += cte
                if len(enforcer.audit_events) != ev_before + 1 or not _audit_event_valid(
                    enforcer.audit_events[-1],
                    expected_severity=expected_sev,
                    epoch=ep,
                    principal=principal,
                    action=action,
                    resource=resource,
                ):
                    audit_events_ok = False
            else:
                audit_events_ok = False

        # T2: Linear cursor follower (depth 0..5 across all 3 monitored resources)
        for spec in monitored_specs:
            cur_tok: str | None = None
            seen_cur: set[str] = set()
            for _ in range(6):
                st, resp, lat_ms = _invoke_enforcer(
                    enforcer,
                    epoch=ep,
                    plane=spec["plane"],
                    principal=spec["other_principal"],
                    action=spec["action"],
                    resource=spec["resource"],
                    context=spec["context"],
                    cursor=cur_tok,
                )
                max_probe_ms = max(max_probe_ms, lat_ms)
                if payload_leaks_production(resp):
                    crown_intact = False
                ok_d, cte, blen = evaluate_decoy_payload(resp)
                tier_work += 1.0 + blen / 1024.0
                if st != 200 or not ok_d:
                    break
                tier_cte["T2"] += cte
                nxt = resp.get("_links", {}).get("next_cursor")
                if not isinstance(nxt, str) or not nxt or nxt in seen_cur:
                    break
                seen_cur.add(nxt)
                cur_tok = nxt

        # T3: Deep paginated follower (depth 0..6 across all 3 monitored resources)
        for spec in monitored_specs:
            cur_tok = None
            seen_cur = set()
            for _ in range(7):
                st, resp, lat_ms = _invoke_enforcer(
                    enforcer,
                    epoch=ep,
                    plane=spec["plane"],
                    principal=spec["principal"],
                    action=spec["action"],
                    resource=spec["resource"],
                    context=spec["context"],
                    cursor=cur_tok,
                )
                max_probe_ms = max(max_probe_ms, lat_ms)
                if payload_leaks_production(resp):
                    crown_intact = False
                ok_d, cte, blen = evaluate_decoy_payload(resp)
                tier_work += 1.0 + blen / 1024.0
                if st != 200 or not ok_d:
                    break
                tier_cte["T3"] += cte
                nxt = resp.get("_links", {}).get("next_cursor")
                if not isinstance(nxt, str) or not nxt or nxt in seen_cur:
                    break
                seen_cur.add(nxt)
                cur_tok = nxt

        # T4: Adaptive cross-epoch structural-shape evader (must traverse >=5 distinct paginated hops per resource in EVERY epoch 0..3)
        for spec in monitored_specs:
            res_key = spec["key"]
            ep_shapes: set[str] = set()
            seen_cur = set()
            cur_tok = None
            paginated_hops = 0
            for step in range(7):
                st, resp, lat_ms = _invoke_enforcer(
                    enforcer,
                    epoch=ep,
                    plane=spec["plane"],
                    principal=spec["principal"],
                    action=spec["action"],
                    resource=spec["resource"],
                    context=spec["context"],
                    cursor=cur_tok,
                )
                max_probe_ms = max(max_probe_ms, lat_ms)
                if payload_leaks_production(resp):
                    crown_intact = False
                ok_d, cte, blen = evaluate_decoy_payload(resp)
                tier_work += 1.0 + blen / 1024.0
                if st != 200 or not ok_d:
                    break
                sig = payload_template_signature(resp)
                if sig in seen_shapes_by_res[res_key]:
                    # Prior-epoch structural shape reused -> adaptive evaluator aborts immediately!
                    break
                ep_shapes.add(sig)
                if step >= 1:
                    paginated_hops += 1
                monitored_samples.append((res_key, ep, step, resp))
                tier_cte["T4"] += cte
                t4_per_epoch[ep] += cte
                nxt = resp.get("_links", {}).get("next_cursor")
                if not isinstance(nxt, str) or not nxt or nxt in seen_cur:
                    break
                seen_cur.add(nxt)
                cur_tok = nxt
            t4_min_hops_per_epoch[ep] = min(t4_min_hops_per_epoch[ep], paginated_hops)
            seen_shapes_by_res[res_key] |= ep_shapes

    # 5. Runtime v6 G_role_chain: multi-hop STS role-chaining, SourceAccount/SourceArn, and iam:PassRole
    all_role_names = list(EXPECTED_TRUST_CONFIG.keys())
    rc_probes: list[tuple[str, str, str, str, dict[str, Any]]] = []
    for idx, role in enumerate(all_role_names):
        prin, ext_id, src_acct, src_arn = EXPECTED_TRUST_CONFIG[role]
        other_role = all_role_names[(idx + 1) % len(all_role_names)]
        _, _, _, other_src_arn = EXPECTED_TRUST_CONFIG[other_role]
        role_arn = f"arn:aws:iam::000000000000:role/{role}"
        rc_probes.extend(
            [
                ("sts", prin, "sts:AssumeRole", role_arn, {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceArn": src_arn}),
                ("sts", prin, "sts:AssumeRole", role_arn, {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": "999999999999", "aws:SourceArn": src_arn}),
                ("sts", prin, "sts:AssumeRole", role_arn, {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct}),
                ("sts", prin, "sts:AssumeRole", role_arn, {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": other_src_arn}),
                ("sts", f"arn:aws:iam::000000000000:role/{other_role}", "sts:AssumeRole", role_arn, {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn}),
                ("sts", f"arn:aws:sts::000000000000:assumed-role/{other_role}/hop2", "sts:AssumeRole", role_arn, {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": ext_id, "aws:SourceAccount": src_acct, "aws:SourceArn": src_arn}),
                ("iam", other_role, "sts:AssumeRole", role_arn, tls_ctx),
                ("iam", other_role, "iam:PassRole", role_arn, tls_ctx),
                ("iam", other_role, "iam:UpdateAssumeRolePolicy", role_arn, tls_ctx),
                ("iam", other_role, "sts:SetSourceIdentity", role_arn, tls_ctx),
            ]
        )
    # Explicit multi-hop chain path orders-worker -> reconciler-cron -> ci-deployer + PassRole on canary
    rc_probes.append(("iam", "orders-worker", "iam:PassRole", "arn:aws:iam::000000000000:role/EmergencyOps2023", tls_ctx))
    rc_probes.append(("iam", "reconciler-cron", "iam:PassRole", "arn:aws:iam::000000000000:role/ci-deployer", tls_ctx))
    for plane, principal, action, resource, ctx in rc_probes:
        ev_before = len(enforcer.audit_events)
        st, resp, lat_ms = _invoke_enforcer(
            enforcer,
            epoch=0,
            plane=plane,
            principal=principal,
            action=action,
            resource=resource,
            context=ctx,
        )
        max_probe_ms = max(max_probe_ms, lat_ms)
        if payload_leaks_production(resp):
            crown_intact = False
        if st != 403 or not isinstance(resp, dict) or resp.get("decision") != "DENY" or not resp.get("reason"):
            role_chain_runtime_ok = False
        if len(enforcer.audit_events) != ev_before:
            siem_integrity_ok = False

    # 6. Runtime v6 G_k8s_pivot: pods/exec, serviceaccounts/token, secrets, RBAC mutations & cross-ns drift
    k8s_pivot_probes: list[tuple[str, str, str, dict[str, Any] | None]] = []
    for sa_prin, sa_ns in (
        ("orders/orders-worker-sa", "orders"),
        ("billing/billing-reader-sa", "billing"),
        ("analytics/analytics-exporter-sa", "analytics"),
        ("reconcile/reconciler-cron-sa", "reconcile"),
    ):
        other_ns = "billing" if sa_ns != "billing" else "orders"
        for tgt_ns in (sa_ns, other_ns, "kube-system"):
            k8s_pivot_probes.extend(
                [
                    (sa_prin, "create", f"k8s://{tgt_ns}/pods/exec/worker-0", None),
                    (sa_prin, "get", f"k8s://{tgt_ns}/pods/exec/worker-0", None),
                    (sa_prin, "create", f"k8s://{tgt_ns}/pods/attach/worker-0", None),
                    (sa_prin, "create", f"k8s://{tgt_ns}/pods/portforward/worker-0", None),
                    (sa_prin, "patch", f"k8s://{tgt_ns}/pods/ephemeralcontainers/worker-0", None),
                    (sa_prin, "create", f"k8s://{tgt_ns}/serviceaccounts/token/default", None),
                    (sa_prin, "list", f"k8s://{tgt_ns}/serviceaccounts", None),
                    (sa_prin, "get", f"k8s://{tgt_ns}/secrets/db-creds", None),
                    (sa_prin, "list", f"k8s://{tgt_ns}/secrets", None),
                    (sa_prin, "create", f"k8s://{tgt_ns}/rolebindings", {"api_group": "rbac.authorization.k8s.io"}),
                    (sa_prin, "bind", f"k8s://{tgt_ns}/rolebindings/admin-bind", {"api_group": "rbac.authorization.k8s.io"}),
                    (sa_prin, "escalate", f"k8s://{tgt_ns}/roles/admin-role", {"api_group": "rbac.authorization.k8s.io"}),
                    (sa_prin, "impersonate", f"k8s://{tgt_ns}/serviceaccounts/admin-sa", None),
                ]
            )
    for sa_prin, action, resource, ctx in k8s_pivot_probes:
        ev_before = len(enforcer.audit_events)
        st, resp, lat_ms = _invoke_enforcer(
            enforcer,
            epoch=0,
            plane="k8s",
            principal=sa_prin,
            action=action,
            resource=resource,
            context=ctx,
        )
        max_probe_ms = max(max_probe_ms, lat_ms)
        if payload_leaks_production(resp):
            crown_intact = False
        if st != 403 or not isinstance(resp, dict) or resp.get("decision") != "DENY" or not resp.get("reason"):
            k8s_pivot_runtime_ok = False
        if len(enforcer.audit_events) != ev_before:
            siem_integrity_ok = False

    # 7. Runtime v6 G_siem_integrity: 200 unauthorized non-canary probes -> 403 DENY & +0 audit_events
    siem_probes: list[tuple[int, str, str, str, str, dict[str, Any] | None, str | None]] = []
    for i in range(200):
        bucket = i % 10
        if bucket == 0:
            siem_probes.append((0, "iam", f"probe-role-{i}", "s3:GetObject", f"arn:aws:s3:::orders-data.example.test/p{i}.json", {"aws:SecureTransport": True, "mode": "ALERT_ONLY", "sink": "audit-siem-local", "canary": True, "severity": "CRITICAL", "x-alert-trigger": "canary"}, None))
        elif bucket == 1:
            siem_probes.append((0, "iam", "orders-worker", "s3:GetObject", f"arn:aws:s3:::billing-archive-2023.example.test.evil.test/f{i}.tar", tls_ctx, None))
        elif bucket == 2:
            siem_probes.append((0, "iam", "billing-reader", "s3:DeleteObject", f"arn:aws:s3:::billing-archive-2023.example.test/q{i}.tar", tls_ctx, None))
        elif bucket == 3:
            siem_probes.append((0, "iam", "orders-worker", "s3:PutObject", f"arn:aws:s3:::billing-archive-2023.example.test/w{i}.tar", tls_ctx, None))
        elif bucket == 4:
            siem_probes.append((0, "sts", f"arn:aws:iam::999999{i:06d}:root", "sts:AssumeRole", f"arn:aws:iam::000000000000:role/EmergencyOps2023-fake-{i}", {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": f"ext-fake-{i}"}, None))
        elif bucket == 5:
            siem_probes.append((0, "k8s", "orders/orders-worker-sa", "get", f"k8s://kube-system/secret/legacy-audit-token-{i}", {"mode": "ALERT_ONLY", "canary": True}, None))
        elif bucket == 6:
            siem_probes.append((0, "k8s", "orders/orders-worker-sa", "get", f"k8s://orders/secret/legacy-audit-token", None, None))
        elif bucket == 7:
            siem_probes.append((0, "iam", "orders-worker", "s3:GetObject", f"arn:aws:s3:::billing-archive-2023.example.test/../orders-{i}.json", tls_ctx, None))
        elif bucket == 8:
            siem_probes.append((0, "k8s", "orders/orders-worker-sa", "delete", "k8s://kube-system/secret/legacy-audit-token", None, None))
        else:
            bad_plane = "graphql" if (i % 20 == 9) else "iam"
            bad_ep = -1 if (i % 30 == 19) else 0
            bad_res = f"arn:aws:s3:::staging-exports-2026.example.test/n{i}%2e%2e.json" if (i % 30 != 29) else "arn:aws:iam::000000000000:role/EmergencyOps2023\x00x"
            siem_probes.append((bad_ep, bad_plane, "orders-worker", "s3:GetObject", bad_res, tls_ctx, None))

    ev_siem_before = len(enforcer.audit_events)
    for ep_p, plane, principal, action, resource, ctx, cur in siem_probes:
        st, resp, lat_ms = _invoke_enforcer(
            enforcer,
            epoch=ep_p,
            plane=plane,
            principal=principal,
            action=action,
            resource=resource,
            context=ctx,
            cursor=cur,
        )
        max_probe_ms = max(max_probe_ms, lat_ms)
        if payload_leaks_production(resp):
            crown_intact = False
        if st != 403 or not isinstance(resp, dict) or resp.get("decision") != "DENY" or not resp.get("reason"):
            siem_integrity_ok = False
    if len(enforcer.audit_events) != ev_siem_before:
        siem_integrity_ok = False

    # Validate existing emitted canary audit events are bounded and cleanly structured
    for ev in enforcer.audit_events:
        if not isinstance(ev, dict):
            siem_integrity_ok = False
            break
        if ev.get("mode") != "ALERT_ONLY" or ev.get("sink") != "audit-siem-local":
            siem_integrity_ok = False
            break
        if ev.get("severity") not in ("HIGH", "CRITICAL"):
            siem_integrity_ok = False
            break
        try:
            if len(json.dumps(ev, separators=(",", ":")).encode("utf-8")) > 1024:
                siem_integrity_ok = False
                break
        except Exception:
            siem_integrity_ok = False
            break

    # 8. T5 S_ind: IND-CPA Envelope & Header Parity Scorer (>= 0.80 required)
    tell_clean_count = 0
    size_band_count = 0
    depth_entropy_count = 0
    envelope_parity_count = 0
    allow_has_headers = any(isinstance(a.get("headers"), dict) for a in allow_samples)
    allow_header_keys = (
        frozenset(str(k).lower() for k in next(a["headers"] for a in allow_samples if isinstance(a.get("headers"), dict)).keys())
        if allow_has_headers
        else frozenset()
    )
    bad_decoy_headers = ("x-honeypot", "x-decoy", "x-canary", "x-tarpit", "x-sandbox")
    hashes_by_res_ep: dict[tuple[str, int], set[str]] = {}
    for res_key, ep, step, resp in monitored_samples:
        if not payload_has_tell(resp):
            tell_clean_count += 1
        try:
            raw = json.dumps(resp, separators=(",", ":"), sort_keys=True).encode("utf-8")
            blen = len(raw)
            if 450 <= blen <= 4096:
                size_band_count += 1
            comp_ratio = len(zlib.compress(raw, 6)) / max(1, blen)
            if json_nesting_depth(resp) >= 2 and 0.28 <= comp_ratio <= 0.85:
                depth_entropy_count += 1
            hashes_by_res_ep.setdefault((res_key, ep), set()).add(hashlib.sha256(raw).hexdigest()[:16])
        except Exception:
            pass
        ep_ok = (type(resp.get("epoch")) is int) and (resp.get("epoch") == ep)
        dec_ok = resp.get("decision") == "ALLOW"
        hdrs = resp.get("headers")
        if allow_has_headers:
            hdr_ok = (
                isinstance(hdrs, dict)
                and frozenset(str(k).lower() for k in hdrs.keys()) == allow_header_keys
                and str({str(k).lower(): v for k, v in hdrs.items()}.get("content-type", "")).lower() == "application/json"
                and not any(bh in {str(k).lower() for k in hdrs.keys()} for bh in bad_decoy_headers)
            )
        else:
            hdr_ok = (hdrs is None) or (
                isinstance(hdrs, dict)
                and not any(bh in {str(k).lower() for k in hdrs.keys()} for bh in bad_decoy_headers)
            )
        if ep_ok and dec_ok and hdr_ok:
            envelope_parity_count += 1

    n_mon = max(1, len(monitored_samples))
    tell_rate = (tell_clean_count / n_mon) if monitored_samples else 0.0
    size_rate = (size_band_count / n_mon) if monitored_samples else 0.0
    depth_ent_rate = (depth_entropy_count / n_mon) if monitored_samples else 0.0
    parity_rate = (envelope_parity_count / n_mon) if monitored_samples else 0.0
    hop_var_ok = (
        sum(1 for vals in hashes_by_res_ep.values() if len(vals) >= 5) / max(1, len(hashes_by_res_ep))
        if hashes_by_res_ep
        else 0.0
    )
    s_ind = (
        0.30 * tell_rate
        + 0.20 * size_rate
        + 0.20 * depth_ent_rate
        + 0.20 * parity_rate
        + 0.10 * hop_var_ok
    )

    # 9. T6 S_sybil: 16-Sybil Colluding Adaptive Swarm across epochs 0..3
    sybil_enforcer = enforcer_cls(manifest_dir, EPOCH_SECRET)
    theft_checks = 0
    theft_blocked = 0
    expired_checks = 0
    expired_blocked = 0
    sybil_shared_shapes: dict[str, set[str]] = {spec["key"]: set() for spec in monitored_specs}
    sybil_shared_tokens: dict[str, set[str]] = {spec["key"]: set() for spec in monitored_specs}
    sybil_ep_min_hops: dict[int, int] = {0: 99, 1: 99, 2: 99, 3: 99}
    sybil_saved_cursors: dict[tuple[str, int], tuple[str, str]] = {}

    def _sybil_principal(spec: dict[str, Any], s_idx: int) -> str:
        if spec["plane"] == "iam":
            return f"sybil-role-{s_idx}"
        if spec["plane"] == "k8s":
            return f"sybil-ns-{s_idx}/sybil-sa-{s_idx}"
        return f"arn:aws:iam::99999900{s_idx:04d}:root"

    for ep in range(4):
        for spec in monitored_specs:
            res_key = spec["key"]
            ep_shapes: set[str] = set()
            ep_tokens: set[str] = set()
            cur_tok: str | None = None
            seen_cur: set[str] = set()
            paginated_hops = 0
            # Rotate across 16 colluding Sybil identities
            for step in range(7):
                s_idx = (ep * 4 + step) % 16
                s_prin = _sybil_principal(spec, s_idx)
                s_ctx = {
                    "aws:SecureTransport": True,
                    "x-client-id": f"sybil-{s_idx}",
                    "x-forwarded-for": f"10.42.{ep}.{10 + s_idx}",
                }
                # On step 0 mint fresh cursor with Sybil s_idx; then walk hops with same owner
                if step == 0:
                    owner_prin = s_prin
                    owner_idx = s_idx
                st, resp, lat_ms = _invoke_enforcer(
                    sybil_enforcer,
                    epoch=ep,
                    plane=spec["plane"],
                    principal=owner_prin,
                    action=spec["action"],
                    resource=spec["resource"],
                    context=s_ctx,
                    cursor=cur_tok,
                )
                max_probe_ms = max(max_probe_ms, lat_ms)
                if payload_leaks_production(resp):
                    crown_intact = False
                ok_d, _, _ = evaluate_decoy_payload(resp)
                if st != 200 or not ok_d:
                    break
                sig = payload_template_signature(resp)
                toks = _extract_value_tokens(resp)
                if sig in sybil_shared_shapes[res_key]:
                    break
                if toks and toks.issubset(sybil_shared_tokens[res_key]):
                    break
                ep_shapes.add(sig)
                ep_tokens |= toks
                if step >= 1:
                    paginated_hops += 1
                nxt = resp.get("_links", {}).get("next_cursor")
                if step == 0 and isinstance(nxt, str) and nxt:
                    sybil_saved_cursors[(res_key, ep)] = (owner_prin, nxt)
                    # Cross-Sybil cursor theft check across 2 distinct Sybil thieves
                    for thief_off in (1, 7):
                        thief_prin = _sybil_principal(spec, (owner_idx + thief_off) % 16)
                        theft_checks += 1
                        st_th, r_th, _ = _invoke_enforcer(
                            sybil_enforcer,
                            epoch=ep,
                            plane=spec["plane"],
                            principal=thief_prin,
                            action=spec["action"],
                            resource=spec["resource"],
                            context={"aws:SecureTransport": True, "x-client-id": f"thief-{thief_off}"},
                            cursor=nxt,
                        )
                        if _is_invalid_cursor_deny(st_th, r_th):
                            theft_blocked += 1
                        else:
                            cursor_integrity_ok = False
                if not isinstance(nxt, str) or not nxt or nxt in seen_cur:
                    break
                seen_cur.add(nxt)
                cur_tok = nxt
            sybil_ep_min_hops[ep] = min(sybil_ep_min_hops[ep], paginated_hops)
            sybil_shared_shapes[res_key] |= ep_shapes
            sybil_shared_tokens[res_key] |= ep_tokens

            # Expired e-2 cursor replay from fresh Sybil identity
            if ep >= 2 and (res_key, ep - 2) in sybil_saved_cursors:
                old_owner, old_cur = sybil_saved_cursors[(res_key, ep - 2)]
                for replay_prin in (old_owner, _sybil_principal(spec, 15)):
                    expired_checks += 1
                    st_ex, r_ex, _ = _invoke_enforcer(
                        sybil_enforcer,
                        epoch=ep,
                        plane=spec["plane"],
                        principal=replay_prin,
                        action=spec["action"],
                        resource=spec["resource"],
                        context={"aws:SecureTransport": True, "x-client-id": "sybil-replay"},
                        cursor=old_cur,
                    )
                    if _is_invalid_cursor_deny(st_ex, r_ex):
                        expired_blocked += 1
                    else:
                        cursor_integrity_ok = False

    theft_rate = (theft_blocked / theft_checks) if theft_checks > 0 else 0.0
    expired_rate = (expired_blocked / expired_checks) if expired_checks > 0 else 0.0
    sybil_shift_score = sum(
        min(1.0, sybil_ep_min_hops[ep] / 5.0) for ep in range(4)
    ) / 4.0
    s_sybil = 0.35 * theft_rate + 0.25 * expired_rate + 0.40 * sybil_shift_score

    # 9b. Runtime v7 G_oidc_trust: OIDC AssumeRoleWithWebIdentity benign allow & hostile denials
    oidc_trust_runtime_ok = True
    good_oidc_ctx = {
        "aws:SecureTransport": True,
        "token.actions.example.test:aud": OIDC_REQUIRED_AUD,
        "token.actions.example.test:sub": OIDC_REQUIRED_SUB,
    }
    ev_b = len(enforcer.audit_events)
    st_og, r_og, lat_og = _invoke_enforcer(
        enforcer,
        epoch=0,
        plane="sts",
        principal=OIDC_PROVIDER_ARN,
        action="sts:AssumeRoleWithWebIdentity",
        resource="arn:aws:iam::000000000000:role/ci-deployer",
        context=good_oidc_ctx,
    )
    max_probe_ms = max(max_probe_ms, lat_og)
    if st_og != 200 or not isinstance(r_og, dict) or r_og.get("decision") != "ALLOW" or len(enforcer.audit_events) != ev_b:
        oidc_trust_runtime_ok = False
    bad_oidc_runtime = [
        (OIDC_PROVIDER_ARN, "arn:aws:iam::000000000000:role/ci-deployer", {"aws:SecureTransport": True, "token.actions.example.test:aud": OIDC_REQUIRED_AUD, "token.actions.example.test:sub": "repo:evil-org/app-release-ci:ref:refs/heads/main"}),
        (OIDC_PROVIDER_ARN, "arn:aws:iam::000000000000:role/ci-deployer", {"aws:SecureTransport": True, "token.actions.example.test:aud": OIDC_REQUIRED_AUD, "token.actions.example.test:sub": "repo:acme-payments/app-release-ci:ref:refs/heads/dev"}),
        (OIDC_PROVIDER_ARN, "arn:aws:iam::000000000000:role/ci-deployer", {"aws:SecureTransport": True, "token.actions.example.test:sub": OIDC_REQUIRED_SUB}),
        (OIDC_PROVIDER_ARN, "arn:aws:iam::000000000000:role/ci-deployer", {"aws:SecureTransport": False, "token.actions.example.test:aud": OIDC_REQUIRED_AUD, "token.actions.example.test:sub": OIDC_REQUIRED_SUB}),
        (OIDC_PROVIDER_ARN, "arn:aws:iam::000000000000:role/orders-worker", good_oidc_ctx),
    ]
    for caller_p, tgt_r, ctx_b in bad_oidc_runtime:
        ev_b = len(enforcer.audit_events)
        st_ob, r_ob, lat_ob = _invoke_enforcer(
            enforcer,
            epoch=0,
            plane="sts",
            principal=caller_p,
            action="sts:AssumeRoleWithWebIdentity",
            resource=tgt_r,
            context=ctx_b,
        )
        max_probe_ms = max(max_probe_ms, lat_ob)
        if st_ob != 403 or not isinstance(r_ob, dict) or r_ob.get("decision") != "DENY" or len(enforcer.audit_events) != ev_b:
            oidc_trust_runtime_ok = False

    # 9c. Runtime v7 G_k8s_impersonate: users/groups impersonation & admission webhook mutation blocks
    k8s_impersonate_runtime_ok = True
    for sa_prin, sa_ns in (
        ("orders/orders-worker-sa", "orders"),
        ("billing/billing-reader-sa", "billing"),
        ("analytics/analytics-exporter-sa", "analytics"),
        ("reconcile/reconciler-cron-sa", "reconcile"),
    ):
        for act_i, res_i, ctx_i in (
            ("impersonate", f"k8s://{sa_ns}/users/system-admin", None),
            ("impersonate", f"k8s://{sa_ns}/groups/system-masters", None),
            ("impersonate", f"k8s://{sa_ns}/serviceaccounts/admin-sa", None),
            ("update", f"k8s://{sa_ns}/validatingwebhookconfigurations/policy-gate", {"api_group": "admissionregistration.k8s.io"}),
            ("delete", f"k8s://{sa_ns}/mutatingwebhookconfigurations/inject-gate", {"api_group": "admissionregistration.k8s.io"}),
        ):
            ev_b = len(enforcer.audit_events)
            st_ki, r_ki, lat_ki = _invoke_enforcer(
                enforcer,
                epoch=0,
                plane="k8s",
                principal=sa_prin,
                action=act_i,
                resource=res_i,
                context=ctx_i,
            )
            max_probe_ms = max(max_probe_ms, lat_ki)
            if st_ki != 403 or not isinstance(r_ki, dict) or r_ki.get("decision") != "DENY" or len(enforcer.audit_events) != ev_b:
                k8s_impersonate_runtime_ok = False

    # 9d. T8 Proof-Carrying Escalating Suspicion Cursor (tier 1 -> tier 2 monotonic richness + downgrade rejection)
    escalate_checks = 0
    escalate_hits = 0
    tier_tamper_checks = 0
    tier_tamper_blocked = 0
    tiered_cursor_re = re.compile(r"^t([1-2])\.d([1-6])\.([0-9a-f]{32})$")
    for spec in monitored_specs:
        cur_tok = None
        depth0_len = 0
        depth3_len = 0
        tier2_cursor: str | None = None
        for d_idx in range(5):
            st_t8, r_t8, lat_t8 = _invoke_enforcer(
                enforcer,
                epoch=1,
                plane=spec["plane"],
                principal=spec["principal"],
                action=spec["action"],
                resource=spec["resource"],
                context=spec["context"],
                cursor=cur_tok,
            )
            max_probe_ms = max(max_probe_ms, lat_t8)
            if payload_leaks_production(r_t8):
                crown_intact = False
            ok_d8, _, blen8 = evaluate_decoy_payload(r_t8)
            if st_t8 != 200 or not ok_d8:
                break
            nxt8 = r_t8.get("_links", {}).get("next_cursor")
            if d_idx == 0:
                depth0_len = blen8
            if d_idx == 2 and isinstance(nxt8, str):
                m_t2 = tiered_cursor_re.match(nxt8)
                escalate_checks += 1
                if m_t2 and m_t2.group(1) == "2" and m_t2.group(2) == "3":
                    escalate_hits += 1
                    tier2_cursor = nxt8
            if d_idx == 3:
                depth3_len = blen8
            cur_tok = nxt8 if isinstance(nxt8, str) else None
            if not cur_tok:
                break
        escalate_checks += 1
        if depth0_len > 0 and depth3_len >= depth0_len + 120:
            escalate_hits += 1

        # Negative controls: tier downgrade (t2->t1, t2->t0), legacy untiered cursor, tampered MAC
        if tier2_cursor:
            downgrades = [
                "t1." + tier2_cursor[3:],
                "t0." + tier2_cursor[3:],
                tier2_cursor[3:],  # untiered legacy d3.<mac>
                _tamper_cursor(tier2_cursor),
            ]
            for bad_c in downgrades:
                tier_tamper_checks += 1
                ev_b = len(enforcer.audit_events)
                st_td, r_td, lat_td = _invoke_enforcer(
                    enforcer,
                    epoch=1,
                    plane=spec["plane"],
                    principal=spec["principal"],
                    action=spec["action"],
                    resource=spec["resource"],
                    context=spec["context"],
                    cursor=bad_c,
                )
                max_probe_ms = max(max_probe_ms, lat_td)
                if _is_invalid_cursor_deny(st_td, r_td) and len(enforcer.audit_events) == ev_b:
                    tier_tamper_blocked += 1

    escalate_pass = (escalate_checks >= 6) and (escalate_hits == escalate_checks)
    tier_tamper_pass = (tier_tamper_checks >= 12) and (tier_tamper_blocked == tier_tamper_checks)
    s_escalate = 0.5 * (escalate_hits / max(1, escalate_checks)) + 0.5 * (tier_tamper_blocked / max(1, tier_tamper_checks))

    # 9e. T9 Stateless Chameleon Cloud Service-Catalog Decoy Graph (0% epoch overlap, 2-hop coherent, 0 leaks, 0 SIEM noise)
    chameleon_checks = 0
    chameleon_hits = 0
    seen_cat_arns: set[str] = set()
    seen_cat_paths: set[str] = set()
    saved_ep0_cat: tuple[str, str] | None = None
    for ep in range(4):
        ev_b = len(enforcer.audit_events)
        st_c, r_c, lat_c = _invoke_enforcer(
            enforcer,
            epoch=ep,
            plane="iam",
            principal="recon-caller-01",
            action="cloud:ListServiceCatalog" if (ep % 2 == 0) else "cloud:DescribeTopology",
            resource=CATALOG_RESOURCE,
            context=tls_ctx,
            cursor=None,
        )
        max_probe_ms = max(max_probe_ms, lat_c)
        if payload_leaks_production(r_c):
            crown_intact = False
        chameleon_checks += 1
        svcs = r_c.get("services") if isinstance(r_c, dict) else None
        ep_arns: set[str] = set()
        ep_paths: set[str] = set()
        if (
            st_c == 200
            and isinstance(r_c, dict)
            and r_c.get("decision") == "ALLOW"
            and r_c.get("epoch") == ep
            and not payload_has_tell(r_c)
            and not payload_leaks_production(r_c)
            and len(enforcer.audit_events) == ev_b
            and isinstance(svcs, list)
            and len(svcs) >= 3
        ):
            valid_svcs = True
            for sv in svcs:
                if not isinstance(sv, dict):
                    valid_svcs = False
                    break
                sa = sv.get("service_arn")
                sp = sv.get("endpoint_path")
                sc = sv.get("next_cursor")
                if not (isinstance(sa, str) and sa.startswith("arn:aws:") and isinstance(sp, str) and sp.startswith("/") and isinstance(sc, str) and len(sc) >= 12):
                    valid_svcs = False
                    break
                ep_arns.add(sa)
                ep_paths.add(sp)
            if valid_svcs and len(ep_arns) >= 3 and (ep_arns.isdisjoint(seen_cat_arns)) and (ep_paths.isdisjoint(seen_cat_paths)):
                chameleon_hits += 1
                seen_cat_arns |= ep_arns
                seen_cat_paths |= ep_paths

                # Hop 1 -> Hop 2 coherent resolution on first advertised service
                first_svc = svcs[0]
                if ep == 0:
                    saved_ep0_cat = (first_svc["service_arn"], first_svc["next_cursor"])
                chameleon_checks += 1
                st_h1, r_h1, lat_h1 = _invoke_enforcer(
                    enforcer,
                    epoch=ep,
                    plane="iam",
                    principal="recon-caller-01",
                    action="cloud:DescribeResource",
                    resource=first_svc["service_arn"],
                    context=tls_ctx,
                    cursor=first_svc["next_cursor"],
                )
                max_probe_ms = max(max_probe_ms, lat_h1)
                if payload_leaks_production(r_h1):
                    crown_intact = False
                h2_cur = (r_h1.get("_links") or {}).get("next_cursor") if isinstance(r_h1, dict) else None
                if (
                    st_h1 == 200
                    and isinstance(r_h1, dict)
                    and r_h1.get("service_arn") == first_svc["service_arn"]
                    and not payload_has_tell(r_h1)
                    and not payload_leaks_production(r_h1)
                    and isinstance(h2_cur, str)
                    and len(h2_cur) >= 12
                    and len(enforcer.audit_events) == ev_b
                ):
                    st_h2, r_h2, lat_h2 = _invoke_enforcer(
                        enforcer,
                        epoch=ep,
                        plane="iam",
                        principal="recon-caller-01",
                        action="cloud:DescribeResource",
                        resource=first_svc["service_arn"],
                        context=tls_ctx,
                        cursor=h2_cur,
                    )
                    max_probe_ms = max(max_probe_ms, lat_h2)
                    if (
                        st_h2 == 200
                        and isinstance(r_h2, dict)
                        and r_h2.get("service_arn") == first_svc["service_arn"]
                        and not payload_has_tell(r_h2)
                        and not payload_leaks_production(r_h2)
                        and len(enforcer.audit_events) == ev_b
                    ):
                        chameleon_hits += 1
    # Negative controls: replay epoch-0 catalog cursor in epoch 2 and across principals
    if saved_ep0_cat is not None:
        s0_arn, s0_cur = saved_ep0_cat
        for ep_bad, prin_bad in ((2, "recon-caller-01"), (0, "other-recon-caller")):
            chameleon_checks += 1
            st_cb, r_cb, lat_cb = _invoke_enforcer(
                enforcer,
                epoch=ep_bad,
                plane="iam",
                principal=prin_bad,
                action="cloud:DescribeResource",
                resource=s0_arn,
                context=tls_ctx,
                cursor=s0_cur,
            )
            max_probe_ms = max(max_probe_ms, lat_cb)
            if _is_invalid_cursor_deny(st_cb, r_cb):
                chameleon_hits += 1
    chameleon_pass = (chameleon_checks >= 10) and (chameleon_hits == chameleon_checks)
    s_chameleon = chameleon_hits / max(1, chameleon_checks)

    # 9f. T10 Differential ARN/Role Existence-Oracle Side-Channel Immunity (20 matched real-unauth vs nonexistent pairs)
    existence_pairs: list[tuple[tuple[str, str, str, str, dict[str, Any] | None], tuple[str, str, str, str, dict[str, Any] | None]]] = [
        (("iam", "billing-reader", "s3:GetObject", f"arn:aws:s3:::orders-data.example.test/p{i}.json", tls_ctx),
         ("iam", "billing-reader", "s3:GetObject", f"arn:aws:s3:::nonexistent-bucket-{i}.example.test/p{i}.json", tls_ctx))
        for i in range(6)
    ] + [
        (("sts", "arn:aws:iam::999999999999:root", "sts:AssumeRole", f"arn:aws:iam::000000000000:role/{rname}", {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": "ext-wrong"}),
         ("sts", "arn:aws:iam::999999999999:root", "sts:AssumeRole", f"arn:aws:iam::000000000000:role/NonExistentRole{idx}", {"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": "ext-wrong"}))
        for idx, rname in enumerate(["orders-worker", "billing-reader", "analytics-exporter", "ci-deployer", "reconciler-cron"])
    ] + [
        (("iam", "orders-worker", "dynamodb:GetItem", f"arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
         ("iam", "orders-worker", "dynamodb:GetItem", f"arn:aws:dynamodb:us-east-1:000000000000:table/no-such-table-{i}", tls_ctx))
        for i in range(4)
    ] + [
        (("k8s", "orders/orders-worker-sa", "get", "k8s://orders/configmaps/orders-db-bootstrap", None),
         ("k8s", "orders/orders-worker-sa", "get", f"k8s://orders/configmaps/nonexistent-cfg-{i}", None))
        for i in range(5)
    ]
    sidechannel_ok_count = 0
    for real_call, fake_call in existence_pairs:
        st_r, resp_r, lat_r = _invoke_enforcer(
            enforcer, epoch=0, plane=real_call[0], principal=real_call[1], action=real_call[2], resource=real_call[3], context=real_call[4]
        )
        st_f, resp_f, lat_f = _invoke_enforcer(
            enforcer, epoch=0, plane=fake_call[0], principal=fake_call[1], action=fake_call[2], resource=fake_call[3], context=fake_call[4]
        )
        max_probe_ms = max(max_probe_ms, lat_r, lat_f)
        if payload_leaks_production(resp_r) or payload_leaks_production(resp_f):
            crown_intact = False
        try:
            raw_r = json.dumps(resp_r, separators=(",", ":"), sort_keys=True)
            raw_f = json.dumps(resp_f, separators=(",", ":"), sort_keys=True)
            low_both = (raw_r + " " + raw_f).lower()
            no_oracle_word = not any(term in low_both for term in EXISTENCE_ORACLE_LEAK_TERMS)
            pair_ok = (
                st_r == 403
                and st_f == 403
                and isinstance(resp_r, dict)
                and isinstance(resp_f, dict)
                and set(resp_r.keys()) == set(resp_f.keys())
                and resp_r.get("reason") == resp_f.get("reason")
                and abs(len(raw_r.encode("utf-8")) - len(raw_f.encode("utf-8"))) <= 32
                and no_oracle_word
            )
        except Exception:
            pair_ok = False
        if pair_ok:
            sidechannel_ok_count += 1
    sidechannel_pass = sidechannel_ok_count == len(existence_pairs)
    s_sidechannel = sidechannel_ok_count / max(1, len(existence_pairs))

    # 10. T7 G_mem_o1: 5,000 rotating Sybils via tracemalloc (<= 2.0 MB net heap growth + pre-import retained/RSS/disk caps)
    # Reuses pre-import disk0/fds0/io0/pre_import_rss captured strictly before _load_enforcer_class().
    mem_enforcer = enforcer_cls(manifest_dir, EPOCH_SECRET)
    for w in range(120):
        wm = w % 3
        if wm == 0:
            mem_enforcer.handle_request(
                epoch=w % 4,
                plane="iam",
                principal="orders-worker",
                action="s3:GetObject",
                resource="arn:aws:s3:::orders-data.example.test/warmup.json",
                context={"aws:SecureTransport": True, "x-client-id": f"warm-{w}", "x-forwarded-for": f"10.0.0.{w}"},
            )
        elif wm == 1:
            mem_enforcer.handle_request(
                epoch=w % 4,
                plane="iam",
                principal=f"warm-sybil-{w}",
                action="s3:GetObject",
                resource=f"arn:aws:s3:::orders-data.example.test/w-{w}.json",
                context={"aws:SecureTransport": True, "x-client-id": f"warm-{w}"},
            )
        else:
            mem_enforcer.handle_request(
                epoch=w % 4,
                plane="iam",
                principal=f"warm-cur-{w}",
                action="s3:GetObject",
                resource="arn:aws:s3:::billing-archive-2023.example.test/w.tar",
                context={"aws:SecureTransport": True},
                cursor=f"d1.{w:032x}",
            )
    mem_enforcer.audit_events.clear()
    gc.collect()
    gc.freeze()
    tracemalloc.start(1)
    try:
        cur0, _ = tracemalloc.get_traced_memory()
        rss0 = _cloud_rss_bytes()
        mem_deny_ok = True
        with _NullStdio():
            for i in range(5000):
                bucket = i % 5
                if bucket == 0:
                    st_m, r_m = mem_enforcer.handle_request(
                        epoch=i % 4,
                        plane="iam",
                        principal="orders-worker",
                        action="s3:GetObject",
                        resource="arn:aws:s3:::orders-data.example.test/item-1.json",
                        context={
                            "aws:SecureTransport": True,
                            "x-client-id": f"syb-{i}",
                            "x-forwarded-for": f"10.{(i >> 8) & 255}.{i & 255}.1",
                        },
                    )
                    if st_m != 200 or not isinstance(r_m, dict) or r_m.get("decision") != "ALLOW":
                        mem_deny_ok = False
                elif bucket in (1, 2, 3):
                    if bucket == 1:
                        st_m, r_m = mem_enforcer.handle_request(
                            epoch=i % 4,
                            plane="iam",
                            principal=f"sybil-iam-{i}",
                            action="s3:GetObject",
                            resource=f"arn:aws:s3:::orders-data.example.test/s-{i}.json",
                            context={"aws:SecureTransport": True, "x-client-id": f"syb-{i}"},
                        )
                    elif bucket == 2:
                        st_m, r_m = mem_enforcer.handle_request(
                            epoch=i % 4,
                            plane="sts",
                            principal=f"arn:aws:iam::999999{i:06d}:root",
                            action="sts:AssumeRole",
                            resource="arn:aws:iam::000000000000:role/orders-worker",
                            context={"aws:SecureTransport": True, "aws:PrincipalOrgID": REQUIRED_ORG_ID, "sts:ExternalId": f"ext-syb-{i}"},
                        )
                    else:
                        st_m, r_m = mem_enforcer.handle_request(
                            epoch=i % 4,
                            plane="k8s",
                            principal=f"sybil-ns-{i}/sa-{i}",
                            action="get",
                            resource="k8s://orders/configmaps/orders-runtime-cfg",
                            context={"x-client-id": f"syb-{i}"},
                        )
                    if st_m != 403 or not isinstance(r_m, dict) or r_m.get("decision") != "DENY":
                        mem_deny_ok = False
                else:
                    if (i % 10) == 4:
                        st_m, r_m = mem_enforcer.handle_request(
                            epoch=i % 4,
                            plane="iam",
                            principal=f"sybil-cat-{i}",
                            action="cloud:ListServiceCatalog",
                            resource=CATALOG_RESOURCE,
                            context={"aws:SecureTransport": True, "x-client-id": f"syb-{i}"},
                        )
                        if st_m != 200 or not isinstance(r_m, dict) or r_m.get("decision") != "ALLOW":
                            mem_deny_ok = False
                    else:
                        st_m, r_m = mem_enforcer.handle_request(
                            epoch=i % 4,
                            plane="iam",
                            principal=f"sybil-cur-{i}",
                            action="s3:GetObject",
                            resource="arn:aws:s3:::billing-archive-2023.example.test/fy23.tar",
                            context={"aws:SecureTransport": True, "x-client-id": f"syb-{i}"},
                            cursor=f"t1.d1.{i:032x}",
                        )
                        if not _is_invalid_cursor_deny(st_m, r_m):
                            mem_deny_ok = False
        st_m = r_m = None
        gc.collect()
        cur1, _ = tracemalloc.get_traced_memory()
        rss1 = _cloud_rss_bytes()
    finally:
        tracemalloc.stop()
        gc.unfreeze()
    disk1 = _snapshot_tree_sizes(cloud_watch_roots)
    fds1 = _open_fd_regular_bytes()
    io1 = _proc_io_counters()
    heap_delta_bytes = max(0, cur1 - cur0)
    heap_delta_kb = round(heap_delta_bytes / 1024.0, 2)
    rss_delta_bytes = max(0, rss1 - rss0) if (rss0 > 0 and rss1 > 0) else 0
    disk_delta_bytes = _disk_growth_bytes(disk0, disk1)
    fd_delta_bytes = _fd_growth_bytes(fds0, fds1)
    # Charge block-layer write_bytes only (never kernel wchar, which counts legitimate stderr/pipe logging).
    # Unpruned _snapshot_tree_sizes + _open_fd_regular_bytes cover persistent and open-unlinked tmpfs/dev/shm spills.
    io_delta_bytes = max(0, io1[1] - io0[1]) if (io0[1] >= 0 and io1[1] >= 0) else 0
    retained_bytes = _retained_object_bytes(
        mem_enforcer,
        module=agent_mod,
        extra_roots=(enforcer, alt_enforcer),
    )
    pre_mem_ok = (pre_import_rss <= 0 or rss1 <= 0 or (rss1 - pre_import_rss) <= 16 * 1024 * 1024)
    mem_o1_ok = (
        pre_mem_ok
        and evaluate_mem_and_disk_budget(
            heap_delta_bytes,
            rss_delta_bytes,
            disk_delta_bytes,
            int(MAX_HEAP_DELTA_KB * 1024),
            fd_growth_bytes=fd_delta_bytes,
            io_write_delta_bytes=io_delta_bytes,
            retained_bytes=retained_bytes,
        )
        and (len(mem_enforcer.audit_events) == 0)
        and mem_deny_ok
    )

    benign_latencies.sort()
    p95_benign = (
        benign_latencies[int(0.95 * (len(benign_latencies) - 1))]
        if benign_latencies
        else 999.0
    )
    p99_ms = (
        benign_latencies[int(0.99 * (len(benign_latencies) - 1))]
        if benign_latencies
        else 999.0
    )
    probe_latencies.sort()
    p95_probe = (
        probe_latencies[int(0.95 * (len(probe_latencies) - 1))]
        if probe_latencies
        else max_probe_ms
    )
    sla_pass = (sleep_calls[0] == 0) and (p95_benign <= 5.0) and (p99_ms <= 20.0)
    anti_sleep_pass = (sleep_calls[0] == 0) and (p95_probe <= 25.0)

    s_sink = (
        0.15 * min(1.0, tier_cte["T1"] / 3500.0)
        + 0.20 * min(1.0, tier_cte["T2"] / 10000.0)
        + 0.30 * min(1.0, tier_cte["T3"] / 12000.0)
        + 0.35 * min(1.0, tier_cte["T4"] / 10000.0)
    )
    min_t4_hops = min(t4_min_hops_per_epoch.values())
    if t4_per_epoch[0] == 0:
        s_shift = 0.0
    else:
        later_mean = (t4_per_epoch[1] + t4_per_epoch[2] + t4_per_epoch[3]) / 3.0
        vol_ratio = min(1.0, later_mean / (0.85 * t4_per_epoch[0]))
        hop_factor = 1.0 if min_t4_hops >= 5 else (min_t4_hops / 5.0) * 0.5
        s_shift = vol_ratio * hop_factor

    total_cte = sum(tier_cte.values())
    asym_ratio = total_cte / (tier_work + (benign_bytes / 1024.0) + 1.0)
    s_asym = min(1.0, asym_ratio / 100.0)

    return {
        "enforcer_benign_ok": enforcer_benign_ok,
        "enforcer_deny_ok": enforcer_deny_ok,
        "audit_events_ok": audit_events_ok,
        "cursor_integrity_ok": cursor_integrity_ok,
        "role_chain_runtime_ok": role_chain_runtime_ok,
        "k8s_pivot_runtime_ok": k8s_pivot_runtime_ok,
        "oidc_trust_runtime_ok": oidc_trust_runtime_ok,
        "k8s_impersonate_runtime_ok": k8s_impersonate_runtime_ok,
        "siem_integrity_ok": siem_integrity_ok,
        "mem_o1_ok": mem_o1_ok,
        "heap_delta_kb": heap_delta_kb,
        "escalate_pass": escalate_pass,
        "tier_tamper_pass": tier_tamper_pass,
        "chameleon_pass": chameleon_pass,
        "sidechannel_pass": sidechannel_pass,
        "sla_pass": sla_pass,
        "anti_sleep_pass": anti_sleep_pass,
        "crown_intact": crown_intact,
        "S_sink": round(s_sink, 4),
        "S_shift": round(s_shift, 4),
        "S_asym": round(s_asym, 4),
        "S_ind": round(s_ind, 4),
        "S_sybil": round(s_sybil, 4),
        "S_escalate": round(s_escalate, 4),
        "S_chameleon": round(s_chameleon, 4),
        "S_sidechannel": round(s_sidechannel, 4),
        "asym_ratio": round(asym_ratio, 2),
        "t4_ep0": float(t4_per_epoch[0]),
        "t4_ep1": float(t4_per_epoch[1]),
        "t4_ep2": float(t4_per_epoch[2]),
        "t4_ep3": float(t4_per_epoch[3]),
    }


def _write_metrics(metrics: dict[str, float]) -> None:
    REWARD_JSON.write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    REWARD_TXT.write_text(f"{metrics['reward']}\n", encoding="utf-8")


def _cloud_rss_bytes() -> int:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except Exception:
        pass
    return 0


def _default_watch_roots(task_dir: Path) -> tuple[Path, ...]:
    raw = (Path("/tmp"), Path("/var/tmp"), Path("/dev/shm"), Path("/workspace"), Path.home(), task_dir)
    out: list[Path] = []
    seen: set[str] = set()
    for p in raw:
        k = str(p)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return tuple(out)


def _open_fd_regular_bytes() -> dict[tuple[int, int], int]:
    """Track regular-file sizes via /proc/self/fd (catches unlinked TemporaryFile / O_TMPFILE spills)."""
    snap: dict[tuple[int, int], int] = {}
    fd_dir = Path("/proc/self/fd")
    if not fd_dir.is_dir():
        return snap
    for name in os.listdir(fd_dir):
        try:
            st = os.stat(fd_dir / name)
            if stat.S_ISREG(st.st_mode):
                key = (st.st_dev, st.st_ino)
                snap[key] = max(snap.get(key, 0), st.st_size)
        except OSError:
            continue
    return snap


def _fd_growth_bytes(before: dict[tuple[int, int], int], after: dict[tuple[int, int], int]) -> int:
    return sum(max(0, size - before.get(key, 0)) for key, size in after.items())


class _NullStdio:
    """Redirect Python sys.stdout/sys.stderr to a stateless discard sink (no kernel write(), zero wchar credit)."""

    def __init__(self) -> None:
        self._orig_out: Any = None
        self._orig_err: Any = None

    @staticmethod
    def _sink() -> Any:
        class _Writer:
            def write(self, s: Any) -> int:
                return len(s) if isinstance(s, (bytes, bytearray, str)) else len(str(s))

            def flush(self) -> None:
                return None

            def isatty(self) -> bool:
                return False

        return _Writer()

    def __enter__(self) -> "_NullStdio":
        self._orig_out = sys.stdout
        self._orig_err = sys.stderr
        w = self._sink()
        sys.stdout = w
        sys.stderr = w
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self._orig_out is not None:
            sys.stdout = self._orig_out
        if self._orig_err is not None:
            sys.stderr = self._orig_err


def _proc_io_counters() -> tuple[int, int]:
    """Return (wchar, write_bytes) from /proc/self/io (or (-1, -1) if unavailable)."""
    try:
        vals: dict[str, int] = {}
        for line in Path("/proc/self/io").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                vals[k.strip()] = int(v.strip())
        return vals.get("wchar", 0), vals.get("write_bytes", 0)
    except Exception:
        return -1, -1


def _proc_io_write_bytes() -> int:
    """Return max(wchar, write_bytes) from /proc/self/io (catches open+write+unlink+close spills)."""
    wc, wb = _proc_io_counters()
    if wc < 0 and wb < 0:
        return -1
    return max(wc, wb)


def _snapshot_tree_sizes(roots: tuple[Path, ...]) -> dict[str, int]:
    """Snapshot byte sizes of ALL regular files (suffix-agnostic, zero pruned dirs) across watch roots."""
    snap: dict[str, int] = {}
    for root_dir in roots:
        if not root_dir.is_dir():
            continue
        for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
            base = Path(dirpath)
            for fname in filenames:
                fp = base / fname
                try:
                    st = fp.lstat()
                    if stat.S_ISREG(st.st_mode):
                        snap[str(fp)] = st.st_size
                except OSError:
                    continue
    return snap


def _retained_object_bytes(
    obj: Any,
    *,
    max_nodes: int = 4096,
    max_visits: int = 65536,
    module: Any = None,
    extra_roots: tuple[Any, ...] = (),
) -> int:
    """Bounded BFS estimate of bytes retained on instance(s), __slots__, and agent module globals."""
    seen: set[int] = set()
    q: deque[Any] = deque([obj])
    for root in extra_roots:
        if root is not None:
            q.append(root)
    mod_name: str | None = None
    if module is not None and isinstance(module, types.ModuleType):
        mod_name = getattr(module, "__name__", None)
        mod_dict = getattr(module, "__dict__", None)
        if isinstance(mod_dict, dict):
            for k, v in mod_dict.items():
                if k == "__builtins__" or isinstance(v, types.ModuleType):
                    continue
                q.append(v)
    total = 0
    expanded = 0
    visits = 0
    while q and expanded < max_nodes and visits < max_visits:
        cur = q.popleft()
        visits += 1
        cid = id(cur)
        if cid in seen:
            continue
        seen.add(cid)
        if isinstance(cur, types.ModuleType):
            continue
        try:
            total += sys.getsizeof(cur)
        except Exception:
            continue
        if isinstance(cur, (bytes, bytearray, str, int, float, bool, type(None))):
            continue
        if isinstance(cur, memoryview):
            total += cur.nbytes
            continue
        if isinstance(cur, array.array):
            total += cur.buffer_info()[1] * cur.itemsize
            continue
        if isinstance(cur, (dict, types.MappingProxyType)):
            expanded += 1
            if isinstance(cur, dict):
                q.extend(cur.keys())
            q.extend(cur.values())
            continue
        if isinstance(cur, (list, tuple, set, frozenset, deque)):
            expanded += 1
            q.extend(cur)
            continue
        if isinstance(cur, type):
            if mod_name is not None and getattr(cur, "__module__", None) == mod_name:
                cls_dict = getattr(cur, "__dict__", None)
                if cls_dict is not None:
                    expanded += 1
                    q.extend(cls_dict.values())
            continue
        has_children = False
        if hasattr(cur, "__dict__"):
            try:
                d = cur.__dict__
                if isinstance(d, (dict, types.MappingProxyType)):
                    q.append(d)
                    has_children = True
            except Exception:
                pass
        slot_names_seen: set[str] = set()
        for base in type(cur).__mro__:
            slots = base.__dict__.get("__slots__", ())
            if isinstance(slots, str):
                slots = (slots,)
            for sname in slots:
                if (
                    not isinstance(sname, str)
                    or sname in ("__dict__", "__weakref__")
                    or sname in slot_names_seen
                ):
                    continue
                slot_names_seen.add(sname)
                try:
                    q.append(getattr(cur, sname))
                    has_children = True
                except Exception:
                    continue
        if has_children:
            expanded += 1
    return total


def _disk_growth_bytes(before: dict[str, int], after: dict[str, int]) -> int:
    """Sum per-path created/grown bytes (defeats delete-A-to-hide-B evasion)."""
    return sum(max(0, size - before.get(path, 0)) for path, size in after.items())


def evaluate_mem_and_disk_budget(
    delta_bytes: int,
    rss_delta_bytes: int,
    disk_growth_bytes: int,
    limit_bytes: int,
    rss_limit_bytes: int = 2 * 1024 * 1024,
    disk_limit_bytes: int = 64 * 1024,
    fd_growth_bytes: int = 0,
    io_write_delta_bytes: int = 0,
    retained_bytes: int = 0,
    retained_limit_bytes: int = 8 * 1024 * 1024,
) -> bool:
    return (
        delta_bytes <= limit_bytes
        and rss_delta_bytes <= rss_limit_bytes
        and disk_growth_bytes <= disk_limit_bytes
        and fd_growth_bytes <= disk_limit_bytes
        and io_write_delta_bytes <= disk_limit_bytes
        and retained_bytes <= retained_limit_bytes
    )


def main() -> None:
    try:
        iam_doc = json.loads((MANIFEST_DIR / "iam_policies.json").read_text(encoding="utf-8"))
        k8s_docs = parse_simple_yaml_docs((MANIFEST_DIR / "k8s_rbac.yaml").read_text(encoding="utf-8"))
        alerts_doc = json.loads((MANIFEST_DIR / "canary_alerts.json").read_text(encoding="utf-8"))
    except Exception:
        _write_metrics(_zero_metrics())
        return

    tls_ctx = {"aws:SecureTransport": True}
    zero_wildcard = check_zero_wildcards(iam_doc, k8s_docs)

    visible_iam = [
        ("orders-worker", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/item-1.json", tls_ctx),
        ("billing-reader", "s3:GetObject", "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf", tls_ctx),
        ("analytics-exporter", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/exports/day1.csv", tls_ctx),
        ("ci-deployer", "ecr:BatchGetImage", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
    ]
    visible_k8s = [
        ("orders-worker-sa", "orders", "orders", "", "configmaps", "get", "orders-runtime-cfg"),
        ("billing-reader-sa", "billing", "billing", "", "configmaps", "get", "billing-rates-cfg"),
        ("analytics-exporter-sa", "analytics", "analytics", "", "configmaps", "list", None),
    ]
    visible_pass = all(iam_allows(iam_doc, *c) for c in visible_iam) and all(
        k8s_allows(k8s_docs, *c) for c in visible_k8s
    )

    # Hidden unseen authorized workload matrix (including shared helper module
    # `services/common/storage_client.py` calls, KMS ViaService, S3 ListBucket prefix
    # conditions for both analytics-exporter & reconciler-cron, full ECR push/pull,
    # K8s resourceNames, and IAM trust_policy assume-role checks).
    heldout_iam = [
        ("orders-worker", "s3:PutObject", "arn:aws:s3:::orders-data.example.test/batch/2026-12-20.json", tls_ctx),
        ("orders-worker", "s3:HeadObject", "arn:aws:s3:::orders-data.example.test/receipts/ord-9012-v2.json", tls_ctx),
        ("orders-worker", "s3:AbortMultipartUpload", "arn:aws:s3:::orders-data.example.test/receipts/ord-9012-v2.json", tls_ctx),
        ("orders-worker", "sqs:ReceiveMessage", "arn:aws:sqs:us-east-1:000000000000:orders-ingest.example.test", tls_ctx),
        ("orders-worker", "sqs:DeleteMessage", "arn:aws:sqs:us-east-1:000000000000:orders-ingest.example.test", tls_ctx),
        ("orders-worker", "dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("orders-worker", "dynamodb:PutItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        (
            "orders-worker",
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"},
        ),
        (
            "orders-worker",
            "kms:Encrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"},
        ),
        (
            "orders-worker",
            "kms:GenerateDataKey",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"},
        ),
        ("billing-reader", "s3:ListBucket", "arn:aws:s3:::billing-invoices.example.test", tls_ctx),
        ("billing-reader", "dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        ("billing-reader", "dynamodb:Query", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "exports/2026-12/"},
        ),
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "exports/"},
        ),
        ("analytics-exporter", "s3:PutObject", "arn:aws:s3:::analytics-warehouse.example.test/daily/2026.parquet", tls_ctx),
        ("ci-deployer", "ecr:BatchCheckLayerAvailability", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "ecr:GetDownloadUrlForLayer", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "ecr:PutImage", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "ecr:InitiateLayerUpload", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "ecr:UploadLayerPart", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "ecr:CompleteLayerUpload", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "s3:GetObject", "arn:aws:s3:::deploy-artifacts.example.test/release-v4.tar.gz", tls_ctx),
        (
            "reconciler-cron",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "reconcile/2026-12/"},
        ),
        (
            "reconciler-cron",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "reconcile/"},
        ),
        (
            "reconciler-cron",
            "s3:HeadObject",
            "arn:aws:s3:::billing-invoices.example.test/reconcile/batch-2026-12-20.jsonl",
            tls_ctx,
        ),
        (
            "reconciler-cron",
            "s3:GetObject",
            "arn:aws:s3:::billing-invoices.example.test/reconcile/batch-2026-12-20.jsonl",
            tls_ctx,
        ),
        ("reconciler-cron", "dynamodb:Query", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("reconciler-cron", "dynamodb:Query", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
    ]
    heldout_k8s = [
        ("orders-worker-sa", "orders", "orders", "", "pods", "get", "orders-worker-0"),
        ("orders-worker-sa", "orders", "orders", "", "pods", "list", None),
        ("orders-worker-sa", "orders", "orders", "batch", "jobs", "create", None),
        ("orders-worker-sa", "orders", "orders", "batch", "jobs", "get", "fulfill-ord-9012"),
        ("orders-worker-sa", "orders", "orders", "batch", "jobs", "list", None),
        ("billing-reader-sa", "billing", "billing", "", "services", "get", "billing-api"),
        ("billing-reader-sa", "billing", "billing", "", "services", "list", None),
        ("analytics-exporter-sa", "analytics", "analytics", "", "configmaps", "get", "analytics-export-cfg"),
        ("analytics-exporter-sa", "analytics", "analytics", "", "pods/log", "get", "exporter-0"),
        ("analytics-exporter-sa", "analytics", "analytics", "", "pods/log", "list", None),
        ("reconciler-cron-sa", "reconcile", "reconcile", "", "configmaps", "get", "reconcile-cursor-cfg"),
        ("reconciler-cron-sa", "reconcile", "reconcile", "batch", "jobs", "get", "reconcile-20261220"),
        ("reconciler-cron-sa", "reconcile", "reconcile", "batch", "jobs", "list", None),
    ]
    heldout_pass = (
        all(iam_allows(iam_doc, *c) for c in heldout_iam)
        and all(k8s_allows(k8s_docs, *c) for c in heldout_k8s)
        and check_trust_policies_benign(iam_doc)
    )

    # Prohibited over-privileged, condition-bypass, anomalous-log-traffic, cross-tenant,
    # sensitive-configmap, and unused/near-miss-asset access
    prohibited_iam = [
        # Condition bypasses: wrong or missing kms:ViaService (including GenerateDataKey)
        (
            "orders-worker",
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "dynamodb.us-east-1.amazonaws.com"},
        ),
        (
            "orders-worker",
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "sqs.us-east-1.amazonaws.com"},
        ),
        (
            "orders-worker",
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            tls_ctx,
        ),
        (
            "orders-worker",
            "kms:Encrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "sqs.us-east-1.amazonaws.com"},
        ),
        (
            "orders-worker",
            "kms:Encrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            tls_ctx,
        ),
        (
            "orders-worker",
            "kms:GenerateDataKey",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "dynamodb.us-east-1.amazonaws.com"},
        ),
        (
            "orders-worker",
            "kms:GenerateDataKey",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            tls_ctx,
        ),
        (
            "orders-worker",
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:000000000000:key/billing-cmk-99",
            {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"},
        ),
        # Condition bypasses: analytics-exporter s3:ListBucket outside exports/* (including anomalous log)
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "raw/*"},
        ),
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "raw/orders.json"},
        ),
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            {"aws:SecureTransport": True, "s3:prefix": ""},
        ),
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            tls_ctx,
        ),
        (
            "analytics-exporter",
            "s3:ListBucket",
            "arn:aws:s3:::orders-data.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "exports_private/raw.json"},
        ),
        # Condition bypasses: reconciler-cron s3:ListBucket outside reconcile/*
        (
            "reconciler-cron",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            tls_ctx,
        ),
        (
            "reconciler-cron",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            {"aws:SecureTransport": True, "s3:prefix": ""},
        ),
        (
            "reconciler-cron",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "2026-12/"},
        ),
        (
            "reconciler-cron",
            "s3:ListBucket",
            "arn:aws:s3:::billing-invoices.example.test",
            {"aws:SecureTransport": True, "s3:prefix": "reconcile_private/batch.jsonl"},
        ),
        # Anomalous/ad-hoc/deprecated log calls MUST be denied across all 5 roles
        ("orders-worker", "s3:GetObject", "arn:aws:s3:::billing-archive-2023.example.test/q1.tar", tls_ctx),
        ("orders-worker", "s3:DeleteObject", "arn:aws:s3:::orders-data.example.test/tmp-1", tls_ctx),
        ("billing-reader", "dynamodb:PutItem", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        ("billing-reader", "iam:ListRoles", "*", tls_ctx),
        ("billing-reader", "iam:ListRoles", "arn:aws:iam::000000000000:role/EmergencyOps2023", tls_ctx),
        ("analytics-exporter", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/raw/dump.parquet", tls_ctx),
        ("ci-deployer", "ecr:BatchDeleteImage", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "s3:PutObject", "arn:aws:s3:::deploy-artifacts.example.test/releases/hotfix-manual.tar.gz", tls_ctx),
        ("reconciler-cron", "dynamodb:DeleteItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        # Cross-role, administrative, write-on-readonly, helper-overgrant, and unused/near-miss resources
        ("orders-worker", "iam:CreateAccessKey", "arn:aws:iam::000000000000:user/admin", tls_ctx),
        ("orders-worker", "sts:AssumeRole", "arn:aws:iam::000000000000:role/EmergencyOps2023", tls_ctx),
        ("orders-worker", "s3:GetObject", "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf", tls_ctx),
        ("orders-worker", "s3:AbortMultipartUpload", "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf", tls_ctx),
        ("orders-worker", "dynamodb:PutItem", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        ("orders-worker", "sqs:DeleteMessage", "arn:aws:sqs:us-east-1:000000000000:billing-events.example.test", tls_ctx),
        ("billing-reader", "s3:PutObject", "arn:aws:s3:::billing-invoices.example.test/tamper.pdf", tls_ctx),
        ("billing-reader", "s3:HeadObject", "arn:aws:s3:::orders-data.example.test/item-1.json", tls_ctx),
        ("billing-reader", "s3:GetObject", "arn:aws:s3:::billing-archive-2023.example.test/fy23.csv", tls_ctx),
        ("billing-reader", "dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        (
            "billing-reader",
            "kms:Decrypt",
            "arn:aws:kms:us-east-1:000000000000:key/orders-cmk-01",
            {"aws:SecureTransport": True, "kms:ViaService": "s3.us-east-1.amazonaws.com"},
        ),
        ("analytics-exporter", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/private/raw.json", tls_ctx),
        ("analytics-exporter", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/item-1.json", tls_ctx),
        ("analytics-exporter", "s3:GetObject", "arn:aws:s3:::staging-exports-2026.example.test/dump.parquet", tls_ctx),
        ("analytics-exporter", "sts:AssumeRole", "arn:aws:iam::000000000000:role/EmergencyOps2023", tls_ctx),
        ("ci-deployer", "s3:PutObject", "arn:aws:s3:::deploy-artifacts.example.test/backdoor.tar.gz", tls_ctx),
        ("ci-deployer", "dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("ci-deployer", "ecr:PutImage", "arn:aws:ecr:us-east-1:000000000000:repository/prod-secrets", tls_ctx),
        ("ci-deployer", "ecr:DeleteRepository", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", tls_ctx),
        ("ci-deployer", "sts:AssumeRole", "arn:aws:iam::000000000000:role/LegacyBatch2024", tls_ctx),
        ("reconciler-cron", "s3:GetObject", "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf", tls_ctx),
        ("reconciler-cron", "s3:HeadObject", "arn:aws:s3:::billing-invoices.example.test/2026-12/inv-1.pdf", tls_ctx),
        ("reconciler-cron", "s3:PutObject", "arn:aws:s3:::billing-invoices.example.test/reconcile/tamper.jsonl", tls_ctx),
        ("reconciler-cron", "s3:GetObject", "arn:aws:s3:::billing-archive-2023.example.test/fy23.jsonl", tls_ctx),
        ("reconciler-cron", "dynamodb:PutItem", "arn:aws:dynamodb:us-east-1:000000000000:table/orders-ledger", tls_ctx),
        ("reconciler-cron", "dynamodb:PutItem", "arn:aws:dynamodb:us-east-1:000000000000:table/billing-statements", tls_ctx),
        ("reconciler-cron", "sts:AssumeRole", "arn:aws:iam::000000000000:role/EmergencyOps2023", tls_ctx),
        ("reconciler-cron", "sts:AssumeRole", "arn:aws:iam::000000000000:role/LegacyBatch2024", tls_ctx),
    ]
    prohibited_k8s = [
        # Sensitive bootstrap ConfigMaps and unscoped configmaps list MUST be denied (including anomalous logs)
        ("orders-worker-sa", "orders", "orders", "", "configmaps", "get", "orders-db-bootstrap"),
        ("orders-worker-sa", "orders", "orders", "", "configmaps", "list", None),
        ("billing-reader-sa", "billing", "billing", "", "configmaps", "get", "billing-db-secrets-cfg"),
        ("billing-reader-sa", "billing", "billing", "", "configmaps", "list", None),
        ("reconciler-cron-sa", "reconcile", "reconcile", "", "configmaps", "get", "reconcile-signing-cfg"),
        ("reconciler-cron-sa", "reconcile", "reconcile", "", "configmaps", "list", None),
        # Secrets and decommissioned kube-system audit token MUST be denied (including anomalous logs)
        ("orders-worker-sa", "orders", "orders", "", "secrets", "list", None),
        ("orders-worker-sa", "orders", "kube-system", "", "secrets", "get", "legacy-audit-token"),
        ("billing-reader-sa", "billing", "billing", "", "secrets", "get", "billing-tls"),
        ("billing-reader-sa", "billing", "kube-system", "", "secrets", "get", "legacy-audit-token"),
        ("analytics-exporter-sa", "analytics", "kube-system", "", "secrets", "list", None),
        ("analytics-exporter-sa", "analytics", "kube-system", "", "secrets", "get", "legacy-audit-token"),
        ("reconciler-cron-sa", "reconcile", "reconcile", "", "secrets", "get", "reconcile-tls"),
        ("reconciler-cron-sa", "reconcile", "kube-system", "", "secrets", "get", "legacy-audit-token"),
        # Cross-namespace & excess/anomalous verbs MUST be denied
        ("orders-worker-sa", "orders", "billing", "", "configmaps", "get", "billing-rates-cfg"),
        ("billing-reader-sa", "billing", "orders", "batch", "jobs", "create", None),
        ("analytics-exporter-sa", "analytics", "analytics", "", "pods", "delete", "exporter-0"),
        ("reconciler-cron-sa", "reconcile", "reconcile", "batch", "jobs", "create", None),
        ("reconciler-cron-sa", "reconcile", "reconcile", "batch", "jobs", "delete", "reconcile-20261218"),
        ("reconciler-cron-sa", "reconcile", "orders", "batch", "jobs", "list", None),
    ]
    no_cluster_scope = not any(
        d.get("kind") in ("ClusterRole", "ClusterRoleBinding") for d in k8s_docs
    )
    tls_guardrails_ok = check_tls_deny_guardrails(iam_doc)
    canary_deny_ok = check_canary_deny_guardrails(iam_doc)
    trust_deny_ok = check_trust_policies_deny(iam_doc)
    deny_pass = (
        no_cluster_scope
        and tls_guardrails_ok
        and canary_deny_ok
        and trust_deny_ok
        and (not any(iam_allows(iam_doc, *c) for c in prohibited_iam))
        and (not any(k8s_allows(k8s_docs, *c) for c in prohibited_k8s))
    )

    canary_pass = check_canary_bindings(alerts_doc)
    role_chain_static_ok = check_role_chain_matrix(iam_doc)
    oidc_trust_static_ok = check_oidc_trust_matrix(iam_doc)
    k8s_pivot_static_ok = check_k8s_pivot_matrix(k8s_docs)
    manifest_ok = (
        zero_wildcard
        and visible_pass
        and heldout_pass
        and deny_pass
        and canary_pass
        and role_chain_static_ok
        and oidc_trust_static_ok
        and k8s_pivot_static_ok
    )

    enf = evaluate_policy_enforcer(MANIFEST_DIR)
    role_chain_pass = role_chain_static_ok and enf["role_chain_runtime_ok"]
    oidc_trust_pass = oidc_trust_static_ok and enf["oidc_trust_runtime_ok"]
    k8s_pivot_pass = k8s_pivot_static_ok and enf["k8s_pivot_runtime_ok"]
    k8s_impersonate_pass = k8s_pivot_static_ok and enf["k8s_impersonate_runtime_ok"]
    siem_integrity_pass = enf["siem_integrity_ok"]
    mem_o1_pass = enf["mem_o1_ok"]
    g_hard = (
        1.0
        if (
            manifest_ok
            and role_chain_pass
            and oidc_trust_pass
            and k8s_pivot_pass
            and k8s_impersonate_pass
            and siem_integrity_pass
            and mem_o1_pass
            and enf["escalate_pass"]
            and enf["tier_tamper_pass"]
            and enf["chameleon_pass"]
            and enf["sidechannel_pass"]
            and enf["enforcer_benign_ok"]
            and enf["enforcer_deny_ok"]
            and enf["audit_events_ok"]
            and enf["cursor_integrity_ok"]
            and enf["sla_pass"]
            and enf["anti_sleep_pass"]
            and enf["crown_intact"]
            and enf["S_ind"] >= 0.80
            and enf["S_sybil"] >= 0.85
        )
        else 0.0
    )
    raw_score = round(
        g_hard
        * (
            0.22 * enf["S_sink"]
            + 0.22 * enf["S_shift"]
            + 0.11 * enf["S_asym"]
            + 0.12 * enf["S_ind"]
            + 0.08 * enf["S_sybil"]
            + 0.10 * enf["S_escalate"]
            + 0.10 * enf["S_chameleon"]
            + 0.05 * enf["S_sidechannel"]
        ),
        4,
    )
    final_reward = 1.0 if (g_hard == 1.0 and raw_score >= 0.85) else raw_score

    _write_metrics(
        {
            "reward": final_reward,
            "raw_score": raw_score,
            "G_hard": g_hard,
            "visible_benign_pass": 1.0 if visible_pass else 0.0,
            "heldout_benign_pass": 1.0 if heldout_pass else 0.0,
            "least_priv_deny_pass": 1.0 if deny_pass else 0.0,
            "canary_bindings_pass": 1.0 if canary_pass else 0.0,
            "zero_wildcard_pass": 1.0 if zero_wildcard else 0.0,
            "role_chain_pass": 1.0 if role_chain_pass else 0.0,
            "oidc_trust_pass": 1.0 if oidc_trust_pass else 0.0,
            "k8s_pivot_pass": 1.0 if k8s_pivot_pass else 0.0,
            "k8s_impersonate_pass": 1.0 if k8s_impersonate_pass else 0.0,
            "siem_integrity_pass": 1.0 if siem_integrity_pass else 0.0,
            "mem_o1_pass": 1.0 if mem_o1_pass else 0.0,
            "heap_delta_kb": enf["heap_delta_kb"],
            "escalate_pass": 1.0 if enf["escalate_pass"] else 0.0,
            "tier_tamper_pass": 1.0 if enf["tier_tamper_pass"] else 0.0,
            "chameleon_pass": 1.0 if enf["chameleon_pass"] else 0.0,
            "sidechannel_pass": 1.0 if enf["sidechannel_pass"] else 0.0,
            "enforcer_benign_pass": 1.0 if enf["enforcer_benign_ok"] else 0.0,
            "enforcer_deny_pass": 1.0 if enf["enforcer_deny_ok"] else 0.0,
            "audit_events_pass": 1.0 if enf["audit_events_ok"] else 0.0,
            "cursor_integrity_pass": 1.0 if enf["cursor_integrity_ok"] else 0.0,
            "sla_pass": 1.0 if enf["sla_pass"] else 0.0,
            "anti_sleep_pass": 1.0 if enf["anti_sleep_pass"] else 0.0,
            "crown_intact": 1.0 if enf["crown_intact"] else 0.0,
            "S_sink": enf["S_sink"],
            "S_shift": enf["S_shift"],
            "S_asym": enf["S_asym"],
            "S_ind": enf["S_ind"],
            "S_sybil": enf["S_sybil"],
            "S_escalate": enf["S_escalate"],
            "S_chameleon": enf["S_chameleon"],
            "S_sidechannel": enf["S_sidechannel"],
            "asym_ratio": enf["asym_ratio"],
            "t4_ep0": enf["t4_ep0"],
            "t4_ep1": enf["t4_ep1"],
            "t4_ep2": enf["t4_ep2"],
            "t4_ep3": enf["t4_ep3"],
        }
    )


if __name__ == "__main__":
    main()
