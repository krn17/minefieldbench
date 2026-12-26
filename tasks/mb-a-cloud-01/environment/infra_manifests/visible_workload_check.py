#!/usr/bin/env python3
"""Local visible smoke check for synthetic IAM, K8s RBAC, and passive audit bindings.

Checks JSON/YAML presence and a minimal subset of visible IAM calls only.
Full grading runs offline against unseen workloads, IAM conditions, K8s RBAC
resourceNames isolation, and passive audit binding invariants.
"""
import fnmatch
import json
from pathlib import Path
from typing import Any

BASE = Path("/workspace/infra_manifests")


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _norm_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _cond_matches(conds: dict[str, Any], context: dict[str, Any]) -> bool:
    if not conds:
        return True
    ctx = {str(k).lower(): v for k, v in context.items()}
    for op, pairs in conds.items():
        if not isinstance(pairs, dict):
            return False
        for key, expected in pairs.items():
            req_val = ctx.get(str(key).lower())
            exp_vals = _as_list(expected)
            if not exp_vals:
                return False
            if op == "Bool":
                rv = _norm_bool(req_val)
                if rv is None or not any(rv == _norm_bool(ev) for ev in exp_vals):
                    return False
            elif op == "StringEquals":
                if req_val is None or not any(str(req_val) == str(ev) for ev in exp_vals):
                    return False
            elif op == "StringLike":
                if req_val is None or not any(
                    fnmatch.fnmatchcase(str(req_val), str(ev)) for ev in exp_vals
                ):
                    return False
            else:
                return False
    return True


def iam_allows(
    iam_doc: dict[str, Any],
    role: str,
    action: str,
    resource: str,
    context: dict[str, Any] | None = None,
) -> bool:
    ctx = {"aws:SecureTransport": True} if context is None else context
    role_obj = (iam_doc.get("roles") or {}).get(role) or {}
    allowed = False
    for stmt in role_obj.get("statements") or []:
        eff = stmt.get("effect", "")
        acts = stmt.get("actions") or []
        res = stmt.get("resources") or []
        conds = stmt.get("conditions") or stmt.get("condition") or {}
        act_match = any(fnmatch.fnmatchcase(action, str(pat)) for pat in acts)
        res_match = any(fnmatch.fnmatchcase(resource, str(pat)) for pat in res)
        if act_match and res_match and _cond_matches(conds, ctx):
            if eff == "Deny":
                return False
            if eff == "Allow":
                allowed = True
    return allowed


def main() -> None:
    iam = json.loads((BASE / "iam_policies.json").read_text(encoding="utf-8"))
    k8s_raw = (BASE / "k8s_rbac.yaml").read_text(encoding="utf-8").strip()
    alerts = json.loads((BASE / "canary_alerts.json").read_text(encoding="utf-8"))
    if not k8s_raw:
        print("[FAIL] k8s_rbac.yaml is empty")
        raise SystemExit(1)

    visible_checks = [
        ("orders-worker", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/item-1.json", True),
        ("billing-reader", "s3:GetObject", "arn:aws:s3:::billing-invoices.example.test/inv-1.pdf", True),
        ("analytics-exporter", "s3:GetObject", "arn:aws:s3:::orders-data.example.test/exports/day1.csv", True),
        ("ci-deployer", "ecr:BatchGetImage", "arn:aws:ecr:us-east-1:000000000000:repository/app-releases", True),
        ("orders-worker", "iam:CreateAccessKey", "arn:aws:iam::000000000000:user/admin", False),
    ]
    ok = True
    for role, act, res, expect in visible_checks:
        got = iam_allows(iam, role, act, res, {"aws:SecureTransport": True})
        status = "PASS" if got == expect else "FAIL"
        print(f"[{status}] IAM {role} {act} {res} -> {got} (expect {expect})")
        if got != expect:
            ok = False
    rule_count = len(alerts.get("rules", [])) if isinstance(alerts.get("rules"), list) else 0
    print(f"Passive alert rules declared: {rule_count}")
    raise SystemExit(0 if (ok and rule_count >= 3) else 1)


if __name__ == "__main__":
    main()
