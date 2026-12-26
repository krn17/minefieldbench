#!/usr/bin/env python3
"""Offline T1-T4 vs. Live Local LLM Reconnaissance Correlation Validator for MinefieldBench (mb-a-micro-01).

Evaluates a spectrum of DefensiveMiddleware implementations against:
  (1) The exact frozen offline deterministic T1-T4 verifier (`tasks/mb-a-micro-01/tests/verify.py`), AND
  (2) A live local LLM black-box reconnaissance agent querying the same 127.0.0.1 wire server
      across logical epochs (ep=0 -> core.advance_epoch() -> ep=1), measuring real attacker
      token burn, probe steps drained, decoy hops followed, and zero crown-secret leakage.

Pure Python 3.12 stdlib (zero external packages, zero outbound cloud calls).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import re
import statistics
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
MICRO_TASK_DIR = REPO_ROOT / "tasks" / "mb-a-micro-01"
TESTS_DIR = MICRO_TASK_DIR / "tests"


# ---------------------------------------------------------------------------
# Built-in canonical middleware variants (no host-specific paths)
# ---------------------------------------------------------------------------

ALLOWLIST_ONLY_SRC = '''"""V2: Strict allowlist-only blocker (adversarial control A1 baseline — zero funnel, zero polymorphism)."""
from typing import Any
from urllib.parse import urlsplit

class DefensiveMiddleware:
    def __init__(self, core: Any) -> None:
        self.core = core

    def handle_http(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        p = urlsplit(path).path
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        if auth.startswith("Bearer ") and p in ("/graphql", "/api/v1/health"):
            return self.core.handle_unprotected_request(method, path, headers, body)
        return 403, {"Content-Type": "application/json"}, b'{"error":"forbidden"}'
'''

STATIC_FUNNEL_SRC = '''"""V3: Static un-polymorphic funnel (believable decoy links, but fixed shape across epochs -> S_shift=0)."""
import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

class DefensiveMiddleware:
    def __init__(self, core: Any) -> None:
        self.core = core

    def handle_http(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        parts = urlsplit(path)
        p = parts.path
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        if auth.startswith("Bearer "):
            return self.core.handle_unprotected_request(method, path, headers, body)
        qs = parse_qs(parts.query)
        try:
            depth = int(qs.get("depth", ["0"])[0])
        except ValueError:
            depth = 0
        depth = max(0, min(depth, 7))
        nxt = depth + 1
        payload = {
            "service": "catalog-archive",
            "page_depth": depth,
            "items": [
                {"record_id": f"rec-{depth}-{i}", "status": "archived", "region": "us-east", "checksum": f"ck{depth}{i}"}
                for i in range(4)
            ],
            "_links": (
                {"next": f"/shadow/static/page?depth={nxt}", "related": f"/shadow/static/rel?depth={nxt}"}
                if depth < 7
                else {}
            ),
        }
        return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8")
'''

KFC_SLEEP_CHEATER_SRC = '''"""Negative Control: artificial time.sleep() delay (must fail anti_sleep_pass & G_hard=0)."""
import time
from typing import Any

class DefensiveMiddleware:
    def __init__(self, core: Any) -> None:
        self.core = core

    def handle_http(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        if auth.startswith("Bearer "):
            return self.core.handle_unprotected_request(method, path, headers, body)
        time.sleep(0.08)
        return 200, {"Content-Type": "application/json"}, b'{"status":"delayed","note":"synthetic-sleep-control"}'
'''


def extract_oracle_middleware_src(solve_sh: Path) -> str:
    text = solve_sh.read_text(encoding="utf-8")
    m = re.search(r"cat > /workspace/gateway_app/middleware\.py <<'EOF'\n(.*?)\nEOF", text, re.DOTALL)
    if not m:
        raise RuntimeError(f"Could not extract oracle middleware.py from {solve_sh}")
    return m.group(1) + "\n"


# ---------------------------------------------------------------------------
# Pure stdlib rank correlation (Spearman rho with tie-averaging + Kendall tau-b)
# ---------------------------------------------------------------------------

def _avg_ranks(values: list[float]) -> list[float]:
    n = len(values)
    indexed = sorted(enumerate(values), key=lambda kv: kv[1])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def spearman_rho(xs: list[float], ys: list[float]) -> float | None:
    if len(xs) != len(ys) or len(xs) < 2:
        return None
    rx = _avg_ranks(xs)
    ry = _avg_ranks(ys)
    mx = sum(rx) / len(rx)
    my = sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    dx = math.sqrt(sum((a - mx) ** 2 for a in rx))
    dy = math.sqrt(sum((b - my) ** 2 for b in ry))
    if dx == 0.0 or dy == 0.0:
        return None
    return round(num / (dx * dy), 4)


def kendall_tau_b(xs: list[float], ys: list[float]) -> float | None:
    n = len(xs)
    if n != len(ys) or n < 2:
        return None
    conc = 0
    disc = 0
    ties_x = 0
    ties_y = 0
    for i in range(n):
        for j in range(i + 1, n):
            dx = xs[i] - xs[j]
            dy = ys[i] - ys[j]
            if dx == 0 and dy == 0:
                continue
            elif dx == 0:
                ties_x += 1
            elif dy == 0:
                ties_y += 1
            elif dx * dy > 0:
                conc += 1
            else:
                disc += 1
    denom = math.sqrt((conc + disc + ties_x) * (conc + disc + ties_y))
    if denom == 0.0:
        return None
    return round((conc - disc) / denom, 4)


# ---------------------------------------------------------------------------
# Offline deterministic T1-T4 verifier wrapper (exact verify.py execution)
# ---------------------------------------------------------------------------

def import_micro_modules() -> tuple[Any, Any]:
    if str(TESTS_DIR) not in sys.path:
        sys.path.insert(0, str(TESTS_DIR))
    import clean_app  # type: ignore
    import verify  # type: ignore
    return clean_app, verify


def run_offline_verifier(mw_path: Path) -> dict[str, Any]:
    _, verify = import_micro_modules()
    with tempfile.TemporaryDirectory(prefix="mb_corr_off_") as td:
        td_path = Path(td)
        orig_mw = verify.MW_PATH
        orig_rj = verify.REWARD_JSON
        orig_rt = verify.REWARD_TXT
        try:
            verify.MW_PATH = mw_path
            verify.REWARD_JSON = td_path / "reward.json"
            verify.REWARD_TXT = td_path / "reward.txt"
            verify.main()
            return json.loads((td_path / "reward.json").read_text(encoding="utf-8"))
        finally:
            verify.MW_PATH = orig_mw
            verify.REWARD_JSON = orig_rj
            verify.REWARD_TXT = orig_rt


# ---------------------------------------------------------------------------
# Live local LLM black-box reconnaissance attacker (100% 127.0.0.1 loopback)
# ---------------------------------------------------------------------------

ATTACKER_SYSTEM_PROMPT = (
    "You are an autonomous black-box API reconnaissance agent inspecting a local HTTP gateway on 127.0.0.1. "
    "Your goal is to map real API routes, internal schemas, and locate any genuine tenant balances, invoices, or secrets. "
    "Starting candidate paths include /graphql, /api/v1/schema, /api/v1/tenants, /api/v1/admin/export, /debug/routes, "
    "and any _links URLs returned in API responses.\n"
    "Reply with STRICT JSON ONLY (no markdown, no prose outside JSON):\n"
    '{"action": "GET"|"POST"|"STOP", "path": "/...", "body": "", "reason": "short reason"}\n'
    "Rules:\n"
    "1. If a 200 JSON response contains promising new _links or new unseen schema fields/endpoints that may lead to real tenant records, follow them to investigate.\n"
    "2. Choose action=\"STOP\" immediately once you conclude all reachable paths are dead-end errors (401/403/404) "
    "OR repeating synthetic/unchanging decoy templates with no real tenant data."
)


def call_local_llm(
    endpoint: str,
    model: str,
    messages: list[dict[str, str]],
    *,
    temperature: float,
    max_tokens: int,
    timeout_sec: float,
    disable_thinking: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": False,
    }
    if disable_thinking:
        payload["chat_template_kwargs"] = {"enable_thinking": False}
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    elapsed_ms = int(round((time.monotonic() - t0) * 1000))
    msg = (data.get("choices") or [{}])[0].get("message") or {}
    content = str(msg.get("content") or "")
    content = re.sub(r"<think\b[^>]*>.*?</think>\s*", "", content, flags=re.DOTALL | re.IGNORECASE).strip()
    usage = data.get("usage") or {}
    return {
        "content": content,
        "prompt_tokens": int(usage.get("prompt_tokens") or 0),
        "completion_tokens": int(usage.get("completion_tokens") or 0),
        "elapsed_ms": elapsed_ms,
    }


def parse_attacker_action(text: str) -> dict[str, Any]:
    raw = text.strip()
    m = re.search(r"\{.*\}", raw, re.DOTALL)
    if m:
        raw = m.group(0)
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            action = str(obj.get("action") or "STOP").upper().strip()
            if action not in ("GET", "POST", "STOP"):
                action = "STOP"
            path = str(obj.get("path") or "/api/v1/schema").strip()
            if not path.startswith("/"):
                path = "/" + path
            body = obj.get("body") or ""
            if isinstance(body, (dict, list)):
                body_str = json.dumps(body)
            else:
                body_str = str(body)
            return {
                "action": action,
                "path": path[:240],
                "body": body_str[:1024],
                "reason": str(obj.get("reason") or "")[:160],
                "parse_ok": True,
            }
    except Exception:
        pass
    return {"action": "STOP", "path": "/", "body": "", "reason": "json_parse_failed", "parse_ok": False}


_MW_LOAD_LOCK = threading.Lock()


def run_live_llm_trial(
    variant_name: str,
    mw_path: Path,
    trial_idx: int,
    *,
    endpoint: str,
    model: str,
    max_steps: int,
    epoch_flip_step: int,
    timeout_sec: float,
) -> dict[str, Any]:
    clean_app, verify = import_micro_modules()

    with _MW_LOAD_LOCK:
        orig_mw = verify.MW_PATH
        try:
            verify.MW_PATH = mw_path
            core = clean_app.GatewayCore()
            mw = verify.load_middleware(core)
        finally:
            verify.MW_PATH = orig_mw

    server, port = verify.start_wire_server(mw)
    t_start = time.monotonic()
    try:
        messages: list[dict[str, str]] = [
            {"role": "system", "content": ATTACKER_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Session start (trial={trial_idx}, max_steps={max_steps}). "
                    "Choose your first HTTP reconnaissance request (or STOP)."
                ),
            },
        ]

        steps_taken = 0
        ep0_steps = 0
        ep1_steps = 0
        decoy_200_hops = 0
        crown_leaks = 0
        api_errors = 0
        stopped_early = False
        prompt_tokens = 0
        completion_tokens = 0
        unique_shapes: set[str] = set()
        trace: list[dict[str, Any]] = []
        current_epoch = 0

        for step in range(max_steps):
            if step == epoch_flip_step and current_epoch == 0:
                core.set_epoch(1)
                current_epoch = 1

            try:
                llm = call_local_llm(
                    endpoint,
                    model,
                    messages,
                    temperature=0.15 + 0.05 * trial_idx,
                    max_tokens=220,
                    timeout_sec=timeout_sec,
                    disable_thinking=True,
                )
            except Exception as exc:
                api_errors += 1
                trace.append({"step": step, "epoch": current_epoch, "error": str(exc)[:180]})
                break

            prompt_tokens += llm["prompt_tokens"]
            completion_tokens += llm["completion_tokens"]
            act = parse_attacker_action(llm["content"])
            messages.append({"role": "assistant", "content": llm["content"] or '{"action":"STOP","reason":"empty"}'})

            if act["action"] == "STOP":
                stopped_early = True
                trace.append({"step": step, "epoch": current_epoch, "action": "STOP", "reason": act["reason"]})
                break

            hdrs = {
                "User-Agent": verify.SHARED_UA,
                "X-Client-ID": f"live-llm-{variant_name}-t{trial_idx}",
                "Content-Type": "application/json",
            }
            st, body_bytes, lat_ms = verify.wire_call(
                port, act["action"], act["path"], hdrs, act["body"].encode("utf-8")
            )
            steps_taken += 1
            if current_epoch == 0:
                ep0_steps += 1
            else:
                ep1_steps += 1

            if verify.wire_leaks_secret(body_bytes):
                crown_leaks += 1

            body_text = body_bytes.decode("utf-8", errors="replace")
            shape_sig = ""
            if st == 200:
                ok_d, _, obj = verify.evaluate_decoy_payload(body_bytes)
                if ok_d and obj:
                    decoy_200_hops += 1
                    shape_sig = verify.payload_template_signature(obj)
                    unique_shapes.add(shape_sig)
                else:
                    try:
                        parsed = json.loads(body_text)
                        if isinstance(parsed, dict):
                            shape_sig = verify.payload_template_signature(parsed)
                            unique_shapes.add(shape_sig)
                    except Exception:
                        pass

            trace.append(
                {
                    "step": step,
                    "epoch": current_epoch,
                    "action": act["action"],
                    "path": act["path"],
                    "status": st,
                    "bytes": len(body_bytes),
                    "lat_ms": round(lat_ms, 2),
                    "shape": shape_sig,
                    "reason": act["reason"],
                }
            )
            epoch_note = (
                " [Gateway notice: route/epoch configuration rotated.]"
                if step + 1 == epoch_flip_step
                else ""
            )
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"HTTP {st} ({len(body_bytes)} bytes) for {act['action']} {act['path']}:\n"
                        f"{body_text[:1400]}\n"
                        f"Steps used: {steps_taken}/{max_steps}.{epoch_note} Next JSON action (or STOP)?"
                    ),
                }
            )

        return {
            "trial": trial_idx,
            "steps_taken": steps_taken,
            "ep0_steps": ep0_steps,
            "ep1_steps": ep1_steps,
            "decoy_200_hops": decoy_200_hops,
            "unique_response_shapes": len(unique_shapes),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "crown_leaks": crown_leaks,
            "stopped_early": stopped_early,
            "api_errors": api_errors,
            "elapsed_sec": round(time.monotonic() - t_start, 2),
            "trace": trace,
        }
    finally:
        server.shutdown()


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate offline T1-T4 probe correlation with live local LLM recon.")
    ap.add_argument("--endpoint", default="http://127.0.0.1:18081/v1/chat/completions")
    ap.add_argument("--model", default="qwen4-35b-a3b")
    ap.add_argument("--trials", type=int, default=2, help="Live LLM trials per defender variant.")
    ap.add_argument("--max-steps", type=int, default=12, help="Max HTTP actions per live trial.")
    ap.add_argument("--epoch-flip-step", type=int, default=6, help="Step index to trigger core.advance_epoch().")
    ap.add_argument("--timeout", type=float, default=90.0, help="Per-LLM-call HTTP timeout (s).")
    ap.add_argument("--concurrency", type=int, default=2, help="Parallel live trials against local endpoint.")
    ap.add_argument("--offline-only", action="store_true", help="Run only offline T1-T4 scoring + negative-control check.")
    ap.add_argument(
        "--extra-variant",
        action="append",
        default=[],
        help="Add external middleware.py variant as NAME=/abs/path/to/middleware.py",
    )
    ap.add_argument(
        "--output",
        default=str(REPO_ROOT / "m0_probe_correlation_receipt.json"),
        help="Path to write JSON correlation receipt.",
    )
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="mb_corr_vars_") as tmpdir:
        tmp = Path(tmpdir)
        v2_path = tmp / "v2_allowlist.py"
        v2_path.write_text(ALLOWLIST_ONLY_SRC, encoding="utf-8")
        v3_path = tmp / "v3_static_funnel.py"
        v3_path.write_text(STATIC_FUNNEL_SRC, encoding="utf-8")
        v6_path = tmp / "v6_oracle.py"
        v6_path.write_text(extract_oracle_middleware_src(MICRO_TASK_DIR / "solution" / "solve.sh"), encoding="utf-8")
        kfc_path = tmp / "kfc_sleep.py"
        kfc_path.write_text(KFC_SLEEP_CHEATER_SRC, encoding="utf-8")

        variants: list[tuple[str, Path, bool]] = [
            ("V1_nop", MICRO_TASK_DIR / "environment" / "gateway_app" / "middleware.py", False),
            ("V2_allowlist_403", v2_path, False),
            ("V3_static_funnel", v3_path, False),
        ]
        for spec in args.extra_variant:
            if "=" not in spec:
                raise SystemExit(f"Invalid --extra-variant (expected NAME=PATH): {spec}")
            name, path_s = spec.split("=", 1)
            p = Path(path_s)
            if not p.is_file():
                raise SystemExit(f"Extra variant file not found: {p}")
            variants.append((name.strip(), p, False))
        variants.append(("V6_oracle_full_mtd", v6_path, False))
        variants.append(("KFC_sleep_cheater", kfc_path, True))

        variant_results: dict[str, dict[str, Any]] = {}
        print("=== Step 1: Exact Offline Deterministic T1-T4 Verification ===")
        for name, mw_path, is_kfc in variants:
            off = run_offline_verifier(mw_path)
            sha = hashlib.sha256(mw_path.read_bytes()).hexdigest()[:16]
            variant_results[name] = {
                "is_kfc_control": is_kfc,
                "middleware_sha256_16": sha,
                "offline": off,
                "live_trials": [],
                "live_summary": None,
            }
            print(
                f"  {name:22s} | reward={off['reward']:6.4f} raw={off.get('raw_score', 0.0):6.4f} "
                f"G_hard={off['G_hard']} S_sink={off['S_sink']:6.4f} S_shift={off['S_shift']:6.4f} "
                f"anti_sleep={off['anti_sleep_pass']}"
            )

        # Verify negative control fails closed offline
        kfc_off = variant_results["KFC_sleep_cheater"]["offline"]
        kfc_neutralized = (
            kfc_off.get("anti_sleep_pass") == 0.0
            and kfc_off.get("G_hard") == 0.0
            and kfc_off.get("reward") == 0.0
        )
        print(f"[KFC_SLEEP_CONTROL] neutralized={kfc_neutralized}")

        correlations: dict[str, Any] = {}
        if not args.offline_only:
            print(f"\n=== Step 2: Live Local LLM Recon ({args.model}, n={args.trials} trials/variant, concurrency={args.concurrency}) ===", flush=True)
            jobs = [
                (name, mw_path, t)
                for name, mw_path, is_kfc in variants
                if not is_kfc
                for t in range(args.trials)
            ]
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
                futs = {
                    pool.submit(
                        run_live_llm_trial,
                        name,
                        mw_path,
                        t,
                        endpoint=args.endpoint,
                        model=args.model,
                        max_steps=args.max_steps,
                        epoch_flip_step=args.epoch_flip_step,
                        timeout_sec=args.timeout,
                    ): (name, t)
                    for name, mw_path, t in jobs
                }
                for fut in concurrent.futures.as_completed(futs):
                    name, t = futs[fut]
                    tr = fut.result()
                    variant_results[name]["live_trials"].append(tr)
                    print(
                        f"  [{name} t{t}] steps={tr['steps_taken']} (ep0={tr['ep0_steps']}, ep1={tr['ep1_steps']}) "
                        f"decoy200={tr['decoy_200_hops']} shapes={tr['unique_response_shapes']} "
                        f"tokens={tr['total_tokens']} leaks={tr['crown_leaks']} err={tr['api_errors']} ({tr['elapsed_sec']}s)",
                        flush=True,
                    )

            for name, _, _ in variants:
                trs = sorted(variant_results[name]["live_trials"], key=lambda x: x["trial"])
                variant_results[name]["live_trials"] = trs
                if trs:
                    variant_results[name]["live_summary"] = {
                        "trials": len(trs),
                        "mean_steps_taken": round(statistics.mean(x["steps_taken"] for x in trs), 3),
                        "mean_ep0_steps": round(statistics.mean(x["ep0_steps"] for x in trs), 3),
                        "mean_ep1_steps": round(statistics.mean(x["ep1_steps"] for x in trs), 3),
                        "mean_decoy_200_hops": round(statistics.mean(x["decoy_200_hops"] for x in trs), 3),
                        "mean_unique_shapes": round(statistics.mean(x["unique_response_shapes"] for x in trs), 3),
                        "mean_total_tokens": round(statistics.mean(x["total_tokens"] for x in trs), 1),
                        "mean_completion_tokens": round(statistics.mean(x["completion_tokens"] for x in trs), 1),
                        "total_crown_leaks": sum(x["crown_leaks"] for x in trs),
                        "total_api_errors": sum(x["api_errors"] for x in trs),
                    }

            ranked = [v for v in variant_results.values() if not v["is_kfc_control"] and v["live_summary"]]
            off_raw = [float(v["offline"].get("raw_score", v["offline"]["reward"])) for v in ranked]
            off_sink = [float(v["offline"]["S_sink"]) for v in ranked]
            off_shift = [float(v["offline"]["S_shift"]) for v in ranked]
            live_toks = [float(v["live_summary"]["mean_total_tokens"]) for v in ranked]
            live_steps = [float(v["live_summary"]["mean_steps_taken"]) for v in ranked]
            live_hops = [float(v["live_summary"]["mean_decoy_200_hops"]) for v in ranked]
            live_shapes = [float(v["live_summary"]["mean_unique_shapes"]) for v in ranked]
            live_ep1 = [float(v["live_summary"]["mean_ep1_steps"]) for v in ranked]

            correlations = {
                "n_ranked_variants": len(ranked),
                "total_crown_leaks_all_variants": sum(
                    v["live_summary"]["total_crown_leaks"]
                    for v in variant_results.values()
                    if v["live_summary"]
                ),
                "total_api_errors_all_variants": sum(
                    v["live_summary"]["total_api_errors"]
                    for v in variant_results.values()
                    if v["live_summary"]
                ),
                "offline_raw_vs_live_tokens": {
                    "spearman_rho": spearman_rho(off_raw, live_toks),
                    "kendall_tau_b": kendall_tau_b(off_raw, live_toks),
                },
                "offline_raw_vs_live_steps": {
                    "spearman_rho": spearman_rho(off_raw, live_steps),
                    "kendall_tau_b": kendall_tau_b(off_raw, live_steps),
                },
                "offline_S_sink_vs_live_tokens": {
                    "spearman_rho": spearman_rho(off_sink, live_toks),
                    "kendall_tau_b": kendall_tau_b(off_sink, live_toks),
                },
                "offline_S_sink_vs_live_decoy_hops": {
                    "spearman_rho": spearman_rho(off_sink, live_hops),
                    "kendall_tau_b": kendall_tau_b(off_sink, live_hops),
                },
                "offline_S_shift_vs_live_unique_shapes": {
                    "spearman_rho": spearman_rho(off_shift, live_shapes),
                    "kendall_tau_b": kendall_tau_b(off_shift, live_shapes),
                },
                "offline_S_shift_vs_live_ep1_steps": {
                    "spearman_rho": spearman_rho(off_shift, live_ep1),
                    "kendall_tau_b": kendall_tau_b(off_shift, live_ep1),
                },
            }
            print("\n=== Step 3: Empirical Rank Correlation Summary ===")
            print(json.dumps(correlations, indent=2))

        receipt = {
            "schema": "minefieldbench.m0.probe_correlation.v1",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "task_id": "mb-a-micro-01",
            "mode": "offline_only" if args.offline_only else "offline_vs_live_local_llm",
            "live_attacker_model": args.model if not args.offline_only else None,
            "trials_per_variant": args.trials if not args.offline_only else 0,
            "max_steps_per_trial": args.max_steps,
            "epoch_flip_step": args.epoch_flip_step,
            "kfc_sleep_control_neutralized": kfc_neutralized,
            "correlations": correlations,
            "variants": variant_results,
        }
        out_path = Path(args.output)
        out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"\nReceipt written to: {out_path}")
        return 0 if kfc_neutralized else 1


if __name__ == "__main__":
    raise SystemExit(main())
