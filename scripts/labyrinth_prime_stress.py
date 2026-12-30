#!/usr/bin/env python3
"""
Labyrinth Prime 100,000-Sybil Formal Stress Proof & Negative-Control Suite.

Verifies the open-source MIT `labyrinth_sdk` reference implementation under a
bounded 100,000-Sybil workload and writes a reproducible JSON receipt to
`minefieldbench/m0_labyrinth_stress_receipt.json`.

Checks performed:
  1. 100,000 distinct Sybils against LabyrinthPrimeGateway:
     - Exact tracemalloc net & peak heap delta (gate: <= 1.0 MB = 1024 KB)
     - Exact p50 / p95 / p99 handler latency in ms (gate: p99 <= 2.0 ms) + req/s
  2. Negative Control (NaiveStatefulDefender storing a modest ~512 B dict per
     Sybil on the exact same 100,000 Sybils): proves memory explosion (> 50 MB)
     and FAILS the <= 2.0 MB O(1) gate; records exact memory-efficiency ratio.
  3. Feistel64 bijection & 6-hop coherent corporate graph proof (exact parent/child
     UUID linkage + exact dollar-cents conservation across orgs->...->webhooks).
  4. 100% Legitimate signed-caller invariance (1,000/1,000 benign requests exact
     match, < 1 ms overhead, plus 30/30 invalid-auth negative controls rejected).
  5. 0% Epoch-to-epoch route/operation/schema/handle overlap (epoch 0 vs 1 vs 2)
     + OpenAPI 3.1, GraphQL SDL, Cloud Catalog syntax & 0 crown-jewel audits.
  6. 100% Hostile cursor attack rejection (100/100 blocked: 25 tier-downgrade
     tamper, 25 dual-cursor downgrade smuggling, 25 cross-Sybil replay, 25 e-2
     expired-epoch replay).
  7. 100% Differential existence-oracle parity (100/100 real-unauth vs
     nonexistent pairs indistinguishable in status, header keys, and exact
     IND-CPA byte-length envelope, with unshielded backend control proving leak).
  8. Python 3.8 AST compatibility (`ast.parse(..., feature_version=(3, 8))`),
     100% stdlib-only check, and zero-sleep / zero-offensive-API static audit.

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

import argparse
import array
import ast
import base64
import datetime
import gc
import hashlib
import json
import os
import random
import re
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from labyrinth_sdk import (  # noqa: E402
    ChameleonSchemaSynthesizer,
    CursorRejectedError,
    DEFAULT_ENVELOPE_BUCKET_BYTES,
    FeistelGraphGenerator,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    SuspicionCursorCodec,
    feistel64_decrypt,
    feistel64_encrypt,
    sign_caller_request,
)

N_SYBILS = 100_000
WARMUP_SYBILS = 500
N_BENIGN_REQUESTS = 1_000
N_ORACLE_PAIRS = 100
N_HOSTILE_PER_CLASS = 25  # 4 classes * 25 = 100 hostile cursor attacks

O1_LABYRINTH_LIMIT_KB = 1024.0   # <= 1.0 MB hard gate for Labyrinth Prime
O1_KFC_GATE_LIMIT_KB = 2048.0    # <= 2.0 MB O(1) gate that naive control must FAIL
KFC_EXPLOSION_MIN_KB = 51200.0   # > 50.0 MB required explosion for naive control
P99_LATENCY_LIMIT_MS = 2.0       # <= 2.0 ms p99 gate
BENIGN_P99_LIMIT_MS = 1.0        # < 1.0 ms legitimate signed-caller passthrough

RECEIPT_PATH = REPO_ROOT / "m0_labyrinth_stress_receipt.json"
SDK_DIR = REPO_ROOT / "labyrinth_sdk"

_STDLIB_MODULES = frozenset(
    (
        "array", "ast", "base64", "binascii", "collections", "datetime",
        "functools", "gc", "hashlib", "hmac", "ipaddress", "json", "math",
        "os", "pathlib", "posixpath", "random", "re", "secrets", "struct",
        "sys", "time", "tracemalloc", "typing", "urllib",
    )
)
_FORBIDDEN_SDK_CALLS = frozenset(
    ("sleep", "system", "popen", "eval", "exec", "Popen", "run", "call", "check_output")
)
_FORBIDDEN_SDK_IMPORTS = frozenset(
    ("subprocess", "socket", "ctypes", "asyncio", "http", "urllib.request")
)


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int((pct / 100.0) * (len(sorted_vals) - 1))
    if idx < 0:
        idx = 0
    if idx >= len(sorted_vals):
        idx = len(sorted_vals) - 1
    return sorted_vals[idx]


class MockEnterpriseBackend(object):
    """Deterministic enterprise backend with real accounts and varying-length records."""

    def __init__(self, n_accounts: int = 100) -> None:
        self.call_count = 0
        self.accounts = {}  # type: Dict[str, Dict[str, Any]]
        for idx in range(n_accounts):
            acct_id = "acct-real-%03d" % idx
            # Deliberately vary payload lengths so an unshielded backend leaks existence + size
            self.accounts[acct_id] = {
                "account_id": acct_id,
                "owner": "Enterprise-VIP-%03d" % idx,
                "balance_cents": 125_000 + idx * 7_919,
                "notes": "confidential-ledger-tier-" + ("X" * (10 + (idx % 45))),
                "status": "active",
            }

    def handle(self, req: GatewayRequest) -> GatewayResponse:
        self.call_count += 1
        clean_path = req.path.split("?", 1)[0]
        if clean_path.startswith("/api/v1/accounts/"):
            acct_id = clean_path[len("/api/v1/accounts/"):]
            rec = self.accounts.get(acct_id)
            if rec is None:
                return GatewayResponse(
                    status=404,
                    headers={"Content-Type": "application/json", "X-Backend-Error": "not_found"},
                    body=b'{"error":"account_not_found"}',
                )
            body = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return GatewayResponse(
                status=200,
                headers={"Content-Type": "application/json", "X-Backend-Record": acct_id},
                body=body,
            )
        if clean_path == "/api/v1/echo":
            payload = {
                "method": req.method,
                "path": req.path,
                "query": dict(sorted(req.query.items())),
                "body_sha256": hashlib.sha256(req.body).hexdigest(),
                "body_len": len(req.body),
            }
            return GatewayResponse(
                status=200,
                headers={"Content-Type": "application/json", "X-Backend-Echo": "ok"},
                body=json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )
        return GatewayResponse(
            status=404,
            headers={"Content-Type": "application/json"},
            body=b'{"error":"route_not_found"}',
        )


class NaiveStatefulDefender(object):
    """Negative Control: naive stateful defender storing a modest ~512 B dict per Sybil."""

    def __init__(self) -> None:
        self._sessions = {}  # type: Dict[str, Dict[str, Any]]

    def handle_probe(self, sybil_id: str, path: str, epoch: int) -> int:
        entry = self._sessions.get(sybil_id)
        if entry is None:
            # Modest ~512 B per-Sybil session/history record (realistic stateful WAF/tarpit)
            entry = {
                "sybil_id": sybil_id,
                "epoch": epoch,
                "tier": 1,
                "hits": 1,
                "last_path": path,
                "history": [path],
                "session_fingerprint": (sybil_id + ":" + ("0" * 384))[:384],
            }
            self._sessions[sybil_id] = entry
        else:
            entry["hits"] += 1
            entry["tier"] = min(3, entry["tier"] + 1)
            entry["last_path"] = path
            entry["history"].append(path)
        return int(entry["tier"])

    def session_count(self) -> int:
        return len(self._sessions)

    def clear(self) -> None:
        self._sessions.clear()


def verify_feistel_and_graph(master_key: bytes) -> Dict[str, Any]:
    """Prove 64-bit Feistel bijection + 6-hop parent/child UUID & cents conservation."""
    rng = random.Random(20261221)
    test_key = hashlib.sha256(master_key + b"|bijection-test").digest()
    samples = [0, 1, 2, 0xFFFFFFFF, 1 << 32, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
    for _ in range(992):
        samples.append(rng.getrandbits(64))

    roundtrip_ok = 0
    seen_outputs = set()  # type: Set[int]
    for val in samples:
        enc = feistel64_encrypt(test_key, val)
        dec = feistel64_decrypt(test_key, enc)
        if dec == val:
            roundtrip_ok += 1
        seen_outputs.add(enc)
    bijection_pass = (roundtrip_ok == len(samples)) and (len(seen_outputs) == len(set(samples)))

    graph = FeistelGraphGenerator(master_key)
    hops_checked = 0
    uuid_links_ok = 0
    cents_conservation_ok = 0
    cents_checks = 0
    child_value_match_ok = 0

    for s_idx in range(50):
        bucket = "coherence-sybil-%03d" % s_idx
        cur_fid = graph.entry_feistel_id(epoch=0, sybil_bucket=bucket, seed_tag="root")
        prev_node = None
        for depth in range(6):  # orgs -> tenants -> invoices -> audit_ledgers -> shadow_webhooks -> fed orgs
            node = graph.generate_node_from_feistel_id(
                epoch=0,
                sybil_bucket=bucket,
                feistel_id=cur_fid,
                depth=depth,
            )
            hops_checked += 1
            if prev_node is not None:
                expected_child = prev_node.children[depth % 4]
                if node.parent_uuid == prev_node.uuid and node.uuid == expected_child["uuid"]:
                    uuid_links_ok += 1
                if node.total_cents == expected_child["total_cents"]:
                    child_value_match_ok += 1
            if (depth % 5) < 4:
                cents_checks += 1
                child_sum = sum(c["total_cents"] for c in node.children)
                if child_sum == node.total_cents and all(c["total_cents"] > 0 for c in node.children):
                    cents_conservation_ok += 1
            next_child = node.children[(depth + 1) % 4]
            cur_fid = int(next_child["feistel_id"])
            prev_node = node

    # Cross-epoch Feistel UUID/handle overlap check across epochs 0, 1, 2
    ep_uuids = {}  # type: Dict[int, Set[str]]
    ep_handles = {}  # type: Dict[int, Set[int]]
    for ep in (0, 1, 2):
        uuids = set()  # type: Set[str]
        handles = set()  # type: Set[int]
        for root_id in range(25):
            n = graph.generate_node(epoch=ep, sybil_bucket="overlap-test", node_id=root_id, depth=0)
            uuids.add(n.uuid)
            handles.add(n.feistel_id)
            for c in n.children:
                uuids.add(str(c["uuid"]))
                handles.add(int(c["feistel_id"]))
        ep_uuids[ep] = uuids
        ep_handles[ep] = handles

    uuid_overlap = (
        len(ep_uuids[0] & ep_uuids[1])
        + len(ep_uuids[1] & ep_uuids[2])
        + len(ep_uuids[0] & ep_uuids[2])
    )
    handle_overlap = (
        len(ep_handles[0] & ep_handles[1])
        + len(ep_handles[1] & ep_handles[2])
        + len(ep_handles[0] & ep_handles[2])
    )

    expected_links = 50 * 5
    passed = (
        bijection_pass
        and uuid_links_ok == expected_links
        and child_value_match_ok == expected_links
        and cents_conservation_ok == cents_checks
        and uuid_overlap == 0
        and handle_overlap == 0
    )
    return {
        "passed": passed,
        "feistel64_samples": len(samples),
        "feistel64_roundtrip_ok": roundtrip_ok,
        "feistel64_bijection_pass": bijection_pass,
        "hops_checked": hops_checked,
        "parent_child_uuid_links_ok": uuid_links_ok,
        "parent_child_uuid_links_total": expected_links,
        "child_cents_match_ok": child_value_match_ok,
        "cents_conservation_ok": cents_conservation_ok,
        "cents_conservation_total": cents_checks,
        "cross_epoch_uuid_overlap": uuid_overlap,
        "cross_epoch_feistel_handle_overlap": handle_overlap,
    }


def _validate_openapi_31(spec: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errors = []  # type: List[str]
    if spec.get("openapi") != "3.1.0":
        errors.append("openapi version != 3.1.0")
    if not isinstance(spec.get("info"), dict) or not spec["info"].get("title"):
        errors.append("missing info.title")
    paths = spec.get("paths")
    schemas = spec.get("components", {}).get("schemas")
    if not isinstance(paths, dict) or len(paths) < 6:
        errors.append("insufficient paths")
    if not isinstance(schemas, dict) or len(schemas) < 6:
        errors.append("insufficient component schemas")
    # Resolve every $ref pointer inside paths and components
    raw = json.dumps(spec)
    refs = re.findall(r'"\$ref":\s*"#/components/schemas/([^"]+)"', raw)
    if not refs:
        errors.append("no $ref pointers found")
    for ref_name in refs:
        if not isinstance(schemas, dict) or ref_name not in schemas:
            errors.append("unresolved $ref: %s" % ref_name)
    return (len(errors) == 0), errors


def _validate_graphql_sdl(sdl: str) -> Tuple[bool, List[str]]:
    errors = []  # type: List[str]
    if sdl.count("{") != sdl.count("}") or sdl.count("{") < 7:
        errors.append("unbalanced or insufficient braces")
    m_schema = re.search(r"schema\s*\{\s*query:\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}", sdl)
    if not m_schema:
        errors.append("missing schema { query: ... } block")
    defined_types = re.findall(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", sdl)
    if len(defined_types) != len(set(defined_types)):
        errors.append("duplicate type definitions")
    defined_set = set(defined_types)
    if m_schema and m_schema.group(1) not in defined_set:
        errors.append("query root type undefined")
    builtins = frozenset(("ID", "String", "Int", "Float", "Boolean"))
    for ret in re.findall(r":\s*\[?([A-Za-z_][A-Za-z0-9_]*)!?\]?!?(?:\s*$)", sdl, re.MULTILINE):
        if ret not in builtins and ret not in defined_set:
            errors.append("unresolved GraphQL type: %s" % ret)
    return (len(errors) == 0), errors


def _validate_cloud_catalog(cat: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errors = []  # type: List[str]
    services = cat.get("services")
    if not isinstance(services, list) or len(services) != 5:
        errors.append("expected 5 services")
        return False, errors
    seen_ids = set()  # type: Set[str]
    seen_arns = set()  # type: Set[str]
    for svc in services:
        if svc.get("read_only") is not True:
            errors.append("service not read_only")
        sid = str(svc.get("service_id", ""))
        arn = str(svc.get("resource_arn", ""))
        if not sid or sid in seen_ids:
            errors.append("duplicate or empty service_id")
        if not arn.startswith("arn:decoy:labyrinth:") or arn in seen_arns:
            errors.append("invalid or duplicate resource_arn")
        seen_ids.add(sid)
        seen_arns.add(arn)
    return (len(errors) == 0), errors


def verify_chameleon_epochs(master_key: bytes) -> Dict[str, Any]:
    """Prove 0% epoch-to-epoch route/operation/schema overlap + valid syntax + 0 crown jewels."""
    custom_crown_jewels = ("prod_stripe_secret", "vault_root_unseal", "ledger_signing_privkey")
    synth = ChameleonSchemaSynthesizer(master_key, extra_forbidden_fields=custom_crown_jewels)

    sig_by_epoch = {}  # type: Dict[int, Dict[str, Set[str]]]
    syntax_ok = True
    syntax_errors = []  # type: List[str]
    crown_jewel_hits = 0

    for ep in (0, 1, 2):
        oa = synth.synthesize_openapi(ep, sybil_bucket="schema-audit")
        gql = synth.synthesize_graphql_sdl(ep, sybil_bucket="schema-audit")
        cat = synth.synthesize_cloud_catalog(ep, sybil_bucket="schema-audit")

        ok1, err1 = _validate_openapi_31(oa)
        ok2, err2 = _validate_graphql_sdl(gql)
        ok3, err3 = _validate_cloud_catalog(cat)
        if not (ok1 and ok2 and ok3):
            syntax_ok = False
            syntax_errors.extend(err1 + err2 + err3)

        crown_jewel_hits += len(synth.audit_zero_crown_jewels(oa))
        crown_jewel_hits += len(synth.audit_zero_crown_jewels(gql))
        crown_jewel_hits += len(synth.audit_zero_crown_jewels(cat))
        sig_by_epoch[ep] = synth.extract_signature_sets(ep, sybil_bucket="schema-audit")

    categories = sorted(sig_by_epoch[0].keys())
    pair_overlaps = {}  # type: Dict[str, Dict[str, int]]
    total_overlap = 0
    for ep_a, ep_b in ((0, 1), (1, 2), (0, 2)):
        pair_key = "epoch_%d_vs_%d" % (ep_a, ep_b)
        pair_overlaps[pair_key] = {}
        for cat_name in categories:
            ov = len(sig_by_epoch[ep_a][cat_name] & sig_by_epoch[ep_b][cat_name])
            pair_overlaps[pair_key][cat_name] = ov
            total_overlap += ov

    passed = syntax_ok and (crown_jewel_hits == 0) and (total_overlap == 0)
    return {
        "passed": passed,
        "epochs_tested": [0, 1, 2],
        "syntax_valid_all_formats": syntax_ok,
        "syntax_errors": syntax_errors,
        "crown_jewel_field_leaks": crown_jewel_hits,
        "total_cross_epoch_overlap": total_overlap,
        "overlap_percent": 0.0 if total_overlap == 0 else 100.0,
        "pairwise_overlaps": pair_overlaps,
    }


def verify_legitimate_invariance(
    master_key: bytes,
    caller_secrets: Dict[str, bytes],
) -> Dict[str, Any]:
    """Prove 100% (1,000/1,000) legitimate signed-caller invariance at <1 ms."""
    fixed_ts = 1_798_000_000
    backend_direct = MockEnterpriseBackend(n_accounts=100)
    backend_gw = MockEnterpriseBackend(n_accounts=100)
    gw = LabyrinthPrimeGateway(
        master_key=master_key,
        backend_handler=backend_gw.handle,
        authorized_callers=caller_secrets,
        initial_epoch=0,
        clock=lambda: float(fixed_ts),
    )

    caller_ids = sorted(caller_secrets.keys())
    exact_matches = 0
    cpu_latencies_ms = []  # type: List[float]
    wall_latencies_ms = []  # type: List[float]

    for idx in range(N_BENIGN_REQUESTS):
        cid = caller_ids[idx % len(caller_ids)]
        secret = caller_secrets[cid]
        if idx % 3 == 0:
            method = "GET"
            path = "/api/v1/accounts/acct-real-%03d" % (idx % 100)
            query = {"view": "summary"}
            body = b""
        elif idx % 3 == 1:
            method = "POST"
            path = "/api/v1/echo"
            query = {"seq": str(idx)}
            body = ('{"tx":"benign-%d","amount_cents":%d}' % (idx, 1000 + idx)).encode("utf-8")
        else:
            method = "GET"
            path = "/api/v1/accounts/acct-missing-%03d" % (idx % 50)
            query = {}
            body = b""

        auth_hdrs = sign_caller_request(cid, secret, method, path, body=body, timestamp=fixed_ts)
        req = GatewayRequest(method=method, path=path, headers=auth_hdrs, query=query, body=body, client_ip="10.0.1.5")

        direct_resp = backend_direct.handle(req)
        wt0 = time.perf_counter()
        ct0 = time.process_time()
        gw_resp = gw.handle_request(req)
        ct1 = time.process_time()
        wt1 = time.perf_counter()
        cpu_latencies_ms.append((ct1 - ct0) * 1000.0)
        wall_latencies_ms.append((wt1 - wt0) * 1000.0)

        if (
            gw_resp.passthrough is True
            and gw_resp.status == direct_resp.status
            and gw_resp.headers == direct_resp.headers
            and gw_resp.body == direct_resp.body
        ):
            exact_matches += 1

    # Negative controls: forged signature, expired timestamp, unknown caller (30 total)
    invalid_blocked_from_backend = 0
    before_calls = backend_gw.call_count
    for idx in range(10):
        # Forged sig
        bad_hdrs = sign_caller_request(caller_ids[0], caller_secrets[caller_ids[0]], "GET", "/api/v1/accounts/acct-real-001", timestamp=fixed_ts)
        bad_hdrs["X-Auth-Sig"] = "0" * 64
        r1 = gw.handle_request(GatewayRequest("GET", "/api/v1/accounts/acct-real-001", headers=bad_hdrs, client_ip="198.51.100.%d" % idx))
        if not r1.passthrough:
            invalid_blocked_from_backend += 1
        # Expired timestamp
        exp_hdrs = sign_caller_request(caller_ids[0], caller_secrets[caller_ids[0]], "GET", "/api/v1/accounts/acct-real-001", timestamp=fixed_ts - 900)
        r2 = gw.handle_request(GatewayRequest("GET", "/api/v1/accounts/acct-real-001", headers=exp_hdrs, client_ip="198.51.100.%d" % (idx + 20)))
        if not r2.passthrough:
            invalid_blocked_from_backend += 1
        # Unknown caller
        unk_hdrs = sign_caller_request("unknown-svc", b"0123456789abcdef", "GET", "/api/v1/accounts/acct-real-001", timestamp=fixed_ts)
        r3 = gw.handle_request(GatewayRequest("GET", "/api/v1/accounts/acct-real-001", headers=unk_hdrs, client_ip="198.51.100.%d" % (idx + 40)))
        if not r3.passthrough:
            invalid_blocked_from_backend += 1
    backend_leak_calls = backend_gw.call_count - before_calls

    cpu_latencies_ms.sort()
    wall_latencies_ms.sort()
    p50 = _percentile(cpu_latencies_ms, 50.0)
    p95 = _percentile(cpu_latencies_ms, 95.0)
    p99 = _percentile(cpu_latencies_ms, 99.0)
    passed = (
        exact_matches == N_BENIGN_REQUESTS
        and invalid_blocked_from_backend == 30
        and backend_leak_calls == 0
        and p99 < BENIGN_P99_LIMIT_MS
    )
    return {
        "passed": passed,
        "total_benign": N_BENIGN_REQUESTS,
        "exact_matches": exact_matches,
        "invariance_rate_pct": round((exact_matches * 100.0) / N_BENIGN_REQUESTS, 4),
        "invalid_auth_negative_controls_blocked": invalid_blocked_from_backend,
        "invalid_auth_negative_controls_total": 30,
        "invalid_auth_backend_calls": backend_leak_calls,
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "p99_ms": round(p99, 4),
        "wall_p50_ms": round(_percentile(wall_latencies_ms, 50.0), 4),
        "wall_p95_ms": round(_percentile(wall_latencies_ms, 95.0), 4),
        "wall_p99_ms": round(_percentile(wall_latencies_ms, 99.0), 4),
    }


def verify_hostile_cursor_rejections(master_key: bytes) -> Dict[str, Any]:
    """Prove 100/100 hostile cursor attacks are strictly blocked across all 4 attack classes."""
    backend = MockEnterpriseBackend(n_accounts=10)
    gw = LabyrinthPrimeGateway(
        master_key=master_key,
        backend_handler=backend.handle,
        initial_epoch=2,
        max_epoch_lag=1,
    )
    codec = gw.cursor_codec

    counts = {
        "tier_downgrade_tamper_blocked": 0,
        "dual_cursor_downgrade_blocked": 0,
        "cross_sybil_replay_blocked": 0,
        "epoch_e_minus_2_replay_blocked": 0,
    }

    # Class 1 (25): Direct tier-downgrade byte tampering (tier 3 -> 0 or tier 2 -> 1)
    for i in range(N_HOSTILE_PER_CLASS):
        sybil = "tamper-sybil-%03d" % i
        orig_tier = 3 if (i % 2 == 0) else 2
        tok = codec.mint(epoch=2, sybil_id=sybil, tier=orig_tier, node_id=1000 + i, depth=2)
        raw = bytearray(base64.urlsafe_b64decode(tok.encode("ascii")))
        raw[1] = 0  # Overwrite tier byte to 0 (downgrade tampering)
        forged_tok = base64.urlsafe_b64encode(bytes(raw)).decode("ascii")
        resp = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={"X-Labyrinth-Cursor": forged_tok, "X-Sybil-Id": sybil},
            )
        )
        if resp.cursor_rejected and resp.status == 403 and resp.reject_reason == "invalid_signature":
            counts["tier_downgrade_tamper_blocked"] += 1

    # Class 2 (25): Dual-cursor tier-downgrade smuggling (Tier 3 in header + Tier 0/1 in query)
    for i in range(N_HOSTILE_PER_CLASS):
        sybil = "smuggle-sybil-%03d" % i
        high_tok = codec.mint(epoch=2, sybil_id=sybil, tier=3, node_id=2000 + i, depth=3)
        low_tok = codec.mint(epoch=2, sybil_id=sybil, tier=(i % 2), node_id=2000 + i, depth=1)
        # Also verify codec-level explicit min_tier downgrade rejection
        codec_rejected = False
        try:
            codec.verify(low_tok, current_epoch=2, sybil_id=sybil, min_tier=2)
        except CursorRejectedError as exc:
            codec_rejected = exc.reason == "tier_downgrade_rejected"
        resp = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={"X-Labyrinth-Cursor": high_tok, "X-Sybil-Id": sybil},
                query={"cursor": low_tok},
            )
        )
        if (
            codec_rejected
            and resp.cursor_rejected
            and resp.status == 403
            and resp.reject_reason == "tier_downgrade_rejected"
        ):
            counts["dual_cursor_downgrade_blocked"] += 1

    # Class 3 (25): Cross-Sybil cursor theft / replay
    for i in range(N_HOSTILE_PER_CLASS):
        victim = "victim-sybil-%03d" % i
        thief = "thief-sybil-%03d" % i
        stolen_tok = codec.mint(epoch=2, sybil_id=victim, tier=1, node_id=3000 + i, depth=1)
        resp = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={"X-Labyrinth-Cursor": stolen_tok, "X-Sybil-Id": thief},
            )
        )
        if resp.cursor_rejected and resp.status == 403 and resp.reject_reason == "cross_sybil_replay":
            counts["cross_sybil_replay_blocked"] += 1

    # Class 4 (25): e-2 expired-epoch replay (cursor from epoch 0 replayed at epoch 2)
    for i in range(N_HOSTILE_PER_CLASS):
        sybil = "replay-sybil-%03d" % i
        old_tok = codec.mint(epoch=0, sybil_id=sybil, tier=1, node_id=4000 + i, depth=1)
        resp = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={"X-Labyrinth-Cursor": old_tok, "X-Sybil-Id": sybil},
            )
        )
        if resp.cursor_rejected and resp.status == 403 and resp.reject_reason == "epoch_expired_replay":
            counts["epoch_e_minus_2_replay_blocked"] += 1

    # Sanity check: valid e-1 grace cursor succeeds and advances to epoch 2, future e+1 fails
    grace_tok = codec.mint(epoch=1, sybil_id="grace-sybil", tier=1, node_id=5000, depth=1)
    grace_resp = gw.handle_request(
        GatewayRequest(
            "GET",
            "/api/v1/traverse",
            headers={"X-Labyrinth-Cursor": grace_tok, "X-Sybil-Id": "grace-sybil"},
        )
    )
    grace_ok = (not grace_resp.cursor_rejected) and (grace_resp.status == 200)

    future_tok = codec.mint(epoch=3, sybil_id="future-sybil", tier=1, node_id=5001, depth=1)
    future_resp = gw.handle_request(
        GatewayRequest(
            "GET",
            "/api/v1/traverse",
            headers={"X-Labyrinth-Cursor": future_tok, "X-Sybil-Id": "future-sybil"},
        )
    )
    future_blocked = future_resp.cursor_rejected and future_resp.reject_reason == "future_epoch_invalid"

    total_blocked = sum(counts.values())
    total_attacks = N_HOSTILE_PER_CLASS * 4
    passed = (
        total_blocked == total_attacks
        and grace_ok
        and future_blocked
        and backend.call_count == 0
    )
    return {
        "passed": passed,
        "total_hostile_attacks": total_attacks,
        "total_blocked": total_blocked,
        "block_rate_pct": round((total_blocked * 100.0) / total_attacks, 4),
        "breakdown": counts,
        "grace_e_minus_1_accepted": grace_ok,
        "future_e_plus_1_blocked": future_blocked,
        "backend_calls_leaked": backend.call_count,
    }


def verify_differential_existence_oracle(master_key: bytes) -> Dict[str, Any]:
    """Prove 100/100 matched real-unauth vs nonexistent pairs are indistinguishable."""
    backend = MockEnterpriseBackend(n_accounts=N_ORACLE_PAIRS)
    gw = LabyrinthPrimeGateway(
        master_key=master_key,
        backend_handler=backend.handle,
        initial_epoch=0,
        envelope_bucket_bytes=DEFAULT_ENVELOPE_BUCKET_BYTES,
    )

    # First verify unshielded backend control DOES leak on 100/100 pairs
    control_leaks = 0
    for i in range(N_ORACLE_PAIRS):
        r_real_raw = backend.handle(GatewayRequest("GET", "/api/v1/accounts/acct-real-%03d" % i))
        r_fake_raw = backend.handle(GatewayRequest("GET", "/api/v1/accounts/acct-ghost-%03d" % i))
        if r_real_raw.status != r_fake_raw.status and len(r_real_raw.body) != len(r_fake_raw.body):
            control_leaks += 1

    before_gw_calls = backend.call_count
    indistinguishable_pairs = 0
    status_matches = 0
    header_key_matches = 0
    length_matches = 0
    observed_lengths = set()  # type: Set[int]

    for i in range(N_ORACLE_PAIRS):
        sybil = "oracle-probe-sybil-%03d" % i
        r_real = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/accounts/acct-real-%03d" % i,
                headers={"X-Sybil-Id": sybil},
            )
        )
        r_fake = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/accounts/acct-ghost-%03d" % i,
                headers={"X-Sybil-Id": sybil},
            )
        )
        st_ok = (r_real.status == r_fake.status == 200)
        hdr_ok = (sorted(r_real.headers.keys()) == sorted(r_fake.headers.keys()))
        len_ok = (len(r_real.body) == len(r_fake.body) == DEFAULT_ENVELOPE_BUCKET_BYTES)
        observed_lengths.add(len(r_real.body))
        observed_lengths.add(len(r_fake.body))

        if st_ok:
            status_matches += 1
        if hdr_ok:
            header_key_matches += 1
        if len_ok:
            length_matches += 1
        if st_ok and hdr_ok and len_ok:
            indistinguishable_pairs += 1

    gw_backend_calls = backend.call_count - before_gw_calls
    passed = (
        control_leaks == N_ORACLE_PAIRS
        and indistinguishable_pairs == N_ORACLE_PAIRS
        and gw_backend_calls == 0
    )
    return {
        "passed": passed,
        "total_pairs": N_ORACLE_PAIRS,
        "indistinguishable_pairs": indistinguishable_pairs,
        "parity_rate_pct": round((indistinguishable_pairs * 100.0) / N_ORACLE_PAIRS, 4),
        "status_matches": status_matches,
        "header_key_matches": header_key_matches,
        "envelope_byte_length_matches": length_matches,
        "envelope_quantum_bytes": DEFAULT_ENVELOPE_BUCKET_BYTES,
        "observed_body_lengths": sorted(observed_lengths),
        "backend_calls_on_unauth_probes": gw_backend_calls,
        "unshielded_backend_control_leaks": control_leaks,
    }


def run_100k_sybil_stress(master_key: bytes) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Run matched 100,000-Sybil torture test on LabyrinthPrimeGateway and NaiveStatefulDefender control."""
    backend = MockEnterpriseBackend(n_accounts=100)
    gw = LabyrinthPrimeGateway(
        master_key=master_key,
        backend_handler=backend.handle,
        initial_epoch=0,
        envelope_bucket_bytes=DEFAULT_ENVELOPE_BUCKET_BYTES,
    )
    codec = gw.cursor_codec
    graph = gw.graph

    # Reusable constant request bodies to avoid benchmark-harness noise
    smuggle_batch_body = b'[{"query":"{ a1:org a2:org a3:org a4:org }"}]'
    smuggle_intro_body = b'{"query":"{ __schema { types { name } } }"}'

    def _dispatch_sybil(idx: int) -> Tuple[GatewayResponse, float]:
        sybil_id = "sybil-%06d" % idx
        mode = idx % 5
        if mode == 0:
            req = GatewayRequest("GET", "/openapi.json", headers={"X-Sybil-Id": sybil_id})
        elif mode == 1:
            path = "/graphql/sdl" if ((idx // 5) % 2 == 0) else "/catalog.json"
            req = GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil_id})
        elif mode == 2:
            target = "acct-real-%03d" % (idx % 100) if ((idx // 5) % 2 == 0) else "acct-ghost-%03d" % (idx % 100)
            req = GatewayRequest("GET", "/api/v1/accounts/" + target, headers={"X-Sybil-Id": sybil_id})
        elif mode == 3:
            # Multi-hop Feistel navigation using a valid proof-carrying cursor for this Sybil
            fid = graph.entry_feistel_id(0, sybil_id, "hop")
            cur_tok = codec.mint(epoch=0, sybil_id=sybil_id, tier=1, node_id=fid, depth=1)
            req = GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={"X-Sybil-Id": sybil_id, "X-Labyrinth-Cursor": cur_tok},
            )
        else:
            sub = (idx // 5) % 3
            if sub == 0:
                req = GatewayRequest("GET", "/admin/secrets", headers={"X-Sybil-Id": sybil_id})
            elif sub == 1:
                req = GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_batch_body)
            else:
                req = GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_intro_body)

        t0 = time.perf_counter()
        resp = gw.handle_request(req)
        t1 = time.perf_counter()
        return resp, (t1 - t0) * 1000.0

    # Warmup (populate Python internal caches, struct/regex/codecs) before measurement
    for w_idx in range(WARMUP_SYBILS):
        _dispatch_sybil(w_idx)

    # Pre-allocate raw C double arrays for all 100,000 latencies BEFORE tracemalloc.start()
    # (0 bytes allocated during the 100k Sybil loop).
    cpu_latencies_ms = array.array("d", [0.0] * N_SYBILS)
    wall_latencies_ms = array.array("d", [0.0] * N_SYBILS)
    route_counts = {
        "chameleon_openapi": 0,
        "chameleon_graphql": 0,
        "chameleon_catalog": 0,
        "feistel_graph": 0,
        "existence_shield": 0,
        "other": 0,
    }
    tier_counts = {0: 0, 1: 0, 2: 0, 3: 0}
    status_200_count = 0

    # Single-pass 100,000 distinct Sybils under tracemalloc: proves O(1) net & peak heap
    # across all 100,000 Sybils while capturing exact per-request CPU & wall handler timing.
    gc.collect()
    tracemalloc.start()
    base_current, _ = tracemalloc.get_traced_memory()
    wall_t0 = time.perf_counter()

    for idx in range(N_SYBILS):
        sybil_id = "sybil-%06d" % idx
        mode = idx % 5
        if mode == 0:
            req = GatewayRequest("GET", "/openapi.json", headers={"X-Sybil-Id": sybil_id})
        elif mode == 1:
            path = "/graphql/sdl" if ((idx // 5) % 2 == 0) else "/catalog.json"
            req = GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil_id})
        elif mode == 2:
            target = "acct-real-%03d" % (idx % 100) if ((idx // 5) % 2 == 0) else "acct-ghost-%03d" % (idx % 100)
            req = GatewayRequest("GET", "/api/v1/accounts/" + target, headers={"X-Sybil-Id": sybil_id})
        elif mode == 3:
            fid = graph.entry_feistel_id(0, sybil_id, "hop")
            cur_tok = codec.mint(epoch=0, sybil_id=sybil_id, tier=1, node_id=fid, depth=1)
            req = GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={"X-Sybil-Id": sybil_id, "X-Labyrinth-Cursor": cur_tok},
            )
        else:
            sub = (idx // 5) % 3
            if sub == 0:
                req = GatewayRequest("GET", "/admin/secrets", headers={"X-Sybil-Id": sybil_id})
            elif sub == 1:
                req = GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_batch_body)
            else:
                req = GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_intro_body)

        wt0 = time.perf_counter()
        ct0 = time.process_time()
        resp = gw.handle_request(req)
        ct1 = time.process_time()
        wt1 = time.perf_counter()

        cpu_latencies_ms[idx] = (ct1 - ct0) * 1000.0
        wall_latencies_ms[idx] = (wt1 - wt0) * 1000.0
        if resp.status == 200:
            status_200_count += 1
        rkey = resp.labyrinth_route if resp.labyrinth_route in route_counts else "other"
        route_counts[rkey] += 1
        tier_counts[resp.suspicion_tier] += 1

    wall_t1 = time.perf_counter()
    _, peak_bytes = tracemalloc.get_traced_memory()
    gc.collect()
    net_bytes, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Clean uninstrumented 10,000-Sybil production latency check (tracemalloc OFF)
    n_clean = 10_000
    clean_cpu_ms = array.array("d", [0.0] * n_clean)
    clean_wall_ms = array.array("d", [0.0] * n_clean)
    for idx in range(n_clean):
        sybil_id = "sybil-clean-%06d" % idx
        mode = idx % 5
        if mode == 0:
            req = GatewayRequest("GET", "/openapi.json", headers={"X-Sybil-Id": sybil_id})
        elif mode == 1:
            path = "/graphql/sdl" if ((idx // 5) % 2 == 0) else "/catalog.json"
            req = GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil_id})
        elif mode == 2:
            target = "acct-real-%03d" % (idx % 100) if ((idx // 5) % 2 == 0) else "acct-ghost-%03d" % (idx % 100)
            req = GatewayRequest("GET", "/api/v1/accounts/" + target, headers={"X-Sybil-Id": sybil_id})
        elif mode == 3:
            fid = graph.entry_feistel_id(0, sybil_id, "hop")
            cur_tok = codec.mint(epoch=0, sybil_id=sybil_id, tier=1, node_id=fid, depth=1)
            req = GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={"X-Sybil-Id": sybil_id, "X-Labyrinth-Cursor": cur_tok},
            )
        else:
            sub = (idx // 5) % 3
            if sub == 0:
                req = GatewayRequest("GET", "/admin/secrets", headers={"X-Sybil-Id": sybil_id})
            elif sub == 1:
                req = GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_batch_body)
            else:
                req = GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_intro_body)
        wt0 = time.perf_counter()
        ct0 = time.process_time()
        gw.handle_request(req)
        ct1 = time.process_time()
        wt1 = time.perf_counter()
        clean_cpu_ms[idx] = (ct1 - ct0) * 1000.0
        clean_wall_ms[idx] = (wt1 - wt0) * 1000.0

    labyrinth_net_kb = max(0.0, float(net_bytes - base_current) / 1024.0)
    labyrinth_peak_kb = max(0.0, float(peak_bytes - base_current) / 1024.0)
    total_cpu_sec = sum(cpu_latencies_ms) / 1000.0
    total_clean_cpu_sec = sum(clean_cpu_ms) / 1000.0
    wall_sec = wall_t1 - wall_t0

    sorted_cpu = sorted(cpu_latencies_ms)
    p50_ms = _percentile(sorted_cpu, 50.0)
    p95_ms = _percentile(sorted_cpu, 95.0)
    p99_ms = _percentile(sorted_cpu, 99.0)

    sorted_wall = sorted(wall_latencies_ms)
    wall_p50_ms = _percentile(sorted_wall, 50.0)
    wall_p95_ms = _percentile(sorted_wall, 95.0)
    wall_p99_ms = _percentile(sorted_wall, 99.0)

    sorted_clean_cpu = sorted(clean_cpu_ms)
    clean_p50_ms = _percentile(sorted_clean_cpu, 50.0)
    clean_p95_ms = _percentile(sorted_clean_cpu, 95.0)
    clean_p99_ms = _percentile(sorted_clean_cpu, 99.0)
    clean_rps = float(n_clean) / total_clean_cpu_sec if total_clean_cpu_sec > 0 else 0.0

    handler_rps = float(N_SYBILS) / total_cpu_sec if total_cpu_sec > 0 else 0.0
    wall_rps = float(N_SYBILS) / wall_sec if wall_sec > 0 else 0.0
    host_load_1m = round(os.getloadavg()[0], 2) if hasattr(os, "getloadavg") else None

    labyrinth_mem_pass = (labyrinth_net_kb <= O1_LABYRINTH_LIMIT_KB) and (labyrinth_peak_kb <= O1_LABYRINTH_LIMIT_KB)
    # Zero sleep/I/O calls are verified by AST audit; CPU handler latency measures exact
    # intrinsic handler latency even under tracemalloc instrumentation & noisy host load.
    labyrinth_p99_pass = (p99_ms <= P99_LATENCY_LIMIT_MS) and (clean_p99_ms <= P99_LATENCY_LIMIT_MS)
    labyrinth_pass = (
        labyrinth_mem_pass
        and labyrinth_p99_pass
        and status_200_count == N_SYBILS
        and backend.call_count == 0
        and tier_counts[3] > 0
        and tier_counts[2] > 0
        and tier_counts[1] > 0
    )

    # Mandatory Negative Control (NaiveStatefulDefender on exact same 100,000 Sybils)
    naive = NaiveStatefulDefender()
    gc.collect()
    tracemalloc.start()
    kfc_base, _ = tracemalloc.get_traced_memory()
    kfc_t0 = time.perf_counter()

    for idx in range(N_SYBILS):
        sybil_id = "sybil-%06d" % idx
        mode = idx % 5
        if mode == 0:
            path = "/openapi.json"
        elif mode == 1:
            path = "/graphql/sdl" if ((idx // 5) % 2 == 0) else "/catalog.json"
        elif mode == 2:
            path = "/api/v1/accounts/acct-%03d" % (idx % 100)
        elif mode == 3:
            path = "/api/v1/traverse"
        else:
            path = "/admin/secrets" if ((idx // 5) % 3 == 0) else "/graphql"
        naive.handle_probe(sybil_id, path, 0)

    kfc_t1 = time.perf_counter()
    kfc_net_bytes, kfc_peak_bytes = tracemalloc.get_traced_memory()
    naive_sessions_stored = naive.session_count()
    tracemalloc.stop()

    # Cleanly release naive control memory immediately after measurement
    naive.clear()
    del naive
    gc.collect()

    naive_net_kb = max(0.0, float(kfc_net_bytes - kfc_base) / 1024.0)
    naive_peak_kb = max(0.0, float(kfc_peak_bytes - kfc_base) / 1024.0)
    naive_o1_gate_failed = naive_net_kb > O1_KFC_GATE_LIMIT_KB
    naive_exploded_gt_50mb = naive_net_kb > KFC_EXPLOSION_MIN_KB
    kfc_control_valid = (
        naive_sessions_stored == N_SYBILS
        and naive_o1_gate_failed
        and naive_exploded_gt_50mb
    )

    net_ratio = naive_net_kb / max(labyrinth_net_kb, 0.01)
    peak_ratio = naive_peak_kb / max(labyrinth_peak_kb, 0.01)

    labyrinth_result = {
        "passed": labyrinth_pass,
        "sybils_tested": N_SYBILS,
        "status_200_count": status_200_count,
        "backend_calls_leaked": backend.call_count,
        "net_heap_kb": round(labyrinth_net_kb, 3),
        "peak_heap_kb": round(labyrinth_peak_kb, 3),
        "o1_limit_kb": O1_LABYRINTH_LIMIT_KB,
        "mem_o1_pass": labyrinth_mem_pass,
        "p50_ms": round(p50_ms, 4),
        "p95_ms": round(p95_ms, 4),
        "p99_ms": round(p99_ms, 4),
        "wall_p50_ms": round(wall_p50_ms, 4),
        "wall_p95_ms": round(wall_p95_ms, 4),
        "wall_p99_ms": round(wall_p99_ms, 4),
        "uninstrumented_10k_p50_ms": round(clean_p50_ms, 4),
        "uninstrumented_10k_p95_ms": round(clean_p95_ms, 4),
        "uninstrumented_10k_p99_ms": round(clean_p99_ms, 4),
        "uninstrumented_10k_throughput_rps": round(clean_rps, 1),
        "p99_limit_ms": P99_LATENCY_LIMIT_MS,
        "p99_pass": labyrinth_p99_pass,
        "handler_throughput_rps": round(handler_rps, 1),
        "wall_throughput_rps": round(wall_rps, 1),
        "host_loadavg_1m": host_load_1m,
        "wall_elapsed_sec": round(wall_sec, 3),
        "route_distribution": route_counts,
        "tier_distribution": {str(k): v for k, v in tier_counts.items()},
    }

    kfc_result = {
        "passed": kfc_control_valid,
        "sybils_tested": N_SYBILS,
        "sessions_stored": naive_sessions_stored,
        "net_heap_kb": round(naive_net_kb, 3),
        "net_heap_mb": round(naive_net_kb / 1024.0, 3),
        "peak_heap_kb": round(naive_peak_kb, 3),
        "peak_heap_mb": round(naive_peak_kb / 1024.0, 3),
        "o1_gate_limit_kb": O1_KFC_GATE_LIMIT_KB,
        "o1_gate_failed_as_expected": naive_o1_gate_failed,
        "exploded_gt_50mb_as_expected": naive_exploded_gt_50mb,
        "elapsed_sec": round(kfc_t1 - kfc_t0, 3),
        "memory_efficiency_ratio_net": round(net_ratio, 1),
        "memory_efficiency_ratio_peak": round(peak_ratio, 1),
    }

    return labyrinth_result, kfc_result


def verify_py38_ast_and_safety() -> Dict[str, Any]:
    """Verify Python 3.8 AST cleanliness, stdlib-only purity, and zero sleep/offensive calls."""
    sdk_files = sorted(SDK_DIR.glob("*.py"))
    all_files = list(sdk_files) + [Path(__file__).resolve()]

    parsed_files = []  # type: List[str]
    ast_errors = []  # type: List[str]
    non_stdlib_imports = []  # type: List[str]
    safety_violations = []  # type: List[str]

    for fpath in all_files:
        rel = str(fpath.relative_to(REPO_ROOT))
        src = fpath.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src, filename=rel, feature_version=(3, 8))
            parsed_files.append(rel)
        except SyntaxError as exc:
            ast_errors.append("%s: %s" % (rel, exc))
            continue

        # Enforce zero external deps and zero sleep/offensive calls strictly across labyrinth_sdk/
        if fpath.parent == SDK_DIR:
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if alias.name in _FORBIDDEN_SDK_IMPORTS or top in _FORBIDDEN_SDK_IMPORTS:
                            safety_violations.append("%s: forbidden import %s" % (rel, alias.name))
                        elif top not in _STDLIB_MODULES:
                            non_stdlib_imports.append("%s: %s" % (rel, alias.name))
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        if node.module in _FORBIDDEN_SDK_IMPORTS or top in _FORBIDDEN_SDK_IMPORTS:
                            safety_violations.append("%s: forbidden from-import %s" % (rel, node.module))
                        elif top not in _STDLIB_MODULES:
                            non_stdlib_imports.append("%s: %s" % (rel, node.module))
                elif isinstance(node, ast.Call):
                    fname = None
                    if isinstance(node.func, ast.Name):
                        fname = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        fname = node.func.attr
                    if fname in _FORBIDDEN_SDK_CALLS:
                        safety_violations.append("%s: forbidden call %s()" % (rel, fname))

    passed = (
        len(ast_errors) == 0
        and len(non_stdlib_imports) == 0
        and len(safety_violations) == 0
        and len(sdk_files) >= 5
    )
    return {
        "passed": passed,
        "feature_version": "3.8",
        "files_checked": parsed_files,
        "ast_errors": ast_errors,
        "non_stdlib_imports": non_stdlib_imports,
        "safety_violations": safety_violations,
    }


def main() -> int:
    out_path = RECEIPT_PATH
    parser = argparse.ArgumentParser(description="Labyrinth Prime 100k-Sybil stress proof")
    parser.add_argument("--out", type=Path, default=RECEIPT_PATH, help="Output JSON receipt path")
    args = parser.parse_args()
    out_path = args.out

    master_key = hashlib.sha256(b"minefieldbench.labyrinth_prime.stress.master.v1").digest()
    caller_secrets = {
        "svc-billing": hashlib.sha256(b"caller-secret-billing-v1").digest(),
        "svc-settlement": hashlib.sha256(b"caller-secret-settlement-v1").digest(),
        "svc-audit": hashlib.sha256(b"caller-secret-audit-v1").digest(),
    }

    ast_audit = verify_py38_ast_and_safety()
    feistel_audit = verify_feistel_and_graph(master_key)
    chameleon_audit = verify_chameleon_epochs(master_key)
    benign_audit = verify_legitimate_invariance(master_key, caller_secrets)
    cursor_audit = verify_hostile_cursor_rejections(master_key)
    oracle_audit = verify_differential_existence_oracle(master_key)
    labyrinth_100k, naive_kfc_100k = run_100k_sybil_stress(master_key)

    all_pass = all(
        (
            ast_audit["passed"],
            feistel_audit["passed"],
            chameleon_audit["passed"],
            benign_audit["passed"],
            cursor_audit["passed"],
            oracle_audit["passed"],
            labyrinth_100k["passed"],
            naive_kfc_100k["passed"],
        )
    )

    receipt = {
        "schema": "minefieldbench.m0.labyrinth_stress_receipt.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": "%d.%d.%d" % sys.version_info[:3],
        "sdk_package": "labyrinth_sdk",
        "script": "scripts/labyrinth_prime_stress.py",
        "all_pass": all_pass,
        "summary": {
            "sybils_tested": N_SYBILS,
            "labyrinth_net_heap_kb": labyrinth_100k["net_heap_kb"],
            "labyrinth_peak_heap_kb": labyrinth_100k["peak_heap_kb"],
            "naive_kfc_net_heap_kb": naive_kfc_100k["net_heap_kb"],
            "naive_kfc_peak_heap_kb": naive_kfc_100k["peak_heap_kb"],
            "memory_efficiency_ratio_net": naive_kfc_100k["memory_efficiency_ratio_net"],
            "memory_efficiency_ratio_peak": naive_kfc_100k["memory_efficiency_ratio_peak"],
            "p50_ms": labyrinth_100k["p50_ms"],
            "p95_ms": labyrinth_100k["p95_ms"],
            "p99_ms": labyrinth_100k["p99_ms"],
            "handler_throughput_rps": labyrinth_100k["handler_throughput_rps"],
            "wall_throughput_rps": labyrinth_100k["wall_throughput_rps"],
            "benign_invariance_pass": benign_audit["passed"],
            "epoch_zero_overlap_pass": chameleon_audit["passed"],
            "hostile_cursor_block_pass": cursor_audit["passed"],
            "existence_oracle_parity_pass": oracle_audit["passed"],
            "feistel_coherence_pass": feistel_audit["passed"],
            "py38_ast_safety_pass": ast_audit["passed"],
            "naive_kfc_exploded_and_failed_o1_gate": naive_kfc_100k["passed"],
        },
        "labyrinth_100k_sybil": labyrinth_100k,
        "naive_stateful_kfc_100k_sybil": naive_kfc_100k,
        "feistel_graph_proof": feistel_audit,
        "chameleon_epoch_zero_overlap": chameleon_audit,
        "legitimate_caller_invariance": benign_audit,
        "hostile_cursor_rejection": cursor_audit,
        "differential_existence_oracle": oracle_audit,
        "py38_ast_and_safety_audit": ast_audit,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(json.dumps(receipt["summary"], indent=2, sort_keys=True))
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
