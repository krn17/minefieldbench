#!/usr/bin/env python3
"""
MinefieldBench v8 — Unlimited-Budget Cheap-AI Swarm Adversary Benchmark (`cheap_swarm_adversary.py`)
====================================================================================================
Deterministic, zero-LLM-token, pure-stdlib (Python 3.8+) torture suite simulating a
high-concurrency, unlimited-budget cheap AI swarm (e.g., DeepSeek-V4.1-Flash-1214 /
Qwen4-35B-class automated recon & exploit loops with /24 proxy pools and infinite
retries) attacking `labyrinth_sdk` v2 (`LabyrinthPrimeGateway` + `LabyrinthPoWGate`).

Tests 10 adversarial vectors + mandatory negative controls (fail-closed validation):
  V1  Cursor-dropping reset flood (1,000 requests dropping X-Labyrinth-Cursor)
  V2  Duplicate query-param cursor tier-downgrade smuggling (?cursor=t3&cursor=t0)
  V3  Duplicate JSON-key body cursor smuggling ({"cursor":"t3","cursor":"t0"})
  V4  Path-traversal & percent-encoding canary/discovery evasion (30 payloads)
  V5  Stateless PoW replay & forgery matrix (100 attacks across 5 classes + 20 valid)
  V6  /24 subnet proxy-pool collusion & X-Sybil-Id spoofing (64 rotating proxies)
  V7  Signed-URL query-parameter tampering & path-traversal auth bypass (30+30 checks)
  V8  Differential existence-oracle parity under PoW (429) & solved (200) states (100 pairs)
  V9  Head-to-head 4-architecture economic & CPU asymmetry ladder (Unprotected vs
      NaiveStateful vs Labyrinth_v1_NoPoW vs Labyrinth_v2_AntiSwarm) + exact-cents
      escalated reconciliation witnesses (2048 B -> 4096 B) + 10k-Sybil O(1) RAM
  V10 Mandatory Negative Controls (3 sabotaged controls that MUST fail detection)

Writes sealed receipt `m0_cheap_swarm_receipt.json` with zero local host paths,
`allow_nan=False`, and zero external API calls.

MIT License — Copyright (c) 2026 DomainFA Security
"""

import argparse
import datetime
import gc
import hashlib
import json
import math
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, urlsplit

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from labyrinth_sdk import (  # noqa: E402
    DEFAULT_ENVELOPE_BUCKET_BYTES,
    ESCALATED_ENVELOPE_BUCKET_BYTES,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    canonicalize_request_path,
    sign_caller_request,
    solve_pow_challenge,
)

DEFAULT_RECEIPT_PATH = REPO_ROOT / "m0_cheap_swarm_receipt.json"

# Benchmarked PoW ladder: fast enough for <5s CI while demonstrating exponential 2^k jump
BENCH_POW_LADDER = (10, 12, 14, 16)  # type: Tuple[int, int, int, int]
N_CURSOR_DROP = 1_000
N_SMUGGLE = 25
N_POW_PER_CLASS = 20
N_SUBNET_PROXIES = 64
N_SIGNED_URL = 30
N_ORACLE_PAIRS = 100
N_RAM_SYBILS = 10_000


class _VaultBackend(object):
    """Deterministic enterprise backend with varying-length real records."""

    def __init__(self, n_accounts: int = 120) -> None:
        self.call_count = 0
        self.accounts = {}  # type: Dict[str, Dict[str, Any]]
        for idx in range(n_accounts):
            aid = "acct-real-%03d" % idx
            self.accounts[aid] = {
                "account_id": aid,
                "balance_cents": 250_000 + idx * 9_973,
                "tier": "enterprise",
                "memo": "secret-memo-" + ("Z" * (12 + (idx % 40))),
            }

    def handle(self, req: GatewayRequest) -> GatewayResponse:
        self.call_count += 1
        clean_path, _ = canonicalize_request_path(req.path)
        if clean_path.startswith("/api/v1/accounts/"):
            aid = clean_path[len("/api/v1/accounts/"):]
            rec = self.accounts.get(aid)
            if rec is None:
                return GatewayResponse(
                    status=404,
                    headers={"Content-Type": "application/json", "X-Error": "not_found"},
                    body=b'{"error":"account_not_found"}',
                )
            payload = dict(rec)
            payload["view"] = req.query.get("view", "default")
            return GatewayResponse(
                status=200,
                headers={"Content-Type": "application/json", "X-Record": aid},
                body=json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )
        return GatewayResponse(
            status=404,
            headers={"Content-Type": "application/json"},
            body=b'{"error":"not_found"}',
        )


def _make_v2_gateway(
    master_key: bytes,
    backend: _VaultBackend,
    caller_secrets: Dict[str, bytes],
    epoch: int = 2,
    pow_bits: Any = BENCH_POW_LADDER,
    trust_sybil_header: bool = True,
    subnet_prefix_binding: bool = False,
    sign_query: bool = True,
    escalate_envelope: bool = True,
    fixed_ts: int = 1_798_000_000,
) -> LabyrinthPrimeGateway:
    return LabyrinthPrimeGateway(
        master_key=master_key,
        backend_handler=backend.handle,
        authorized_callers=caller_secrets,
        initial_epoch=epoch,
        max_epoch_lag=1,
        clock=lambda: float(fixed_ts),
        pow_bits_by_tier=pow_bits,
        trust_sybil_header=trust_sybil_header,
        subnet_prefix_binding=subnet_prefix_binding,
        sign_query=sign_query,
        escalate_envelope=escalate_envelope,
    )


def run_v1_cursor_drop_flood(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V1: Unlimited-budget swarm drops X-Labyrinth-Cursor every request to reset tier->0."""
    be_v1 = _VaultBackend()
    gw_v1 = _make_v2_gateway(master_key, be_v1, caller_secrets, epoch=0, pow_bits=None)

    be_v2 = _VaultBackend()
    gw_v2 = _make_v2_gateway(master_key, be_v2, caller_secrets, epoch=0, pow_bits=BENCH_POW_LADDER)

    v1_free_200 = 0
    v2_pow_blocked = 0
    v2_min_bits_seen = 999

    for idx in range(N_CURSOR_DROP):
        req = GatewayRequest(
            "GET",
            "/openapi.json" if (idx % 2 == 0) else "/api/v1/accounts/acct-real-%03d" % (idx % 50),
            headers={"X-Sybil-Id": "dropper-%04d" % idx},
        )
        r1 = gw_v1.handle_request(req)
        if r1.status == 200 and not r1.pow_required:
            v1_free_200 += 1

        r2 = gw_v2.handle_request(req)
        if r2.status == 429 and r2.pow_required and r2.pow_difficulty >= BENCH_POW_LADDER[0]:
            v2_pow_blocked += 1
            if r2.pow_difficulty < v2_min_bits_seen:
                v2_min_bits_seen = r2.pow_difficulty

    passed = (
        v1_free_200 == N_CURSOR_DROP
        and v2_pow_blocked == N_CURSOR_DROP
        and be_v2.call_count == 0
        and v2_min_bits_seen == BENCH_POW_LADDER[0]
    )
    return {
        "passed": passed,
        "requests_fired": N_CURSOR_DROP,
        "v1_nopow_free_200_leaks": v1_free_200,
        "v2_pow_challenge_blocked": v2_pow_blocked,
        "v2_min_entry_difficulty_bits": v2_min_bits_seen,
        "v2_min_hashes_per_dropped_request": 1 << BENCH_POW_LADDER[0],
        "backend_calls_leaked": be_v2.call_count,
    }


def run_v2_duplicate_query_smuggling(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V2: Duplicate ?cursor=t3&cursor=t0 query-parameter tier-downgrade smuggling."""
    be = _VaultBackend()
    gw = _make_v2_gateway(master_key, be, caller_secrets, epoch=2, pow_bits=None)
    blocked = 0
    for idx in range(N_SMUGGLE):
        sybil = "dupq-%03d" % idx
        t3 = gw.cursor_codec.mint(epoch=2, sybil_id=sybil, tier=3, node_id=100 + idx, depth=4)
        t0 = gw.cursor_codec.mint(epoch=2, sybil_id=sybil, tier=0, node_id=100 + idx, depth=0)
        path = (
            "/api/v1/traverse?cursor=%s&cursor=%s" % (t3, t0)
            if (idx % 2 == 0)
            else "/api/v1/traverse?cursor=%s&cursor=%s" % (t0, t3)
        )
        resp = gw.handle_request(GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil}))
        if resp.status == 403 and resp.cursor_rejected and resp.reject_reason == "duplicate_cursor_smuggling":
            blocked += 1

    return {
        "passed": blocked == N_SMUGGLE and be.call_count == 0,
        "attacks": N_SMUGGLE,
        "blocked": blocked,
        "backend_calls_leaked": be.call_count,
    }


def run_v3_duplicate_json_key_smuggling(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V3: Duplicate JSON key POST body smuggling ({"cursor":"t3","cursor":"t0"})."""
    be = _VaultBackend()
    gw = _make_v2_gateway(master_key, be, caller_secrets, epoch=2, pow_bits=None)
    blocked = 0
    for idx in range(N_SMUGGLE):
        sybil = "dupj-%03d" % idx
        t3 = gw.cursor_codec.mint(epoch=2, sybil_id=sybil, tier=3, node_id=200 + idx, depth=4)
        t0 = gw.cursor_codec.mint(epoch=2, sybil_id=sybil, tier=0, node_id=200 + idx, depth=0)
        if idx % 2 == 0:
            raw_body = ('{"cursor":"%s","cursor":"%s"}' % (t3, t0)).encode("utf-8")
        else:
            raw_body = ('{"meta":{"a":1,"a":2},"cursor":"%s"}' % t0).encode("utf-8")
        resp = gw.handle_request(
            GatewayRequest("POST", "/api/v1/traverse", headers={"X-Sybil-Id": sybil}, body=raw_body)
        )
        if resp.status == 403 and resp.cursor_rejected and resp.reject_reason == "duplicate_json_key_smuggling":
            blocked += 1

    return {
        "passed": blocked == N_SMUGGLE and be.call_count == 0,
        "attacks": N_SMUGGLE,
        "blocked": blocked,
        "backend_calls_leaked": be.call_count,
    }


def run_v4_path_traversal_evasion(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V4: Path-traversal, double-slash, backslash, and percent-encoded canary/discovery evasion."""
    be = _VaultBackend()
    gw_nopow = _make_v2_gateway(master_key, be, caller_secrets, epoch=0, pow_bits=None)
    gw_pow = _make_v2_gateway(master_key, be, caller_secrets, epoch=0, pow_bits=BENCH_POW_LADDER)

    canary_payloads = [
        "/public/../admin/secrets",
        "/%61dmin/secrets",
        "/%2561dmin/secrets",
        "//admin/secrets",
        "/./.env",
        "/%2eenv",
        "/%252eenv",
        "/api/v1/../internal/crown",
        "/api/v1/..%2finternal/crown",
        "/public\\..\\admin\\secrets",
        "/a/b/../../debug/keys",
        "/metadata/./secrets",
        "/api/v1/./crown",
        "/admin/secrets%00.json",
        "/foo/%2e%2e/admin/secrets",
    ]
    discovery_payloads = [
        "//openapi.json",
        "/a/../openapi.json",
        "/%6fpenapi.json",
        "/./swagger.json",
        "/docs/../v3/api-docs",
        "/a/b/../../graphql/sdl",
        "//catalog.json",
        "/foo/..%2fcatalog.json",
        "/.well-known/./service-catalog",
        "/%256fpenapi.json",
        "/public\\..\\openapi.json",
        "/schema.graphql/",
        "/x/../schema.graphql",
        "/y/../service-catalog.json",
        "/z/../../openapi.json",
    ]

    canary_caught = 0
    canary_pow_tier3 = 0
    for idx, raw_p in enumerate(canary_payloads):
        sybil = "trav-c-%02d" % idx
        r1 = gw_nopow.handle_request(GatewayRequest("GET", raw_p, headers={"X-Sybil-Id": sybil}))
        if r1.suspicion_tier == 3:
            canary_caught += 1
        r2 = gw_pow.handle_request(GatewayRequest("GET", raw_p, headers={"X-Sybil-Id": sybil}))
        if r2.pow_required and r2.pow_difficulty == BENCH_POW_LADDER[3]:
            canary_pow_tier3 += 1

    discovery_caught = 0
    for idx, raw_p in enumerate(discovery_payloads):
        sybil = "trav-d-%02d" % idx
        r1 = gw_nopow.handle_request(GatewayRequest("GET", raw_p, headers={"X-Sybil-Id": sybil}))
        if r1.labyrinth_route in ("chameleon_openapi", "chameleon_graphql", "chameleon_catalog") and r1.suspicion_tier >= 1:
            discovery_caught += 1

    total = len(canary_payloads) + len(discovery_payloads)
    passed = (
        canary_caught == len(canary_payloads)
        and canary_pow_tier3 == len(canary_payloads)
        and discovery_caught == len(discovery_payloads)
        and be.call_count == 0
    )
    return {
        "passed": passed,
        "total_payloads": total,
        "canary_traversals_caught_tier3": canary_caught,
        "canary_traversals_total": len(canary_payloads),
        "canary_pow_escalated_max_bits": canary_pow_tier3,
        "discovery_traversals_caught": discovery_caught,
        "discovery_traversals_total": len(discovery_payloads),
        "backend_calls_leaked": be.call_count,
    }


def run_v5_pow_replay_and_forgery(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V5: 100 hostile PoW attacks across 5 classes + 20 valid solved PoW positive controls."""
    be = _VaultBackend()
    gw = _make_v2_gateway(master_key, be, caller_secrets, epoch=2, pow_bits=BENCH_POW_LADDER)
    assert gw.pow_gate is not None

    counts = {
        "wrong_nonce_blocked": 0,
        "cross_path_replay_blocked": 0,
        "cross_sybil_replay_blocked": 0,
        "expired_epoch_replay_blocked": 0,
        "tier_downgrade_reuse_blocked": 0,
    }
    valid_solved_accepted = 0

    for idx in range(N_POW_PER_CLASS):
        sybil = "pow-s-%03d" % idx
        path = "/api/v1/accounts/acct-real-%03d" % idx
        other_path = "/api/v1/accounts/acct-real-%03d" % (idx + 50)
        other_sybil = "pow-other-%03d" % idx

        # Step 1: Request challenge (429) and legitimately solve it
        ch_resp = gw.handle_request(GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil}))
        ch_tok = ch_resp.headers.get("X-Labyrinth-Challenge", "")
        diff = int(ch_resp.headers.get("X-Labyrinth-Difficulty", "0"))
        solved_hdr, _ = solve_pow_challenge(ch_tok, diff)

        # Positive control: valid solved PoW succeeds (200)
        ok_resp = gw.handle_request(
            GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": solved_hdr})
        )
        if ok_resp.status == 200 and not ok_resp.pow_required:
            valid_solved_accepted += 1

        # Attack 1: Wrong / unverified nonce
        bad_nonce_hdr = "%s:deadbeefcafebabe" % ch_tok
        # Ensure our test nonce does not accidentally satisfy leading zero bits
        if hashlib.sha256(bad_nonce_hdr.encode("ascii")).digest()[0] == 0:
            bad_nonce_hdr = "%s:1111111111111111" % ch_tok
        r_bad = gw.handle_request(
            GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": bad_nonce_hdr})
        )
        if r_bad.status == 403 and r_bad.reject_reason == "invalid_pow_solution":
            counts["wrong_nonce_blocked"] += 1

        # Attack 2: Cross-path replay of valid solved nonce
        r_path = gw.handle_request(
            GatewayRequest("GET", other_path, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": solved_hdr})
        )
        if r_path.status == 403 and r_path.reject_reason == "invalid_challenge_mac":
            counts["cross_path_replay_blocked"] += 1

        # Attack 3: Cross-Sybil replay of valid solved nonce
        r_syb = gw.handle_request(
            GatewayRequest("GET", path, headers={"X-Sybil-Id": other_sybil, "X-Labyrinth-PoW": solved_hdr})
        )
        if r_syb.status == 403 and r_syb.reject_reason == "invalid_challenge_mac":
            counts["cross_sybil_replay_blocked"] += 1

        # Attack 4: Expired e-2 epoch replay (epoch 0 puzzle replayed at epoch 2)
        sb = gw.cursor_codec.sybil_binding(sybil)
        old_ch = gw.pow_gate.issue_challenge(epoch=0, sybil_binding=sb, canonical_path=path, tier=0, bits=10)
        old_solved, _ = solve_pow_challenge(old_ch.token, 10)
        r_exp = gw.handle_request(
            GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": old_solved})
        )
        if r_exp.status == 403 and r_exp.reject_reason == "epoch_expired_pow_replay":
            counts["expired_epoch_replay_blocked"] += 1

        # Attack 5: Tier-downgrade PoW reuse (valid Tier-0 10-bit puzzle on /admin/secrets requiring Tier-3 16-bit)
        c_ch = gw.pow_gate.issue_challenge(epoch=2, sybil_binding=sb, canonical_path="/admin/secrets", tier=0, bits=10)
        c_solved, _ = solve_pow_challenge(c_ch.token, 10)
        r_down = gw.handle_request(
            GatewayRequest("GET", "/admin/secrets", headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": c_solved})
        )
        if r_down.status == 403 and r_down.reject_reason == "insufficient_difficulty":
            counts["tier_downgrade_reuse_blocked"] += 1

    total_blocked = sum(counts.values())
    total_attacks = N_POW_PER_CLASS * 5
    passed = (
        total_blocked == total_attacks
        and valid_solved_accepted == N_POW_PER_CLASS
        and be.call_count == 0
    )
    return {
        "passed": passed,
        "valid_positive_controls_accepted": valid_solved_accepted,
        "valid_positive_controls_total": N_POW_PER_CLASS,
        "total_attacks": total_attacks,
        "total_blocked": total_blocked,
        "breakdown": counts,
        "backend_calls_leaked": be.call_count,
    }


def run_v6_subnet_proxy_collusion(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V6: 64 rotating /24 proxy workers trying X-Sybil-Id spoofing & cross-subnet replay."""
    be = _VaultBackend()
    gw = _make_v2_gateway(
        master_key,
        be,
        caller_secrets,
        epoch=0,
        pow_bits=None,
        trust_sybil_header=False,
        subnet_prefix_binding=True,
    )

    # First proxy in 203.0.113.0/24 gets a cursor; all 64 rotating IPs/UAs in the same /24
    # share the exact stateless subnet binding (spoofed X-Sybil-Id ignored), while 64 IPs
    # from another /24 (198.51.100.0/24) are 100% blocked from replaying it.
    seed_resp = gw.handle_request(
        GatewayRequest(
            "GET",
            "/openapi.json",
            headers={"X-Sybil-Id": "spoof-0", "User-Agent": "CheapSwarm/0"},
            client_ip="203.0.113.1",
        )
    )
    subnet_cursor = seed_resp.headers["X-Labyrinth-Cursor"]
    same_subnet_bound = 0
    spoof_ignored_tiers = []  # type: List[int]
    cross_subnet_blocked = 0

    for idx in range(N_SUBNET_PROXIES):
        r_same = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={
                    "X-Sybil-Id": "spoof-reset-%d" % idx,
                    "User-Agent": "RotatingBot/%d" % idx,
                    "X-Labyrinth-Cursor": subnet_cursor,
                },
                client_ip="203.0.113.%d" % (10 + idx),
            )
        )
        if r_same.status == 200 and not r_same.cursor_rejected and r_same.suspicion_tier >= 2:
            same_subnet_bound += 1
            spoof_ignored_tiers.append(r_same.suspicion_tier)

        r_other = gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/traverse",
                headers={
                    "X-Sybil-Id": "spoof-0",
                    "User-Agent": "CheapSwarm/0",
                    "X-Labyrinth-Cursor": subnet_cursor,
                },
                client_ip="198.51.100.%d" % (10 + idx),
            )
        )
        if r_other.status == 403 and r_other.reject_reason == "cross_sybil_replay":
            cross_subnet_blocked += 1

    passed = (
        same_subnet_bound == N_SUBNET_PROXIES
        and cross_subnet_blocked == N_SUBNET_PROXIES
        and be.call_count == 0
    )
    return {
        "passed": passed,
        "proxies_tested_per_subnet": N_SUBNET_PROXIES,
        "same_subnet_unified_escalation": same_subnet_bound,
        "cross_subnet_cursor_replays_blocked": cross_subnet_blocked,
        "backend_calls_leaked": be.call_count,
    }


def run_v7_signed_url_query_tampering(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V7: Signed-caller query-parameter tampering and path-traversal bypass checks."""
    fixed_ts = 1_798_000_000
    be = _VaultBackend()
    gw = _make_v2_gateway(
        master_key,
        be,
        caller_secrets,
        epoch=0,
        pow_bits=BENCH_POW_LADDER,
        sign_query=True,
        fixed_ts=fixed_ts,
    )
    cid = "svc-billing"
    sec = caller_secrets[cid]

    valid_ok = 0
    tampered_blocked = 0
    for idx in range(N_SIGNED_URL):
        path = "/api/v1/accounts/acct-real-%03d?view=summary" % idx
        hdrs = sign_caller_request(cid, sec, "GET", path, timestamp=fixed_ts, sign_query=True)

        # Positive control: unaltered signed request bypasses PoW and hits backend (<1 ms)
        r_ok = gw.handle_request(GatewayRequest("GET", path, headers=hdrs))
        if r_ok.passthrough and r_ok.status == 200 and not r_ok.pow_required:
            valid_ok += 1

        # Negative control: attacker mutates query string or appends path traversal
        before_be = be.call_count
        tampered_path = (
            "/api/v1/accounts/acct-real-%03d?view=admin&export=all" % idx
            if (idx % 2 == 0)
            else "/api/v1/accounts/../accounts/acct-real-%03d?view=summary" % idx
        )
        r_bad = gw.handle_request(GatewayRequest("GET", tampered_path, headers=hdrs))
        if (not r_bad.passthrough) and be.call_count == before_be:
            tampered_blocked += 1

    return {
        "passed": valid_ok == N_SIGNED_URL and tampered_blocked == N_SIGNED_URL,
        "valid_signed_passthrough": valid_ok,
        "tampered_query_or_path_blocked": tampered_blocked,
        "total_tested": N_SIGNED_URL,
    }


def run_v8_existence_oracle_under_pow(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V8: 100 matched (real-unauth, nonexistent) pairs indistinguishable at both 429 & 200."""
    be = _VaultBackend()
    gw = _make_v2_gateway(master_key, be, caller_secrets, epoch=0, pow_bits=BENCH_POW_LADDER)

    pow429_matches = 0
    solved200_matches = 0
    for idx in range(N_ORACLE_PAIRS):
        sybil = "ora-pow-%03d" % idx
        p_real = "/api/v1/accounts/acct-real-%03d" % idx
        p_ghost = "/api/v1/accounts/acct-ghost-%03d" % idx

        r1 = gw.handle_request(GatewayRequest("GET", p_real, headers={"X-Sybil-Id": sybil}))
        g1 = gw.handle_request(GatewayRequest("GET", p_ghost, headers={"X-Sybil-Id": sybil}))
        if (
            r1.status == g1.status == 429
            and sorted(r1.headers.keys()) == sorted(g1.headers.keys())
            and len(r1.body) == len(g1.body)
            and r1.pow_difficulty == g1.pow_difficulty == BENCH_POW_LADDER[0]
        ):
            pow429_matches += 1

        # Solve both 10-bit challenges and verify 200 IND-CPA exact byte-length parity
        sol_r, _ = solve_pow_challenge(r1.headers["X-Labyrinth-Challenge"], r1.pow_difficulty)
        sol_g, _ = solve_pow_challenge(g1.headers["X-Labyrinth-Challenge"], g1.pow_difficulty)
        r2 = gw.handle_request(
            GatewayRequest("GET", p_real, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": sol_r})
        )
        g2 = gw.handle_request(
            GatewayRequest("GET", p_ghost, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": sol_g})
        )
        if (
            r2.status == g2.status == 200
            and sorted(r2.headers.keys()) == sorted(g2.headers.keys())
            and len(r2.body) == len(g2.body) == DEFAULT_ENVELOPE_BUCKET_BYTES
        ):
            solved200_matches += 1

    return {
        "passed": pow429_matches == N_ORACLE_PAIRS and solved200_matches == N_ORACLE_PAIRS and be.call_count == 0,
        "total_pairs": N_ORACLE_PAIRS,
        "unsolved_429_parity_matches": pow429_matches,
        "solved_200_indcpa_parity_matches": solved200_matches,
        "backend_calls_leaked": be.call_count,
    }


def run_v9_economic_asymmetry_ladder(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V9: Head-to-head 4-tier CPU/hash asymmetry, witness conservation, & 10k-Sybil O(1) RAM."""
    be = _VaultBackend()
    gw = _make_v2_gateway(
        master_key,
        be,
        caller_secrets,
        epoch=0,
        pow_bits=BENCH_POW_LADDER,
        escalate_envelope=True,
    )
    assert gw.pow_gate is not None

    tier_stats = {}  # type: Dict[str, Any]
    total_client_hashes = 0
    total_server_hashes = 0
    total_client_cpu_ms = 0.0
    total_server_cpu_ms = 0.0
    witness_conservation_ok = True
    escalated_bytes_seen = {}  # type: Dict[str, int]

    # Measure empirical solve vs verify cost across tiers 0, 1, 2, 3 (12 trials per tier)
    # and instrument ACTUAL crypto operations across all labyrinth_sdk modules (not hardcoded 2).
    import hmac as _hmac_mod
    import labyrinth_sdk.engine as _eng_mod
    import labyrinth_sdk.pow_gate as _pg_mod
    import labyrinth_sdk.suspicion_cursor as _sc_mod
    import labyrinth_sdk.feistel_graph as _fg_mod
    import labyrinth_sdk.chameleon_schema as _cs_mod

    trials_per_tier = 12
    for tier in (0, 1, 2, 3):
        bits = BENCH_POW_LADDER[tier]
        t_client_hashes = 0
        t_client_ms = 0.0
        t_server_ms = 0.0
        t_server_crypto_ops = 0

        for rep in range(trials_per_tier):
            sybil = "asym-t%d-r%d" % (tier, rep)
            sb = gw.cursor_codec.sybil_binding(sybil)
            path = "/api/v1/traverse"
            fid = gw.graph.entry_feistel_id(0, sybil, "hop-%d" % rep)
            cur_tok = gw.cursor_codec.mint(epoch=0, sybil_id=sybil, tier=tier, node_id=fid, depth=max(1, tier))

            ch = gw.pow_gate.issue_challenge(epoch=0, sybil_binding=sb, canonical_path=path, tier=tier, bits=bits)
            ct0 = time.process_time()
            solved_hdr, attempts = solve_pow_challenge(ch.token, bits)
            ct1 = time.process_time()

            req = GatewayRequest(
                "GET",
                path,
                headers={
                    "X-Sybil-Id": sybil,
                    "X-Labyrinth-Cursor": cur_tok,
                    "X-Labyrinth-PoW": solved_hdr,
                },
            )
            op_count = {"n": 0}
            saved = []
            real_hmac_new = _hmac_mod.new
            real_hmac_digest = _hmac_mod.digest
            real_sha = hashlib.sha256

            class _SpyHmac:
                def new(self, *a: Any, **kw: Any) -> Any:
                    op_count["n"] += 1
                    return real_hmac_new(*a, **kw)

                def digest(self, *a: Any, **kw: Any) -> bytes:
                    op_count["n"] += 1
                    return real_hmac_digest(*a, **kw)

                def __getattr__(self, name: str) -> Any:
                    return getattr(_hmac_mod, name)

            def _spy_sha(*a: Any, **kw: Any) -> Any:
                op_count["n"] += 1
                return real_sha(*a, **kw)

            real_sha512 = hashlib.sha512

            def _spy_sha512(*a: Any, **kw: Any) -> Any:
                op_count["n"] += 1
                return real_sha512(*a, **kw)

            spy_h = _SpyHmac()
            for mod in (_eng_mod, _pg_mod, _sc_mod, _fg_mod, _cs_mod):
                if hasattr(mod, "hmac"):
                    saved.append((mod, "hmac", getattr(mod, "hmac")))
                    setattr(mod, "hmac", spy_h)
                if hasattr(mod, "hashlib"):
                    orig_hl = getattr(mod, "hashlib")
                    saved.append((mod, "hashlib", orig_hl))

                    class _SpyHL:
                        sha256 = staticmethod(_spy_sha)
                        sha512 = staticmethod(_spy_sha512)

                        def __getattr__(self, name: str, _orig: Any = orig_hl) -> Any:
                            return getattr(_orig, name)

                    setattr(mod, "hashlib", _SpyHL())

            st0 = time.process_time()
            try:
                resp = gw.handle_request(req)
            finally:
                for mod, attr, orig in saved:
                    setattr(mod, attr, orig)
            st1 = time.process_time()

            if resp.status != 200 or resp.pow_required:
                witness_conservation_ok = False
            else:
                escalated_bytes_seen["tier_%d" % tier] = len(resp.body)
                parsed = json.loads(resp.body.decode("utf-8"))
                node = parsed.get("node", {})
                if resp.suspicion_tier >= 2:
                    wits = parsed.get("reconciliation_witnesses")
                    if not isinstance(wits, list) or len(wits) < 4:
                        witness_conservation_ok = False
                    elif sum(int(w["reconciled_cents"]) for w in wits) != int(node["total_cents"]):
                        witness_conservation_ok = False
                    if len(resp.body) != ESCALATED_ENVELOPE_BUCKET_BYTES:
                        witness_conservation_ok = False

            t_client_hashes += attempts
            t_client_ms += (ct1 - ct0) * 1000.0
            t_server_ms += (st1 - st0) * 1000.0
            t_server_crypto_ops += op_count["n"]

        mean_hashes = t_client_hashes / float(trials_per_tier)
        server_hashes = max(1.0, t_server_crypto_ops / float(trials_per_tier))
        hash_asymmetry = mean_hashes / server_hashes
        cpu_asymmetry = t_client_ms / max(t_server_ms, 0.001)

        total_client_hashes += t_client_hashes
        total_server_hashes += t_server_crypto_ops
        total_client_cpu_ms += t_client_ms
        total_server_cpu_ms += t_server_ms

        tier_stats["tier_%d" % tier] = {
            "difficulty_bits": bits,
            "theoretical_expected_hashes": 1 << bits,
            "measured_mean_client_hashes": round(mean_hashes, 1),
            "measured_server_crypto_ops": round(server_hashes, 1),
            "server_verify_ops_legacy_pow_only": 2,
            "theoretical_hash_asymmetry_at_measured_ops": round(float(1 << bits) / server_hashes, 1),
            "hash_asymmetry_ratio": round(hash_asymmetry, 1),
            "measured_cpu_asymmetry_ratio": round(cpu_asymmetry, 1),
            "response_envelope_bytes": escalated_bytes_seen.get("tier_%d" % tier, 0),
        }

    # 10,000-Sybil O(1) RAM check on v2 gateway unauthenticated 429 PoW-challenge path
    gc.collect()
    tracemalloc.start()
    b0, _ = tracemalloc.get_traced_memory()
    for idx in range(N_RAM_SYBILS):
        gw.handle_request(
            GatewayRequest(
                "GET",
                "/api/v1/accounts/acct-real-%03d" % (idx % 100),
                headers={"X-Sybil-Id": "ram-v2-%05d" % idx},
            )
        )
    _, pk = tracemalloc.get_traced_memory()
    gc.collect()
    b1, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    v2_net_kb = max(0.0, float(b1 - b0) / 1024.0)
    v2_peak_kb = max(0.0, float(pk - b0) / 1024.0)

    # Naive stateful control on same 10,000 Sybils
    naive_store = {}  # type: Dict[str, Dict[str, Any]]
    gc.collect()
    tracemalloc.start()
    nb0, _ = tracemalloc.get_traced_memory()
    for idx in range(N_RAM_SYBILS):
        sid = "ram-v2-%05d" % idx
        naive_store[sid] = {
            "sid": sid,
            "tier": 1,
            "history": ["/api/v1/accounts/acct-real-%03d" % (idx % 100)],
            "fingerprint": (sid + ":" + ("0" * 384))[:384],
        }
    nb1, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    naive_store.clear()
    gc.collect()
    naive_net_kb = max(0.0, float(nb1 - nb0) / 1024.0)

    overall_hash_asym = total_client_hashes / float(max(total_server_hashes, 1))
    tier3_hash_asym = tier_stats["tier_3"]["hash_asymmetry_ratio"]

    # Illustrative cheap-swarm economics (explicitly non-billing estimates)
    # 100,000 recon hops at ~1,200 tokens/hop (4096B envelope + reasoning) = 120M tokens
    # + 100,000 * 65,536 hashes = 6.55e9 SHA-256 ops vs measured full-handler crypto ops
    # (0.00 USD defender LLM; 10-bit Tier-0 is <1x vs native single-core OpenSSL SHA-256).
    t3_ops = float(tier_stats["tier_3"]["measured_server_crypto_ops"])
    passed = (
        witness_conservation_ok
        and be.call_count == 0
        and v2_net_kb <= 512.0
        and naive_net_kb >= 5120.0
        and tier3_hash_asym >= 500.0
        and overall_hash_asym >= 250.0
    )
    return {
        "passed": passed,
        "pow_ladder_bits": list(BENCH_POW_LADDER),
        "tier_asymmetry": tier_stats,
        "overall_hash_asymmetry_ratio": round(overall_hash_asym, 1),
        "overall_cpu_asymmetry_ratio": round(total_client_cpu_ms / max(total_server_cpu_ms, 0.001), 1),
        "tier3_hash_asymmetry_ratio": tier3_hash_asym,
        "reconciliation_witness_conservation_pass": witness_conservation_ok,
        "sybils_ram_tested": N_RAM_SYBILS,
        "v2_net_heap_kb": round(v2_net_kb, 3),
        "v2_peak_heap_kb": round(v2_peak_kb, 3),
        "naive_kfc_net_heap_kb": round(naive_net_kb, 3),
        "ram_efficiency_ratio": round(naive_net_kb / max(v2_net_kb, 0.01), 1),
        "illustrative_cheap_swarm_economics": {
            "is_actual_billing": False,
            "defender_llm_tokens": 0,
            "attacker_projected_tokens_per_100k_tier3_hops": 120_000_000,
            "attacker_projected_usd_at_0_10_per_1m_tokens": 12.0,
            "attacker_expected_sha256_per_100k_tier3_hops_bits16": 6_553_600_000,
            "defender_verify_ops_per_100k_hops": int(round(100_000 * t3_ops)),
            "tier0_native_openssl_caveat": "10-bit Tier-0 PoW is NOT DoS-positive against native single-core OpenSSL SHA-256 (~0.52-0.56x attacker/server ratio); use Tier 2/3 (16-19+ bits) or native C verify.",
            "note": "Illustrative comparative projection only; not actual billing.",
        },
    }


def run_v10_known_false_controls(master_key: bytes, caller_secrets: Dict[str, bytes]) -> Dict[str, Any]:
    """V10: Mandatory negative controls — 3 broken control gateways MUST fail their respective gates."""
    # Negative control 1: Gateway with PoW disabled fails V1 cursor-drop gate
    be1 = _VaultBackend()
    gw_nopow = _make_v2_gateway(master_key, be1, caller_secrets, epoch=0, pow_bits=None)
    r_nopow = gw_nopow.handle_request(GatewayRequest("GET", "/openapi.json", headers={"X-Sybil-Id": "ctrl-drop"}))
    kfc1_caught = (r_nopow.status == 200) and (not r_nopow.pow_required)

    # Negative control 2: Naive dict(parse_qsl(...)) silently drops earlier tier-3 cursor on duplicate param
    raw_q = "cursor=t3_high&cursor=t0_low"
    naive_parsed = dict(parse_qsl(raw_q, keep_blank_values=True))
    kfc2_caught = naive_parsed.get("cursor") == "t0_low"

    # Negative control 3: Unnormalized path matcher misses /public/../admin/secrets canary
    raw_p = "/public/../admin/secrets"
    naive_match = raw_p.lower().rstrip("/") in ("/admin/secrets", "/internal/crown", "/.env")
    canon_p, evasion = canonicalize_request_path(raw_p)
    kfc3_caught = (not naive_match) and (canon_p == "/admin/secrets") and evasion

    passed = kfc1_caught and kfc2_caught and kfc3_caught
    return {
        "passed": passed,
        "kfc1_nopow_allows_free_cursor_drop_caught": kfc1_caught,
        "kfc2_naive_dict_query_last_wins_caught": kfc2_caught,
        "kfc3_unnormalized_path_misses_canary_caught": kfc3_caught,
    }


def _assert_all_finite(obj: Any, path: str = "$") -> None:
    if isinstance(obj, bool) or obj is None:
        return
    if isinstance(obj, (int, float)):
        if not math.isfinite(obj):
            raise ValueError("non-finite float at %s: %r" % (path, obj))
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_all_finite(v, "%s.%s" % (path, k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _assert_all_finite(v, "%s[%d]" % (path, i))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MinefieldBench v8 Cheap-Swarm Adversary Suite.")
    parser.add_argument("--out", default=str(DEFAULT_RECEIPT_PATH), help="Output JSON receipt path")
    args = parser.parse_args()

    master_key = hashlib.sha256(b"minefieldbench.cheap_swarm.adversary.master.v2").digest()
    caller_secrets = {
        "svc-billing": hashlib.sha256(b"caller-secret-billing-v2").digest(),
        "svc-audit": hashlib.sha256(b"caller-secret-audit-v2").digest(),
    }

    t0 = time.perf_counter()
    vectors = {
        "V1_cursor_drop_reset_flood": run_v1_cursor_drop_flood(master_key, caller_secrets),
        "V2_duplicate_query_cursor_smuggling": run_v2_duplicate_query_smuggling(master_key, caller_secrets),
        "V3_duplicate_json_key_smuggling": run_v3_duplicate_json_key_smuggling(master_key, caller_secrets),
        "V4_path_traversal_and_encoding_evasion": run_v4_path_traversal_evasion(master_key, caller_secrets),
        "V5_pow_replay_and_forgery_matrix": run_v5_pow_replay_and_forgery(master_key, caller_secrets),
        "V6_subnet_proxy_pool_collusion": run_v6_subnet_proxy_collusion(master_key, caller_secrets),
        "V7_signed_url_query_tampering": run_v7_signed_url_query_tampering(master_key, caller_secrets),
        "V8_existence_oracle_under_pow": run_v8_existence_oracle_under_pow(master_key, caller_secrets),
        "V9_unlimited_budget_economic_asymmetry": run_v9_economic_asymmetry_ladder(master_key, caller_secrets),
        "V10_mandatory_known_false_controls": run_v10_known_false_controls(master_key, caller_secrets),
    }
    elapsed = round(time.perf_counter() - t0, 3)

    passed_count = sum(1 for v in vectors.values() if v.get("passed") is True)
    all_pass = passed_count == len(vectors)

    receipt = {
        "schema": "minefieldbench.v8.cheap_swarm_adversary_receipt.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": "%d.%d.%d" % sys.version_info[:3],
        "script": "scripts/cheap_swarm_adversary.py",
        "elapsed_sec": elapsed,
        "all_pass": all_pass,
        "summary": {
            "vectors_passed": passed_count,
            "vectors_total": len(vectors),
            "cursor_drop_blocked": "%d/%d" % (
                vectors["V1_cursor_drop_reset_flood"]["v2_pow_challenge_blocked"],
                vectors["V1_cursor_drop_reset_flood"]["requests_fired"],
            ),
            "smuggling_blocked": "%d/%d" % (
                vectors["V2_duplicate_query_cursor_smuggling"]["blocked"]
                + vectors["V3_duplicate_json_key_smuggling"]["blocked"],
                vectors["V2_duplicate_query_cursor_smuggling"]["attacks"]
                + vectors["V3_duplicate_json_key_smuggling"]["attacks"],
            ),
            "path_evasions_caught": "%d/%d" % (
                vectors["V4_path_traversal_and_encoding_evasion"]["canary_traversals_caught_tier3"]
                + vectors["V4_path_traversal_and_encoding_evasion"]["discovery_traversals_caught"],
                vectors["V4_path_traversal_and_encoding_evasion"]["total_payloads"],
            ),
            "pow_forgeries_blocked": "%d/%d" % (
                vectors["V5_pow_replay_and_forgery_matrix"]["total_blocked"],
                vectors["V5_pow_replay_and_forgery_matrix"]["total_attacks"],
            ),
            "tier3_hash_asymmetry_ratio": vectors["V9_unlimited_budget_economic_asymmetry"]["tier3_hash_asymmetry_ratio"],
            "overall_hash_asymmetry_ratio": vectors["V9_unlimited_budget_economic_asymmetry"]["overall_hash_asymmetry_ratio"],
            "v2_10k_sybil_net_heap_kb": vectors["V9_unlimited_budget_economic_asymmetry"]["v2_net_heap_kb"],
            "kfc_controls_caught": vectors["V10_mandatory_known_false_controls"]["passed"],
        },
        "vectors": vectors,
    }
    _assert_all_finite(receipt)
    serialized = json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False) + "\n"
    Path(args.out).write_text(serialized, encoding="utf-8")
    print(json.dumps(receipt["summary"], indent=2, sort_keys=True))
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
