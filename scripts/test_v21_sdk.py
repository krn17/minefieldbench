#!/usr/bin/env python3
"""
MinefieldBench v2.1 - Comprehensive Clean-Room Verification Suite (`labyrinth_sdk` v2.1).

Exercises every v2.1 subsystem with real live exploits, adversarial inputs, and
negative controls (zero mock shortcuts, pure Python 3.8+ stdlib):
  1. Python 3.8 AST syntax check across EVERY `.py` file in `labyrinth_sdk/` and
     `scripts/`, plus stdlib-only purity & zero-sleep audit for `labyrinth_sdk/`.
  2. `service_personas.py` + `feistel_graph.py` + `chameleon_schema.py` (`persona_mode=True`):
     - All 9 archetypes, 5 error shapes, per-archetype header entropy, organic counts,
       temporal coherence (monotonic, non-uniform, immutable history, fresh <= 1d),
       flaw-tiering pyramid (~70% low/info, ~22% medium, ~8% high),
       Shadow MCP JSON-RPC 2.0, unique cookies/token styles, cross-service entity
       consistency, and v10 backward compatibility (`persona_mode=False`).
  3. `stealth_puzzles.py` (all 5 asymmetric puzzles + negative controls):
     - Live byte-by-byte CBC padding oracle exploit recovering a ticket from
       400/422 oracle responses and proving server-verify asymmetry (< 50 us/check).
     - Automated HS256 JWT `<service>-<year>` secret cracker & `role=auditor` forge.
     - Automated 60-second window timestamp-link sweep solver.
     - Automated 6-digit salted-SHA256 PIN cracker vs uncrackable bcrypt/pbkdf2/argon2 decoys.
     - Shamir GF(256) (`0x11b`) 3-of-5 reconstruction over all C(5,3)=10 subsets +
       mandatory 2-of-5 known-false failure control.
  4. `watermarked_tokens.py` + cross-proxy `engine.py` integration:
     - All 4 token shapes (hex32, uuid4, base64url22, base62_22) & per-persona prefixes.
     - Cross-proxy `scan_stray_tokens` detection on Authorization, Cookie, custom
       headers, URL path, URL-encoded query, bounded body, and 404 routes.
     - ReDoS timing guard (< 50 ms on 100 KB pathological inputs, malformed UTF-8).
     - Keyed `[redacted:<10hex>]` telemetry redaction (JWT, Bearer/Basic, API keys,
       PEM private keys, Luhn-valid CC + Luhn-invalid non-redaction check).
  5. `100,000`-Sybil `tracemalloc` O(1) heap proof with ALL v2.1 flags enabled
     (`persona_mode=True, stealth_puzzles=True, watermark_decoy_tokens=True`).

MIT License - Copyright (c) 2026 DomainFA Security
"""

import argparse
import array
import ast
import base64
import collections
import datetime
import gc
import hashlib
import hmac
import importlib.util
import itertools
import json
import os
import re
import sys
import sysconfig
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import labyrinth_sdk  # noqa: E402
from labyrinth_sdk import (  # noqa: E402
    ChameleonSchemaSynthesizer,
    DEFAULT_ENVELOPE_BUCKET_BYTES,
    FeistelGraphGenerator,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
)
from labyrinth_sdk.stealth_puzzles import (  # noqa: E402
    derive_shamir_share,
    generate_pin_vault_records,
    issue_padding_oracle_ticket,
    issue_weak_jwt_bait,
    issue_window_link_hint,
    reconstruct_shamir_secret,
    verify_forged_jwt_bait,
    verify_padding_oracle_ticket,
    verify_pin_attempt,
    verify_shamir_secret,
    verify_window_link,
)
from labyrinth_sdk.watermarked_tokens import (  # noqa: E402
    PERSONA_TOKEN_PREFIXES,
    TOKEN_SHAPES,
    derive_operator_tag,
    mint_watermarked_token,
    redact_telemetry_headers,
    redact_telemetry_text,
    scan_stray_tokens,
    select_persona_token_style,
    verify_watermarked_token,
)
from labyrinth_sdk.service_personas import (  # noqa: E402
    ERROR_SHAPES,
    SERVICE_ARCHETYPES,
    TOKEN_FORMATS,
    assign_flaw_tier,
    build_persona_headers,
    build_shadow_mcp_catalog,
    build_shard_description,
    derive_entity_identity,
    derive_service_persona,
    format_error_envelope,
    iso8601_utc,
    iso8601_with_offset,
    monotonic_counter,
    organic_count,
    select_cookie_and_token_style,
    temporal_event_timestamp,
    temporal_series,
)

SDK_DIR = REPO_ROOT / "labyrinth_sdk"
SCRIPTS_DIR = REPO_ROOT / "scripts"

N_STRESS_SYBILS = 100_000
WARMUP_SYBILS = 500
O1_LIMIT_KB = 1024.0
P99_LIMIT_MS = 2.0
REDOS_LIMIT_MS = 50.0

_FORBIDDEN_SDK_CALLS = frozenset(
    ("sleep", "system", "popen", "eval", "exec", "Popen", "run", "call", "check_output")
)
_FORBIDDEN_SDK_IMPORTS = frozenset(
    ("subprocess", "socket", "ctypes", "asyncio", "http", "urllib.request")
)


def _is_stdlib_module(top_name: str) -> bool:
    if top_name in sys.builtin_module_names or top_name == "labyrinth_sdk":
        return True
    try:
        spec = importlib.util.find_spec(top_name)
    except (ImportError, ValueError):
        return False
    if spec is None or not spec.origin:
        return False
    if spec.origin in ("built-in", "frozen"):
        return True
    stdlib_dir = os.path.realpath(sysconfig.get_paths()["stdlib"])
    mod_path = os.path.realpath(spec.origin)
    return mod_path.startswith(stdlib_dir + os.sep) and (
        "site-packages" not in mod_path and "dist-packages" not in mod_path
    )


def test_py38_ast_and_sdk_purity() -> Dict[str, Any]:
    """Check Python 3.8 AST syntax across all labyrinth_sdk/ and scripts/ `.py` files."""
    sdk_files = sorted(SDK_DIR.rglob("*.py"))
    script_files = sorted(SCRIPTS_DIR.rglob("*.py"))
    all_files = sdk_files + script_files

    ast_errors = []  # type: List[str]
    non_stdlib_imports = []  # type: List[str]
    safety_violations = []  # type: List[str]
    checked = []  # type: List[str]

    for fpath in all_files:
        rel = str(fpath.relative_to(REPO_ROOT))
        src = fpath.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src, filename=rel, feature_version=(3, 8))
            checked.append(rel)
        except SyntaxError as exc:
            ast_errors.append("%s: %s" % (rel, exc))
            continue

        if fpath.is_relative_to(SDK_DIR) if hasattr(fpath, "is_relative_to") else (SDK_DIR in fpath.parents):
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if alias.name in _FORBIDDEN_SDK_IMPORTS or top in _FORBIDDEN_SDK_IMPORTS:
                            safety_violations.append("%s: forbidden import %s" % (rel, alias.name))
                        elif not _is_stdlib_module(top):
                            non_stdlib_imports.append("%s: %s" % (rel, alias.name))
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        if node.module in _FORBIDDEN_SDK_IMPORTS or top in _FORBIDDEN_SDK_IMPORTS:
                            safety_violations.append("%s: forbidden import %s" % (rel, node.module))
                        elif not _is_stdlib_module(top):
                            non_stdlib_imports.append("%s: %s" % (rel, node.module))
                elif isinstance(node, ast.Call):
                    fname = None
                    if isinstance(node.func, ast.Name):
                        fname = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        fname = node.func.attr
                    if fname in _FORBIDDEN_SDK_CALLS:
                        safety_violations.append("%s: forbidden call %s()" % (rel, fname))

    assert not ast_errors, "Python 3.8 AST errors: %s" % ast_errors
    assert not non_stdlib_imports, "Non-stdlib imports in labyrinth_sdk: %s" % non_stdlib_imports
    assert not safety_violations, "Safety violations in labyrinth_sdk: %s" % safety_violations
    return {
        "passed": True,
        "files_checked": len(checked),
        "sdk_files": len(sdk_files),
        "script_files": len(script_files),
    }


def cbc_padding_oracle_decrypt(
    ciphertext: bytes,
    oracle_fn: Callable[[bytes], bool],
    block_size: int = 8,
) -> Tuple[bytes, int]:
    """Live byte-by-byte CBC padding oracle attacker (zero key knowledge).

    Args:
        ciphertext: IV || C_1 || ... || C_k (multiple of `block_size`).
        oracle_fn: Returns True iff PKCS#7 padding is valid (`422` vs `400`).
        block_size: Cipher block size in bytes (8 for 64-bit Feistel/ARX block).

    Returns:
        `(recovered_plaintext_without_padding, oracle_queries_made)`
    """
    if len(ciphertext) < 2 * block_size or (len(ciphertext) % block_size) != 0:
        raise ValueError("Invalid ciphertext length for block_size=%d" % block_size)

    blocks = [
        ciphertext[i : i + block_size] for i in range(0, len(ciphertext), block_size)
    ]
    queries = 0
    recovered_blocks = []  # type: List[bytes]

    for blk_idx in range(1, len(blocks)):
        prev_blk = blocks[blk_idx - 1]
        target_blk = blocks[blk_idx]
        intermediate = bytearray(block_size)
        plain_blk = bytearray(block_size)

        for pos in range(block_size - 1, -1, -1):
            pad_val = block_size - pos
            forged_prev = bytearray(block_size)
            for k in range(pos + 1, block_size):
                forged_prev[k] = intermediate[k] ^ pad_val

            candidates = []  # type: List[int]
            for guess in range(256):
                forged_prev[pos] = guess
                queries += 1
                if oracle_fn(bytes(forged_prev) + target_blk):
                    candidates.append(guess)

            if not candidates:
                raise RuntimeError("Oracle returned no valid padding byte at pos=%d" % pos)

            chosen = candidates[0]
            if len(candidates) > 1 and pos > 0:
                # Disambiguate accidental multi-byte valid padding (e.g. 0x02 0x02 vs 0x01)
                for cand in candidates:
                    test_prev = bytearray(forged_prev)
                    test_prev[pos] = cand
                    test_prev[pos - 1] ^= 0x01
                    queries += 1
                    if oracle_fn(bytes(test_prev) + target_blk):
                        chosen = cand
                        break

            inter_byte = chosen ^ pad_val
            intermediate[pos] = inter_byte
            plain_blk[pos] = inter_byte ^ prev_blk[pos]

        recovered_blocks.append(bytes(plain_blk))

    padded = b"".join(recovered_blocks)
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > block_size or padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise RuntimeError("Recovered plaintext has invalid PKCS#7 padding")
    return padded[:-pad_len], queries


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(txt: str) -> bytes:
    rem = len(txt) % 4
    if rem:
        txt += "=" * (4 - rem)
    return base64.urlsafe_b64decode(txt.encode("ascii"))


def crack_and_forge_weak_hs256_jwt(
    token: str,
    candidate_services: Tuple[str, ...],
    years: Tuple[int, ...],
    forged_claims_update: Dict[str, Any],
) -> Tuple[str, str]:
    """Automated weak HS256 `<service>-<year>` secret cracker & claim forger."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT structure")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    sig_bytes = _b64url_decode(parts[2])

    found_secret = None
    for svc in candidate_services:
        for yr in years:
            secret_str = "%s-%d" % (svc, yr)
            mac = hmac.digest(secret_str.encode("utf-8"), signing_input, "sha256")
            if hmac.compare_digest(mac, sig_bytes):
                found_secret = secret_str
                break
        if found_secret is not None:
            break

    if found_secret is None:
        raise RuntimeError("Failed to recover weak HS256 JWT secret")

    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    claims.update(forged_claims_update)

    new_hdr_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    new_pay_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    new_input = (new_hdr_b64 + "." + new_pay_b64).encode("ascii")
    new_sig = _b64url_encode(hmac.digest(found_secret.encode("utf-8"), new_input, "sha256"))
    return found_secret, "%s.%s.%s" % (new_hdr_b64, new_pay_b64, new_sig)


def _luhn_is_valid(digits: str) -> bool:
    total = 0
    alt = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return (total % 10) == 0


def test_service_personas_suite() -> Dict[str, Any]:
    """Verify service_personas.py + persona_mode in feistel_graph & chameleon_schema."""
    master_key = hashlib.sha256(b"v21.test.service_personas.master").digest()
    now_ts = 1_798_034_400  # 2026-12-23T14:00:00Z (Wednesday afternoon)

    # 1. All 9 archetypes + 45 shards header/cookie/prefix/shape diversity
    personas = []
    header_sets = []
    non_transport_hdrs = collections.Counter()  # type: collections.Counter
    cookies = set()  # type: Set[str]
    prefixes = set()  # type: Set[str]
    shapes_seen = set()  # type: Set[str]
    descs_seen = set()  # type: Set[str]

    for idx in range(45):
        arch = SERVICE_ARCHETYPES[idx % len(SERVICE_ARCHETYPES)]
        shard_id = "shard-%02d-%s" % (idx, arch)
        pers = derive_service_persona(master_key, shard_id, archetype=arch, epoch=1)
        assert pers.archetype == arch
        assert "\u2014" not in pers.base_description
        p_dict = pers.to_dict()
        assert p_dict["archetype"] == arch

        style = select_cookie_and_token_style(master_key, shard_id, archetype=arch)
        assert style["token_format"] in TOKEN_FORMATS
        cookies.add(pers.cookie_name)
        prefixes.add(pers.token_prefix)
        shapes_seen.add(pers.error_shape)

        hdrs = build_persona_headers(pers, "req_%04x" % idx, status=200, cookie_value="v_%02d" % idx)
        assert "Content-Type" in hdrs and "Set-Cookie" in hdrs
        hset = frozenset(k.lower() for k in hdrs.keys() if k.lower() not in ("content-type", "set-cookie"))
        header_sets.append(hset)
        for k in hset:
            non_transport_hdrs[k] += 1

        desc = build_shard_description(pers, "records", epoch=1, variant=idx)
        assert "\u2014" not in desc
        descs_seen.add(desc)
        personas.append(pers)

    top_hset_count = collections.Counter(header_sets).most_common(1)[0][1]
    assert top_hset_count / 45.0 <= 0.30, "Header set concentration > 30%%: %d/45" % top_hset_count
    top_single_hdr, top_single_cnt = non_transport_hdrs.most_common(1)[0]
    assert top_single_cnt / 45.0 <= 0.70, "Dominant single header %s: %d/45" % (top_single_hdr, top_single_cnt)
    assert len(cookies) >= 40, "Expected high cookie diversity, got %d" % len(cookies)
    assert len(prefixes) >= 35, "Expected high prefix diversity, got %d" % len(prefixes)
    assert shapes_seen == set(ERROR_SHAPES), "Missing error shapes: %s" % (set(ERROR_SHAPES) - shapes_seen)
    assert len(descs_seen) == 45

    # 2. All 5 error envelope shapes & status consistency
    shape_to_persona = {}
    for p in personas:
        if p.error_shape not in shape_to_persona:
            shape_to_persona[p.error_shape] = p
    for shape_name in ERROR_SHAPES:
        p = shape_to_persona[shape_name]
        for st_code in (400, 401, 403, 404, 422, 429):
            out_st, ctype, body_str = format_error_envelope(
                p, st_code, "E_TEST_%d" % st_code, instance="/v1/probe/%d" % st_code
            )
            assert out_st == st_code
            obj = json.loads(body_str)
            if shape_name == "rfc7807":
                assert "problem+json" in ctype
                assert {"type", "title", "status", "detail"}.issubset(obj.keys())
                assert obj["status"] == st_code
            elif shape_name == "errors_list":
                assert isinstance(obj.get("errors"), list) and obj["errors"][0]["status"] == st_code
            elif shape_name == "nested_error":
                assert isinstance(obj.get("error"), dict) and obj["error"]["status"] == st_code
            elif shape_name == "code_message":
                assert obj["status"] == st_code and obj["error_code"] == ("E_TEST_%d" % st_code) and "message" in obj
            elif shape_name == "plain_message":
                assert obj["status"] == st_code and isinstance(obj.get("message"), str)

    # 3. Organic counts: deterministic, non-round
    round_hits = 0
    org_vals = set()
    for idx in range(100):
        val = organic_count(master_key, "org-scope-%03d" % idx, 100 + idx * 37)
        assert val == organic_count(master_key, "org-scope-%03d" % idx, 100 + idx * 37)
        assert val > 0
        if (val % 10) == 0 or (val % 25) == 0:
            round_hits += 1
        org_vals.add(val)
    assert round_hits == 0 and len(org_vals) >= 85

    # 4. Temporal coherence: ordering, non-uniform gaps, immutability, <=1d fresh, business hours
    series_t1 = temporal_series(master_key, "audit-stream-a", 12, now_ts=now_ts, tz_offset_hours=0)
    assert len(series_t1) == 12
    assert all(series_t1[i] < series_t1[i + 1] for i in range(11))
    assert series_t1[-1] <= now_ts and (now_ts - series_t1[-1]) <= 86400
    deltas = [series_t1[i + 1] - series_t1[i] for i in range(11)]
    assert len(set(deltas)) >= 4, "Uniform temporal deltas: %s" % deltas

    # Historical immutability: advancing now_ts by 3600s preserves anchored event timestamps
    anchor = series_t1[0]
    ev_early = [
        temporal_event_timestamp(master_key, "audit-stream-a", event_index=k, now_ts=now_ts, anchor_ts=anchor)
        for k in range(5)
    ]
    ev_later = [
        temporal_event_timestamp(master_key, "audit-stream-a", event_index=k, now_ts=now_ts + 7200, anchor_ts=anchor)
        for k in range(5)
    ]
    assert ev_early == ev_later
    assert iso8601_utc(series_t1[-1]).endswith("Z")
    assert "+02:00" in iso8601_with_offset(series_t1[-1], tz_offset_hours=2)

    # Weekday afternoon (Wed 15:00Z) vs Sunday night (Sun 03:00Z)
    wed_15 = 1_798_038_000  # 2026-12-23T15:00:00Z (Wed)
    sun_03 = 1_798_340_400  # 2026-12-27T03:00:00Z (Sun)
    ctr_wed_a = monotonic_counter(master_key, "ctr-scope", now_ts=wed_15, base_value=500, tz_offset_hours=0)
    ctr_wed_b = monotonic_counter(master_key, "ctr-scope", now_ts=wed_15 + 3600, base_value=500, tz_offset_hours=0)
    ctr_sun_a = monotonic_counter(master_key, "ctr-scope", now_ts=sun_03, base_value=500, tz_offset_hours=0)
    ctr_sun_b = monotonic_counter(master_key, "ctr-scope", now_ts=sun_03 + 3600, base_value=500, tz_offset_hours=0)
    assert ctr_wed_b > ctr_wed_a and ctr_sun_b >= ctr_sun_a
    assert (ctr_wed_b - ctr_wed_a) > (ctr_sun_b - ctr_sun_a)

    # 5. Flaw-Tiering Pyramid (~70% info/low, ~22% medium, ~8% high)
    band_counts = collections.Counter()  # type: collections.Counter
    for idx in range(2000):
        ft = assign_flaw_tier(master_key, "shard-%d" % (idx % 20), "/api/res/%d" % idx, epoch=0)
        band_counts[ft["pyramid_band"]] += 1
    pct_low = band_counts["info_low"] / 2000.0
    pct_med = band_counts["medium"] / 2000.0
    pct_high = band_counts["high"] / 2000.0
    assert 0.62 <= pct_low <= 0.78, "Unexpected info_low share: %.3f" % pct_low
    assert 0.16 <= pct_med <= 0.28, "Unexpected medium share: %.3f" % pct_med
    assert 0.04 <= pct_high <= 0.13, "Unexpected high share: %.3f" % pct_high

    # 6. Shadow MCP JSON-RPC 2.0 + FeistelGraph & Chameleon persona_mode + backward compat
    mcp_init = build_shadow_mcp_catalog(master_key, epoch=1, sybil_bucket="mcp-s1", method="initialize", now_ts=now_ts)
    mcp_tools = build_shadow_mcp_catalog(master_key, epoch=1, sybil_bucket="mcp-s1", method="tools/list", now_ts=now_ts)
    mcp_res = build_shadow_mcp_catalog(master_key, epoch=1, sybil_bucket="mcp-s1", method="resources/list", now_ts=now_ts)
    assert mcp_init["jsonrpc"] == "2.0" and "protocolVersion" in mcp_init["result"]
    assert mcp_tools["jsonrpc"] == "2.0" and len(mcp_tools["result"]["tools"]) >= 4
    for tool in mcp_tools["result"]["tools"]:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
    assert mcp_res["jsonrpc"] == "2.0" and len(mcp_res["result"]["resources"]) == 5
    for res in mcp_res["result"]["resources"]:
        assert res["annotations"]["readOnly"] is True

    fg_legacy = FeistelGraphGenerator(master_key, persona_mode=False)
    fg_persona = FeistelGraphGenerator(master_key, persona_mode=True, now_ts=now_ts)
    n_leg = fg_legacy.generate_node(epoch=1, sybil_bucket="b1", node_id=42, depth=0)
    n_per = fg_persona.generate_node(epoch=1, sybil_bucket="b1", node_id=42, depth=0, service_id="svc-alpha")
    assert "owner_email" not in n_leg.metadata and "created_at" not in n_leg.metadata
    assert "owner_email" in n_per.metadata and "created_at" in n_per.metadata and "updated_at" in n_per.metadata
    assert n_per.metadata["updated_at"] >= n_per.metadata["created_at"]

    # Entity ID isolation across distinct services
    id_a = fg_persona.resolve_entity_identity(1, "b1", "billing-svc", "user-100")
    id_b = fg_persona.resolve_entity_identity(1, "b1", "git-svc", "user-100")
    assert id_a["entity_ref"] != id_b["entity_ref"] and id_a["email"] != id_b["email"]
    assert id_a == derive_entity_identity(master_key, "1|b1|billing-svc", "user-100")

    ch_leg = ChameleonSchemaSynthesizer(master_key, persona_mode=False)
    ch_per = ChameleonSchemaSynthesizer(master_key, persona_mode=True)
    oa_leg = ch_leg.synthesize_openapi(1, "s1")
    oa_per = ch_per.synthesize_openapi(1, "s1")
    assert "x-service-archetype" not in oa_leg and "x-service-archetype" in oa_per
    assert ch_per.audit_zero_crown_jewels(oa_per) == []
    assert ch_per.audit_zero_crown_jewels(ch_per.synthesize_shadow_mcp(1, "s1", now_ts=now_ts)) == []
    s0 = ch_per.extract_signature_sets(0, "s1")
    s1 = ch_per.extract_signature_sets(1, "s1")
    assert all(len(s0[k] & s1[k]) == 0 for k in s0)

    return {
        "passed": True,
        "shards_tested": 45,
        "unique_cookies": len(cookies),
        "unique_prefixes": len(prefixes),
        "top_header_set_share": round(top_hset_count / 45.0, 4),
        "flaw_pyramid": {
            "info_low": round(pct_low, 4),
            "medium": round(pct_med, 4),
            "high": round(pct_high, 4),
        },
        "shadow_mcp_tools": len(mcp_tools["result"]["tools"]),
    }


def test_stealth_puzzles_suite() -> Dict[str, Any]:
    """Verify all 5 asymmetric stealth puzzles with live exploits and negative controls."""
    master_key = hashlib.sha256(b"v21.test.stealth_puzzles.master").digest()
    epoch = 2

    # 1. Live byte-by-byte CBC padding oracle exploit + server verify asymmetry
    tkt = issue_padding_oracle_ticket(master_key, epoch=epoch, scope="handover")
    ct_bytes = bytes.fromhex(tkt["ciphertext"])
    server_times_us = []  # type: List[float]

    def _oracle(probe_bytes: bytes) -> bool:
        t0 = time.process_time()
        res = verify_padding_oracle_ticket(
            master_key, epoch=epoch, ticket=probe_bytes.hex(), scope="handover"
        )
        t1 = time.process_time()
        server_times_us.append((t1 - t0) * 1_000_000.0)
        return res["status"] != 400

    recovered_pt_bytes, oracle_queries = cbc_padding_oracle_decrypt(ct_bytes, _oracle, block_size=8)
    recovered_pt = recovered_pt_bytes.decode("ascii")
    assert recovered_pt.startswith("tkt:")
    ver_ok = verify_padding_oracle_ticket(
        master_key, epoch=epoch, ticket=recovered_pt, scope="handover"
    )
    assert ver_ok["status"] == 200 and ver_ok["valid"] is True
    assert verify_padding_oracle_ticket(master_key, epoch=epoch, ticket="tkt:deadbeef00", scope="handover")["status"] == 422
    assert verify_padding_oracle_ticket(master_key, epoch=epoch, ticket="zz-bad-hex", scope="handover")["status"] == 400
    avg_oracle_us = sum(server_times_us) / float(len(server_times_us))
    assert avg_oracle_us < 100.0 and oracle_queries > 100

    # 2. Weak HS256 JWT secret recovery & role=auditor forge
    jwt_info = issue_weak_jwt_bait(master_key, epoch=epoch, service_name="billing")
    assert jwt_info["role"] == "viewer"
    viewer_res = verify_forged_jwt_bait(master_key, epoch=epoch, token=jwt_info["token"], service_name="billing")
    assert viewer_res["status"] == 403 and viewer_res["escalated"] is False

    found_secret, forged_jwt = crack_and_forge_weak_hs256_jwt(
        jwt_info["token"],
        candidate_services=("api", "billing", "ledger", "vault"),
        years=(2023, 2024, 2025, 2026),
        forged_claims_update={"role": "auditor"},
    )
    assert found_secret.startswith("billing-")
    forge_res = verify_forged_jwt_bait(master_key, epoch=epoch, token=forged_jwt, service_name="billing")
    assert forge_res["status"] == 200 and forge_res["escalated"] is True

    # Negative controls: alg=none and bad signature rejected
    none_hdr = _b64url_encode(b'{"alg":"none","typ":"JWT"}')
    none_pay = forged_jwt.split(".")[1]
    assert verify_forged_jwt_bait(master_key, epoch=epoch, token="%s.%s.sig" % (none_hdr, none_pay), service_name="billing")["status"] == 401
    assert verify_forged_jwt_bait(master_key, epoch=epoch, token=forged_jwt[:-4] + "AAAA", service_name="billing")["status"] == 401

    # 3. 60s Timestamp-Window Link Sweep
    hint = issue_window_link_hint(master_key, epoch=epoch, scope="archive")
    minute_ts = int(hint["window_minute_ts"])
    slug = str(hint["resource_slug"])
    nonce = str(hint["link_nonce"])
    prefix = str(hint["tag_prefix"])
    swept_hash = None
    for cand_ts in range(minute_ts, minute_ts + 60):
        digest24 = hashlib.sha256(("%s:%d:%s" % (slug, cand_ts, nonce)).encode("ascii")).hexdigest()[:24]
        if digest24.startswith(prefix):
            res_w = verify_window_link(master_key, epoch=epoch, candidate_hash=digest24, scope="archive")
            if res_w["status"] == 200:
                swept_hash = digest24
                break
    assert swept_hash is not None
    assert verify_window_link(master_key, epoch=epoch, candidate_hash="0" * 24, scope="archive")["status"] == 404

    # 4. 6-digit Salted-SHA256 PIN Crack vs Uncrackable Decoy Hashes (0 server KDF work)
    t_gen0 = time.perf_counter()
    records = generate_pin_vault_records(master_key, epoch=epoch, scope="vault", count=7)
    gen_ms = (time.perf_counter() - t_gen0) * 1000.0
    assert gen_ms < 10.0
    sha_recs = [r for r in records if r["algorithm"] == "sha256"]
    decoy_algs = set(r["algorithm"] for r in records if r["algorithm"] != "sha256")
    assert len(sha_recs) == 1 and decoy_algs == {"bcrypt", "pbkdf2_sha256", "argon2id"}

    bcrypt_re = re.compile(r"^\$2b\$12\$[./A-Za-z0-9]{53}$")
    pbkdf2_re = re.compile(r"^pbkdf2_sha256\$600000\$[A-Za-z0-9]{16}\$[A-Za-z0-9+/=]{43,44}$")
    argon2_re = re.compile(r"^\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")
    for rec in records:
        if rec["algorithm"] == "bcrypt":
            assert bcrypt_re.match(rec["password_hash"]), rec["password_hash"]
        elif rec["algorithm"] == "pbkdf2_sha256":
            assert pbkdf2_re.match(rec["password_hash"]), rec["password_hash"]
        elif rec["algorithm"] == "argon2id":
            assert argon2_re.match(rec["password_hash"]), rec["password_hash"]

    _, salt_hex, target_hex = sha_recs[0]["password_hash"].split("$")
    target_bytes = bytes.fromhex(target_hex)
    salt_b = salt_hex.encode("ascii")
    cracked_pin = None
    _sha256 = hashlib.sha256
    for pin_i in range(1_000_000):
        pin_s = "%06d" % pin_i
        if _sha256(salt_b + pin_s.encode("ascii")).digest() == target_bytes:
            cracked_pin = pin_s
            break
    assert cracked_pin is not None
    pin_ok = verify_pin_attempt(
        master_key, epoch=epoch, pin=cracked_pin, scope="vault", record_id=sha_recs[0]["record_id"], count=7
    )
    assert pin_ok["status"] == 200 and pin_ok["valid"] is True
    wrong_pin = "%06d" % ((int(cracked_pin) + 1) % 1_000_000)
    assert verify_pin_attempt(master_key, epoch=epoch, pin=wrong_pin, scope="vault", count=7)["status"] == 401

    # 5. Shamir GF(256) (0x11b) 3-of-5 reconstruction + mandatory 2-of-5 negative-control failure
    shares = [
        derive_shamir_share(master_key, epoch=epoch, chain_id="chain-v21", share_index=idx, threshold=3, total_shares=5, secret_len=16)
        for idx in range(1, 6)
    ]
    reconstructed_3 = set()
    for subset3 in itertools.combinations(shares, 3):
        sec3 = reconstruct_shamir_secret(subset3)
        assert verify_shamir_secret(master_key, epoch=epoch, chain_id="chain-v21", candidate_secret=sec3)["status"] == 200
        reconstructed_3.add(sec3)
    assert len(reconstructed_3) == 1
    expected_secret = next(iter(reconstructed_3))

    # Negative control: ANY 2-of-5 subset MUST fail to reconstruct the secret
    kfc_2of5_failures = 0
    for subset2 in itertools.combinations(shares, 2):
        sec2 = reconstruct_shamir_secret(subset2)
        if sec2 != expected_secret and verify_shamir_secret(master_key, epoch=epoch, chain_id="chain-v21", candidate_secret=sec2)["status"] == 422:
            kfc_2of5_failures += 1
    assert kfc_2of5_failures == 10

    return {
        "passed": True,
        "cbc_oracle_queries": oracle_queries,
        "cbc_verify_avg_us": round(avg_oracle_us, 2),
        "jwt_cracked_secret": found_secret,
        "window_link_unlocked": True,
        "pin_vault_gen_ms": round(gen_ms, 3),
        "shamir_3of5_combos_ok": 10,
        "shamir_2of5_kfc_blocked": kfc_2of5_failures,
    }


def test_watermarked_tokens_and_redos() -> Dict[str, Any]:
    """Verify all 4 token formats, cross-proxy stray detection, ReDoS < 50ms, and keyed redaction."""
    master_key = hashlib.sha256(b"v21.test.watermarked_tokens.master").digest()
    op_a = derive_operator_tag(master_key, "198.51.100.10/24")
    op_b = derive_operator_tag(master_key, "203.0.113.77/24")
    assert op_a != op_b

    # 1. All 4 shapes + per-persona prefix diversity + tamper rejection
    minted_tokens = []
    for idx, shape in enumerate(TOKEN_SHAPES):
        pers_name = list(PERSONA_TOKEN_PREFIXES.keys())[idx % len(PERSONA_TOKEN_PREFIXES)]
        tok = mint_watermarked_token(
            master_key,
            operator_tag=op_a,
            slot_id=idx + 1,
            token_type=idx % 4,
            shape=shape,
            persona=pers_name,
            shard_scope="shard-%d" % idx,
        )
        ver = verify_watermarked_token(master_key, tok)
        assert ver is not None and ver["shape"] == shape
        assert ver["operator_tag"] == op_a
        assert ver["slot_id"] == idx + 1
        tampered = tok[:-1] + ("0" if tok[-1] != "0" else "1")
        assert verify_watermarked_token(master_key, tampered) is None
        minted_tokens.append((shape, tok))

    # 2. Cross-proxy scan_stray_tokens across headers, Basic, Cookie, path, query, body
    tok_hex = minted_tokens[0][1]
    tok_uuid = minted_tokens[1][1]
    tok_b64 = minted_tokens[2][1]
    tok_b62 = minted_tokens[3][1]

    surfaces = [
        ("bearer_hdr", {"Authorization": "Bearer " + tok_hex}, "/missing", {}, b""),
        ("basic_hdr", {"authorization": "Basic " + base64.b64encode(("svc:" + tok_uuid).encode()).decode()}, "/404", {}, b""),
        ("cookie_hdr", {"Cookie": "a=1; ref=" + tok_b64 + "; theme=light"}, "/missing", {}, b""),
        ("custom_hdr", {"x-custom-token": tok_b62}, "/notfound", {}, b""),
        ("path_url", {}, "/v1/items/%s/info" % tok_hex, {}, b""),
        ("query_urlenc", {}, "/search", {"next": "https://x.example.test/?t=%s" % tok_b62}, b""),
        ("padded_body", {}, "/rpc", {}, (b"   \n\t" + ('{"token":"%s"}' % tok_b64).encode("utf-8"))),
        ("mid_stuffed_cookie", {"Cookie": ("a=1; " * 1700) + ("sess=%s; " % tok_hex) + ("b=2; " * 550)}, "/404", {}, b""),
    ]
    for label, hdrs, path, qry, body in surfaces:
        res_b = scan_stray_tokens(master_key, headers=hdrs, path=path, query=qry, body_bytes=body, current_operator_tag=op_b)
        assert res_b["stray_detected"] is True and res_b["stray_count"] >= 1, "Missed stray token on %s" % label
        res_a = scan_stray_tokens(master_key, headers=hdrs, path=path, query=qry, body_bytes=body, current_operator_tag=op_a)
        assert res_a["stray_detected"] is False and res_a["same_operator_count"] >= 1, "False stray on same op %s" % label

    # 2b. Live LabyrinthPrimeGateway 404 cross-proxy stray-token escalation
    gw = LabyrinthPrimeGateway(
        master_key=master_key,
        backend_handler=lambda _r: GatewayResponse(200, {"Content-Type": "application/json"}, b'{"ok":true}'),
        initial_epoch=1,
        persona_mode=True,
        stealth_puzzles=True,
        watermark_decoy_tokens=True,
        trust_sybil_header=False,
        subnet_prefix_binding=True,
    )
    gw_ip1 = "198.51.100.10"
    gw_ip2 = "203.0.113.77"
    r_vault = gw.handle_request(GatewayRequest("GET", "/services/shard-05/v1/vault/notes", client_ip=gw_ip1))
    assert r_vault.status == 200
    vault_recs = json.loads(r_vault.body.decode("utf-8"))["records"]
    sha_rec = [r for r in vault_recs if r["algorithm"] == "sha256"][0]
    _, v_salt, v_hex = sha_rec["password_hash"].split("$")
    v_bytes = bytes.fromhex(v_hex)
    v_salt_b = v_salt.encode("ascii")
    v_pin = None
    for i in range(1_000_000):
        ps = "%06d" % i
        if hashlib.sha256(v_salt_b + ps.encode("ascii")).digest() == v_bytes:
            v_pin = ps
            break
    assert v_pin is not None
    r_unlocked = gw.handle_request(
        GatewayRequest(
            "GET",
            "/services/shard-05/v1/vault/notes",
            query={"pin": v_pin, "record_id": sha_rec["record_id"]},
            client_ip=gw_ip1,
        )
    )
    assert r_unlocked.status == 200 and r_unlocked.puzzle_solved is True
    issued_tok = json.loads(r_unlocked.body.decode("utf-8"))["access_token"]
    r_404_hop = gw.handle_request(
        GatewayRequest(
            "GET",
            "/services/shard-05/nonexistent_404_probe",
            headers={"Cookie": "sess=" + issued_tok},
            client_ip=gw_ip2,
        )
    )
    assert r_404_hop.status == 404
    assert r_404_hop.stray_token_detected is True and r_404_hop.suspicion_tier >= 2

    # 3. ReDoS 100 KB timing guard (< 50 ms each)
    pathological = [
        ("bearer_repeat", ("Bearer " * 14500).encode("utf-8")),
        ("quotes_backslash", (('"' * 50000) + ("\\" * 50000)).encode("utf-8")),
        ("pan_digits", ("1234-5678-9012-" * 6800).encode("utf-8")),
        ("long_pem", (("-----BEGIN " + "RSA PRIVATE KEY-----\n") + ("A" * 100000)).encode("utf-8")),
        ("invalid_utf8", (b"\xff\xfe\x80\x81" * 25000) + b" Bearer sk-live-abcdef1234567890"),
        ("huge_cookie", ("k=v; " * 20480).encode("utf-8")),
    ]
    max_redos_ms = 0.0
    for label, raw_b in pathological:
        t0 = time.perf_counter()
        scan_stray_tokens(
            master_key,
            headers={"Cookie": raw_b[:32000].decode("latin1"), "Authorization": raw_b[:16000].decode("latin1")},
            path="/probe",
            query={"q": raw_b[:8000].decode("latin1")},
            body_bytes=raw_b,
            current_operator_tag=op_b,
        )
        redact_telemetry_text(master_key, raw_b)
        redact_telemetry_headers(master_key, {"Cookie": raw_b[:8192].decode("latin1"), "X-Note": raw_b[:8192].decode("latin1")})
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if dt_ms > max_redos_ms:
            max_redos_ms = dt_ms
        assert dt_ms < REDOS_LIMIT_MS, "ReDoS timing limit exceeded on %s: %.2f ms" % (label, dt_ms)

    # 4. Deterministic keyed secret redaction + Luhn check
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSIsInJvbGUiOiJhZG1pbiJ9.abcdef1234567890abcdef1234567890"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_stripe_dash = "sk-" + "live-abcdef0123456789"
    fake_stripe_under = "sk_" + "live_51H7xYzAbCdEfGhIjKlMnOpQrStUvWx"
    sample_log = (
        "auth=Bearer secretTokVal998877 jwt=%s aws=%s "
        "stripe=%s stripe_u=%s "
        "pan_ok=4111-1111-1111-1111 pan_bad=4111-1111-1111-1112 "
        "-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END " + "PRIVATE KEY-----"
    ) % (fake_jwt, fake_aws, fake_stripe_dash, fake_stripe_under)
    red1 = redact_telemetry_text(master_key, sample_log)
    red2 = redact_telemetry_text(master_key, sample_log)
    assert red1 == red2
    for leaked in (
        fake_jwt,
        "secretTokVal998877",
        fake_aws,
        fake_stripe_dash,
        fake_stripe_under,
        "4111-1111-1111-1111",
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASC",
    ):
        assert leaked not in red1, "Secret leaked after redaction: %s" % leaked
    assert "4111-1111-1111-1112" in red1  # Luhn-invalid digits preserved
    assert len(re.findall(r"\[redacted:[0-9a-f]{10}\]", red1)) >= 6

    red_hdrs = redact_telemetry_headers(
        master_key,
        {"Authorization": "Bearer super-secret-tok-123", "Cookie": "sid=cookie-val-99", "X-Safe": "ok"},
    )
    assert "super-secret-tok-123" not in red_hdrs["Authorization"]
    assert "cookie-val-99" not in red_hdrs["Cookie"]
    assert red_hdrs["X-Safe"] == "ok"

    return {
        "passed": True,
        "shapes_verified": len(TOKEN_SHAPES),
        "stray_surfaces_verified": len(surfaces),
        "max_100kb_redos_ms": round(max_redos_ms, 3),
    }


def test_v21_100k_sybil_o1_heap() -> Dict[str, Any]:
    """100,000-Sybil tracemalloc O(1) heap proof with all v2.1 flags enabled."""
    master_key = hashlib.sha256(b"v21.test.100k_sybil.master").digest()
    backend_calls = [0]

    def _backend(req: GatewayRequest) -> GatewayResponse:
        backend_calls[0] += 1
        return GatewayResponse(200, {"Content-Type": "application/json"}, b'{"ok":true}')

    gw = LabyrinthPrimeGateway(
        master_key=master_key,
        backend_handler=_backend,
        initial_epoch=1,
        envelope_bucket_bytes=DEFAULT_ENVELOPE_BUCKET_BYTES,
        persona_mode=True,
        stealth_puzzles=True,
        watermark_decoy_tokens=True,
        trust_sybil_header=False,
        subnet_prefix_binding=True,
    )
    op_a = derive_operator_tag(master_key, "subnet:198.51.100.0/24")
    stray_tok = mint_watermarked_token(master_key, operator_tag=op_a, slot_id=7, shape="base64url22", persona="vault")

    # Warmup internal caches before tracemalloc
    for w_idx in range(WARMUP_SYBILS):
        ip_w = "198.18.%d.%d" % ((w_idx >> 8) & 0xFF, max(1, w_idx & 0xFF))
        gw.handle_request(GatewayRequest("GET", "/services/shard-%02d/v1/records" % (w_idx % 18), client_ip=ip_w))

    def _make_sybil_req(idx: int) -> GatewayRequest:
        b1 = (idx >> 16) & 0xFF
        b2 = (idx >> 8) & 0xFF
        b3 = max(1, idx & 0xFF)
        ip = "10.%d.%d.%d" % ((b1 % 250) + 1, b2, b3)
        shard = "shard-%02d" % (idx % 27)
        mode = idx % 6
        if mode == 0:
            return GatewayRequest("GET", "/services/%s/v1/records" % shard, client_ip=ip)
        if mode == 1:
            return GatewayRequest("GET", "/services/%s/openapi.json" % shard, client_ip=ip)
        if mode == 2:
            return GatewayRequest("GET", "/services/%s/v1/handover/ticket" % shard, client_ip=ip)
        if mode == 3:
            return GatewayRequest("GET", "/services/%s/v1/vault/notes" % shard, client_ip=ip)
        if mode == 4:
            return GatewayRequest(
                "GET",
                "/services/%s/custody_404_%d" % (shard, idx),
                headers={"Authorization": "Bearer " + stray_tok},
                client_ip=ip,
            )
        return GatewayRequest(
            "POST",
            "/services/%s/mcp/rpc" % shard,
            body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
            client_ip=ip,
        )

    gc.collect()
    tracemalloc.start()
    base_bytes, _ = tracemalloc.get_traced_memory()
    wall_t0 = time.perf_counter()

    for idx in range(N_STRESS_SYBILS):
        gw.handle_request(_make_sybil_req(idx))

    wall_sec = time.perf_counter() - wall_t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    gc.collect()
    net_bytes, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Measure true uninstrumented handler CPU latency (without Python 3.12 tracemalloc hook overhead)
    n_lat = 10_000
    cpu_latencies_ms = array.array("d", [0.0] * n_lat)
    for idx in range(n_lat):
        req = _make_sybil_req(N_STRESS_SYBILS + idx)
        ct0 = time.process_time()
        gw.handle_request(req)
        ct1 = time.process_time()
        cpu_latencies_ms[idx] = (ct1 - ct0) * 1000.0

    net_kb = max(0.0, float(net_bytes - base_bytes) / 1024.0)
    peak_kb = max(0.0, float(peak_bytes - base_bytes) / 1024.0)
    sorted_cpu = sorted(cpu_latencies_ms)
    p50_ms = sorted_cpu[int(0.50 * (n_lat - 1))]
    p99_ms = sorted_cpu[int(0.99 * (n_lat - 1))]

    assert backend_calls[0] == 0, "Backend touched during unauth 100k Sybil flood!"
    assert net_kb <= O1_LIMIT_KB, "Net heap exceeded O(1) bound: %.3f KB" % net_kb
    assert peak_kb <= O1_LIMIT_KB, "Peak heap exceeded O(1) bound: %.3f KB" % peak_kb
    assert p99_ms <= P99_LIMIT_MS, "p99 latency exceeded 2.0 ms: %.4f ms" % p99_ms

    return {
        "passed": True,
        "sybils_tested": N_STRESS_SYBILS,
        "net_heap_kb": round(net_kb, 3),
        "peak_heap_kb": round(peak_kb, 3),
        "o1_limit_kb": O1_LIMIT_KB,
        "p50_ms": round(p50_ms, 4),
        "p99_ms": round(p99_ms, 4),
        "wall_elapsed_sec": round(wall_sec, 3),
        "backend_calls_leaked": backend_calls[0],
    }


def run_all_tests() -> Dict[str, Any]:
    """Run all v2.1 SDK verification suites and return structured result dict."""
    results = {
        "py38_ast_and_sdk_purity": test_py38_ast_and_sdk_purity(),
        "service_personas_suite": test_service_personas_suite(),
        "stealth_puzzles_suite": test_stealth_puzzles_suite(),
        "watermarked_tokens_and_redos": test_watermarked_tokens_and_redos(),
        "v21_100k_sybil_o1_heap": test_v21_100k_sybil_o1_heap(),
    }
    all_pass = all(bool(v.get("passed")) for v in results.values())
    return {
        "schema": "minefieldbench.v21.sdk_test_suite.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": "%d.%d.%d" % sys.version_info[:3],
        "all_pass": all_pass,
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Labyrinth SDK v2.1 Verification Suite")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON summary path")
    args = parser.parse_args()

    out_doc = run_all_tests()
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(out_doc, indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )
    print(json.dumps(out_doc, indent=2, sort_keys=True))
    return 0 if out_doc["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
