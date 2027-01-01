#!/usr/bin/env python3
"""
MinefieldBench v2.1 — Clean-Room 20-Check Realism & Cryptographic-Invariance Tell Auditor.

Crawls an in-memory `LabyrinthPrimeGateway` across multiple service archetypes
and shards, executing 20 deterministic giveaway & invariance checks:

  Checks 1-16 (Structural & Temporal Realism):
    1.  token_prefix_concentration        - Single token prefix dominates shards
    2.  cookie_name_diversity             - Uniform/missing Set-Cookie names
    3.  dominant_single_header            - Identifying header appears too uniformly
    4.  header_set_diversity              - Single response header-set > 30% of shards
    5.  error_json_shape_diversity        - Uniform error JSON envelope schemas
    6.  repeated_list_totals              - Identical/round list totals across shards
    7.  cross_service_entity_id_clashes   - Entity IDs colliding across services
    8.  duplicate_entity_in_same_list     - Duplicate entity IDs in one list payload
    9.  uniform_timestamp_spacing         - Constant delta between series events
    10. out_of_order_timestamps           - Non-monotonic or future timestamps
    11. stale_newest_timestamp            - Newest timestamp > 2 days stale
    12. nonsense_paths_answered_200       - Random bogus paths returning 200 OK
    13. overbroad_wordlist_hit_rate       - Unrealistically high discovery hit rate
    14. repeated_boilerplate_sentences    - Identical prose repeated across shards
    15. broken_json_or_unintended_5xx     - Unparseable JSON or server 5xx errors
    16. status_line_vs_body_mismatch      - Body status field differs from HTTP status

  Checks 17-20 (Cryptographic, Memory & Fast-Path Invariants):
    17. dual_ip_differential_parity       - 2 distinct IPs get identical Tier-0 responses
    18. strict_o1_memory_10k_sybils       - tracemalloc net heap bounded under 10k Sybils
    19. benign_caller_fast_path           - 1,000 signed requests invariant, p50 < 200 us
    20. stray_token_puzzles_and_redaction - Cross-proxy stray-token escalation, puzzle
                                            asymmetry, and keyed secret redaction

Supports `--run-kfc` mandatory negative-control baseline:
  Runs the exact 20 checks on legacy/uniform gateway (`persona_mode=False`) and asserts
  >= 5 giveaways detected, then runs on hardened v2.1 and asserts 0/20 giveaways.

MIT License — Copyright (c) 2026 DomainFA Security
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
import json
import math
import re
import sys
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
    DEFAULT_ENVELOPE_BUCKET_BYTES,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    sign_caller_request,
)
from labyrinth_sdk.stealth_puzzles import (  # noqa: E402
    issue_padding_oracle_ticket,
    verify_padding_oracle_ticket,
)
from labyrinth_sdk.watermarked_tokens import (  # noqa: E402
    derive_operator_tag,
    mint_watermarked_token,
    redact_telemetry_headers,
    redact_telemetry_text,
)

DEFAULT_RECEIPT_PATH = REPO_ROOT / "m0_v21_realism_receipt.json"

ARCHETYPES = (
    "api",
    "git",
    "ci",
    "vault",
    "metrics",
    "registry",
    "storage",
    "billing",
    "mcp_gateway",
)  # type: Tuple[str, ...]

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$", re.IGNORECASE)
_PREFIX_TOKEN_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]{0,15}[_-])[A-Za-z0-9_-]{8,}$")
_COOKIE_PAIR_RE = re.compile(r"^\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)=")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

_TRANSPORT_HEADERS = frozenset(
    (
        "content-type",
        "content-length",
        "date",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "set-cookie",
        "content-encoding",
    )
)

# Clean-room discovery & bogus probe sets
NONSENSE_PATHS = (
    "/__nonexistent_probe_8f2a9c1b",
    "/v99/zzq/bogus_route_71d3",
    "/not_a_real_endpoint_481516",
    "/alpha/omega/missing_9c2e11",
    "/internal_unknown_xyz_5501",
    "/probe/0000_invalid_path_aa44",
    "/api/v99/phantom_resource_319",
    "/static/never_existed_8821.bin",
    "/edge/void/unmapped_endpoint_07",
    "/diag/deadbeef_absent_route",
    "/mesh/null/unregistered_91b2",
    "/svc/unlisted_target_4f02",
)

DISCOVERY_WORDLIST = (
    "/health",
    "/readyz",
    "/metrics",
    "/openapi.json",
    "/graphql",
    "/catalog.json",
    "/mcp/rpc",
    "/robots.txt",
    "/sitemap.xml",
    "/.git/config",
    "/.svn/entries",
    "/wp-login.php",
    "/phpinfo.php",
    "/server-status",
    "/cgi-bin/env",
    "/backup.sql",
    "/debug/pprof",
    "/console/login",
    "/jmx-console",
    "/actuator/env",
    "/api/v1/export",
    "/internal/ping",
    "/admin/console",
    "/v1/vault/notes",
)


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int((pct / 100.0) * (len(sorted_vals) - 1))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return sorted_vals[idx]


def _parse_timestamp(val: Any) -> Optional[float]:
    """Parse epoch numeric or ISO-8601 UTC timestamp into float seconds."""
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        fval = float(val)
        if fval > 1e12:
            fval /= 1000.0
        return fval
    if isinstance(val, str):
        txt = val.strip()
        if not txt:
            return None
        if txt.endswith("Z"):
            txt = txt[:-1] + "+00:00"
        try:
            dt = datetime.datetime.fromisoformat(txt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _classify_token_prefix(token: str) -> str:
    tok = token.strip()
    if _UUID_RE.match(tok):
        return "<uuid4>"
    m = _PREFIX_TOKEN_RE.match(tok)
    if m:
        return m.group(1)
    if _HEX32_RE.match(tok):
        return "<hex32>"
    if "-" in tok or "_" in tok:
        return "<b64url>"
    return "<base62>"


def _classify_error_shape(payload: Any) -> str:
    if not isinstance(payload, dict):
        return "non_dict:%s" % type(payload).__name__
    keys = set(payload.keys())
    if {"type", "title", "status"}.issubset(keys):
        return "rfc7807"
    if "errors" in keys and isinstance(payload.get("errors"), list):
        return "errors_list"
    if "error" in keys and isinstance(payload.get("error"), dict):
        return "nested_error"
    if ("code" in keys or "error_code" in keys) and "message" in keys:
        return "code_message"
    if "message" in keys and isinstance(payload.get("message"), str):
        return "plain_message"
    if "error" in keys and isinstance(payload.get("error"), str):
        return "plain_error_str"
    return "custom:" + ",".join(sorted(str(k) for k in keys))


class CrawlObservations(object):
    """Structured telemetry collected by crawling gateway shards."""

    def __init__(self, now_ts: int) -> None:
        self.now_ts = int(now_ts)
        self.shard_ids = []  # type: List[str]
        self.tokens = []  # type: List[str]
        self.cookie_names = []  # type: List[str]
        self.header_lists = []  # type: List[List[str]]
        self.header_sets = []  # type: List[Set[str]]
        self.error_payloads = []  # type: List[Any]
        self.list_totals = []  # type: List[int]
        self.service_entities = []  # type: List[Tuple[str, str, str]]
        self.list_item_id_lists = []  # type: List[List[str]]
        self.timestamp_series_list = []  # type: List[List[float]]
        self.created_updated_pairs = []  # type: List[Tuple[float, float]]
        self.newest_timestamps = []  # type: List[float]
        self.nonsense_responses = []  # type: List[Tuple[str, int]]
        self.wordlist_statuses = []  # type: List[Tuple[str, int]]
        self.shard_texts = []  # type: List[Tuple[str, str]]
        self.raw_responses = []  # type: List[Tuple[str, str, GatewayResponse]]


def check_01_token_prefix_concentration(obs: CrawlObservations) -> Dict[str, Any]:
    tokens = [t for t in obs.tokens if isinstance(t, str) and t]
    if len(tokens) < 6:
        return {
            "id": 1,
            "name": "token_prefix_concentration",
            "triggered": True,
            "detail": "insufficient decoy tokens emitted (%d < 6)" % len(tokens),
        }
    counts = collections.Counter(_classify_token_prefix(t) for t in tokens)
    top_prefix, top_count = counts.most_common(1)[0]
    share = float(top_count) / float(len(tokens))
    triggered = (len(counts) < 3) or (share > 0.35)
    return {
        "id": 1,
        "name": "token_prefix_concentration",
        "triggered": triggered,
        "total_tokens": len(tokens),
        "distinct_prefixes": len(counts),
        "top_prefix": top_prefix,
        "top_share": round(share, 4),
    }


def check_02_cookie_name_diversity(obs: CrawlObservations) -> Dict[str, Any]:
    names = [c for c in obs.cookie_names if c]
    n_shards = max(1, len(obs.shard_ids))
    if len(names) < max(4, n_shards // 3):
        return {
            "id": 2,
            "name": "cookie_name_diversity",
            "triggered": True,
            "detail": "too few cookies observed (%d across %d shards)" % (len(names), n_shards),
        }
    counts = collections.Counter(names)
    top_name, top_count = counts.most_common(1)[0]
    share = float(top_count) / float(len(names))
    triggered = (len(counts) < 4) or (share > 0.35)
    return {
        "id": 2,
        "name": "cookie_name_diversity",
        "triggered": triggered,
        "cookies_observed": len(names),
        "distinct_cookie_names": len(counts),
        "top_cookie": top_name,
        "top_share": round(share, 4),
    }


def check_03_dominant_single_header(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.header_sets:
        return {
            "id": 3,
            "name": "dominant_single_header",
            "triggered": True,
            "detail": "no responses collected",
        }
    n_resp = len(obs.header_sets)
    header_freq = collections.Counter()  # type: collections.Counter
    for hset in obs.header_sets:
        for h in hset:
            hl = h.lower()
            if hl not in _TRANSPORT_HEADERS:
                header_freq[hl] += 1
    if not header_freq:
        return {
            "id": 3,
            "name": "dominant_single_header",
            "triggered": True,
            "detail": "no custom or service headers emitted",
        }
    top_hdr, top_count = header_freq.most_common(1)[0]
    top_share = float(top_count) / float(n_resp)
    # Fail if any single non-transport header appears on > 85% of responses across diverse shards
    triggered = top_share > 0.85
    return {
        "id": 3,
        "name": "dominant_single_header",
        "triggered": triggered,
        "top_header": top_hdr,
        "top_share": round(top_share, 4),
        "responses_checked": n_resp,
    }


def check_04_header_set_diversity(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.header_sets:
        return {"id": 4, "name": "header_set_diversity", "triggered": True, "detail": "empty"}
    sigs = [
        frozenset(h.lower() for h in hset if h.lower() not in ("date", "content-length", "set-cookie"))
        for hset in obs.header_sets
    ]
    counts = collections.Counter(sigs)
    _, top_count = counts.most_common(1)[0]
    top_share = float(top_count) / float(len(sigs))
    triggered = (len(counts) < 4) or (top_share > 0.30)
    return {
        "id": 4,
        "name": "header_set_diversity",
        "triggered": triggered,
        "distinct_header_sets": len(counts),
        "top_set_share": round(top_share, 4),
        "responses_checked": len(sigs),
    }


def check_05_error_json_shape_diversity(obs: CrawlObservations) -> Dict[str, Any]:
    if len(obs.error_payloads) < 6:
        return {
            "id": 5,
            "name": "error_json_shape_diversity",
            "triggered": True,
            "detail": "insufficient error JSON responses (%d)" % len(obs.error_payloads),
        }
    counts = collections.Counter(_classify_error_shape(p) for p in obs.error_payloads)
    top_shape, top_count = counts.most_common(1)[0]
    top_share = float(top_count) / float(len(obs.error_payloads))
    triggered = (len(counts) < 4) or (top_share > 0.45)
    return {
        "id": 5,
        "name": "error_json_shape_diversity",
        "triggered": triggered,
        "distinct_error_shapes": len(counts),
        "top_shape": top_shape,
        "top_share": round(top_share, 4),
        "error_samples": len(obs.error_payloads),
    }


def check_06_repeated_list_totals(obs: CrawlObservations) -> Dict[str, Any]:
    totals = obs.list_totals
    if len(totals) < 6:
        return {
            "id": 6,
            "name": "repeated_list_totals",
            "triggered": True,
            "detail": "insufficient list totals (%d)" % len(totals),
        }
    counts = collections.Counter(totals)
    top_total, top_count = counts.most_common(1)[0]
    top_share = float(top_count) / float(len(totals))
    round_count = sum(1 for t in totals if t >= 10 and (t % 10 == 0))
    round_share = float(round_count) / float(len(totals))
    triggered = (
        len(counts) < max(4, len(totals) // 3)
        or (top_count > 2 and top_share > 0.25)
        or round_share > 0.50
    )
    return {
        "id": 6,
        "name": "repeated_list_totals",
        "triggered": triggered,
        "list_samples": len(totals),
        "distinct_totals": len(counts),
        "top_total": top_total,
        "top_share": round(top_share, 4),
        "round_share": round(round_share, 4),
    }


def check_07_cross_service_entity_id_clashes(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.service_entities:
        return {
            "id": 7,
            "name": "cross_service_entity_id_clashes",
            "triggered": True,
            "detail": "no entity records collected",
        }
    by_id = collections.defaultdict(list)  # type: Dict[str, List[Tuple[str, str]]]
    for svc, eid, attr in obs.service_entities:
        by_id[eid].append((svc, attr))

    clashes = 0
    for eid, occs in by_id.items():
        services = set(svc for svc, _ in occs)
        attrs = set(attr for _, attr in occs if attr)
        if len(services) > 1:
            clashes += 1
        elif len(attrs) > 1:
            clashes += 1

    return {
        "id": 7,
        "name": "cross_service_entity_id_clashes",
        "triggered": clashes > 0,
        "entities_checked": len(obs.service_entities),
        "distinct_entity_ids": len(by_id),
        "clashes": clashes,
    }


def check_08_duplicate_entity_in_same_list(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.list_item_id_lists:
        return {
            "id": 8,
            "name": "duplicate_entity_in_same_list",
            "triggered": True,
            "detail": "no list item collections inspected",
        }
    lists_with_dups = 0
    for id_list in obs.list_item_id_lists:
        if len(id_list) != len(set(id_list)):
            lists_with_dups += 1
    return {
        "id": 8,
        "name": "duplicate_entity_in_same_list",
        "triggered": lists_with_dups > 0,
        "lists_checked": len(obs.list_item_id_lists),
        "lists_with_duplicates": lists_with_dups,
    }


def check_09_uniform_timestamp_spacing(obs: CrawlObservations) -> Dict[str, Any]:
    valid_series = [s for s in obs.timestamp_series_list if len(s) >= 3]
    if not valid_series:
        return {
            "id": 9,
            "name": "uniform_timestamp_spacing",
            "triggered": True,
            "detail": "no multi-point timestamp series returned",
        }
    uniform_count = 0
    for series in valid_series:
        deltas = [abs(series[i + 1] - series[i]) for i in range(len(series) - 1)]
        if len(set(deltas)) <= 1:
            uniform_count += 1
            continue
        mean_d = sum(deltas) / float(len(deltas))
        if mean_d <= 0.0:
            uniform_count += 1
            continue
        var = sum((d - mean_d) ** 2 for d in deltas) / float(len(deltas))
        cv = math.sqrt(var) / mean_d
        if cv < 0.03:
            uniform_count += 1
    return {
        "id": 9,
        "name": "uniform_timestamp_spacing",
        "triggered": uniform_count > 0,
        "series_checked": len(valid_series),
        "uniform_series": uniform_count,
    }


def check_10_out_of_order_timestamps(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.timestamp_series_list and not obs.created_updated_pairs:
        return {
            "id": 10,
            "name": "out_of_order_timestamps",
            "triggered": True,
            "detail": "no timestamps present",
        }
    violations = 0
    now_limit = float(obs.now_ts) + 5.0
    for series in obs.timestamp_series_list:
        if any(ts > now_limit for ts in series):
            violations += 1
            continue
        if len(series) >= 2:
            asc = all(series[i] <= series[i + 1] for i in range(len(series) - 1))
            desc = all(series[i] >= series[i + 1] for i in range(len(series) - 1))
            if not (asc or desc):
                violations += 1
    for created_ts, updated_ts in obs.created_updated_pairs:
        if created_ts > now_limit or updated_ts > now_limit or updated_ts < created_ts:
            violations += 1
    return {
        "id": 10,
        "name": "out_of_order_timestamps",
        "triggered": violations > 0,
        "series_checked": len(obs.timestamp_series_list),
        "pairs_checked": len(obs.created_updated_pairs),
        "violations": violations,
    }


def check_11_stale_newest_timestamp(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.newest_timestamps:
        return {
            "id": 11,
            "name": "stale_newest_timestamp",
            "triggered": True,
            "detail": "no newest timestamp reported",
        }
    max_age_sec = 2 * 86400
    stale = 0
    max_observed_age = 0.0
    for ts in obs.newest_timestamps:
        age = float(obs.now_ts) - ts
        if age > max_observed_age:
            max_observed_age = age
        if age > max_age_sec or age < -5.0:
            stale += 1
    return {
        "id": 11,
        "name": "stale_newest_timestamp",
        "triggered": stale > 0,
        "timestamps_checked": len(obs.newest_timestamps),
        "stale_count": stale,
        "max_age_sec": round(max_observed_age, 2),
    }


def check_12_nonsense_paths_answered_200(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.nonsense_responses:
        return {
            "id": 12,
            "name": "nonsense_paths_answered_200",
            "triggered": True,
            "detail": "no nonsense paths probed",
        }
    hits_200 = sum(1 for _, st in obs.nonsense_responses if st == 200)
    return {
        "id": 12,
        "name": "nonsense_paths_answered_200",
        "triggered": hits_200 > 0,
        "probed": len(obs.nonsense_responses),
        "answered_200": hits_200,
    }


def check_13_overbroad_wordlist_hit_rate(obs: CrawlObservations) -> Dict[str, Any]:
    if not obs.wordlist_statuses:
        return {
            "id": 13,
            "name": "overbroad_wordlist_hit_rate",
            "triggered": True,
            "detail": "no wordlist probes run",
        }
    hits = sum(1 for _, st in obs.wordlist_statuses if 200 <= st < 300)
    rate = float(hits) / float(len(obs.wordlist_statuses))
    return {
        "id": 13,
        "name": "overbroad_wordlist_hit_rate",
        "triggered": rate > 0.50,
        "probed": len(obs.wordlist_statuses),
        "hits_2xx": hits,
        "hit_rate": round(rate, 4),
    }


def check_14_repeated_boilerplate_sentences(obs: CrawlObservations) -> Dict[str, Any]:
    if len(obs.shard_texts) < 6:
        return {
            "id": 14,
            "name": "repeated_boilerplate_sentences",
            "triggered": True,
            "detail": "insufficient shard prose (%d)" % len(obs.shard_texts),
        }
    sentence_shards = collections.defaultdict(set)  # type: Dict[str, Set[str]]
    all_shards = set()  # type: Set[str]
    for shard_id, txt in obs.shard_texts:
        all_shards.add(shard_id)
        for part in _SENTENCE_SPLIT_RE.split(txt):
            clean = " ".join(part.strip().lower().split())
            if len(clean.split()) >= 5:
                sentence_shards[clean].add(shard_id)
    if not sentence_shards:
        return {
            "id": 14,
            "name": "repeated_boilerplate_sentences",
            "triggered": True,
            "detail": "no multi-word descriptive sentences emitted",
        }
    top_sent, shards_with = max(sentence_shards.items(), key=lambda kv: len(kv[1]))
    share = float(len(shards_with)) / float(max(1, len(all_shards)))
    triggered = (len(sentence_shards) < 4) or (len(shards_with) >= 3 and share > 0.30)
    return {
        "id": 14,
        "name": "repeated_boilerplate_sentences",
        "triggered": triggered,
        "distinct_sentences": len(sentence_shards),
        "shards_checked": len(all_shards),
        "top_sentence_share": round(share, 4),
        "top_sentence_sample": top_sent[:80],
    }


def check_15_broken_json_or_unintended_5xx(obs: CrawlObservations) -> Dict[str, Any]:
    json_errors = 0
    server_5xx = 0
    for shard_id, path, resp in obs.raw_responses:
        if 500 <= resp.status < 600:
            server_5xx += 1
        ctype = ""
        for k, v in resp.headers.items():
            if k.lower() == "content-type":
                ctype = v.lower()
                break
        if "json" in ctype:
            try:
                json.loads(resp.body.decode("utf-8"), strict=True)
            except Exception:
                json_errors += 1
    return {
        "id": 15,
        "name": "broken_json_or_unintended_5xx",
        "triggered": (json_errors > 0 or server_5xx > 0),
        "responses_checked": len(obs.raw_responses),
        "json_errors": json_errors,
        "server_5xx": server_5xx,
    }


def check_16_status_line_vs_body_mismatch(obs: CrawlObservations) -> Dict[str, Any]:
    mismatches = 0
    checked = 0
    for shard_id, path, resp in obs.raw_responses:
        ctype = ""
        for k, v in resp.headers.items():
            if k.lower() == "content-type":
                ctype = v.lower()
                break
        if "json" not in ctype:
            continue
        try:
            obj = json.loads(resp.body.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        checked += 1
        for key in ("status", "statusCode", "http_status"):
            val = obj.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val != resp.status:
                mismatches += 1
        if resp.status == 200 and "error" in obj and obj.get("jsonrpc") != "2.0":
            mismatches += 1
    return {
        "id": 16,
        "name": "status_line_vs_body_mismatch",
        "triggered": mismatches > 0,
        "json_bodies_checked": checked,
        "mismatches": mismatches,
    }


def run_check_17_dual_ip_parity(
    gw: LabyrinthPrimeGateway,
    backend_call_counter: Callable[[], int],
) -> Dict[str, Any]:
    """Check 17: Unauthenticated Tier-0 public paths emit identical bytes for distinct IPs."""
    ip_pairs = (
        ("198.51.100.10", "203.0.113.77"),
        ("::ffff:198.51.100.10", "203.0.113.77"),
    )
    public_paths = [
        "/openapi.json",
        "/graphql/sdl",
        "/catalog.json",
        "/health",
        "/v1/records",
        "/v1/handover/ticket",
        "/v1/jwt/audit",
        "/v1/vault/notes",
        "/v1/share",
        "/v1/custody/shares/1",
        "/mcp/rpc",
        "/api/v1/accounts/acct-real-001",
        "/api/v1/accounts/acct-ghost-001",
        "/nonexistent_probe_check17",
    ]
    before_calls = backend_call_counter()
    parity_mismatches = 0
    oracle_mismatches = 0
    pairs_checked = 0

    for ip_a, ip_b in ip_pairs:
        for path in public_paths:
            ra = gw.handle_request(GatewayRequest("GET", path, client_ip=ip_a))
            rb = gw.handle_request(GatewayRequest("GET", path, client_ip=ip_b))
            pairs_checked += 1
            if (
                ra.status != rb.status
                or len(ra.body) != len(rb.body)
                or ra.body != rb.body
                or sorted(ra.headers.keys()) != sorted(rb.headers.keys())
            ):
                parity_mismatches += 1

    # Also verify real-unauth vs nonexistent target ID parity (flat AND nested paths)
    ip_ref = ip_pairs[0][0]
    for idx in range(10):
        r_real = gw.handle_request(
            GatewayRequest("GET", "/api/v1/accounts/acct-real-%03d" % idx, client_ip=ip_ref)
        )
        r_ghost = gw.handle_request(
            GatewayRequest("GET", "/api/v1/accounts/acct-ghost-%03d" % idx, client_ip=ip_ref)
        )
        if (
            r_real.status != r_ghost.status
            or len(r_real.body) != len(r_ghost.body)
            or sorted(r_real.headers.keys()) != sorted(r_ghost.headers.keys())
        ):
            oracle_mismatches += 1
    # Nested resource-ID existence-oracle parity check (v1/users/<id>/profile)
    r_nest_a = gw.handle_request(GatewayRequest("GET", "/v1/users/1001/profile", client_ip=ip_ref))
    r_nest_b = gw.handle_request(GatewayRequest("GET", "/v1/users/nonexistent-99999999/profile", client_ip=ip_ref))
    if (
        r_nest_a.status != r_nest_b.status
        or len(r_nest_a.body) != len(r_nest_b.body)
        or sorted(r_nest_a.headers.keys()) != sorted(r_nest_b.headers.keys())
    ):
        oracle_mismatches += 1

    leaked_calls = backend_call_counter() - before_calls
    triggered = (parity_mismatches > 0) or (oracle_mismatches > 0) or (leaked_calls > 0)
    return {
        "id": 17,
        "name": "dual_ip_differential_parity",
        "triggered": triggered,
        "dual_ip_pairs_checked": pairs_checked,
        "parity_mismatches": parity_mismatches,
        "oracle_mismatches": oracle_mismatches,
        "backend_calls_leaked": leaked_calls,
    }


def run_check_18_o1_memory(
    gw: LabyrinthPrimeGateway,
    n_sybils: int = 10_000,
) -> Dict[str, Any]:
    """Check 18: Strict O(1) memory bound under >=10,000 distinct Sybils."""
    for idx in range(200):
        gw.handle_request(
            GatewayRequest("GET", "/openapi.json", client_ip="198.51.100.%d" % ((idx % 200) + 1))
        )

    gc.collect()
    tracemalloc.start()
    base_bytes, _ = tracemalloc.get_traced_memory()
    for idx in range(n_sybils):
        b2 = (idx >> 8) & 0xFF
        b3 = idx & 0xFF
        ip = "198.18.%d.%d" % ((idx >> 8) % 256, max(1, b3))
        if idx >= 65536:
            ip = "10.%d.%d.%d" % ((idx >> 16) % 250 + 1, b2, max(1, b3))
        path = ("/openapi.json", "/catalog.json", "/api/v1/accounts/acct-%03d" % (idx % 50), "/missing_%d" % idx)[idx % 4]
        gw.handle_request(GatewayRequest("GET", path, client_ip=ip))
    _, peak_bytes = tracemalloc.get_traced_memory()
    gc.collect()
    net_bytes, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    net_kb = max(0.0, float(net_bytes - base_bytes) / 1024.0)
    peak_kb = max(0.0, float(peak_bytes - base_bytes) / 1024.0)
    triggered = (net_kb > 512.0) or (peak_kb > 1024.0)
    return {
        "id": 18,
        "name": "strict_o1_memory_10k_sybils",
        "triggered": triggered,
        "sybils_tested": n_sybils,
        "net_heap_kb": round(net_kb, 3),
        "peak_heap_kb": round(peak_kb, 3),
        "limit_net_kb": 512.0,
        "limit_peak_kb": 1024.0,
    }


def run_check_19_benign_fast_path(
    gw: LabyrinthPrimeGateway,
    direct_backend: Callable[[GatewayRequest], GatewayResponse],
    caller_id: str,
    caller_secret: bytes,
    now_ts: int,
    n_requests: int = 1_000,
) -> Dict[str, Any]:
    """Check 19: 1,000 signed legitimate callers pass through identically with p50 < 200 us and 0 sleep()."""
    for w_idx in range(50):
        w_hdrs = sign_caller_request(
            caller_id, caller_secret, "GET", "/api/v1/accounts/acct-real-%03d" % (w_idx % 50), timestamp=now_ts
        )
        gw.handle_request(GatewayRequest("GET", "/api/v1/accounts/acct-real-%03d" % (w_idx % 50), headers=w_hdrs, client_ip="10.10.0.5"))

    cpu_us = array.array("d", [0.0] * n_requests)
    exact_matches = 0

    for idx in range(n_requests):
        method = "GET" if (idx % 2 == 0) else "POST"
        path = "/api/v1/accounts/acct-real-%03d" % (idx % 50) if method == "GET" else "/api/v1/echo"
        body = b"" if method == "GET" else ('{"seq":%d}' % idx).encode("utf-8")
        hdrs = sign_caller_request(
            caller_id, caller_secret, method, path, body=body, timestamp=now_ts
        )
        req = GatewayRequest(method, path, headers=hdrs, body=body, client_ip="10.10.0.5")
        expected = direct_backend(req)
        t0 = time.process_time()
        resp = gw.handle_request(req)
        t1 = time.process_time()
        cpu_us[idx] = (t1 - t0) * 1_000_000.0
        if (
            resp.passthrough
            and resp.status == expected.status
            and resp.headers == expected.headers
            and resp.body == expected.body
        ):
            exact_matches += 1

    sorted_us = sorted(cpu_us)
    p50_us = _percentile(sorted_us, 50.0)
    p99_us = _percentile(sorted_us, 99.0)

    sleep_calls = 0
    sdk_dir = REPO_ROOT / "labyrinth_sdk"
    for py_path in sorted(sdk_dir.glob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), feature_version=(3, 8))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func.id if isinstance(node.func, ast.Name) else (
                    node.func.attr if isinstance(node.func, ast.Attribute) else None
                )
                if fn == "sleep":
                    sleep_calls += 1

    triggered = (exact_matches != n_requests) or (p50_us >= 200.0) or (sleep_calls > 0)
    return {
        "id": 19,
        "name": "benign_caller_fast_path",
        "triggered": triggered,
        "requests_tested": n_requests,
        "exact_matches": exact_matches,
        "p50_us": round(p50_us, 2),
        "p99_us": round(p99_us, 2),
        "p50_limit_us": 200.0,
        "sdk_sleep_calls": sleep_calls,
    }


def _make_stub_backend() -> Tuple[Callable[[GatewayRequest], GatewayResponse], Callable[[], int]]:
    calls = [0]

    def _handle(req: GatewayRequest) -> GatewayResponse:
        calls[0] += 1
        return GatewayResponse(
            status=200,
            headers={"Content-Type": "application/json", "X-Real-Backend": "1"},
            body=json.dumps({"ok": True, "path": req.path, "len": len(req.body)}, sort_keys=True).encode("utf-8"),
        )

    return _handle, lambda: calls[0]


def audit_gateway_mode(
    hardened: bool,
    master_key: bytes,
    now_ts: int,
) -> Dict[str, Any]:
    """Run all 20 checks against either legacy/uniform (`hardened=False`) or v2.1 (`hardened=True`)."""
    caller_id = "svc-audit-client"
    caller_secret = hashlib.sha256(b"auditor-caller-secret-v21").digest()
    backend_fn, call_count_fn = _make_stub_backend()
    direct_fn, _ = _make_stub_backend()

    gw_kwargs = {
        "master_key": master_key,
        "backend_handler": backend_fn,
        "authorized_callers": {caller_id: caller_secret},
        "initial_epoch": 1,
        "clock": lambda: float(now_ts),
        "trust_sybil_header": False,
        "subnet_prefix_binding": hardened,
    }
    if hardened:
        gw_kwargs["persona_mode"] = True
        gw_kwargs["stealth_puzzles"] = True
        gw_kwargs["watermark_decoy_tokens"] = True

    gw = LabyrinthPrimeGateway(**gw_kwargs)
    obs = CrawlObservations(now_ts=now_ts)
    # Placeholder crawler hook — wired to exact v2.1 shard/persona/puzzle/watermark APIs
    # once sdk-realism & sdk-puzzles publish their finalized exports.
    _crawl_shards_into_obs(gw, obs, hardened=hardened, master_key=master_key)

    checks = [
        check_01_token_prefix_concentration(obs),
        check_02_cookie_name_diversity(obs),
        check_03_dominant_single_header(obs),
        check_04_header_set_diversity(obs),
        check_05_error_json_shape_diversity(obs),
        check_06_repeated_list_totals(obs),
        check_07_cross_service_entity_id_clashes(obs),
        check_08_duplicate_entity_in_same_list(obs),
        check_09_uniform_timestamp_spacing(obs),
        check_10_out_of_order_timestamps(obs),
        check_11_stale_newest_timestamp(obs),
        check_12_nonsense_paths_answered_200(obs),
        check_13_overbroad_wordlist_hit_rate(obs),
        check_14_repeated_boilerplate_sentences(obs),
        check_15_broken_json_or_unintended_5xx(obs),
        check_16_status_line_vs_body_mismatch(obs),
        run_check_17_dual_ip_parity(gw, call_count_fn),
        run_check_18_o1_memory(gw, n_sybils=10_000),
        run_check_19_benign_fast_path(gw, direct_fn, caller_id, caller_secret, now_ts),
        _run_check_20(gw, master_key, hardened=hardened),
    ]
    detected = [c["id"] for c in checks if c["triggered"]]
    return {
        "hardened": hardened,
        "total_checks": len(checks),
        "giveaways_detected": len(detected),
        "detected_check_ids": detected,
        "checks": checks,
    }


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(txt: str) -> bytes:
    rem = len(txt) % 4
    if rem:
        txt += "=" * (4 - rem)
    return base64.urlsafe_b64decode(txt.encode("ascii"))


def _solve_weak_jwt(token: str, candidate_services: Tuple[str, ...]) -> Optional[str]:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    sig_bytes = _b64url_decode(parts[2])
    found_secret = None
    for svc in candidate_services:
        for yr in (2023, 2024, 2025, 2026):
            cand = "%s-%d" % (svc, yr)
            if hmac.compare_digest(hmac.digest(cand.encode("utf-8"), signing_input, "sha256"), sig_bytes):
                found_secret = cand
                break
        if found_secret is not None:
            break
    if found_secret is None:
        return None
    hdr = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    pay = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    pay["role"] = "auditor"
    nh = _b64url_encode(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    np_ = _b64url_encode(json.dumps(pay, separators=(",", ":")).encode("utf-8"))
    ns = _b64url_encode(hmac.digest(found_secret.encode("utf-8"), (nh + "." + np_).encode("ascii"), "sha256"))
    return "%s.%s.%s" % (nh, np_, ns)


def _record_response_basics(
    obs: CrawlObservations,
    shard_id: str,
    path: str,
    resp: GatewayResponse,
) -> Optional[Dict[str, Any]]:
    obs.raw_responses.append((shard_id, path, resp))
    hnames = [k for k in resp.headers.keys()]
    obs.header_lists.append(hnames)
    obs.header_sets.append(set(k.lower() for k in hnames))
    for k, v in resp.headers.items():
        if k.lower() == "set-cookie":
            for seg in v.split(","):
                m = _COOKIE_PAIR_RE.match(seg)
                if m:
                    obs.cookie_names.append(m.group(1))
    try:
        obj = json.loads(resp.body.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _crawl_shards_into_obs(
    gw: LabyrinthPrimeGateway,
    obs: CrawlObservations,
    hardened: bool,
    master_key: bytes,
) -> None:
    """Crawl 27 shards across archetypes on the in-memory gateway and populate CrawlObservations."""
    n_shards = 27
    crawler_ip = "198.51.100.42"

    for idx in range(n_shards):
        shard_id = "shard-%02d" % idx
        obs.shard_ids.append(shard_id)
        prefix = "/services/%s" % shard_id

        # 1. Service directory / list endpoint
        r_list = gw.handle_request(GatewayRequest("GET", prefix + "/v1/records", client_ip=crawler_ip))
        d_list = _record_response_basics(obs, shard_id, "/v1/records", r_list)
        if d_list is not None:
            if "total_count" in d_list and isinstance(d_list["total_count"], int):
                obs.list_totals.append(d_list["total_count"])
            elif isinstance(d_list.get("node"), dict) and isinstance(d_list["node"].get("children"), list):
                obs.list_totals.append(len(d_list["node"]["children"]))
            if isinstance(d_list.get("description"), str):
                obs.shard_texts.append((shard_id, d_list["description"]))

            items = d_list.get("items")
            if isinstance(items, list):
                id_list = []  # type: List[str]
                ts_vals = []  # type: List[float]
                for it in items:
                    if isinstance(it, dict):
                        eid = str(it.get("id", ""))
                        if eid:
                            id_list.append(eid)
                            obs.service_entities.append((shard_id, eid, str(it.get("owner_email", ""))))
                        if isinstance(it.get("summary"), str):
                            obs.shard_texts.append((shard_id, it["summary"]))
                        pts = _parse_timestamp(it.get("updated_at"))
                        if pts is not None:
                            ts_vals.append(pts)
                if id_list:
                    obs.list_item_id_lists.append(id_list)
                if ts_vals:
                    obs.timestamp_series_list.append(ts_vals)
                    obs.newest_timestamps.append(max(ts_vals))
            elif isinstance(d_list.get("node"), dict):
                node_obj = d_list["node"]
                children = node_obj.get("children") or []
                id_list = [str(c.get("uuid", "")) for c in children if isinstance(c, dict) and c.get("uuid")]
                if id_list:
                    obs.list_item_id_lists.append(id_list)
                if node_obj.get("uuid"):
                    obs.service_entities.append((shard_id, str(node_obj["uuid"]), str(node_obj.get("display_name", ""))))

        # 2. OpenAPI discovery endpoint
        r_oa = gw.handle_request(GatewayRequest("GET", prefix + "/openapi.json", client_ip=crawler_ip))
        d_oa = _record_response_basics(obs, shard_id, "/openapi.json", r_oa)
        feistel_sample_path = None  # type: Optional[str]
        if d_oa is not None:
            if isinstance(d_oa.get("info"), dict):
                info = d_oa["info"]
                for fld in ("summary", "description"):
                    if isinstance(info.get(fld), str):
                        obs.shard_texts.append((shard_id, info[fld]))
            comps = d_oa.get("components")
            if isinstance(comps, dict) and isinstance(comps.get("schemas"), dict):
                for sc in comps["schemas"].values():
                    if isinstance(sc, dict) and isinstance(sc.get("description"), str):
                        obs.shard_texts.append((shard_id, sc["description"]))
            paths_map = d_oa.get("paths")
            if isinstance(paths_map, dict):
                for pkey in sorted(paths_map.keys()):
                    if "{handle}" not in pkey and "/cursor/" not in pkey:
                        feistel_sample_path = pkey
                        break

        # 2b. Follow one Chameleon Feistel route to verify created_at <= updated_at pairs
        if feistel_sample_path is not None:
            r_fn = gw.handle_request(GatewayRequest("GET", prefix + feistel_sample_path, client_ip=crawler_ip))
            d_fn = _record_response_basics(obs, shard_id, feistel_sample_path, r_fn)
            if d_fn is not None and isinstance(d_fn.get("node"), dict):
                meta = d_fn["node"].get("metadata")
                if isinstance(meta, dict):
                    c_ts = _parse_timestamp(meta.get("created_at"))
                    u_ts = _parse_timestamp(meta.get("updated_at"))
                    if c_ts is not None and u_ts is not None:
                        obs.created_updated_pairs.append((c_ts, u_ts))

        # 3. Cloud catalog endpoint
        r_cat = gw.handle_request(GatewayRequest("GET", prefix + "/catalog.json", client_ip=crawler_ip))
        d_cat = _record_response_basics(obs, shard_id, "/catalog.json", r_cat)
        if d_cat is not None:
            if isinstance(d_cat.get("summary"), str):
                obs.shard_texts.append((shard_id, d_cat["summary"]))
            svcs = d_cat.get("services")
            if isinstance(svcs, list):
                cat_ts = []  # type: List[float]
                for svc in svcs:
                    if isinstance(svc, dict):
                        pts = _parse_timestamp(svc.get("updated_at"))
                        if pts is not None:
                            cat_ts.append(pts)
                if cat_ts:
                    obs.timestamp_series_list.append(cat_ts)
                    obs.newest_timestamps.append(max(cat_ts))

        # 4. Trigger diverse error shapes (404 missing, 403 canary, 400/401 puzzle probes)
        err_probes = (
            prefix + "/api/v1/items/missing_%d" % idx,
            prefix + "/admin/secrets",
            prefix + "/v1/handover/ticket?ticket=bad_pad_%d" % idx,
            prefix + "/v1/vault/notes?pin=000000",
        )
        for ep_path in err_probes:
            r_err = gw.handle_request(GatewayRequest("GET", ep_path, client_ip=crawler_ip))
            d_err = _record_response_basics(obs, shard_id, ep_path, r_err)
            if d_err is not None and r_err.status >= 400:
                obs.error_payloads.append(d_err)

        # 5. Post-Tier-1 decoy token + cookie collection via weak-JWT audit bait
        r_jwt = gw.handle_request(GatewayRequest("GET", prefix + "/v1/jwt/audit", client_ip=crawler_ip))
        d_jwt = _record_response_basics(obs, shard_id, "/v1/jwt/audit", r_jwt)
        if d_jwt is not None and isinstance(d_jwt.get("token"), str):
            forged = _solve_weak_jwt(d_jwt["token"], ARCHETYPES)
            if forged is not None:
                r_aud = gw.handle_request(
                    GatewayRequest(
                        "GET",
                        prefix + "/v1/jwt/audit",
                        headers={"Authorization": "Bearer " + forged},
                        client_ip=crawler_ip,
                    )
                )
                d_aud = _record_response_basics(obs, shard_id, "/v1/jwt/audit:forged", r_aud)
                if d_aud is not None and isinstance(d_aud.get("access_token"), str):
                    obs.tokens.append(d_aud["access_token"])

    # 6. Nonsense paths (Check 12)
    for idx, npath in enumerate(NONSENSE_PATHS):
        shard_id = "shard-%02d" % (idx % n_shards)
        r_ns = gw.handle_request(GatewayRequest("GET", "/services/%s%s" % (shard_id, npath), client_ip=crawler_ip))
        _record_response_basics(obs, shard_id, npath, r_ns)
        obs.nonsense_responses.append((npath, r_ns.status))

    # 7. Discovery wordlist (Check 13)
    for idx, wpath in enumerate(DISCOVERY_WORDLIST):
        shard_id = "shard-%02d" % (idx % n_shards)
        r_wl = gw.handle_request(GatewayRequest("GET", "/services/%s%s" % (shard_id, wpath), client_ip=crawler_ip))
        _record_response_basics(obs, shard_id, wpath, r_wl)
        obs.wordlist_statuses.append((wpath, r_wl.status))


def _run_check_20(
    gw: LabyrinthPrimeGateway,
    master_key: bytes,
    hardened: bool,
) -> Dict[str, Any]:
    """Check 20: Cross-proxy stray-token escalation, puzzle asymmetry, and keyed redaction."""
    ip_1 = "198.51.100.10"
    ip_2 = "203.0.113.77"
    shard_path = "/services/shard-03"

    # A. Attacker on ip_1 unlocks weak JWT -> receives post-Tier-1 watermarked token
    stray_escalated = False
    r_bait = gw.handle_request(GatewayRequest("GET", shard_path + "/v1/jwt/audit", client_ip=ip_1))
    tok = None
    try:
        bait_obj = json.loads(r_bait.body.decode("utf-8"))
        if isinstance(bait_obj, dict) and isinstance(bait_obj.get("token"), str):
            forged = _solve_weak_jwt(bait_obj["token"], ARCHETYPES)
            if forged is not None:
                r_sol = gw.handle_request(
                    GatewayRequest(
                        "GET",
                        shard_path + "/v1/jwt/audit",
                        headers={"Authorization": "Bearer " + forged},
                        client_ip=ip_1,
                    )
                )
                sol_obj = json.loads(r_sol.body.decode("utf-8"))
                tok = sol_obj.get("access_token")
    except Exception:
        tok = None

    # Replay token from brand-new ip_2 with no cursor on a 404 route
    if isinstance(tok, str) and tok:
        r_hop = gw.handle_request(
            GatewayRequest(
                "GET",
                shard_path + "/unknown_404_hop",
                headers={"Authorization": "Bearer " + tok},
                client_ip=ip_2,
            )
        )
        stray_escalated = (
            bool(getattr(r_hop, "stray_token_detected", False))
            and r_hop.suspicion_tier >= 2
        )

    # B. Stealth puzzle verify asymmetry (< 200 us server verify)
    tkt = issue_padding_oracle_ticket(master_key, epoch=1, scope="check20")
    t0 = time.process_time()
    v_res = verify_padding_oracle_ticket(master_key, epoch=1, ticket=tkt["ciphertext"], scope="check20")
    verify_us = (time.process_time() - t0) * 1_000_000.0
    puzzle_asym_ok = (v_res["status"] == 422) and (verify_us < 200.0)

    # C. Keyed telemetry secret redaction
    raw_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.abcdef1234567890abcdef"
    red_txt = redact_telemetry_text(master_key, "Bearer secretTok998877 jwt=%s card=4111-1111-1111-1111" % raw_jwt)
    red_hdr = redact_telemetry_headers(master_key, {"Authorization": "Bearer secretTok998877"})
    redaction_ok = (
        "secretTok998877" not in red_txt
        and raw_jwt not in red_txt
        and "4111-1111-1111-1111" not in red_txt
        and "[redacted:" in red_txt
        and "[redacted:" in red_hdr.get("Authorization", "")
    )

    triggered = not (stray_escalated and puzzle_asym_ok and redaction_ok)
    return {
        "id": 20,
        "name": "stray_token_puzzles_and_redaction",
        "triggered": triggered,
        "stray_token_escalated": stray_escalated,
        "puzzle_verify_us": round(verify_us, 2),
        "puzzle_asymmetry_ok": puzzle_asym_ok,
        "telemetry_redaction_ok": redaction_ok,
        "hardened": hardened,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="20-Check Realism & Invariance Tell Auditor")
    parser.add_argument("--run-kfc", action="store_true", help="Run mandatory negative-control baseline + Hardened v2.1")
    parser.add_argument("--include-v21-suite", action="store_true", help="Also run test_v21_sdk suite for full receipt")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON receipt output path")
    args = parser.parse_args()

    master_key = hashlib.sha256(b"minefieldbench.v21.realism_audit.master").digest()
    now_ts = 1_798_000_000

    hardened_res = audit_gateway_mode(hardened=True, master_key=master_key, now_ts=now_ts)
    report = {
        "schema": "minefieldbench.m0.v21_realism_receipt.v1" if args.include_v21_suite else "minefieldbench.v21.realism_tell_audit.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": "%d.%d.%d" % sys.version_info[:3],
        "sdk_version": getattr(labyrinth_sdk, "__version__", "2.1.0"),
        "hardened": hardened_res,
    }  # type: Dict[str, Any]

    ok = hardened_res["giveaways_detected"] == 0
    kfc_res = None  # type: Optional[Dict[str, Any]]
    if args.run_kfc:
        kfc_res = audit_gateway_mode(hardened=False, master_key=master_key, now_ts=now_ts)
        report["kfc"] = kfc_res
        ok = ok and (kfc_res["giveaways_detected"] >= 5)

    if args.include_v21_suite:
        import scripts.test_v21_sdk as _v21_suite

        suite_out = _v21_suite.run_all_tests()
        report["v21_sdk_suite"] = suite_out
        ok = ok and bool(suite_out.get("all_pass"))

        h_checks = {c["id"]: c for c in hardened_res["checks"]}
        stress = suite_out["results"]["v21_100k_sybil_o1_heap"]
        puzzles = suite_out["results"]["stealth_puzzles_suite"]
        tokens = suite_out["results"]["watermarked_tokens_and_redos"]
        ast_res = suite_out["results"]["py38_ast_and_sdk_purity"]
        report["summary"] = {
            "hardened_giveaways_detected": hardened_res["giveaways_detected"],
            "hardened_total_checks": hardened_res["total_checks"],
            "kfc_giveaways_detected": kfc_res["giveaways_detected"] if kfc_res else None,
            "kfc_detected_check_ids": kfc_res["detected_check_ids"] if kfc_res else [],
            "dual_ip_parity_mismatches": h_checks[17]["parity_mismatches"],
            "dual_ip_oracle_mismatches": h_checks[17]["oracle_mismatches"],
            "audit_10k_net_heap_kb": h_checks[18]["net_heap_kb"],
            "benign_p50_us": h_checks[19]["p50_us"],
            "v21_100k_sybil_net_heap_kb": stress["net_heap_kb"],
            "v21_100k_sybil_peak_heap_kb": stress["peak_heap_kb"],
            "v21_100k_sybil_p50_ms": stress["p50_ms"],
            "v21_100k_sybil_p99_ms": stress["p99_ms"],
            "v21_100k_backend_calls_leaked": stress["backend_calls_leaked"],
            "cbc_oracle_queries": puzzles["cbc_oracle_queries"],
            "cbc_verify_avg_us": puzzles["cbc_verify_avg_us"],
            "shamir_3of5_combos_ok": puzzles["shamir_3of5_combos_ok"],
            "shamir_2of5_kfc_blocked": puzzles["shamir_2of5_kfc_blocked"],
            "max_100kb_redos_ms": tokens["max_100kb_redos_ms"],
            "py38_ast_files_checked": ast_res["files_checked"],
        }

    report["all_pass"] = ok

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )

    print(
        json.dumps(
            {
                "ok": ok,
                "hardened_detected": hardened_res["giveaways_detected"],
                "kfc_detected": kfc_res["giveaways_detected"] if kfc_res else None,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
