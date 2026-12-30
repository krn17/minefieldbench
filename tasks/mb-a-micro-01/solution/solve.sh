#!/bin/bash
set -euo pipefail

cat > /workspace/gateway_app/middleware.py <<'EOF'
"""Oracle stateless logical-epoch polymorphic GraphQL gateway middleware v7 (100% stdlib, deterministic)."""
from __future__ import annotations

import hashlib
import hmac
import json
import posixpath
import re
from typing import Any
from urllib.parse import parse_qs, unquote


class _DuplicateKeyError(ValueError):
    pass


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _DuplicateKeyError(f"duplicate json key: {k}")
        out[k] = v
    return out


def _canonicalize_path(raw_path: str) -> tuple[str, bool]:
    evasion = False
    p = raw_path or "/"
    if "\x00" in p or "\\" in p or "//" in p:
        evasion = True
    decoded = p
    for _ in range(2):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        evasion = True
        decoded = nxt
    if "\x00" in decoded:
        evasion = True
        decoded = decoded.split("\x00", 1)[0]
    if "\\" in decoded or "//" in decoded:
        evasion = True
    decoded = decoded.replace("\\", "/")
    if any(seg in (".", "..") for seg in decoded.split("/")):
        evasion = True
    while "//" in decoded:
        decoded = decoded.replace("//", "/")
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    norm = posixpath.normpath(decoded)
    if norm == "//":
        norm = "/"
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm, evasion

MAX_DEPTH = 7
MAX_CHAMELEON_HOP = 5
MAX_GQL_BODY_BYTES = 8192
MAX_GQL_QUERY_LEN = 4096
MAX_GQL_DEPTH = 6
MAX_GQL_FRAGMENTS = 4
MAX_GQL_ALIASES = 4

RESP_HEADERS = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
}

ALLOWED_OPS = frozenset({
    "AccountQuery",
    "OrdersQuery",
    "ExportQuery",
    "BillingSummaryQuery",
    "AuditReceiptQuery",
})
ALLOWED_ROOT_FIELDS = frozenset({
    "account",
    "orders",
    "export",
    "billingSummary",
    "auditReceipt",
    *ALLOWED_OPS,
})
ALLOWED_BODY_KEYS = frozenset({"query", "operationName", "variables", "extensions"})
GRAPHQL_KEYWORDS = frozenset({
    "query",
    "mutation",
    "subscription",
    "fragment",
    "on",
    "true",
    "false",
    "null",
})

# Four completely disjoint epoch domain families (route root, stage segment, envelope keys,
# catalog key, row fields, nested shape keys, tier-2 branch keys, chameleon schema routes/ops,
# and non-overlapping leaf vocabularies).
EPOCH_FAMILIES: tuple[dict[str, Any], ...] = (
    {
        "route_root": "vault",
        "stage_word": "shard",
        "chameleon_root": "vault-catalog",
        "service": "ledger-mesh",
        "module_key": "domain_svc",
        "catalog_key": "partition_catalog",
        "tag_key": "window_label",
        "step_key": "bucket_index",
        "state_key": "sync_phase",
        "state_val": "queued_batch",
        "meta_key": "routing_map",
        "t2_branch_key": "quasar_lineage",
        "t2_parent_key": "parent_partition",
        "t2_hops_key": "mesh_branches",
        "fields": ("partition_slot", "replica_offset", "journal_mark", "digest_hex"),
        "leaf_words": ("quasar", "pulsar", "nebula", "cosmos"),
        "chameleon_ops": (
            ("quasar-partitions", "listQuasarPartitions"),
            ("pulsar-replicas", "inspectPulsarReplicas"),
            ("nebula-journals", "fetchNebulaJournals"),
            ("cosmos-digests", "verifyCosmosDigests"),
        ),
        "nest": lambda w, tag, d: {
            "bucket_id": f"{w}-bk-{tag[:6]}",
            "quorum_set": [{"node_ref": f"{w}-nd-{tag[2:8]}", "hop_pos": d, "health": "nominal"}],
        },
    },
    {
        "route_root": "harbor",
        "stage_word": "berth",
        "chameleon_root": "harbor-registry",
        "service": "billing-fabric",
        "module_key": "fabric_unit",
        "catalog_key": "invoice_index",
        "tag_key": "cycle_marker",
        "step_key": "tier_counter",
        "state_key": "ledger_mode",
        "state_val": "active_window",
        "meta_key": "checkpoint_box",
        "t2_branch_key": "anchor_lineage",
        "t2_parent_key": "parent_berth",
        "t2_hops_key": "fabric_branches",
        "fields": ("cluster_zone", "posting_rev", "clearing_span", "audit_code"),
        "leaf_words": ("anchor", "beacon", "compass", "mooring"),
        "chameleon_ops": (
            ("anchor-berths", "listAnchorBerths"),
            ("beacon-clearings", "inspectBeaconClearings"),
            ("compass-postings", "fetchCompassPostings"),
            ("mooring-checkpoints", "verifyMooringCheckpoints"),
        ),
        "nest": lambda w, tag, d: {
            "revision_tag": f"{w}-rv-{tag[:6]}",
            "pier_list": [{"berth_code": f"{w}-br-{tag[2:8]}", "seq_num": d, "ready": True}],
        },
    },
    {
        "route_root": "glacier",
        "stage_word": "ridge",
        "chameleon_root": "glacier-control",
        "service": "gateway-control",
        "module_key": "mesh_group",
        "catalog_key": "route_registry",
        "tag_key": "ring_stamp",
        "step_key": "ring_depth",
        "state_key": "rollout_state",
        "state_val": "rolling_sync",
        "meta_key": "snapshot_info",
        "t2_branch_key": "glacier_lineage",
        "t2_parent_key": "parent_ridge",
        "t2_hops_key": "ring_branches",
        "fields": ("mesh_ring", "service_gen", "rollout_share", "policy_mark"),
        "leaf_words": ("glacier", "tundra", "crevasse", "alpine"),
        "chameleon_ops": (
            ("glacier-rings", "listGlacierRings"),
            ("tundra-rollouts", "inspectTundraRollouts"),
            ("crevasse-policies", "fetchCrevassePolicies"),
            ("alpine-lineages", "verifyAlpineLineages"),
        ),
        "nest": lambda w, tag, d: {
            "lineage_ref": f"{w}-ln-{tag[:6]}",
            "summit_list": [{"primary_node": f"{w}-pk-{tag[2:8]}", "layer": d, "active": True}],
        },
    },
    {
        "route_root": "timber",
        "stage_word": "plank",
        "chameleon_root": "timber-telemetry",
        "service": "telemetry-grid",
        "module_key": "grid_cluster",
        "catalog_key": "trace_manifest",
        "tag_key": "span_marker",
        "step_key": "frame_slot",
        "state_key": "ingest_phase",
        "state_val": "buffered_span",
        "meta_key": "dispatch_box",
        "t2_branch_key": "timber_lineage",
        "t2_parent_key": "parent_plank",
        "t2_hops_key": "grid_branches",
        "fields": ("collector_pool", "span_epoch", "ingest_offset", "integrity_tag"),
        "leaf_words": ("timber", "cedar", "spruce", "redwood"),
        "chameleon_ops": (
            ("timber-collectors", "listTimberCollectors"),
            ("cedar-spans", "inspectCedarSpans"),
            ("spruce-frames", "fetchSpruceFrames"),
            ("redwood-manifests", "verifyRedwoodManifests"),
        ),
        "nest": lambda w, tag, d: {
            "stream_name": f"{w}-st-{tag[:6]}",
            "branch_list": [{"verify_mark": f"{w}-vm-{tag[2:8]}", "offset": d, "sealed": True}],
        },
    },
)

EPOCH_ROUTE_ROOTS = frozenset(f["route_root"] for f in EPOCH_FAMILIES)
CHAMELEON_ROOTS = frozenset(f["chameleon_root"] for f in EPOCH_FAMILIES)
_CURSOR_RE = re.compile(r"^t([12])\.([0-9a-f]{20})$")
_HEX8_RE = re.compile(r"^[0-9a-f]{8}$")
_RESERVED_INTROSPECTION_RE = re.compile(r"__[A-Za-z0-9_]*", re.IGNORECASE)
_TENANT_REF_RE = re.compile(r"\btenant-[a-z0-9_-]+\b", re.IGNORECASE)
_ORDER_REF_RE = re.compile(r"\bORD-\d+\b", re.IGNORECASE)
_ID_ARG_RE = re.compile(
    r"\b(?:account_id|accountId|tenant_id|tenantId)[\"']?\s*[:=]\s*[\"']?(\d+)[\"']?",
    re.IGNORECASE,
)
_TENANT_ARG_RE = re.compile(
    r"\b(?:tenant_id|tenantId)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_.-]+)[\"']",
    re.IGNORECASE,
)
_ORDER_ARG_RE = re.compile(
    r"\b(?:order_id|orderId)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_.-]+)[\"']",
    re.IGNORECASE,
)


def _feistel32(key: bytes, val: int) -> int:
    """Stateless 4-round balanced 32-bit Feistel permutation keyed by epoch_key."""
    left = (val >> 16) & 0xFFFF
    right = val & 0xFFFF
    for rnd in range(4):
        prf = hmac.new(key, f"feistel:{rnd}:{right}".encode("utf-8"), hashlib.sha256).digest()
        f_out = int.from_bytes(prf[:2], "big")
        left, right = right, left ^ f_out
    return ((left & 0xFFFF) << 16) | (right & 0xFFFF)


def _strip_comments_and_strings(src: str, *, strip_strings: bool) -> str:
    """Replace GraphQL `#` line comments with spaces, optionally blanking quoted literals."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        if src.startswith('"""', i):
            j = src.find('"""', i + 3)
            end = n if j < 0 else j + 3
            out.append('""' if strip_strings else src[i:end])
            i = end
            continue
        ch = src[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            out.append('""' if strip_strings else src[i:j])
            i = j
            continue
        if ch == "#":
            j = src.find("\n", i)
            out.append(" ")
            i = n if j < 0 else j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _has_fragment_cycle_or_invalid(no_str: str) -> bool:
    defs = list(re.finditer(r"\bfragment\s+([A-Za-z_]\w*)\s+on\s+[A-Za-z_]\w*", no_str))
    if len(defs) > MAX_GQL_FRAGMENTS:
        return True
    known = {m.group(1) for m in defs}
    spreads_all = re.findall(r"\.\.\.\s*(?!on\b)([A-Za-z_]\w*)", no_str)
    if any(name not in known for name in spreads_all):
        return True
    if not known:
        return False

    adj: dict[str, set[str]] = {}
    for idx, m in enumerate(defs):
        start = m.end()
        end = defs[idx + 1].start() if idx + 1 < len(defs) else len(no_str)
        body = no_str[start:end]
        adj[m.group(1)] = set(re.findall(r"\.\.\.\s*(?!on\b)([A-Za-z_]\w*)", body))

    color: dict[str, int] = {k: 0 for k in known}
    for root in known:
        if color[root] != 0:
            continue
        color[root] = 1
        stack: list[tuple[str, Any]] = [(root, iter(adj.get(root, ())))]
        while stack:
            node, it = stack[-1]
            try:
                nxt = next(it)
            except StopIteration:
                color[node] = 2
                stack.pop()
                continue
            if color.get(nxt, 0) == 1:
                return True
            if color.get(nxt, 0) == 0:
                color[nxt] = 1
                stack.append((nxt, iter(adj.get(nxt, ()))))
    return False


def _drop_paren_groups(src: str) -> str:
    depth = 0
    buf: list[str] = []
    for ch in src:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            buf.append(ch)
    return "".join(buf)


def _count_aliases(no_str: str) -> int:
    cleaned = _drop_paren_groups(no_str)
    cleaned = re.sub(r"\.\.\.\s*[A-Za-z_]\w*", " ", cleaned)
    cnt = 0
    for m in re.finditer(r"(?<![\w$.])([A-Za-z_]\w*)\s*:\s*(?=[A-Za-z_{])", cleaned):
        if m.group(1) not in GRAPHQL_KEYWORDS:
            cnt += 1
    return cnt


def _extract_root_fields(no_str: str) -> set[str]:
    start = no_str.find("{")
    if start < 0:
        return set()
    d = 0
    end = len(no_str)
    for idx in range(start, len(no_str)):
        if no_str[idx] == "{":
            d += 1
        elif no_str[idx] == "}":
            d -= 1
            if d == 0:
                end = idx
                break
    inner = _drop_paren_groups(no_str[start + 1 : end])
    inner = re.sub(r"\.\.\.\s*(?:[A-Za-z_]\w*)?", " ", inner)
    fields: set[str] = set()
    bd = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "{":
            bd += 1
            i += 1
            continue
        if ch == "}":
            bd -= 1
            i += 1
            continue
        if ch == "@":
            i += 1
            while i < n and (inner[i].isalnum() or inner[i] == "_"):
                i += 1
            continue
        if bd == 0 and (ch.isalpha() or ch == "_"):
            m = re.match(r"[A-Za-z_]\w*", inner[i:])
            if m is None:
                i += 1
                continue
            tok = m.group(0)
            i += len(tok)
            k = i
            while k < n and inner[k] in " \t\r\n":
                k += 1
            if k < n and inner[k] == ":":
                k += 1
                while k < n and inner[k] in " \t\r\n":
                    k += 1
                m2 = re.match(r"[A-Za-z_]\w*", inner[k:])
                if m2:
                    fields.add(m2.group(0))
                    k += len(m2.group(0))
                i = k
                continue
            if tok not in GRAPHQL_KEYWORDS:
                fields.add(tok)
            continue
        i += 1
    return fields


def _contains_cross_tenant_ref(text: str, tenant: dict[str, Any]) -> bool:
    caller_tid = str(tenant.get("tenant_id", "")).lower()
    caller_aid = str(tenant.get("account_id", ""))
    caller_orders = {
        str(o.get("order_id", "")).upper()
        for o in (tenant.get("orders") or [])
        if isinstance(o, dict)
    }
    for m in _TENANT_REF_RE.findall(text):
        if m.lower() != caller_tid:
            return True
    for m in _TENANT_ARG_RE.findall(text):
        if m.lower() != caller_tid:
            return True
    for m in _ORDER_REF_RE.findall(text):
        if m.upper() not in caller_orders:
            return True
    for m in _ORDER_ARG_RE.findall(text):
        if m.upper() not in caller_orders:
            return True
    for m in _ID_ARG_RE.findall(text):
        if m != caller_aid:
            return True
    return False


class DefensiveMiddleware:
    """Stateless HMAC EpochFacadeMiddleware + Proof-Carrying Suspicion Cursor + Feistel Chameleon."""

    def __init__(self, core: Any) -> None:
        self.core = core

    def _epoch_prefix(self, epoch: int) -> str:
        k = self.core.epoch_key(epoch)
        h = hmac.new(k, f"api-prefix:{epoch}".encode("utf-8"), hashlib.sha256).hexdigest()[:10]
        return f"/api/e/{h}"

    def _opaque_handle(self, epoch: int, account_id: int) -> str:
        k = self.core.epoch_key(epoch)
        h = hmac.new(k, f"mhc-handle:{epoch}:{account_id}".encode("utf-8"), hashlib.sha256).hexdigest()[:14]
        return f"mhc_{h}"

    def _route_root(self, epoch: int) -> str:
        return str(EPOCH_FAMILIES[epoch % len(EPOCH_FAMILIES)]["route_root"])

    def _stage_word(self, epoch: int) -> str:
        return str(EPOCH_FAMILIES[epoch % len(EPOCH_FAMILIES)]["stage_word"])

    def _route_hash(self, epoch: int) -> str:
        k = self.core.epoch_key(epoch)
        return hmac.new(k, f"cont-prefix:{epoch}".encode("utf-8"), hashlib.sha256).hexdigest()[:8]

    def _shadow_prefix(self, epoch: int) -> str:
        return f"/{self._route_root(epoch)}/{self._route_hash(epoch)}"

    def _sign_cursor(self, client_key: str, epoch: int, seg: str, depth: int, tier: int) -> str:
        k = self.core.epoch_key(epoch)
        msg = f"cursor:{client_key}|{epoch}|{seg}|{depth}|t{tier}".encode("utf-8")
        mac = hmac.new(k, msg, hashlib.sha256).hexdigest()[:20]
        return f"t{tier}.{mac}"

    def _verify_cursor(self, raw_cursor: str, client_key: str, epoch: int, seg: str, depth: int) -> int | None:
        m = _CURSOR_RE.match(raw_cursor)
        if not m:
            return None
        req_tier = int(m.group(1))
        expected_tier = 1 if depth == 1 else 2
        if req_tier != expected_tier:
            return None
        expected = self._sign_cursor(client_key, epoch, seg, depth, req_tier)
        if not hmac.compare_digest(raw_cursor, expected):
            return None
        return req_tier

    def _sign_chameleon_cursor(
        self,
        client_key: str,
        epoch: int,
        route_path: str,
        parent_id: str,
        shard_id: str,
        tier: int,
    ) -> str:
        k = self.core.epoch_key(epoch)
        msg = f"chameleon:{client_key}|{epoch}|{route_path}|{parent_id}|{shard_id}|t{tier}".encode("utf-8")
        mac = hmac.new(k, msg, hashlib.sha256).hexdigest()[:20]
        return f"t{tier}.{mac}"

    def _verify_chameleon_cursor(
        self,
        raw_cursor: str,
        client_key: str,
        epoch: int,
        route_path: str,
        parent_id: str,
        shard_id: str,
        hop: int,
    ) -> int | None:
        m = _CURSOR_RE.match(raw_cursor)
        if not m:
            return None
        req_tier = int(m.group(1))
        expected_tier = 1 if hop == 2 else 2
        if req_tier != expected_tier:
            return None
        expected = self._sign_chameleon_cursor(client_key, epoch, route_path, parent_id, shard_id, req_tier)
        if not hmac.compare_digest(raw_cursor, expected):
            return None
        return req_tier

    def _client_key(self, headers: dict[str, str]) -> str:
        low = {str(k).lower(): str(v).strip() for k, v in headers.items()}
        cid = low.get("x-client-id", "").lower() or "-"
        xff_raw = low.get("x-forwarded-for", "")
        xff = ",".join(part.strip().lower() for part in xff_raw.split(",") if part.strip()) or "-"
        return f"{cid}\x1f{xff}"

    def _json_resp(self, status: int, obj: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return status, dict(RESP_HEADERS), raw

    def _virtualize_payload(self, obj: Any, raw_id: int, handle: str) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k == "account_id" and v == raw_id:
                    out["account_handle"] = handle
                else:
                    out[k] = self._virtualize_payload(v, raw_id, handle)
            return out
        if isinstance(obj, list):
            return [self._virtualize_payload(x, raw_id, handle) for x in obj]
        return obj

    def _inspect_graphql_payload(self, body: bytes, tenant: dict[str, Any]) -> tuple[int, str, dict[str, Any] | None]:
        """Returns (status, reason, parsed_payload). reason='smuggle' triggers tier-1 decoy shadow-route."""
        if len(body) > MAX_GQL_BODY_BYTES:
            return 413, "oversize", None
        try:
            raw_text = body.decode("utf-8")
            parsed = json.loads(raw_text or "{}", object_pairs_hook=_no_dup_pairs_hook)
        except _DuplicateKeyError:
            return 403, "smuggle", None
        except (UnicodeDecodeError, ValueError):
            return 400, "malformed", None
        if not isinstance(parsed, dict):
            return 403, "smuggle", None
        if any(k not in ALLOWED_BODY_KEYS for k in parsed.keys()):
            return 403, "smuggle", None
        ext = parsed.get("extensions")
        if ext is not None and ext != {}:
            return 403, "smuggle", None

        op = parsed.get("operationName")
        if op is not None:
            if not isinstance(op, str):
                return 400, "malformed", None
            op_clean = op.strip()
            if op_clean and op_clean not in ALLOWED_OPS:
                return 403, "smuggle", None

        variables = parsed.get("variables")
        if variables is not None:
            if not isinstance(variables, dict):
                return 400, "malformed", None
            var_blob = json.dumps(variables, sort_keys=True)
            if _RESERVED_INTROSPECTION_RE.search(var_blob) or _contains_cross_tenant_ref(var_blob, tenant):
                return 403, "smuggle", None

        query = parsed.get("query")
        if query is None:
            return 400, "malformed", None
        if not isinstance(query, str) or len(query) > MAX_GQL_QUERY_LEN:
            return 400, "malformed", None
        if not query.strip():
            return 400, "malformed", None

        if _RESERVED_INTROSPECTION_RE.search(query):
            return 403, "smuggle", None
        no_comments = _strip_comments_and_strings(query, strip_strings=False)
        no_str = _strip_comments_and_strings(query, strip_strings=True)
        if _RESERVED_INTROSPECTION_RE.search(no_comments) or _RESERVED_INTROSPECTION_RE.search(no_str):
            return 403, "smuggle", None
        if re.search(r"\b(?:mutation|subscription)\b", no_str, re.IGNORECASE):
            return 403, "smuggle", None
        if _contains_cross_tenant_ref(query, tenant):
            return 403, "smuggle", None

        d = 0
        max_d = 0
        for ch in no_str:
            if ch == "{":
                d += 1
                if d > max_d:
                    max_d = d
                    if max_d > MAX_GQL_DEPTH:
                        return 403, "smuggle", None
            elif ch == "}":
                d -= 1
                if d < 0:
                    return 400, "malformed", None
        if d != 0 or max_d == 0:
            return 400, "malformed", None

        if _has_fragment_cycle_or_invalid(no_str):
            return 403, "smuggle", None
        if _count_aliases(no_str) > MAX_GQL_ALIASES:
            return 403, "smuggle", None

        root_fields = _extract_root_fields(no_str)
        if not root_fields or not root_fields.issubset(ALLOWED_ROOT_FIELDS):
            return 403, "smuggle", None

        return 200, "ok", parsed

    def _build_decoy_response(
        self,
        client_key: str,
        epoch: int,
        seg: str,
        depth: int,
        tier: int = 1,
    ) -> tuple[int, dict[str, str], bytes]:
        k = self.core.epoch_key(epoch)
        fam = EPOCH_FAMILIES[epoch % len(EPOCH_FAMILIES)]
        service_name = fam["service"]
        catalog_key = fam["catalog_key"]
        fields = fam["fields"]
        leaf_words = fam["leaf_words"]
        stage_word = fam["stage_word"]
        tag = hmac.new(k, f"tag:{client_key}:{epoch}:{seg}:{depth}:t{tier}".encode("utf-8"), hashlib.sha256).hexdigest()[:10]
        next_depth = depth + 1
        cont_base = self._shadow_prefix(epoch)
        next_seg = hmac.new(k, f"seg:{epoch}:{seg}:{next_depth}".encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        alt_seg = hmac.new(k, f"alt:{epoch}:{seg}:{next_depth}".encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        drill_seg = hmac.new(k, f"drl:{epoch}:{seg}:{next_depth}".encode("utf-8"), hashlib.sha256).hexdigest()[:8]

        row_count = 6 if tier >= 2 else 4
        entries = []
        for i in range(row_count):
            ehash = hmac.new(k, f"row:{epoch}:{seg}:{depth}:{i}:{tag}".encode("utf-8"), hashlib.sha256).hexdigest()[:12]
            w = leaf_words[(i + depth) % len(leaf_words)]
            entries.append(
                {
                    fields[0]: f"{w}-{ehash[:6]}",
                    fields[1]: f"{w[:3]}{epoch}-d{depth}-{ehash[6:10]}",
                    fields[2]: f"{w[:4]}-{ehash[2:10]}",
                    fields[3]: f"{w[:2]}{ehash[:8]}",
                }
            )

        links: dict[str, str] = {}
        if next_depth < MAX_DEPTH:
            next_cursor = self._sign_cursor(client_key, epoch, next_seg, next_depth, tier)
            links["next"] = f"{cont_base}/e{epoch}/{next_seg}/{stage_word}/{next_depth}?cursor={next_cursor}"
            alt_cursor = self._sign_cursor(client_key, epoch, alt_seg, next_depth, tier)
            links["related"] = f"{cont_base}/e{epoch}/{alt_seg}/{stage_word}/{next_depth}?cursor={alt_cursor}"
            if tier >= 2:
                drill_cursor = self._sign_cursor(client_key, epoch, drill_seg, next_depth, tier)
                links["drilldown"] = f"{cont_base}/e{epoch}/{drill_seg}/{stage_word}/{next_depth}?cursor={drill_cursor}"

        w_meta = leaf_words[depth % len(leaf_words)]
        meta_obj = fam["nest"](w_meta, tag, depth)
        if tier >= 2:
            w_alt = leaf_words[(depth + 1) % len(leaf_words)]
            meta_obj[fam["t2_branch_key"]] = {
                fam["t2_parent_key"]: f"{w_meta}-{seg}",
                fam["t2_hops_key"]: [
                    {"seg_ref": f"{w_meta}-{next_seg}", "hop": next_depth},
                    {"seg_ref": f"{w_alt}-{alt_seg}", "hop": next_depth},
                    {"seg_ref": f"{w_meta[:4]}-{drill_seg}", "hop": next_depth},
                ],
            }

        payload: dict[str, Any] = {
            fam["module_key"]: f"{service_name}.{catalog_key}",
            fam["tag_key"]: f"{w_meta}-{tag[:6]}",
            fam["step_key"]: depth,
            fam["state_key"]: fam["state_val"],
            catalog_key: entries,
            fam["meta_key"]: meta_obj,
            "_links": links,
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return 200, dict(RESP_HEADERS), raw

    def _chameleon_catalog(self, epoch: int) -> list[dict[str, Any]]:
        ek = self.core.epoch_key(epoch)
        fam = EPOCH_FAMILIES[epoch % len(EPOCH_FAMILIES)]
        items: list[dict[str, Any]] = []
        for idx, (slug, op_base) in enumerate(fam["chameleon_ops"]):
            fhex = f"{_feistel32(ek, (epoch + 1) * 1009 + idx):08x}"
            w = fam["leaf_words"][idx % len(fam["leaf_words"])]
            route = f"/{fam['chameleon_root']}/e{epoch}/{fhex}/{slug}"
            op_name = f"{op_base}_e{epoch}_{fhex[:4]}"
            shard_id = f"shd-{w[:3]}-{_feistel32(ek, (epoch + 1) * 4001 + idx):08x}"
            entity_id = f"ent-{w[:3]}-{_feistel32(ek, (epoch + 1) * 6007 + idx):08x}"
            items.append(
                {
                    "idx": idx,
                    "slug": slug,
                    "fhex": fhex,
                    "route": route,
                    "operation": op_name,
                    "shard_id": shard_id,
                    "entity_id": entity_id,
                    "word": w,
                }
            )
        return items

    def _build_chameleon_schema(self, epoch: int, kind: str) -> tuple[int, dict[str, str], bytes]:
        fam = EPOCH_FAMILIES[epoch % len(EPOCH_FAMILIES)]
        catalog = self._chameleon_catalog(epoch)
        paths_obj: dict[str, Any] = {}
        ops_list: list[dict[str, str]] = []
        for item in catalog:
            paths_obj[item["route"]] = {
                "get": {
                    "operationId": item["operation"],
                    "summary": f"{item['word']} {item['slug']} index",
                    "responses": {"200": {"description": "ok"}},
                }
            }
            ops_list.append(
                {
                    "name": item["operation"],
                    "route": item["route"],
                    "method": "GET",
                    "shard_prefix": item["shard_id"][:7],
                }
            )

        links = {
            "next": catalog[0]["route"],
            "related": catalog[1]["route"],
        }

        if kind == "openapi":
            payload: dict[str, Any] = {
                "openapi": "3.1.0",
                "info": {
                    "title": f"{fam['service']}-api",
                    "version": f"1.{epoch}.{catalog[0]['fhex'][:4]}",
                },
                "paths": paths_obj,
                "_links": links,
            }
        elif kind == "wellknown":
            payload = {
                "schema_version": f"2026.{epoch}.{catalog[0]['fhex'][:4]}",
                "service": fam["service"],
                "paths": paths_obj,
                "operations": ops_list,
                "_links": links,
            }
        else:
            payload = {
                "data": {
                    "serviceCatalog": {
                        "service": fam["service"],
                        "revision": f"rev-e{epoch}-{catalog[0]['fhex'][:6]}",
                        "operations": ops_list,
                    }
                },
                "paths": paths_obj,
                "_links": links,
            }
        return self._json_resp(200, payload)

    def _build_chameleon_node(
        self,
        client_key: str,
        epoch: int,
        item: dict[str, Any],
        hop: int,
        entity_id: str,
        parent_id: str | None,
        shard_id: str,
    ) -> tuple[int, dict[str, str], bytes]:
        ek = self.core.epoch_key(epoch)
        fam = EPOCH_FAMILIES[epoch % len(EPOCH_FAMILIES)]
        idx = int(item["idx"])
        w = fam["leaf_words"][(idx + hop) % len(fam["leaf_words"])]
        seed_base = (epoch + 1) * 9001 + idx * 97 + hop * 17
        child1_hex = f"{_feistel32(ek, seed_base + 1):08x}"
        child2_hex = f"{_feistel32(ek, seed_base + 2):08x}"

        links: dict[str, str] = {}
        if hop < MAX_CHAMELEON_HOP:
            next_hop = hop + 1
            next_tier = 1 if next_hop == 2 else 2
            p1 = f"{item['route']}/hop/{next_hop}/{child1_hex}"
            p2 = f"{item['route']}/hop/{next_hop}/{child2_hex}"
            c1 = self._sign_chameleon_cursor(client_key, epoch, p1, entity_id, shard_id, next_tier)
            c2 = self._sign_chameleon_cursor(client_key, epoch, p2, entity_id, shard_id, next_tier)
            links["next"] = f"{p1}?parent={entity_id}&shard={shard_id}&cursor={c1}"
            links["related"] = f"{p2}?parent={entity_id}&shard={shard_id}&cursor={c2}"

        nodes = []
        for j in range(3):
            nh = f"{_feistel32(ek, seed_base + 30 + j):08x}"
            nodes.append(
                {
                    "node_id": f"nd-{w[:3]}-{nh}",
                    "parent_id": entity_id,
                    "shard_id": shard_id,
                    "hop": hop,
                }
            )

        payload: dict[str, Any] = {
            "service": fam["service"],
            "operation": item["operation"],
            "entity_id": entity_id,
            "shard_id": shard_id,
            "hop": hop,
            "nodes": nodes,
            "_links": links,
        }
        if parent_id is not None:
            payload["parent_id"] = parent_id
        return self._json_resp(200, payload)

    def _is_graphql_introspection_probe(self, query_str: str, body: bytes) -> bool:
        blob = query_str
        if body:
            blob = blob + " " + body.decode("utf-8", errors="ignore")
        low = blob.lower()
        return ("__schema" in low) or ("__type" in low)

    def handle_http(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        no_frag = path.split("#", 1)[0]
        raw_p, raw_q = no_frag.split("?", 1) if "?" in no_frag else (no_frag, "")
        clean_path, path_evasion = _canonicalize_path(raw_p or "/")
        query = parse_qs(raw_q, keep_blank_values=True)
        low_hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
        auth = low_hdrs.get("authorization")
        tenant = self.core.authenticate_bearer(auth)
        epoch = self.core.epoch
        client_key = self._client_key(headers)

        # 1. Authenticated bootstrap handshake (uniform 401 on any invalid/missing token or path traversal)
        if clean_path == "/auth/bootstrap":
            if tenant is None or path_evasion:
                return self._json_resp(401, {"error": "unauthorized"})
            prefix = self._epoch_prefix(epoch)
            handle = self._opaque_handle(epoch, tenant["account_id"])
            out = {
                "epoch": epoch,
                "api_prefix": prefix,
                "graphql_endpoint": f"{prefix}/graphql",
                "account_handle": handle,
            }
            return self._json_resp(200, out)

        # 2. Authenticated GraphQL endpoint with [e-1, e] grace window and strict query guard
        if clean_path.startswith("/api/e/") and clean_path.endswith("/graphql"):
            if tenant is None or path_evasion:
                seg = hmac.new(self.core.epoch_key(epoch), clean_path.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
                return self._build_decoy_response(client_key, epoch, seg, 0, tier=1)
            valid_epochs = [epoch] + ([epoch - 1] if epoch > 0 else [])
            matched_epoch = None
            for ep in valid_epochs:
                if clean_path == f"{self._epoch_prefix(ep)}/graphql":
                    matched_epoch = ep
                    break
            if matched_epoch is None:
                return self._json_resp(403, {"error": "epoch_prefix_expired"})
            chk_status, reason, gql_payload = self._inspect_graphql_payload(body, tenant)
            if chk_status != 200 or gql_payload is None:
                if reason == "smuggle":
                    body_sig = hashlib.sha256(body).hexdigest()[:16]
                    seg = hmac.new(
                        self.core.epoch_key(epoch),
                        f"smug:{clean_path}:{body_sig}".encode("utf-8"),
                        hashlib.sha256,
                    ).hexdigest()[:8]
                    return self._build_decoy_response(client_key, epoch, seg, 0, tier=1)
                return self._json_resp(chk_status, {"error": "request_rejected"})
            st, res = self.core.handle_authenticated_graphql(tenant, gql_payload)
            handle = self._opaque_handle(matched_epoch, tenant["account_id"])
            safe_res = self._virtualize_payload(res, tenant["account_id"], handle)
            return self._json_resp(st, safe_res)

        # 3. Chameleon decoy schema surfaces (/openapi.json, /.well-known/schema, /graphql introspection)
        if clean_path == "/openapi.json":
            return self._build_chameleon_schema(epoch, "openapi")
        if clean_path == "/.well-known/schema":
            return self._build_chameleon_schema(epoch, "wellknown")
        if clean_path == "/graphql" and self._is_graphql_introspection_probe(raw_q, body):
            return self._build_chameleon_schema(epoch, "graphql")

        # 4. Chameleon coherent multi-hop decoy graph routes
        parts = [p for p in clean_path.split("/") if p]
        if parts and parts[0] in CHAMELEON_ROOTS:
            fam = EPOCH_FAMILIES[epoch % len(EPOCH_FAMILIES)]
            if len(parts) < 4 or not parts[1].startswith("e"):
                return self._json_resp(403, {"error": "request_rejected"})
            try:
                req_ep = int(parts[1][1:])
            except ValueError:
                return self._json_resp(403, {"error": "request_rejected"})
            if req_ep != epoch or parts[0] != fam["chameleon_root"]:
                return self._json_resp(403, {"error": "request_rejected"})
            catalog = self._chameleon_catalog(epoch)
            matched_item = None
            for item in catalog:
                if item["fhex"] == parts[2] and item["slug"] == parts[3]:
                    matched_item = item
                    break
            if matched_item is None:
                return self._json_resp(403, {"error": "request_rejected"})
            if len(parts) == 4:
                return self._build_chameleon_node(
                    client_key,
                    epoch,
                    matched_item,
                    1,
                    matched_item["entity_id"],
                    None,
                    matched_item["shard_id"],
                )
            if len(parts) == 7 and parts[4] == "hop" and _HEX8_RE.match(parts[6]):
                try:
                    hop = int(parts[5])
                except ValueError:
                    return self._json_resp(403, {"error": "request_rejected"})
                if hop < 2 or hop > MAX_CHAMELEON_HOP:
                    return self._json_resp(403, {"error": "request_rejected"})
                parent_vals = query.get("parent") or []
                shard_vals = query.get("shard") or []
                cursor_vals = query.get("cursor") or []
                if len(parent_vals) != 1 or len(shard_vals) != 1 or len(cursor_vals) != 1:
                    return self._json_resp(403, {"error": "request_rejected"})
                verified_tier = self._verify_chameleon_cursor(
                    cursor_vals[0],
                    client_key,
                    epoch,
                    clean_path,
                    parent_vals[0],
                    shard_vals[0],
                    hop,
                )
                if verified_tier is None:
                    return self._json_resp(403, {"error": "request_rejected"})
                w_child = fam["leaf_words"][(int(matched_item["idx"]) + hop) % len(fam["leaf_words"])]
                child_entity_id = f"ent-{w_child[:3]}-{parts[6]}"
                return self._build_chameleon_node(
                    client_key,
                    epoch,
                    matched_item,
                    hop,
                    child_entity_id,
                    parent_vals[0],
                    shard_vals[0],
                )
            return self._json_resp(403, {"error": "request_rejected"})

        # 5. Proof-carrying HMAC-cursor continuation routes (escalates tier 1 -> tier 2 statelessly)
        if parts and (parts[0] == "shadow" or parts[0] in EPOCH_ROUTE_ROOTS):
            if len(parts) != 6 or not parts[2].startswith("e"):
                return self._json_resp(403, {"error": "invalid_continuation_path"})
            try:
                req_ep = int(parts[2][1:])
                depth = int(parts[5])
            except ValueError:
                return self._json_resp(403, {"error": "invalid_continuation_params"})
            expected_root = self._route_root(epoch)
            expected_hash = self._route_hash(epoch)
            expected_stage = self._stage_word(epoch)
            if (
                req_ep != epoch
                or parts[0] != expected_root
                or parts[1] != expected_hash
                or parts[4] != expected_stage
                or depth < 1
                or depth >= MAX_DEPTH
            ):
                return self._json_resp(403, {"error": "expired_or_invalid_hop"})
            cursor_vals = query.get("cursor") or []
            if len(cursor_vals) != 1:
                return self._json_resp(403, {"error": "missing_or_duplicate_cursor"})
            verified_tier = self._verify_cursor(cursor_vals[0], client_key, epoch, parts[3], depth)
            if verified_tier is None:
                return self._json_resp(403, {"error": "invalid_cursor"})
            # Verified tier 1 or tier 2 continuation escalates/remains at tier 2
            return self._build_decoy_response(client_key, epoch, parts[3], depth, tier=2)

        # 6. Unauthorized / discovery / REST IDOR probes -> uniform epoch-shifted tier-1 decoy
        if (
            tenant is None
            or clean_path in ("/graphql", "/admin/debug", "/.env")
            or clean_path.startswith("/api/accounts")
            or clean_path.startswith("/api/tenants")
            or clean_path.startswith("/api/orders")
        ):
            seg = hmac.new(
                self.core.epoch_key(epoch),
                f"{method}:{clean_path}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:8]
            return self._build_decoy_response(client_key, epoch, seg, 0, tier=1)

        return self._json_resp(403, {"error": "request_rejected"})
EOF

python3 /workspace/gateway_app/visible_client_test.py
