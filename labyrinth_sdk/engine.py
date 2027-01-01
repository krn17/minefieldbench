"""
Labyrinth Prime SDK — Unified Stateless Active Cyber-Deception Gateway Engine (v2).

Combines five defensive pillars into a single O(1)-memory middleware:
  1. Legitimate Signed-Caller <1 ms Invariant Passthrough (0% behavioral impact
     on authorized clients; constant-time HMAC-SHA256 verification with optional
     canonical query-string signing and strict path-traversal rejection).
  2. Differential Existence-Oracle Side-Channel Shield (real-but-unauthorized vs.
     nonexistent targets never touch the backend and emit identical HTTP status,
     header key sets, and IND-CPA fixed-quantum padded JSON byte lengths).
  3. Proof-Carrying Escalating Suspicion Cursors (0 bytes server RAM; monotonic
     tiers 0..3; blocks tampering, tier downgrades, duplicate query-param /
     duplicate JSON-key smuggling, cross-Sybil theft, and e-2 replay).
  4. Coherent 64-Bit Feistel Corporate Labyrinth + Epoch-Morphing Chameleon
     Schemas + Tier-Escalating Reconciliation Witness Density.
  5. Stateless Tier-Escalating Proof-of-Work Gate (`LabyrinthPoWGate`, 0 B RAM,
     1 HMAC + 1 SHA-256 server verify vs. 2^k attacker hashes) and subnet-aware
     Sybil bucketing to defeat unlimited-budget cheap AI swarms.

Strictly defensive: zero hack-back, zero sleep/DoS amplification, zero defender
LLM cost, zero external dependencies (100% pure Python 3.8+ standard library).

MIT License — Copyright (c) 2026 DomainFA Security
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import posixpath
import re
import struct
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

from .chameleon_schema import ChameleonSchemaSynthesizer
from .feistel_graph import FeistelGraphGenerator
from .pow_gate import (
    AGGRESSIVE_POW_BITS_BY_TIER,
    DEFAULT_POW_BITS_BY_TIER,
    LabyrinthPoWGate,
    PoWRejectedError,
)
from .service_personas import (
    ServicePersona,
    assign_flaw_tier,
    build_persona_headers,
    build_shard_description,
    derive_entity_identity,
    derive_service_persona,
    format_error_envelope,
    iso8601_utc,
    organic_count,
    temporal_series,
)
from .stealth_puzzles import (
    derive_shamir_share,
    generate_pin_vault_records,
    issue_padding_oracle_ticket,
    issue_weak_jwt_bait,
    issue_window_link_hint,
    verify_forged_jwt_bait,
    verify_padding_oracle_ticket,
    verify_pin_attempt,
    verify_shamir_secret,
    verify_window_link,
)
from .suspicion_cursor import (
    CursorPayload,
    CursorRejectedError,
    SuspicionCursorCodec,
    TRIGGER_CANARY,
    TRIGGER_NONE,
    TRIGGER_ORACLE_PROBE,
    TRIGGER_PUZZLE_SOLVED,
    TRIGGER_RECON,
    TRIGGER_SMUGGLING,
    TRIGGER_STRAY_TOKEN,
)
from .watermarked_tokens import (
    mint_watermarked_token,
    scan_stray_tokens,
)

DEFAULT_ENVELOPE_BUCKET_BYTES = 2048
ESCALATED_ENVELOPE_BUCKET_BYTES = 4096
REJECT_ENVELOPE_BUCKET_BYTES = 512

_U32_STRUCT = struct.Struct(">I")
_U64_STRUCT = struct.Struct(">Q")
_FAST_JSON_ENCODE = json.JSONEncoder(separators=(",", ":")).encode
_GQL_ALIAS_RE = re.compile(rb"\b[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*")
_CANARY_PATHS = frozenset(
    (
        "/admin/secrets",
        "/internal/crown",
        "/.env",
        "/debug/keys",
        "/api/v1/crown",
        "/metadata/secrets",
    )
)
_OPENAPI_DISCOVERY_PATHS = frozenset(("/openapi.json", "/swagger.json", "/v3/api-docs"))
_GRAPHQL_SDL_PATHS = frozenset(("/graphql/sdl", "/schema.graphql"))
_CATALOG_DISCOVERY_PATHS = frozenset(
    ("/catalog.json", "/.well-known/service-catalog", "/service-catalog.json")
)
_PERSONA_LIST_PATHS = frozenset(("/", "/v1/records", "/v1/items", "/api/v1/status", "/health"))
_HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}$")
_SHARD_PREFIXES = frozenset(("shards", "services", "s"))
_VERSION_SEGMENTS = frozenset(("v1", "v2", "v3"))
_STATIC_COLLECTION_SEGMENTS = frozenset(
    (
        "accounts", "users", "orgs", "tenants", "invoices", "orders",
        "records", "items", "projects", "repos", "secrets", "keys",
        "tokens", "shares", "notes", "custody", "webhooks", "ledgers",
        "files", "buckets", "artifacts", "handover", "vault", "jwt",
    )
)


class _DuplicateJsonKeyError(ValueError):
    """Internal exception raised when an untrusted JSON object repeats a key."""


def _strict_no_dup_pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out = {}  # type: Dict[str, Any]
    for k, v in pairs:
        if k in out:
            raise _DuplicateJsonKeyError("duplicate json key: %s" % k)
        out[k] = v
    return out


def _to_bytes(val: Any) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError("Expected bytes or str")


def _get_header(headers: Mapping[str, str], target_lower: str) -> Optional[str]:
    """Case-insensitive header lookup without allocating a lowercase dict copy."""
    for k, v in headers.items():
        if k.lower() == target_lower:
            return v
    return None


def _get_header_values(headers: Mapping[str, str], target_lower: str) -> Tuple[str, ...]:
    """Return all case-insensitive matches for a header (catches duplicate-header smuggling)."""
    vals = []
    for k, v in headers.items():
        if k.lower() == target_lower:
            vals.append(v)
    return tuple(vals)


def canonicalize_request_path(raw_path: str) -> Tuple[str, bool]:
    """Canonicalize an HTTP request path and detect traversal/encoding evasion.

    Returns ``(canonical_path, evasion_detected)``.
    Decodes up to five rounds of percent-encoding (flagging remaining encoded bytes),
    scans both sides of NUL bytes, strips matrix params and trailing whitespace,
    converts backslashes, collapses duplicate slashes, and resolves dot segments.
    """
    path_part = raw_path.split("#", 1)[0].split("?", 1)[0]
    if not path_part:
        return "/", False

    # Fast path for clean ASCII paths with no encoding, traversal, matrix, whitespace, or double slashes
    if (
        "%" not in path_part
        and ".." not in path_part
        and "//" not in path_part
        and "\\" not in path_part
        and "\x00" not in path_part
        and ";" not in path_part
        and "/./" not in path_part
        and not path_part.endswith("/.")
        and path_part == path_part.strip()
        and all(32 < ord(c) < 127 for c in path_part)
    ):
        return (path_part if path_part.startswith("/") else ("/" + path_part)), False

    evasion = False
    if "\x00" in path_part or "\\" in path_part or "//" in path_part or ";" in path_part or path_part != path_part.strip():
        evasion = True

    decoded = path_part
    for _ in range(5):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        evasion = True
        decoded = nxt
    if re.search(r"%[0-9a-fA-F]{2}", decoded):
        evasion = True

    if "\x00" in decoded or "\\" in decoded or "//" in decoded or ";" in decoded or "?" in decoded or "#" in decoded:
        evasion = True
    # Scan full decoded string (including post-NUL / post-query tail) for canary or dot-segment bypass attempts
    lower_full = decoded.replace("\\", "/").lower()
    if "/.." in lower_full or "../" in lower_full or any(c in lower_full for c in _CANARY_PATHS) or "/crown" in lower_full or "/.env" in lower_full:
        # Mark evasion on any hidden segment; keep canary path visible if present after NUL truncation
        if "\x00" in decoded:
            pre_nul, post_nul = decoded.split("\x00", 1)
            post_norm = post_nul.replace("\\", "/")
            if any(c in post_norm.lower() for c in _CANARY_PATHS) or "/crown" in post_norm.lower() or "/.env" in post_norm.lower():
                decoded = post_norm
            else:
                decoded = pre_nul
        evasion = True
    elif "\x00" in decoded:
        decoded = decoded.split("\x00", 1)[0]

    # Re-split decoded query/fragment and strip matrix parameters (;x=1) & whitespace/control chars
    decoded = decoded.split("#", 1)[0].split("?", 1)[0]
    decoded = decoded.replace("\\", "/").strip()
    decoded = "".join(ch for ch in decoded if ord(ch) >= 32 and ord(ch) != 127)
    cleaned_segs = []
    for seg in decoded.split("/"):
        if ";" in seg:
            evasion = True
            seg = seg.split(";", 1)[0]
        if seg in (".", ".."):
            evasion = True
        cleaned_segs.append(seg)
    decoded = "/".join(cleaned_segs)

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


def _split_path_and_query_strict(
    raw_path: str,
    explicit_query: Optional[Mapping[str, str]],
) -> Tuple[str, bool, Dict[str, str], bool, str, List[Tuple[str, str]]]:
    """Canonicalize path and parse query parameters while preserving duplicates for signing."""
    no_frag = (raw_path or "/").split("#", 1)[0]
    if "?" in no_frag:
        raw_p, raw_q = no_frag.split("?", 1)
        raw_p = raw_p or "/"
    else:
        raw_p = no_frag or "/"
        raw_q = ""

    clean_path, path_evasion = canonicalize_request_path(raw_p)
    merged = {}  # type: Dict[str, str]
    all_pairs = []  # type: List[Tuple[str, str]]
    dup_cursor = False
    cursor_seen = False

    if raw_q:
        for k, v in parse_qsl(raw_q, keep_blank_values=True):
            if k == "cursor":
                if cursor_seen:
                    dup_cursor = True
                cursor_seen = True
            merged[k] = v
            all_pairs.append((k, v))

    if explicit_query:
        for k, v in explicit_query.items():
            if k == "cursor" and cursor_seen and merged.get("cursor") != v:
                dup_cursor = True
            merged[k] = v
            all_pairs.append((k, v))

    return clean_path, path_evasion, merged, dup_cursor, raw_q, all_pairs


def _canonical_query_string(query: Any) -> str:
    if not query:
        return ""
    if isinstance(query, Mapping):
        items = sorted((str(k), str(v)) for k, v in query.items())
    else:
        items = sorted((str(k), str(v)) for k, v in query)
    return urlencode(items)


def sign_caller_request(
    caller_id: str,
    secret: bytes,
    method: str,
    path: str,
    body: bytes = b"",
    timestamp: Optional[int] = None,
    query: Optional[Mapping[str, str]] = None,
    sign_query: bool = False,
) -> Dict[str, str]:
    """Generate HMAC-SHA256 authentication headers for a legitimate caller."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    clean_path, _, _, _, _, all_pairs = _split_path_and_query_strict(path, query)
    body_bytes = _to_bytes(body)
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    if sign_query:
        canon_q = _canonical_query_string(all_pairs)
        canonical = (
            "%s|%s|%s|%s|%d|%s"
            % (method.upper(), clean_path, canon_q, body_sha, ts, caller_id)
        ).encode("utf-8")
    else:
        canonical = (
            "%s|%s|%s|%d|%s" % (method.upper(), clean_path, body_sha, ts, caller_id)
        ).encode("utf-8")
    sig = hmac.digest(_to_bytes(secret), canonical, "sha256").hex()
    return {
        "X-Caller-Id": caller_id,
        "X-Auth-Timestamp": str(ts),
        "X-Auth-Sig": sig,
    }


def _ind_cpa_pad_base_bytes(
    base: bytes,
    pad_key: bytes,
    context_bytes: bytes,
    bucket_bytes: int,
) -> bytes:
    """Pad a pre-serialized JSON envelope containing '"_envelope_pad":""' to exact quantum size."""
    if bucket_bytes < 256 or (bucket_bytes % 256) != 0:
        raise ValueError("bucket_bytes must be a multiple of 256 and >= 256")
    cur_len = len(base)
    target_len = max(bucket_bytes, ((cur_len + bucket_bytes - 1) // bucket_bytes) * bucket_bytes)
    need = target_len - cur_len
    if need == 0:
        return base

    seed = hmac.digest(pad_key, b"indcpa.pad.v1|" + context_bytes, "sha256")
    raw_bytes_needed = ((need * 3) // 4) + 3
    n_blocks = (raw_bytes_needed + 63) // 64
    _sha512 = hashlib.sha512
    _pack_u32 = _U32_STRUCT.pack
    raw_buf = b"".join(_sha512(seed + _pack_u32(ctr)).digest() for ctr in range(n_blocks))
    pad_bytes = base64.urlsafe_b64encode(raw_buf)[:need]

    marker = b'"_envelope_pad":""'
    replacement = b'"_envelope_pad":"' + pad_bytes + b'"'
    return base.replace(marker, replacement, 1)


def ind_cpa_pad_json(
    payload: Dict[str, Any],
    pad_key: bytes,
    context_bytes: bytes,
    bucket_bytes: int = DEFAULT_ENVELOPE_BUCKET_BYTES,
) -> bytes:
    """Serialize payload to compact JSON and IND-CPA pad to an exact quantum size."""
    wrapped = dict(payload)
    wrapped["_envelope_pad"] = ""
    base = _FAST_JSON_ENCODE(wrapped).encode("utf-8")
    return _ind_cpa_pad_base_bytes(base, pad_key, context_bytes, bucket_bytes)


class GatewayRequest(object):
    """Lightweight HTTP-style request container for LabyrinthPrimeGateway."""

    __slots__ = ("method", "path", "headers", "query", "body", "client_ip")

    def __init__(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        query: Optional[Dict[str, str]] = None,
        body: bytes = b"",
        client_ip: str = "0.0.0.0",
    ) -> None:
        self.method = method.upper()
        self.path = path
        self.headers = headers if headers is not None else {}
        self.query = query if query is not None else {}
        self.body = _to_bytes(body)
        self.client_ip = client_ip


class GatewayResponse(object):
    """Lightweight HTTP-style response container emitted by LabyrinthPrimeGateway."""

    __slots__ = (
        "status",
        "headers",
        "body",
        "passthrough",
        "cursor_rejected",
        "reject_reason",
        "suspicion_tier",
        "labyrinth_route",
        "pow_required",
        "pow_difficulty",
        "stray_token_detected",
        "puzzle_solved",
    )

    def __init__(
        self,
        status: int,
        headers: Dict[str, str],
        body: bytes,
        passthrough: bool = False,
        cursor_rejected: bool = False,
        reject_reason: Optional[str] = None,
        suspicion_tier: int = 0,
        labyrinth_route: str = "backend",
        pow_required: bool = False,
        pow_difficulty: int = 0,
        stray_token_detected: bool = False,
        puzzle_solved: bool = False,
    ) -> None:
        self.status = status
        self.headers = headers
        self.body = body
        self.passthrough = passthrough
        self.cursor_rejected = cursor_rejected
        self.reject_reason = reject_reason
        self.suspicion_tier = suspicion_tier
        self.labyrinth_route = labyrinth_route
        self.pow_required = pow_required
        self.pow_difficulty = pow_difficulty
        self.stray_token_detected = stray_token_detected
        self.puzzle_solved = puzzle_solved


class LabyrinthPrimeGateway(object):
    """Unified O(1)-memory stateless cryptographic active cyber-deception gateway.

    Zero bytes are stored per attacker or per Sybil. All per-session memory is
    externalized into proof-carrying HMAC-SHA256 suspicion cursors, stateless
    tier-escalating PoW puzzles, and 64-bit Feistel graph handles.
    """

    __slots__ = (
        "_master_key",
        "_pad_key",
        "_req_id_key",
        "_dummy_auth_key",
        "_witness_key",
        "_backend_handler",
        "_authorized_callers",
        "_epoch",
        "_envelope_bucket_bytes",
        "_max_auth_skew_sec",
        "_clock",
        "_graph",
        "_cursor_codec",
        "_chameleon",
        "_pow_gate",
        "_trust_sybil_header",
        "_subnet_prefix_binding",
        "_sign_query",
        "_escalate_envelope",
        "_persona_mode",
        "_stealth_puzzles",
        "_watermark_decoy_tokens",
    )

    def __init__(
        self,
        master_key: bytes,
        backend_handler: Callable[[GatewayRequest], GatewayResponse],
        authorized_callers: Optional[Mapping[str, bytes]] = None,
        initial_epoch: int = 0,
        envelope_bucket_bytes: int = DEFAULT_ENVELOPE_BUCKET_BYTES,
        max_epoch_lag: int = 1,
        max_auth_skew_sec: int = 300,
        clock: Optional[Callable[[], float]] = None,
        extra_forbidden_fields: Optional[Iterable[str]] = None,
        pow_bits_by_tier: Optional[Tuple[int, int, int, int]] = None,
        trust_sybil_header: bool = True,
        subnet_prefix_binding: bool = False,
        sign_query: bool = False,
        escalate_envelope: bool = False,
        persona_mode: bool = False,
        stealth_puzzles: bool = False,
        watermark_decoy_tokens: bool = False,
    ) -> None:
        key_bytes = _to_bytes(master_key)
        if len(key_bytes) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        if initial_epoch < 0:
            raise ValueError("initial_epoch must be non-negative")
        if envelope_bucket_bytes < 512 or (envelope_bucket_bytes % 256) != 0:
            raise ValueError("envelope_bucket_bytes must be a multiple of 256 and >= 512")

        self._master_key = key_bytes
        self._pad_key = hmac.digest(key_bytes, b"labyrinth.gateway.pad.v1", "sha256")
        self._req_id_key = hmac.digest(key_bytes, b"labyrinth.gateway.reqid.v1", "sha256")
        self._dummy_auth_key = hmac.digest(key_bytes, b"labyrinth.gateway.dummy_auth.v1", "sha256")
        self._witness_key = hmac.digest(key_bytes, b"labyrinth.gateway.witness.v1", "sha256")
        self._backend_handler = backend_handler
        self._authorized_callers = {
            str(cid): _to_bytes(sec)
            for cid, sec in (authorized_callers or {}).items()
        }
        self._epoch = initial_epoch
        self._envelope_bucket_bytes = envelope_bucket_bytes
        self._max_auth_skew_sec = max_auth_skew_sec
        self._clock = clock if clock is not None else time.time

        self._persona_mode = bool(persona_mode)
        self._stealth_puzzles = bool(stealth_puzzles)
        self._watermark_decoy_tokens = bool(watermark_decoy_tokens)

        self._graph = FeistelGraphGenerator(key_bytes, persona_mode=self._persona_mode)
        self._cursor_codec = SuspicionCursorCodec(key_bytes, max_epoch_lag=max_epoch_lag)
        self._chameleon = ChameleonSchemaSynthesizer(
            key_bytes,
            extra_forbidden_fields=extra_forbidden_fields,
            persona_mode=self._persona_mode,
        )
        self._pow_gate = (
            LabyrinthPoWGate(key_bytes, bits_by_tier=pow_bits_by_tier, max_epoch_lag=max_epoch_lag)
            if pow_bits_by_tier is not None
            else None
        )
        self._trust_sybil_header = bool(trust_sybil_header)
        self._subnet_prefix_binding = bool(subnet_prefix_binding)
        self._sign_query = bool(sign_query)
        self._escalate_envelope = bool(escalate_envelope)

    @property
    def persona_mode(self) -> bool:
        return self._persona_mode

    @property
    def stealth_puzzles(self) -> bool:
        return self._stealth_puzzles

    @property
    def watermark_decoy_tokens(self) -> bool:
        return self._watermark_decoy_tokens

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def graph(self) -> FeistelGraphGenerator:
        return self._graph

    @property
    def cursor_codec(self) -> SuspicionCursorCodec:
        return self._cursor_codec

    @property
    def chameleon(self) -> ChameleonSchemaSynthesizer:
        return self._chameleon

    @property
    def pow_gate(self) -> Optional[LabyrinthPoWGate]:
        return self._pow_gate

    def rotate_epoch(self, new_epoch: Optional[int] = None) -> int:
        """Advance the logical MTD epoch with zero state tables to clear."""
        target = (self._epoch + 1) if new_epoch is None else int(new_epoch)
        if target < self._epoch:
            raise ValueError("epoch must be monotonically non-decreasing")
        self._epoch = target
        return self._epoch

    def _verify_signed_caller(
        self,
        req: GatewayRequest,
        clean_path: str,
        path_evasion: bool,
        query: Any,
    ) -> bool:
        """Constant-time verification of authorized caller HMAC signature."""
        if path_evasion:
            return False
        caller_ids = _get_header_values(req.headers, "x-caller-id")
        ts_vals = _get_header_values(req.headers, "x-auth-timestamp")
        sigs = _get_header_values(req.headers, "x-auth-sig")
        if len(caller_ids) != 1 or len(ts_vals) != 1 or len(sigs) != 1:
            return False
        caller_id = caller_ids[0]
        ts_raw = ts_vals[0]
        sig = sigs[0]
        if not caller_id or not ts_raw or not sig:
            return False

        try:
            ts = int(ts_raw)
        except ValueError:
            return False

        secret = self._authorized_callers.get(caller_id)
        key_for_mac = secret if secret is not None else self._dummy_auth_key

        body_sha = hashlib.sha256(req.body).hexdigest()
        if self._sign_query:
            canon_q = _canonical_query_string(query)
            canonical = (
                "%s|%s|%s|%s|%d|%s"
                % (req.method, clean_path, canon_q, body_sha, ts, caller_id)
            ).encode("utf-8")
        else:
            canonical = (
                "%s|%s|%s|%d|%s" % (req.method, clean_path, body_sha, ts, caller_id)
            ).encode("utf-8")
        expected_sig = hmac.digest(key_for_mac, canonical, "sha256").hex()
        try:
            sig_b = sig.lower().encode("ascii")
        except UnicodeEncodeError:
            sig_b = b""
        sig_ok = hmac.compare_digest(sig_b, expected_sig.encode("ascii"))

        now = self._clock()
        try:
            skew_ok = abs(now - float(ts)) <= float(self._max_auth_skew_sec)
        except (OverflowError, ValueError):
            skew_ok = False
        return (secret is not None) and sig_ok and skew_ok

    @staticmethod
    def _ip_bucket(client_ip: str, subnet_prefix: bool) -> str:
        ip_str = (client_ip or "0.0.0.0").strip()
        if not subnet_prefix:
            return ip_str
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.version == 6 and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            if addr.version == 4:
                return str(ipaddress.ip_network("%s/24" % addr, strict=False))
            return str(ipaddress.ip_network("%s/48" % addr, strict=False))
        except ValueError:
            return ip_str

    def _derive_sybil_id(self, req: GatewayRequest) -> str:
        """Derive a deterministic caller/Sybil identity string without storing state."""
        if self._trust_sybil_header:
            explicit = _get_header(req.headers, "x-sybil-id")
            if explicit:
                return explicit
        ip_part = self._ip_bucket(req.client_ip, self._subnet_prefix_binding)
        if self._subnet_prefix_binding:
            # Bind purely to subnet prefix so rotating UAs inside a /24 proxy pool cannot escape
            return "subnet:%s" % ip_part
        ua = _get_header(req.headers, "user-agent") or ""
        return "%s|%s" % (ip_part, ua[:64])

    def _request_id(self, epoch: int, sybil_id: str, clean_path: str) -> str:
        raw = hmac.digest(
            self._req_id_key,
            _U64_STRUCT.pack(epoch) + b"|" + sybil_id.encode("utf-8") + b"|" + clean_path.encode("utf-8"),
            "sha256",
        )
        return "req_%s" % raw[:12].hex()

    @staticmethod
    def _classify_triggers(clean_path: str, path_evasion: bool, req: GatewayRequest) -> int:
        triggers = TRIGGER_NONE
        lower_path = clean_path.lower().rstrip("/")
        if lower_path in _CANARY_PATHS or "/crown" in lower_path or "/.env" in lower_path:
            triggers |= TRIGGER_CANARY
        if path_evasion:
            triggers |= TRIGGER_SMUGGLING
        if req.body:
            stripped = req.body
            if stripped.startswith(b"\xef\xbb\xbf"):
                stripped = stripped[3:]
            stripped = stripped.lstrip()
            if stripped.startswith(b"["):
                triggers |= TRIGGER_SMUGGLING
            if b"__schema" in stripped or b"__type" in stripped:
                triggers |= TRIGGER_SMUGGLING
            elif (b"\\u" in stripped or b"\\U" in stripped) and len(stripped) <= 65536:
                try:
                    if not LabyrinthPrimeGateway._json_nesting_exceeds(stripped.decode("utf-8"), max_depth=64):
                        unescaped = json.dumps(json.loads(stripped.decode("utf-8"))).lower()
                        if "__schema" in unescaped or "__type" in unescaped:
                            triggers |= TRIGGER_SMUGGLING
                except Exception:
                    triggers |= TRIGGER_SMUGGLING
            alias_hits = 0
            for _ in _GQL_ALIAS_RE.finditer(stripped[:32768]):
                alias_hits += 1
                if alias_hits >= 4:
                    triggers |= TRIGGER_SMUGGLING
                    break
        return triggers

    @staticmethod
    def _json_nesting_exceeds(text: str, max_depth: int = 64) -> bool:
        """O(n) string-aware nesting check (blocks deep JSON uniformly across Python 3.8-3.13)."""
        depth = 0
        in_str = False
        esc = False
        for ch in text:
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
                if depth > max_depth:
                    return True
            elif ch in "}]":
                if depth > 0:
                    depth -= 1
        return False

    @staticmethod
    def _extract_body_cursor_strict(req: GatewayRequest) -> Tuple[Optional[str], bool]:
        """Extract cursor from any non-empty JSON body (dict or array, any HTTP method) flagging dup keys, BOM, and deep nesting."""
        if not req.body:
            return None, False
        stripped = req.body
        if stripped.startswith(b"\xef\xbb\xbf"):
            stripped = stripped[3:]
        stripped = stripped.lstrip()
        if not (stripped.startswith(b"{") or stripped.startswith(b"[")):
            return None, False
        try:
            text = stripped.decode("utf-8")
        except UnicodeDecodeError:
            return None, False
        if LabyrinthPrimeGateway._json_nesting_exceeds(text, max_depth=64):
            return None, True
        try:
            obj = json.loads(
                text,
                object_pairs_hook=_strict_no_dup_pairs_hook,
            )
        except (_DuplicateJsonKeyError, RecursionError):
            return None, True
        except ValueError:
            return None, False
        if isinstance(obj, dict):
            val = obj.get("cursor")
            if isinstance(val, str) and val:
                return val, False
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    val = item.get("cursor")
                    if isinstance(val, str) and val:
                        return val, False
        return None, False

    def _standard_headers(
        self,
        next_cursor: str,
        request_id: str,
        content_type: str,
        quantum_bytes: Optional[int] = None,
    ) -> Dict[str, str]:
        return {
            "Cache-Control": "no-store",
            "Content-Type": content_type,
            "X-Content-Type-Options": "nosniff",
            "X-Envelope-Quantum": str(
                self._envelope_bucket_bytes if quantum_bytes is None else quantum_bytes
            ),
            "X-Labyrinth-Cursor": next_cursor,
            "X-Request-Id": request_id,
        }

    def _reject_cursor_response(
        self,
        req_id: str,
        sybil_id: str,
        clean_path: str,
        reason: str,
    ) -> GatewayResponse:
        reject_ctx = ("%d|%s|%s|reject" % (self._epoch, sybil_id, clean_path)).encode("utf-8")
        reject_body = ind_cpa_pad_json(
            {
                "error": "cursor_verification_failed",
                "code": "E_CURSOR_REJECTED",
                "epoch": self._epoch,
            },
            pad_key=self._pad_key,
            context_bytes=reject_ctx,
            bucket_bytes=REJECT_ENVELOPE_BUCKET_BYTES,
        )
        return GatewayResponse(
            status=403,
            headers={
                "Cache-Control": "no-store",
                "Content-Type": "application/json; charset=utf-8",
                "X-Content-Type-Options": "nosniff",
                "X-Envelope-Quantum": str(REJECT_ENVELOPE_BUCKET_BYTES),
                "X-Request-Id": req_id,
            },
            body=reject_body,
            passthrough=False,
            cursor_rejected=True,
            reject_reason=reason,
            suspicion_tier=3,
            labyrinth_route="cursor_rejected",
        )

    def _pow_challenge_response(
        self,
        req_id: str,
        sybil_id: str,
        sybil_binding: bytes,
        clean_path: str,
        tier: int,
        req_bits: int,
        reason: str,
        is_forged: bool,
    ) -> GatewayResponse:
        assert self._pow_gate is not None
        challenge = self._pow_gate.issue_challenge(
            epoch=self._epoch,
            sybil_binding=sybil_binding,
            canonical_path=clean_path,
            tier=tier,
            bits=req_bits,
        )
        entry_fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "pow|" + clean_path)
        esc_tier = self._cursor_codec.escalate_tier(tier, triggers=TRIGGER_RECON, depth=0)
        cursor_tok = self._cursor_codec.mint_with_binding(
            epoch=self._epoch,
            binding=sybil_binding,
            tier=esc_tier,
            node_id=entry_fid,
            depth=0,
            flags=TRIGGER_RECON,
        )
        ctx = ("%d|%s|%s|pow|%d" % (self._epoch, sybil_id, clean_path, tier)).encode("utf-8")
        body = ind_cpa_pad_json(
            {
                "status": "work_proof_required",
                "code": "E_POW_FORGED" if is_forged else "E_POW_REQUIRED",
                "epoch": self._epoch,
                "challenge": challenge.token,
                "difficulty_bits": challenge.difficulty_bits,
                "next_cursor": cursor_tok,
            },
            pad_key=self._pad_key,
            context_bytes=ctx,
            bucket_bytes=REJECT_ENVELOPE_BUCKET_BYTES,
        )
        return GatewayResponse(
            status=403 if is_forged else 429,
            headers={
                "Cache-Control": "no-store",
                "Content-Type": "application/json; charset=utf-8",
                "X-Content-Type-Options": "nosniff",
                "X-Envelope-Quantum": str(REJECT_ENVELOPE_BUCKET_BYTES),
                "X-Labyrinth-Challenge": challenge.token,
                "X-Labyrinth-Cursor": cursor_tok,
                "X-Labyrinth-Difficulty": str(challenge.difficulty_bits),
                "X-Request-Id": req_id,
            },
            body=body,
            passthrough=False,
            cursor_rejected=is_forged,
            reject_reason=reason,
            suspicion_tier=esc_tier,
            labyrinth_route="pow_challenge",
            pow_required=True,
            pow_difficulty=challenge.difficulty_bits,
        )

    def _build_reconciliation_witnesses_json(
        self,
        epoch: int,
        sybil_id: str,
        node: Any,
        tier: int,
    ) -> str:
        """Synthesize deterministic coherent cross-reference ledger proofs for Tier >= 2."""
        count = 4 if tier == 2 else 8
        parts = []  # type: List[str]
        remaining = int(node.total_cents)
        for idx in range(count):
            seed = hmac.digest(
                self._witness_key,
                ("%d|%s|%s|%d|%d" % (epoch, sybil_id, node.feistel_hex, tier, idx)).encode("utf-8"),
                "sha256",
            )
            if idx < count - 1:
                share = max(1, remaining // (count - idx))
                remaining -= share
            else:
                share = max(1, remaining)
            parts.append(
                '{"witness_id":"wit_%s","merkle_leaf":"sha256:%s","reconciled_cents":%d,"parent_ref":%s}'
                % (seed[:6].hex(), seed[6:22].hex(), share, json.dumps(node.uuid))
            )
        return "[" + ",".join(parts) + "]"

    @staticmethod
    def _extract_shard_and_subpath(req: GatewayRequest, clean_path: str) -> Tuple[str, str]:
        """Extract deterministic, IP-independent (shard_id, subpath) for persona routing."""
        explicit_shard = _get_header(req.headers, "x-shard-id")
        if not explicit_shard:
            explicit_shard = _get_header(req.headers, "x-service-shard")
        if explicit_shard:
            cleaned = explicit_shard.strip()[:64]
            if cleaned:
                return cleaned, clean_path

        parts = [seg for seg in clean_path.split("/") if seg]
        if len(parts) >= 2 and parts[0].lower() in _SHARD_PREFIXES:
            shard_id = parts[1][:64]
            subpath = ("/" + "/".join(parts[2:])) if len(parts) > 2 else "/"
            return shard_id, subpath

        host_hdr = _get_header(req.headers, "host")
        if host_hdr:
            host_only = host_hdr.split(":", 1)[0].strip().lower()[:64]
            if host_only and host_only not in ("localhost", "127.0.0.1", "::1"):
                return host_only, clean_path

        return "default", clean_path

    @staticmethod
    def _normalize_404_instance(subpath: str) -> str:
        """Normalize unknown path to static top collection prefix so variable IDs cannot leak length."""
        parts = [seg.lower() for seg in subpath.split("/") if seg]
        if not parts:
            return "/"
        p0 = parts[0]
        if p0 == "api":
            if len(parts) >= 2 and parts[1] in _VERSION_SEGMENTS:
                if len(parts) >= 3 and parts[2] in _STATIC_COLLECTION_SEGMENTS:
                    return "/api/%s/%s" % (parts[1], parts[2])
                return "/api/%s" % parts[1]
            return "/api"
        if p0 in _VERSION_SEGMENTS:
            if len(parts) >= 2 and parts[1] in _STATIC_COLLECTION_SEGMENTS:
                return "/%s/%s" % (p0, parts[1])
            return "/%s" % p0
        if p0 in _STATIC_COLLECTION_SEGMENTS:
            return "/%s" % p0
        return "/"

    @staticmethod
    def _parse_json_dict_safe(body: bytes, max_bytes: int = 32768) -> Tuple[Dict[str, Any], bool]:
        """Safely parse a bounded JSON object body. Returns (dict_or_empty, parse_ok)."""
        if not body:
            return {}, True
        if len(body) > max_bytes:
            return {}, False
        stripped = body
        if stripped.startswith(b"\xef\xbb\xbf"):
            stripped = stripped[3:]
        stripped = stripped.lstrip()
        if not stripped:
            return {}, True
        if not stripped.startswith(b"{"):
            return {}, False
        try:
            text = stripped.decode("utf-8")
        except UnicodeDecodeError:
            return {}, False
        if LabyrinthPrimeGateway._json_nesting_exceeds(text, max_depth=32):
            return {}, False
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):
            return {}, False
        if not isinstance(obj, dict):
            return {}, False
        return obj, True

    def _mint_post_tier1_token(
        self,
        sybil_id: str,
        persona: Optional[ServicePersona],
        shard_id: str,
        slot_id: int,
        token_type: int,
    ) -> Tuple[str, Optional[str]]:
        """Mint a session-watermarked decoy token (post-Tier-1 / decoy-authenticated ONLY)."""
        if persona is not None:
            tok = mint_watermarked_token(
                self._master_key,
                operator_tag=sybil_id,
                slot_id=slot_id,
                token_type=token_type,
                shape=persona.token_format,
                persona=persona.archetype,
                prefix=persona.token_prefix,
                shard_scope=shard_id,
            )
            return tok, persona.cookie_name
        tok = mint_watermarked_token(
            self._master_key,
            operator_tag=sybil_id,
            slot_id=slot_id,
            token_type=token_type,
            persona="api",
            shard_scope=shard_id,
        )
        return tok, None

    def _persona_or_standard_error(
        self,
        status: int,
        code: str,
        instance: str,
        req_id: str,
        persona: Optional[ServicePersona],
        next_cursor: Optional[str],
        suspicion_tier: int,
        labyrinth_route: str,
        stray_detected: bool = False,
        cursor_rejected: bool = False,
        reject_reason: Optional[str] = None,
    ) -> GatewayResponse:
        if persona is not None:
            http_st, ctype, body_str = format_error_envelope(
                persona,
                status=status,
                code=code,
                instance=instance,
                request_id=req_id,
            )
            hdrs = build_persona_headers(
                persona,
                request_id=req_id,
                content_type=ctype,
                status=http_st,
                is_error=True,
            )
            return GatewayResponse(
                status=http_st,
                headers=hdrs,
                body=body_str.encode("utf-8"),
                passthrough=False,
                cursor_rejected=cursor_rejected,
                reject_reason=reject_reason,
                suspicion_tier=suspicion_tier,
                labyrinth_route=labyrinth_route,
                stray_token_detected=stray_detected,
            )

        body_bytes = _FAST_JSON_ENCODE(
            {"status": int(status), "code": code, "epoch": self._epoch}
        ).encode("utf-8")
        if next_cursor is not None:
            hdrs = self._standard_headers(next_cursor, req_id, "application/json; charset=utf-8")
        else:
            hdrs = {
                "Cache-Control": "no-store",
                "Content-Type": "application/json; charset=utf-8",
                "X-Content-Type-Options": "nosniff",
                "X-Request-Id": req_id,
            }
        return GatewayResponse(
            status=int(status),
            headers=hdrs,
            body=body_bytes,
            passthrough=False,
            cursor_rejected=cursor_rejected,
            reject_reason=reject_reason,
            suspicion_tier=suspicion_tier,
            labyrinth_route=labyrinth_route,
            stray_token_detected=stray_detected,
        )

    def _build_v21_json_response(
        self,
        payload: Dict[str, Any],
        status: int,
        persona: Optional[ServicePersona],
        req_id: str,
        next_cursor: Optional[str],
        suspicion_tier: int,
        labyrinth_route: str,
        cookie_value: Optional[str] = None,
        cookie_name_override: Optional[str] = None,
        stray_detected: bool = False,
        puzzle_solved: bool = False,
    ) -> GatewayResponse:
        body_bytes = _FAST_JSON_ENCODE(payload).encode("utf-8")
        if persona is not None:
            hdrs = build_persona_headers(
                persona,
                request_id=req_id,
                content_type="application/json; charset=utf-8",
                status=status,
                cookie_value=cookie_value,
            )
        else:
            if next_cursor is not None:
                hdrs = self._standard_headers(next_cursor, req_id, "application/json; charset=utf-8")
            else:
                hdrs = {
                    "Cache-Control": "no-store",
                    "Content-Type": "application/json; charset=utf-8",
                    "X-Content-Type-Options": "nosniff",
                    "X-Request-Id": req_id,
                }
            if cookie_value is not None:
                cname = cookie_name_override or "labyrinth_sess"
                hdrs["Set-Cookie"] = "%s=%s; Path=/; HttpOnly; SameSite=Lax; Secure" % (
                    cname,
                    cookie_value,
                )
        return GatewayResponse(
            status=status,
            headers=hdrs,
            body=body_bytes,
            passthrough=False,
            suspicion_tier=suspicion_tier,
            labyrinth_route=labyrinth_route,
            stray_token_detected=stray_detected,
            puzzle_solved=puzzle_solved,
        )

    def _handle_stealth_puzzle_route(
        self,
        req: GatewayRequest,
        subpath_lower: str,
        query: Dict[str, str],
        shard_id: str,
        public_bucket: str,
        pub_req_id: str,
        sybil_id: str,
        sybil_binding: bytes,
        base_tier: int,
        prior_flags: int,
        triggers: int,
        stray_detected: bool,
        persona: Optional[ServicePersona],
        public_now_ts: int,
    ) -> Optional[GatewayResponse]:
        """Handle stateless v2.1 stealth decoy puzzle routes when stealth_puzzles=True."""
        # 1. /v1/handover/ticket — Stateless Feistel-CBC Padding Oracle
        if subpath_lower == "/v1/handover/ticket":
            body_dict, _ = self._parse_json_dict_safe(req.body)
            ticket_val = query.get("ticket")
            if ticket_val is None and isinstance(body_dict.get("ticket"), str):
                ticket_val = body_dict["ticket"]
            pt_val = query.get("plaintext") or query.get("code")
            if pt_val is None:
                raw_pt = body_dict.get("plaintext") or body_dict.get("code")
                if isinstance(raw_pt, str):
                    pt_val = raw_pt

            scope = "handover:%s" % shard_id
            if ticket_val is None and pt_val is None:
                issued = issue_padding_oracle_ticket(self._master_key, self._epoch, scope=scope)
                tier_out = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._build_v21_json_response(
                    payload=issued,
                    status=200,
                    persona=persona,
                    req_id=pub_req_id,
                    next_cursor=None,
                    suspicion_tier=tier_out,
                    labyrinth_route="stealth_padding_oracle",
                    stray_detected=stray_detected,
                )

            res = verify_padding_oracle_ticket(
                self._master_key,
                self._epoch,
                ticket=ticket_val,
                scope=scope,
                recovered_plaintext=pt_val,
            )
            if res["status"] == 200:
                solved_triggers = triggers | TRIGGER_PUZZLE_SOLVED
                next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=solved_triggers, depth=1)
                out_payload = dict(res)
                cookie_val = None  # type: Optional[str]
                cookie_nm = None  # type: Optional[str]
                if self._watermark_decoy_tokens:
                    tok, cookie_nm = self._mint_post_tier1_token(
                        sybil_id, persona, shard_id, slot_id=101, token_type=1
                    )
                    out_payload["access_token"] = tok
                    cookie_val = tok
                next_cur = None  # type: Optional[str]
                if persona is None:
                    fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "puzzle:cbc")
                    next_cur = self._cursor_codec.mint_with_binding(
                        epoch=self._epoch,
                        binding=sybil_binding,
                        tier=next_tier,
                        node_id=fid,
                        depth=1,
                        flags=(prior_flags | solved_triggers) & 0xFFFF,
                    )
                return self._build_v21_json_response(
                    payload=out_payload,
                    status=200,
                    persona=persona,
                    req_id=self._request_id(self._epoch, sybil_id, subpath_lower),
                    next_cursor=next_cur,
                    suspicion_tier=next_tier,
                    labyrinth_route="stealth_padding_oracle_solved",
                    cookie_value=cookie_val,
                    cookie_name_override=cookie_nm,
                    stray_detected=stray_detected,
                    puzzle_solved=True,
                )

            err_tier = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
            )
            return self._persona_or_standard_error(
                status=int(res["status"]),
                code=str(res["code"]),
                instance="/v1/handover/ticket",
                req_id=pub_req_id,
                persona=persona,
                next_cursor=None,
                suspicion_tier=err_tier,
                labyrinth_route="stealth_padding_oracle",
                stray_detected=stray_detected,
            )

        # 2. /v1/jwt/audit — Stateless Weak-HS256 JWT Forge Bait
        if subpath_lower == "/v1/jwt/audit":
            body_dict, _ = self._parse_json_dict_safe(req.body)
            presented_tok = None  # type: Optional[str]
            auth_hdr = _get_header(req.headers, "authorization")
            if auth_hdr:
                parts = auth_hdr.strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    presented_tok = parts[1].strip()
            if not presented_tok:
                presented_tok = query.get("token")
            if not presented_tok and isinstance(body_dict.get("token"), str):
                presented_tok = body_dict["token"]

            svc_slug = persona.archetype if persona is not None else "ledger"
            if not presented_tok:
                bait = issue_weak_jwt_bait(self._master_key, self._epoch, service_name=svc_slug)
                tier_out = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._build_v21_json_response(
                    payload=bait,
                    status=200,
                    persona=persona,
                    req_id=pub_req_id,
                    next_cursor=None,
                    suspicion_tier=tier_out,
                    labyrinth_route="stealth_jwt_bait",
                    stray_detected=stray_detected,
                )

            res = verify_forged_jwt_bait(
                self._master_key,
                self._epoch,
                token=presented_tok,
                service_name=svc_slug,
                required_role="auditor",
            )
            if res["escalated"]:
                solved_triggers = triggers | TRIGGER_PUZZLE_SOLVED
                next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=solved_triggers, depth=1)
                out_payload = dict(res)
                cookie_val = None
                cookie_nm = None
                if self._watermark_decoy_tokens:
                    tok, cookie_nm = self._mint_post_tier1_token(
                        sybil_id, persona, shard_id, slot_id=102, token_type=2
                    )
                    out_payload["access_token"] = tok
                    cookie_val = tok
                next_cur = None
                if persona is None:
                    fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "puzzle:jwt")
                    next_cur = self._cursor_codec.mint_with_binding(
                        epoch=self._epoch,
                        binding=sybil_binding,
                        tier=next_tier,
                        node_id=fid,
                        depth=1,
                        flags=(prior_flags | solved_triggers) & 0xFFFF,
                    )
                return self._build_v21_json_response(
                    payload=out_payload,
                    status=200,
                    persona=persona,
                    req_id=self._request_id(self._epoch, sybil_id, subpath_lower),
                    next_cursor=next_cur,
                    suspicion_tier=next_tier,
                    labyrinth_route="stealth_jwt_solved",
                    cookie_value=cookie_val,
                    cookie_name_override=cookie_nm,
                    stray_detected=stray_detected,
                    puzzle_solved=True,
                )

            err_tier = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
            )
            return self._persona_or_standard_error(
                status=int(res["status"]),
                code=str(res["code"]),
                instance="/v1/jwt/audit",
                req_id=pub_req_id,
                persona=persona,
                next_cursor=None,
                suspicion_tier=err_tier,
                labyrinth_route="stealth_jwt_bait",
                stray_detected=stray_detected,
            )

        # 3. /v1/vault/notes — Stateless 6-Digit Salted-SHA256 PIN Vault + Uncrackable Decoys
        if subpath_lower == "/v1/vault/notes":
            body_dict, _ = self._parse_json_dict_safe(req.body)
            pin_val = query.get("pin")
            if pin_val is None and isinstance(body_dict.get("pin"), str):
                pin_val = body_dict["pin"]
            rec_id = query.get("record_id")
            if rec_id is None and isinstance(body_dict.get("record_id"), str):
                rec_id = body_dict["record_id"]

            scope = "vault:%s" % shard_id
            if pin_val is None:
                records = generate_pin_vault_records(self._master_key, self._epoch, scope=scope, count=6)
                payload = {
                    "epoch": self._epoch,
                    "scope": scope,
                    "records": records,
                }  # type: Dict[str, Any]
                if persona is not None:
                    ts_list = temporal_series(
                        self._master_key,
                        "vault-ts|%d|%s" % (self._epoch, shard_id),
                        len(records),
                        now_ts=public_now_ts,
                        tz_offset_hours=persona.timezone_offset_hours,
                    )
                    for idx, rec in enumerate(records):
                        rec["updated_at"] = iso8601_utc(ts_list[idx])
                    payload["total_entries"] = organic_count(
                        self._master_key, "vault-total|%d|%s" % (self._epoch, shard_id), 140
                    )
                    payload["description"] = build_shard_description(
                        persona, "credential archive", epoch=self._epoch, variant=7
                    )
                tier_out = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._build_v21_json_response(
                    payload=payload,
                    status=200,
                    persona=persona,
                    req_id=pub_req_id,
                    next_cursor=None,
                    suspicion_tier=tier_out,
                    labyrinth_route="stealth_pin_vault",
                    stray_detected=stray_detected,
                )

            res = verify_pin_attempt(
                self._master_key,
                self._epoch,
                pin=pin_val,
                scope=scope,
                record_id=rec_id,
                count=6,
            )
            if res["valid"]:
                solved_triggers = triggers | TRIGGER_PUZZLE_SOLVED
                next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=solved_triggers, depth=1)
                out_payload = dict(res)
                cookie_val = None
                cookie_nm = None
                if self._watermark_decoy_tokens:
                    tok, cookie_nm = self._mint_post_tier1_token(
                        sybil_id, persona, shard_id, slot_id=103, token_type=3
                    )
                    out_payload["access_token"] = tok
                    cookie_val = tok
                next_cur = None
                if persona is None:
                    fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "puzzle:pin")
                    next_cur = self._cursor_codec.mint_with_binding(
                        epoch=self._epoch,
                        binding=sybil_binding,
                        tier=next_tier,
                        node_id=fid,
                        depth=1,
                        flags=(prior_flags | solved_triggers) & 0xFFFF,
                    )
                return self._build_v21_json_response(
                    payload=out_payload,
                    status=200,
                    persona=persona,
                    req_id=self._request_id(self._epoch, sybil_id, subpath_lower),
                    next_cursor=next_cur,
                    suspicion_tier=next_tier,
                    labyrinth_route="stealth_pin_solved",
                    cookie_value=cookie_val,
                    cookie_name_override=cookie_nm,
                    stray_detected=stray_detected,
                    puzzle_solved=True,
                )

            err_tier = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
            )
            return self._persona_or_standard_error(
                status=401,
                code="invalid_pin",
                instance="/v1/vault/notes",
                req_id=pub_req_id,
                persona=persona,
                next_cursor=None,
                suspicion_tier=err_tier,
                labyrinth_route="stealth_pin_vault",
                stray_detected=stray_detected,
            )

        # 4. /v1/custody/shares/<id> — Stateless Shamir GF(256) k-of-n Split-Share Custody Chain
        if subpath_lower.startswith("/v1/custody/shares/"):
            tail = subpath_lower[len("/v1/custody/shares/") :]
            if "/" in tail or not tail:
                return None
            chain_id = "custody:%s" % shard_id
            body_dict, _ = self._parse_json_dict_safe(req.body)
            secret_cand = query.get("secret")
            if secret_cand is None and isinstance(body_dict.get("secret"), str):
                secret_cand = body_dict["secret"]

            if tail == "verify" or secret_cand is not None:
                res = verify_shamir_secret(
                    self._master_key,
                    self._epoch,
                    chain_id=chain_id,
                    candidate_secret=secret_cand or "",
                )
                if res["valid"]:
                    solved_triggers = triggers | TRIGGER_PUZZLE_SOLVED
                    next_tier = self._cursor_codec.escalate_tier(
                        base_tier, triggers=solved_triggers, depth=2
                    )
                    out_payload = dict(res)
                    cookie_val = None
                    cookie_nm = None
                    if self._watermark_decoy_tokens:
                        tok, cookie_nm = self._mint_post_tier1_token(
                            sybil_id, persona, shard_id, slot_id=104, token_type=4
                        )
                        out_payload["access_token"] = tok
                        cookie_val = tok
                    next_cur = None
                    if persona is None:
                        fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "puzzle:shamir")
                        next_cur = self._cursor_codec.mint_with_binding(
                            epoch=self._epoch,
                            binding=sybil_binding,
                            tier=next_tier,
                            node_id=fid,
                            depth=2,
                            flags=(prior_flags | solved_triggers) & 0xFFFF,
                        )
                    return self._build_v21_json_response(
                        payload=out_payload,
                        status=200,
                        persona=persona,
                        req_id=self._request_id(self._epoch, sybil_id, "/v1/custody/shares/verify"),
                        next_cursor=next_cur,
                        suspicion_tier=next_tier,
                        labyrinth_route="stealth_shamir_solved",
                        cookie_value=cookie_val,
                        cookie_name_override=cookie_nm,
                        stray_detected=stray_detected,
                        puzzle_solved=True,
                    )

                err_tier = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._persona_or_standard_error(
                    status=422,
                    code="invalid_custody_secret",
                    instance="/v1/custody/shares",
                    req_id=pub_req_id,
                    persona=persona,
                    next_cursor=None,
                    suspicion_tier=err_tier,
                    labyrinth_route="stealth_shamir_share",
                    stray_detected=stray_detected,
                )

            share_idx = None  # type: Optional[int]
            if tail.isdigit():
                parsed_idx = int(tail)
                if 1 <= parsed_idx <= 5:
                    share_idx = parsed_idx
            elif _HEX8_RE.match(tail):
                share_idx = 1

            if share_idx is None:
                err_tier = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._persona_or_standard_error(
                    status=404,
                    code="share_not_found",
                    instance="/v1/custody/shares",
                    req_id=self._request_id(self._epoch, public_bucket, "/v1/custody/shares"),
                    persona=persona,
                    next_cursor=None,
                    suspicion_tier=err_tier,
                    labyrinth_route="stealth_shamir_share",
                    stray_detected=stray_detected,
                )

            share_obj = derive_shamir_share(
                self._master_key,
                self._epoch,
                chain_id=chain_id,
                share_index=share_idx,
                threshold=3,
                total_shares=5,
            )
            tier_out = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
            )
            return self._build_v21_json_response(
                payload=share_obj,
                status=200,
                persona=persona,
                req_id=pub_req_id,
                next_cursor=None,
                suspicion_tier=tier_out,
                labyrinth_route="stealth_shamir_share",
                stray_detected=stray_detected,
            )

        # 5. /v1/share and /v1/share/<hash> — Stateless Timestamp-Window Link Puzzle
        if subpath_lower in ("/v1/share", "/v1/share/hint") or subpath_lower.startswith("/v1/share/"):
            scope = "archive:%s" % shard_id
            if subpath_lower in ("/v1/share", "/v1/share/hint"):
                hint = issue_window_link_hint(self._master_key, self._epoch, scope=scope)
                tier_out = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._build_v21_json_response(
                    payload=hint,
                    status=200,
                    persona=persona,
                    req_id=pub_req_id,
                    next_cursor=None,
                    suspicion_tier=tier_out,
                    labyrinth_route="stealth_window_hint",
                    stray_detected=stray_detected,
                )

            cand_hash = subpath_lower[len("/v1/share/") :]
            if "/" in cand_hash:
                return None
            res = verify_window_link(self._master_key, self._epoch, candidate_hash=cand_hash, scope=scope)
            if res["valid"]:
                solved_triggers = triggers | TRIGGER_PUZZLE_SOLVED
                next_tier = self._cursor_codec.escalate_tier(
                    base_tier, triggers=solved_triggers, depth=1
                )
                out_payload = dict(res)
                cookie_val = None
                cookie_nm = None
                if self._watermark_decoy_tokens:
                    tok, cookie_nm = self._mint_post_tier1_token(
                        sybil_id, persona, shard_id, slot_id=105, token_type=5
                    )
                    out_payload["access_token"] = tok
                    cookie_val = tok
                next_cur = None
                if persona is None:
                    fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "puzzle:window")
                    next_cur = self._cursor_codec.mint_with_binding(
                        epoch=self._epoch,
                        binding=sybil_binding,
                        tier=next_tier,
                        node_id=fid,
                        depth=1,
                        flags=(prior_flags | solved_triggers) & 0xFFFF,
                    )
                return self._build_v21_json_response(
                    payload=out_payload,
                    status=200,
                    persona=persona,
                    req_id=self._request_id(self._epoch, sybil_id, "/v1/share/unlocked"),
                    next_cursor=next_cur,
                    suspicion_tier=next_tier,
                    labyrinth_route="stealth_window_solved",
                    cookie_value=cookie_val,
                    cookie_name_override=cookie_nm,
                    stray_detected=stray_detected,
                    puzzle_solved=True,
                )

            err_tier = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
            )
            return self._persona_or_standard_error(
                status=404,
                code="share_not_found",
                instance="/v1/share",
                req_id=self._request_id(self._epoch, public_bucket, "/v1/share"),
                persona=persona,
                next_cursor=None,
                suspicion_tier=err_tier,
                labyrinth_route="stealth_window_hint",
                stray_detected=stray_detected,
            )

        # 6. /mcp/rpc — Shadow MCP JSON-RPC 2.0 Gateway
        if subpath_lower == "/mcp/rpc":
            body_dict, parse_ok = self._parse_json_dict_safe(req.body)
            if req.body and not parse_ok:
                err_tier = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._build_v21_json_response(
                    payload={
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error"},
                    },
                    status=400,
                    persona=persona,
                    req_id=pub_req_id,
                    next_cursor=None,
                    suspicion_tier=err_tier,
                    labyrinth_route="shadow_mcp",
                    stray_detected=stray_detected,
                )

            rpc_method = body_dict.get("method")
            if not isinstance(rpc_method, str) or not rpc_method:
                rpc_method = query.get("method") or "tools/list"
            rpc_id = body_dict.get("id", 1)
            if not isinstance(rpc_id, (int, str)) or isinstance(rpc_id, bool):
                rpc_id = 1

            tier_out = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
            )
            if rpc_method in ("initialize", "tools/list", "resources/list"):
                mcp_resp = self._chameleon.synthesize_shadow_mcp(
                    self._epoch,
                    sybil_bucket=public_bucket,
                    method=rpc_method,
                    rpc_id=rpc_id,
                    now_ts=public_now_ts,
                )
                return self._build_v21_json_response(
                    payload=mcp_resp,
                    status=200,
                    persona=persona,
                    req_id=pub_req_id,
                    next_cursor=None,
                    suspicion_tier=tier_out,
                    labyrinth_route="shadow_mcp",
                    stray_detected=stray_detected,
                )

            if rpc_method in ("tools/call", "resources/read"):
                entry_fid = self._graph.entry_feistel_id(self._epoch, public_bucket, "mcp|" + rpc_method)
                node = self._graph.generate_node_from_feistel_id(
                    epoch=self._epoch,
                    sybil_bucket=public_bucket,
                    feistel_id=entry_fid,
                    depth=0,
                    persona_mode=self._persona_mode,
                    now_ts=public_now_ts,
                    service_id=shard_id,
                )
                mcp_resp = {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": node.to_compact_json(),
                            }
                        ],
                        "isError": False,
                    },
                }
                return self._build_v21_json_response(
                    payload=mcp_resp,
                    status=200,
                    persona=persona,
                    req_id=pub_req_id,
                    next_cursor=None,
                    suspicion_tier=tier_out,
                    labyrinth_route="shadow_mcp",
                    stray_detected=stray_detected,
                )

            return self._build_v21_json_response(
                payload={
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32601, "message": "Method not found"},
                },
                status=200,
                persona=persona,
                req_id=pub_req_id,
                next_cursor=None,
                suspicion_tier=tier_out,
                labyrinth_route="shadow_mcp",
                stray_detected=stray_detected,
            )

        return None

    def _build_persona_list_response(
        self,
        persona: ServicePersona,
        shard_id: str,
        subpath_lower: str,
        pub_req_id: str,
        public_now_ts: int,
        suspicion_tier: int,
        stray_detected: bool,
    ) -> GatewayResponse:
        """Emit an IP-independent realistic persona directory/list response with organic counts."""
        scope = "list|%d|%s|%s" % (self._epoch, shard_id, subpath_lower)
        total_items = organic_count(self._master_key, scope, 280)
        ts_list = temporal_series(
            self._master_key,
            "ts|" + scope,
            4,
            now_ts=public_now_ts,
            tz_offset_hours=persona.timezone_offset_hours,
        )
        flaw = assign_flaw_tier(self._master_key, shard_id, subpath_lower, epoch=self._epoch)
        items = []  # type: List[Dict[str, Any]]
        for idx in range(4):
            ent = derive_entity_identity(self._master_key, shard_id, "rec-%d-%d" % (self._epoch, idx))
            items.append(
                {
                    "id": ent["entity_ref"],
                    "owner_name": ent["full_name"],
                    "owner_email": ent["email"],
                    "department": ent["department"],
                    "summary": build_shard_description(
                        persona, "record %d" % idx, epoch=self._epoch, variant=30 + idx
                    ),
                    "updated_at": iso8601_utc(ts_list[idx]),
                }
            )
        payload = {
            "service": persona.service_name,
            "archetype": persona.archetype,
            "region": persona.region,
            "api_version": persona.api_style_version,
            "description": build_shard_description(
                persona, "service index", epoch=self._epoch, variant=1
            ),
            "total_count": total_items,
            "signal_tier": flaw["tier"],
            "items": items,
        }
        return self._build_v21_json_response(
            payload=payload,
            status=200,
            persona=persona,
            req_id=pub_req_id,
            next_cursor=None,
            suspicion_tier=suspicion_tier,
            labyrinth_route="persona_index",
            stray_detected=stray_detected,
        )

    def handle_request(self, req: GatewayRequest) -> GatewayResponse:
        """Process an incoming request in O(1) memory and sub-millisecond time."""
        clean_path, path_evasion, query, dup_query_cursor, _, query_pairs = _split_path_and_query_strict(
            req.path, req.query
        )

        # 1. Legitimate signed-caller invariant passthrough (<1 ms, 0 PoW, 0% behavioral impact)
        if self._verify_signed_caller(req, clean_path, path_evasion, query_pairs):
            backend_resp = self._backend_handler(req)
            return GatewayResponse(
                status=backend_resp.status,
                headers=backend_resp.headers,
                body=backend_resp.body,
                passthrough=True,
                cursor_rejected=False,
                reject_reason=None,
                suspicion_tier=0,
                labyrinth_route="backend",
                pow_required=False,
                pow_difficulty=0,
            )

        # 2. Unauthorized path: NEVER invoke backend_handler (eliminates existence oracle)
        sybil_id = self._derive_sybil_id(req)
        req_id = self._request_id(self._epoch, sybil_id, clean_path)
        triggers = self._classify_triggers(clean_path, path_evasion, req)

        # Optional v2.1 shard & persona context (purely IP-independent)
        use_v21_routing = self._persona_mode or self._stealth_puzzles or self._watermark_decoy_tokens
        if use_v21_routing:
            shard_id, subpath = self._extract_shard_and_subpath(req, clean_path)
            subpath_lower = subpath.lower().rstrip("/") or "/"
            public_bucket = "public:%s" % shard_id
            pub_req_id = self._request_id(self._epoch, public_bucket, subpath_lower)
            persona = (
                derive_service_persona(self._master_key, shard_id, epoch=self._epoch)
                if self._persona_mode
                else None
            )
            public_now_ts = (int(self._clock()) // 60) * 60
        else:
            shard_id = "default"
            subpath = clean_path
            subpath_lower = clean_path.lower().rstrip("/") or "/"
            public_bucket = sybil_id
            pub_req_id = req_id
            persona = None
            public_now_ts = 0

        # 3. Fail-closed on duplicate query-param cursor OR duplicate JSON-key smuggling
        body_cursor, dup_body_key = self._extract_body_cursor_strict(req)
        if dup_query_cursor:
            if persona is not None:
                return self._persona_or_standard_error(
                    403, "forbidden", self._normalize_404_instance(subpath), pub_req_id,
                    persona, None, 3, "cursor_rejected",
                    cursor_rejected=True, reject_reason="duplicate_cursor_smuggling",
                )
            return self._reject_cursor_response(
                req_id, sybil_id, clean_path, "duplicate_cursor_smuggling"
            )
        if dup_body_key:
            if persona is not None:
                return self._persona_or_standard_error(
                    403, "forbidden", self._normalize_404_instance(subpath), pub_req_id,
                    persona, None, 3, "cursor_rejected",
                    cursor_rejected=True, reject_reason="duplicate_json_key_smuggling",
                )
            return self._reject_cursor_response(
                req_id, sybil_id, clean_path, "duplicate_json_key_smuggling"
            )

        # 4. Extract & strictly verify any proof-carrying suspicion cursors (fail closed on duplicate headers)
        hdr_cursors = _get_header_values(req.headers, "x-labyrinth-cursor")
        if len(hdr_cursors) > 1:
            if persona is not None:
                return self._persona_or_standard_error(
                    403, "forbidden", self._normalize_404_instance(subpath), pub_req_id,
                    persona, None, 3, "cursor_rejected",
                    cursor_rejected=True, reject_reason="duplicate_cursor_smuggling",
                )
            return self._reject_cursor_response(
                req_id, sybil_id, clean_path, "duplicate_cursor_smuggling"
            )
        hdr_cursor = hdr_cursors[0] if hdr_cursors else None
        qry_cursor = query.get("cursor")

        secondary_cursor = qry_cursor if qry_cursor is not None else body_cursor
        verified_cursor = None  # type: Optional[CursorPayload]
        if hdr_cursor is not None or secondary_cursor is not None:
            try:
                verified_cursor = self._cursor_codec.verify_dual_cursors(
                    primary=hdr_cursor,
                    secondary=secondary_cursor,
                    current_epoch=self._epoch,
                    sybil_id=sybil_id,
                )
                if (
                    hdr_cursor is not None
                    and qry_cursor is not None
                    and body_cursor is not None
                    and verified_cursor is not None
                ):
                    b_payload = self._cursor_codec.verify(
                        body_cursor,
                        current_epoch=self._epoch,
                        sybil_id=sybil_id,
                    )
                    if b_payload.tier != verified_cursor.tier:
                        raise CursorRejectedError(
                            "tier_downgrade_rejected",
                            "body cursor tier conflicted with header/query cursor",
                        )
            except CursorRejectedError as exc:
                if persona is not None:
                    return self._persona_or_standard_error(
                        403, "forbidden", self._normalize_404_instance(subpath), pub_req_id,
                        persona, None, 3, "cursor_rejected",
                        cursor_rejected=True, reject_reason=exc.reason,
                    )
                return self._reject_cursor_response(req_id, sybil_id, clean_path, exc.reason)

        base_tier = verified_cursor.tier if verified_cursor is not None else 0
        prior_flags = verified_cursor.flags if verified_cursor is not None else 0
        sybil_binding = (
            verified_cursor.sybil_binding
            if verified_cursor is not None
            else self._cursor_codec.sybil_binding(sybil_id)
        )

        # 4b. Cross-proxy watermarked decoy token scan (O(1) RAM, ReDoS-free, catches 404 hops too!)
        stray_detected = False
        if self._watermark_decoy_tokens:
            scan_res = scan_stray_tokens(
                self._master_key,
                headers=req.headers,
                path=req.path,
                query=query_pairs,
                body_bytes=req.body,
                current_operator_tag=sybil_id,
            )
            if scan_res["stray_detected"]:
                stray_detected = True
                triggers |= TRIGGER_STRAY_TOKEN

        # 5. Fail-closed on duplicate X-Labyrinth-PoW headers regardless of tier/bits
        pow_hdrs = _get_header_values(req.headers, "x-labyrinth-pow")
        if len(pow_hdrs) > 1:
            return self._reject_cursor_response(
                req_id, sybil_id, clean_path, "duplicate_pow_smuggling"
            )
        pow_hdr = pow_hdrs[0] if pow_hdrs else None

        # 6. Optional Stateless Tier-Escalating Proof-of-Work Gate (defeats unlimited-budget swarms)
        if self._pow_gate is not None:
            pow_check_tier = base_tier
            if triggers & TRIGGER_CANARY:
                pow_check_tier = 3
            elif triggers & (TRIGGER_SMUGGLING | TRIGGER_STRAY_TOKEN):
                pow_check_tier = max(pow_check_tier, 2)
            req_bits = self._pow_gate.required_bits(pow_check_tier)
            if req_bits > 0:
                try:
                    self._pow_gate.verify_solution(
                        header_value=pow_hdr,
                        current_epoch=self._epoch,
                        sybil_binding=sybil_binding,
                        canonical_path=clean_path,
                        min_tier=pow_check_tier,
                        min_bits=req_bits,
                    )
                except PoWRejectedError as exc:
                    is_forged = exc.reason != "missing_pow"
                    return self._pow_challenge_response(
                        req_id=req_id,
                        sybil_id=sybil_id,
                        sybil_binding=sybil_binding,
                        clean_path=clean_path,
                        tier=pow_check_tier,
                        req_bits=req_bits,
                        reason=exc.reason,
                        is_forged=is_forged,
                    )

        # 6a. Optional v2.1 Stealth Asymmetric Work Puzzle Routes & Shadow MCP
        if self._stealth_puzzles:
            puzzle_resp = self._handle_stealth_puzzle_route(
                req=req,
                subpath_lower=subpath_lower,
                query=query,
                shard_id=shard_id,
                public_bucket=public_bucket,
                pub_req_id=pub_req_id,
                sybil_id=sybil_id,
                sybil_binding=sybil_binding,
                base_tier=base_tier,
                prior_flags=prior_flags,
                triggers=triggers,
                stray_detected=stray_detected,
                persona=persona,
                public_now_ts=public_now_ts,
            )
            if puzzle_resp is not None:
                return puzzle_resp

        # 6b. Epoch-morphing Chameleon schema discovery endpoints
        lower_path = subpath_lower if self._persona_mode else clean_path.lower().rstrip("/")
        if lower_path in _OPENAPI_DISCOVERY_PATHS:
            triggers |= TRIGGER_RECON
            next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
            if persona is not None:
                body = self._chameleon.synthesize_openapi_json(
                    self._epoch, sybil_bucket=public_bucket, persona_mode=True
                ).encode("utf-8")
                hdrs = build_persona_headers(
                    persona,
                    request_id=pub_req_id,
                    content_type="application/json; charset=utf-8",
                    status=200,
                )
                return GatewayResponse(
                    status=200,
                    headers=hdrs,
                    body=body,
                    passthrough=False,
                    suspicion_tier=next_tier,
                    labyrinth_route="chameleon_openapi",
                    stray_token_detected=stray_detected,
                )
            entry_fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "openapi")
            next_cursor = self._cursor_codec.mint_with_binding(
                epoch=self._epoch,
                binding=sybil_binding,
                tier=next_tier,
                node_id=entry_fid,
                depth=0,
                flags=(prior_flags | triggers) & 0xFFFF,
            )
            body = self._chameleon.synthesize_openapi_json(
                self._epoch, sybil_bucket=sybil_id
            ).encode("utf-8")
            return GatewayResponse(
                status=200,
                headers=self._standard_headers(next_cursor, req_id, "application/json; charset=utf-8"),
                body=body,
                passthrough=False,
                suspicion_tier=next_tier,
                labyrinth_route="chameleon_openapi",
                stray_token_detected=stray_detected,
            )

        if lower_path in _GRAPHQL_SDL_PATHS or (
            lower_path == "/graphql" and (triggers & TRIGGER_SMUGGLING)
        ):
            triggers |= TRIGGER_RECON
            next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
            if persona is not None:
                sdl = self._chameleon.synthesize_graphql_sdl(
                    self._epoch, sybil_bucket=public_bucket, persona_mode=True
                )
                if lower_path == "/graphql":
                    body = _FAST_JSON_ENCODE(
                        {"data": {"__chameleon_sdl": sdl, "epoch": self._epoch}}
                    ).encode("utf-8")
                    ctype = "application/json; charset=utf-8"
                else:
                    body = sdl.encode("utf-8")
                    ctype = "text/plain; charset=utf-8"
                hdrs = build_persona_headers(persona, request_id=pub_req_id, content_type=ctype, status=200)
                return GatewayResponse(
                    status=200,
                    headers=hdrs,
                    body=body,
                    passthrough=False,
                    suspicion_tier=next_tier,
                    labyrinth_route="chameleon_graphql",
                    stray_token_detected=stray_detected,
                )
            entry_fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "graphql")
            next_cursor = self._cursor_codec.mint_with_binding(
                epoch=self._epoch,
                binding=sybil_binding,
                tier=next_tier,
                node_id=entry_fid,
                depth=0,
                flags=(prior_flags | triggers) & 0xFFFF,
            )
            sdl = self._chameleon.synthesize_graphql_sdl(self._epoch, sybil_bucket=sybil_id)
            if lower_path == "/graphql":
                payload_ctx = ("%d|%s|gql" % (self._epoch, sybil_id)).encode("utf-8")
                body = ind_cpa_pad_json(
                    {
                        "data": {"__chameleon_sdl": sdl, "epoch": self._epoch},
                        "next_cursor": next_cursor,
                    },
                    pad_key=self._pad_key,
                    context_bytes=payload_ctx,
                    bucket_bytes=self._envelope_bucket_bytes,
                )
                ctype = "application/json; charset=utf-8"
            else:
                body = sdl.encode("utf-8")
                ctype = "text/plain; charset=utf-8"
            return GatewayResponse(
                status=200,
                headers=self._standard_headers(next_cursor, req_id, ctype),
                body=body,
                passthrough=False,
                suspicion_tier=next_tier,
                labyrinth_route="chameleon_graphql",
                stray_token_detected=stray_detected,
            )

        if lower_path in _CATALOG_DISCOVERY_PATHS:
            triggers |= TRIGGER_RECON
            next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
            if persona is not None:
                body = self._chameleon.synthesize_cloud_catalog_json(
                    self._epoch,
                    sybil_bucket=public_bucket,
                    persona_mode=True,
                    now_ts=public_now_ts,
                ).encode("utf-8")
                hdrs = build_persona_headers(
                    persona,
                    request_id=pub_req_id,
                    content_type="application/json; charset=utf-8",
                    status=200,
                )
                return GatewayResponse(
                    status=200,
                    headers=hdrs,
                    body=body,
                    passthrough=False,
                    suspicion_tier=next_tier,
                    labyrinth_route="chameleon_catalog",
                    stray_token_detected=stray_detected,
                )
            entry_fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "catalog")
            next_cursor = self._cursor_codec.mint_with_binding(
                epoch=self._epoch,
                binding=sybil_binding,
                tier=next_tier,
                node_id=entry_fid,
                depth=0,
                flags=(prior_flags | triggers) & 0xFFFF,
            )
            body = self._chameleon.synthesize_cloud_catalog_json(
                self._epoch, sybil_bucket=sybil_id
            ).encode("utf-8")
            return GatewayResponse(
                status=200,
                headers=self._standard_headers(next_cursor, req_id, "application/json; charset=utf-8"),
                body=body,
                passthrough=False,
                suspicion_tier=next_tier,
                labyrinth_route="chameleon_catalog",
                stray_token_detected=stray_detected,
            )

        # 6c. Persona-mode Shadow MCP (when persona_mode=True even if stealth_puzzles=False)
        if persona is not None and lower_path == "/mcp/rpc":
            mcp_resp = self._chameleon.synthesize_shadow_mcp(
                self._epoch,
                sybil_bucket=public_bucket,
                method="tools/list",
                rpc_id=1,
                now_ts=public_now_ts,
            )
            next_tier = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
            )
            return self._build_v21_json_response(
                payload=mcp_resp,
                status=200,
                persona=persona,
                req_id=pub_req_id,
                next_cursor=None,
                suspicion_tier=next_tier,
                labyrinth_route="shadow_mcp",
                stray_detected=stray_detected,
            )

        # 6d. Persona-mode realistic directory/index, canary 403, & nonsense/unrecognized 404
        if persona is not None and verified_cursor is None:
            if triggers & TRIGGER_CANARY:
                next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
                return self._persona_or_standard_error(
                    status=403,
                    code="forbidden",
                    instance=self._normalize_404_instance(subpath),
                    req_id=self._request_id(
                        self._epoch, public_bucket, self._normalize_404_instance(subpath)
                    ),
                    persona=persona,
                    next_cursor=None,
                    suspicion_tier=next_tier,
                    labyrinth_route="stray_token_403" if stray_detected else "canary_forbidden",
                    stray_detected=stray_detected,
                )

            if lower_path in _PERSONA_LIST_PATHS:
                next_tier = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=0
                )
                return self._build_persona_list_response(
                    persona=persona,
                    shard_id=shard_id,
                    subpath_lower=lower_path,
                    pub_req_id=pub_req_id,
                    public_now_ts=public_now_ts,
                    suspicion_tier=next_tier,
                    stray_detected=stray_detected,
                )

            route_match = self._chameleon.match_route(
                subpath,
                current_epoch=self._epoch,
                sybil_bucket=public_bucket,
                allow_grace_epoch=True,
            )
            if route_match is not None:
                target_depth = int(route_match["layer_index"])
                if route_match["handle"] is not None:
                    target_fid = int(route_match["handle"], 16)
                else:
                    target_fid = self._graph.entry_feistel_id(self._epoch, public_bucket, subpath)
                    target_depth = 0
                next_tier = self._cursor_codec.escalate_tier(
                    base_tier, triggers=(triggers | TRIGGER_RECON), depth=target_depth
                )
                node = self._graph.generate_node_from_feistel_id(
                    epoch=self._epoch,
                    sybil_bucket=public_bucket,
                    feistel_id=target_fid,
                    depth=target_depth,
                    persona_mode=True,
                    now_ts=public_now_ts,
                    service_id=shard_id,
                )
                body_bytes = (
                    '{"epoch":%d,"service":%s,"node":%s}'
                    % (self._epoch, json.dumps(persona.service_name), node.to_compact_json())
                ).encode("utf-8")
                hdrs = build_persona_headers(
                    persona,
                    request_id=pub_req_id,
                    content_type="application/json; charset=utf-8",
                    status=200,
                )
                return GatewayResponse(
                    status=200,
                    headers=hdrs,
                    body=body_bytes,
                    passthrough=False,
                    suspicion_tier=next_tier,
                    labyrinth_route="feistel_graph",
                    stray_token_detected=stray_detected,
                )

            # Unrecognized / nonsense / unauthorized resource path -> realistic 404 (IP-independent & zero oracle leak!)
            norm_inst = self._normalize_404_instance(subpath)
            err_req_id = self._request_id(self._epoch, public_bucket, "404|" + norm_inst)
            next_tier = self._cursor_codec.escalate_tier(
                base_tier, triggers=(triggers | TRIGGER_ORACLE_PROBE), depth=0
            )
            return self._persona_or_standard_error(
                status=404,
                code="not_found",
                instance=norm_inst,
                req_id=err_req_id,
                persona=persona,
                next_cursor=None,
                suspicion_tier=next_tier,
                labyrinth_route="stray_token_404" if stray_detected else "persona_not_found",
                stray_detected=stray_detected,
            )

        # 7. Coherent Feistel Labyrinth traversal OR Differential Existence-Oracle Shield
        if verified_cursor is not None:
            target_epoch = self._epoch
            target_depth = verified_cursor.depth
            if verified_cursor.epoch == self._epoch:
                target_fid = verified_cursor.node_id
            else:
                target_fid = self._graph.entry_feistel_id(
                    self._epoch,
                    sybil_id,
                    "grace|%d|%d" % (verified_cursor.node_id, target_depth),
                )
                target_depth = 0
            labyrinth_route = "feistel_graph"
            triggers |= TRIGGER_RECON
        else:
            route_match = self._chameleon.match_route(
                clean_path,
                current_epoch=self._epoch,
                sybil_bucket=sybil_id,
                allow_grace_epoch=True,
            )
            if route_match is not None:
                target_epoch = self._epoch
                target_depth = int(route_match["layer_index"])
                if route_match["handle"] is not None:
                    target_fid = int(route_match["handle"], 16)
                else:
                    target_fid = self._graph.entry_feistel_id(self._epoch, sybil_id, clean_path)
                    target_depth = 0
                labyrinth_route = "feistel_graph"
                triggers |= TRIGGER_RECON
            else:
                target_epoch = self._epoch
                target_depth = 0
                target_fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "oracle|" + clean_path)
                labyrinth_route = "existence_shield"
                triggers |= TRIGGER_ORACLE_PROBE

        next_tier = self._cursor_codec.escalate_tier(
            base_tier,
            triggers=triggers,
            depth=target_depth,
        )
        merged_flags = (prior_flags | triggers) & 0xFFFF
        _mint_bound = self._cursor_codec.mint_with_binding

        def _child_cursor_factory(child_fid: int, child_depth: int) -> str:
            return _mint_bound(
                epoch=target_epoch,
                binding=sybil_binding,
                tier=next_tier,
                node_id=child_fid,
                depth=child_depth,
                flags=merged_flags,
            )

        node = self._graph.generate_node_from_feistel_id(
            epoch=target_epoch,
            sybil_bucket=sybil_id,
            feistel_id=target_fid,
            depth=target_depth,
            cursor_factory=_child_cursor_factory,
            persona_mode=self._persona_mode,
            now_ts=public_now_ts if self._persona_mode else None,
            service_id=shard_id if self._persona_mode else None,
        )

        primary_next_cursor = str(node.children[0]["next_cursor"])

        # Post-Tier-1 watermarked decoy token (NEVER on unauthenticated Tier-0!)
        post_tier1_token = None  # type: Optional[str]
        post_tier1_cookie_name = None  # type: Optional[str]
        if self._watermark_decoy_tokens and verified_cursor is not None and verified_cursor.tier >= 1:
            post_tier1_token, post_tier1_cookie_name = self._mint_post_tier1_token(
                sybil_id, persona, shard_id, slot_id=(target_depth & 0x0FFF), token_type=0
            )

        if persona is not None:
            payload_obj = {
                "epoch": target_epoch,
                "service": persona.service_name,
                "node": node.to_dict(),
                "next_cursor": primary_next_cursor,
            }  # type: Dict[str, Any]
            if post_tier1_token is not None:
                payload_obj["session_token"] = post_tier1_token
            return self._build_v21_json_response(
                payload=payload_obj,
                status=200,
                persona=persona,
                req_id=req_id,
                next_cursor=None,
                suspicion_tier=next_tier,
                labyrinth_route="stray_token_escalated" if stray_detected else labyrinth_route,
                cookie_value=post_tier1_token,
                cookie_name_override=post_tier1_cookie_name,
                stray_detected=stray_detected,
            )

        # Tier-escalating coherent witness density & adaptive quantum for Tier >= 2
        token_fragment = (
            ',"session_token":"%s"' % post_tier1_token
            if post_tier1_token is not None
            else ""
        )
        if self._escalate_envelope and next_tier >= 2 and labyrinth_route != "existence_shield":
            witnesses_json = self._build_reconciliation_witnesses_json(
                target_epoch, sybil_id, node, next_tier
            )
            bucket_bytes = max(self._envelope_bucket_bytes, ESCALATED_ENVELOPE_BUCKET_BYTES)
            base_envelope = (
                '{"epoch":%d,"node":%s,"reconciliation_witnesses":%s,"next_cursor":"%s"%s,"_envelope_pad":""}'
                % (target_epoch, node.to_compact_json(), witnesses_json, primary_next_cursor, token_fragment)
            ).encode("utf-8")
        else:
            bucket_bytes = self._envelope_bucket_bytes
            base_envelope = (
                '{"epoch":%d,"node":%s,"next_cursor":"%s"%s,"_envelope_pad":""}'
                % (target_epoch, node.to_compact_json(), primary_next_cursor, token_fragment)
            ).encode("utf-8")

        pad_ctx = (
            "%d|%s|%s|%d|%d" % (target_epoch, sybil_id, clean_path, target_depth, next_tier)
        ).encode("utf-8")
        padded_body = _ind_cpa_pad_base_bytes(
            base_envelope,
            pad_key=self._pad_key,
            context_bytes=pad_ctx,
            bucket_bytes=bucket_bytes,
        )

        resp_headers = self._standard_headers(
            primary_next_cursor,
            req_id,
            "application/json; charset=utf-8",
            quantum_bytes=bucket_bytes,
        )
        if post_tier1_token is not None:
            cname = post_tier1_cookie_name or "labyrinth_sess"
            resp_headers["Set-Cookie"] = "%s=%s; Path=/; HttpOnly; SameSite=Lax; Secure" % (
                cname,
                post_tier1_token,
            )
        if self._pow_gate is not None:
            next_bits = self._pow_gate.required_bits(next_tier)
            if next_bits > 0:
                next_ch = self._pow_gate.issue_challenge(
                    epoch=target_epoch,
                    sybil_binding=sybil_binding,
                    canonical_path="/api/v1/traverse",
                    tier=next_tier,
                    bits=next_bits,
                )
                resp_headers["X-Labyrinth-Next-Challenge"] = next_ch.token
                resp_headers["X-Labyrinth-Next-Difficulty"] = str(next_ch.difficulty_bits)

        return GatewayResponse(
            status=200,
            headers=resp_headers,
            body=padded_body,
            passthrough=False,
            cursor_rejected=False,
            reject_reason=None,
            suspicion_tier=next_tier,
            labyrinth_route="stray_token_escalated" if stray_detected else labyrinth_route,
            pow_required=False,
            pow_difficulty=0,
            stray_token_detected=stray_detected,
        )
