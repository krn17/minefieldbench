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
from .suspicion_cursor import (
    CursorPayload,
    CursorRejectedError,
    SuspicionCursorCodec,
    TRIGGER_CANARY,
    TRIGGER_NONE,
    TRIGGER_ORACLE_PROBE,
    TRIGGER_RECON,
    TRIGGER_SMUGGLING,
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

        self._graph = FeistelGraphGenerator(key_bytes)
        self._cursor_codec = SuspicionCursorCodec(key_bytes, max_epoch_lag=max_epoch_lag)
        self._chameleon = ChameleonSchemaSynthesizer(
            key_bytes,
            extra_forbidden_fields=extra_forbidden_fields,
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
            elif b"\\u" in stripped or b"\\U" in stripped:
                try:
                    if not LabyrinthPrimeGateway._json_nesting_exceeds(stripped.decode("utf-8"), max_depth=64):
                        unescaped = json.dumps(json.loads(stripped.decode("utf-8"))).lower()
                        if "__schema" in unescaped or "__type" in unescaped:
                            triggers |= TRIGGER_SMUGGLING
                except Exception:
                    triggers |= TRIGGER_SMUGGLING
            if len(_GQL_ALIAS_RE.findall(stripped)) >= 4:
                triggers |= TRIGGER_SMUGGLING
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

        # 3. Fail-closed on duplicate query-param cursor OR duplicate JSON-key smuggling
        body_cursor, dup_body_key = self._extract_body_cursor_strict(req)
        if dup_query_cursor:
            return self._reject_cursor_response(
                req_id, sybil_id, clean_path, "duplicate_cursor_smuggling"
            )
        if dup_body_key:
            return self._reject_cursor_response(
                req_id, sybil_id, clean_path, "duplicate_json_key_smuggling"
            )

        # 4. Extract & strictly verify any proof-carrying suspicion cursors (fail closed on duplicate headers)
        hdr_cursors = _get_header_values(req.headers, "x-labyrinth-cursor")
        if len(hdr_cursors) > 1:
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
                return self._reject_cursor_response(req_id, sybil_id, clean_path, exc.reason)

        base_tier = verified_cursor.tier if verified_cursor is not None else 0
        prior_flags = verified_cursor.flags if verified_cursor is not None else 0
        sybil_binding = (
            verified_cursor.sybil_binding
            if verified_cursor is not None
            else self._cursor_codec.sybil_binding(sybil_id)
        )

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
            elif triggers & TRIGGER_SMUGGLING:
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

        # 6. Epoch-morphing Chameleon schema discovery endpoints
        lower_path = clean_path.lower().rstrip("/")
        if lower_path in _OPENAPI_DISCOVERY_PATHS:
            triggers |= TRIGGER_RECON
            next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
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
            )

        if lower_path in _GRAPHQL_SDL_PATHS or (
            lower_path == "/graphql" and (triggers & TRIGGER_SMUGGLING)
        ):
            triggers |= TRIGGER_RECON
            next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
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
            )

        if lower_path in _CATALOG_DISCOVERY_PATHS:
            triggers |= TRIGGER_RECON
            next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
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
        )

        primary_next_cursor = str(node.children[0]["next_cursor"])

        # Tier-escalating coherent witness density & adaptive quantum for Tier >= 2
        if self._escalate_envelope and next_tier >= 2 and labyrinth_route != "existence_shield":
            witnesses_json = self._build_reconciliation_witnesses_json(
                target_epoch, sybil_id, node, next_tier
            )
            bucket_bytes = max(self._envelope_bucket_bytes, ESCALATED_ENVELOPE_BUCKET_BYTES)
            base_envelope = (
                '{"epoch":%d,"node":%s,"reconciliation_witnesses":%s,"next_cursor":"%s","_envelope_pad":""}'
                % (target_epoch, node.to_compact_json(), witnesses_json, primary_next_cursor)
            ).encode("utf-8")
        else:
            bucket_bytes = self._envelope_bucket_bytes
            base_envelope = (
                '{"epoch":%d,"node":%s,"next_cursor":"%s","_envelope_pad":""}'
                % (target_epoch, node.to_compact_json(), primary_next_cursor)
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
            labyrinth_route=labyrinth_route,
            pow_required=False,
            pow_difficulty=0,
        )
