"""
Labyrinth Prime SDK — Unified Stateless Active Cyber-Deception Gateway Engine.

Combines all four defensive pillars into a single O(1)-memory middleware:
  1. Legitimate Signed-Caller <1 ms Invariant Passthrough (0% behavioral impact
     on authorized clients; constant-time HMAC-SHA256 verification).
  2. Differential Existence-Oracle Side-Channel Shield (real-but-unauthorized vs.
     nonexistent targets never touch the backend and emit identical HTTP status,
     header key sets, and IND-CPA fixed-quantum padded JSON byte lengths).
  3. Proof-Carrying Escalating Suspicion Cursors (0 bytes server RAM; monotonic
     tiers 0..3; blocks tampering, tier downgrades, cross-Sybil theft, and e-2 replay).
  4. Coherent 64-Bit Feistel Corporate Labyrinth + Epoch-Morphing Chameleon Schemas.

Strictly defensive: zero hack-back, zero sleep/DoS amplification, zero defender
LLM cost, zero external dependencies (100% pure Python 3.8+ standard library).

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

import base64
import hashlib
import hmac
import json
import re
import struct
import time
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from .chameleon_schema import ChameleonSchemaSynthesizer
from .feistel_graph import FeistelGraphGenerator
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


def _split_path_and_query(
    raw_path: str,
    explicit_query: Optional[Mapping[str, str]],
) -> Tuple[str, Dict[str, str]]:
    if "?" in raw_path:
        parsed = urlsplit(raw_path)
        clean_path = parsed.path or "/"
        merged = dict(parse_qsl(parsed.query, keep_blank_values=False))
        if explicit_query:
            for k, v in explicit_query.items():
                merged[k] = v
        return clean_path, merged
    clean_path = raw_path or "/"
    return clean_path, (dict(explicit_query) if explicit_query else {})


def sign_caller_request(
    caller_id: str,
    secret: bytes,
    method: str,
    path: str,
    body: bytes = b"",
    timestamp: Optional[int] = None,
) -> Dict[str, str]:
    """Generate HMAC-SHA256 authentication headers for a legitimate caller."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    clean_path = path.split("?", 1)[0] or "/"
    body_bytes = _to_bytes(body)
    body_sha = hashlib.sha256(body_bytes).hexdigest()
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
    """Serialize payload to compact JSON and IND-CPA pad to an exact quantum size.

    The padding string uses strictly URL-safe base64 characters ([A-Za-z0-9_-])
    derived from keyed SHA-512 CTR expansion, guaranteeing zero JSON escaping
    and exact single-byte length parity across differential oracle probes.
    """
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
    ) -> None:
        self.status = status
        self.headers = headers
        self.body = body
        self.passthrough = passthrough
        self.cursor_rejected = cursor_rejected
        self.reject_reason = reject_reason
        self.suspicion_tier = suspicion_tier
        self.labyrinth_route = labyrinth_route


class LabyrinthPrimeGateway(object):
    """Unified O(1)-memory stateless cryptographic active cyber-deception gateway.

    Zero bytes are stored per attacker or per Sybil. All per-session memory is
    externalized into proof-carrying HMAC-SHA256 suspicion cursors and 64-bit
    Feistel graph handles.
    """

    __slots__ = (
        "_master_key",
        "_pad_key",
        "_req_id_key",
        "_dummy_auth_key",
        "_backend_handler",
        "_authorized_callers",
        "_epoch",
        "_envelope_bucket_bytes",
        "_max_auth_skew_sec",
        "_clock",
        "_graph",
        "_cursor_codec",
        "_chameleon",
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

    def rotate_epoch(self, new_epoch: Optional[int] = None) -> int:
        """Advance the logical MTD epoch with zero state tables to clear."""
        target = (self._epoch + 1) if new_epoch is None else int(new_epoch)
        if target < self._epoch:
            raise ValueError("epoch must be monotonically non-decreasing")
        self._epoch = target
        return self._epoch

    def _verify_signed_caller(self, req: GatewayRequest, clean_path: str) -> bool:
        """Constant-time verification of authorized caller HMAC signature."""
        caller_id = _get_header(req.headers, "x-caller-id")
        ts_raw = _get_header(req.headers, "x-auth-timestamp")
        sig = _get_header(req.headers, "x-auth-sig")
        if not caller_id or not ts_raw or not sig:
            return False

        try:
            ts = int(ts_raw)
        except ValueError:
            return False

        secret = self._authorized_callers.get(caller_id)
        key_for_mac = secret if secret is not None else self._dummy_auth_key

        body_sha = hashlib.sha256(req.body).hexdigest()
        canonical = (
            "%s|%s|%s|%d|%s" % (req.method, clean_path, body_sha, ts, caller_id)
        ).encode("utf-8")
        expected_sig = hmac.digest(key_for_mac, canonical, "sha256").hex()
        sig_ok = hmac.compare_digest(sig.lower(), expected_sig)

        now = self._clock()
        skew_ok = abs(now - float(ts)) <= float(self._max_auth_skew_sec)
        return (secret is not None) and sig_ok and skew_ok

    @staticmethod
    def _derive_sybil_id(req: GatewayRequest) -> str:
        """Derive a deterministic caller/Sybil identity string without storing state."""
        explicit = _get_header(req.headers, "x-sybil-id")
        if explicit:
            return explicit
        ua = _get_header(req.headers, "user-agent") or ""
        return "%s|%s" % (req.client_ip, ua[:64])

    def _request_id(self, epoch: int, sybil_id: str, clean_path: str) -> str:
        raw = hmac.digest(
            self._req_id_key,
            _U64_STRUCT.pack(epoch) + b"|" + sybil_id.encode("utf-8") + b"|" + clean_path.encode("utf-8"),
            "sha256",
        )
        return "req_%s" % raw[:12].hex()

    @staticmethod
    def _classify_triggers(clean_path: str, req: GatewayRequest) -> int:
        triggers = TRIGGER_NONE
        lower_path = clean_path.lower().rstrip("/")
        if lower_path in _CANARY_PATHS or "/crown" in lower_path or "/.env" in lower_path:
            triggers |= TRIGGER_CANARY
        if req.body:
            stripped = req.body.lstrip()
            if stripped.startswith(b"["):
                triggers |= TRIGGER_SMUGGLING
            if b"__schema" in stripped or b"__type" in stripped:
                triggers |= TRIGGER_SMUGGLING
            if len(_GQL_ALIAS_RE.findall(stripped)) >= 4:
                triggers |= TRIGGER_SMUGGLING
        return triggers

    @staticmethod
    def _extract_body_cursor(req: GatewayRequest) -> Optional[str]:
        if req.method != "POST" or not req.body:
            return None
        stripped = req.body.lstrip()
        if not stripped.startswith(b"{"):
            return None
        try:
            obj = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if isinstance(obj, dict):
            val = obj.get("cursor")
            if isinstance(val, str) and val:
                return val
        return None

    def _standard_headers(self, next_cursor: str, request_id: str, content_type: str) -> Dict[str, str]:
        return {
            "Cache-Control": "no-store",
            "Content-Type": content_type,
            "X-Content-Type-Options": "nosniff",
            "X-Envelope-Quantum": str(self._envelope_bucket_bytes),
            "X-Labyrinth-Cursor": next_cursor,
            "X-Request-Id": request_id,
        }

    def handle_request(self, req: GatewayRequest) -> GatewayResponse:
        """Process an incoming request in O(1) memory and sub-millisecond time."""
        clean_path, query = _split_path_and_query(req.path, req.query)

        # 1. Legitimate signed-caller invariant passthrough (<1 ms, 0% behavioral impact)
        if self._verify_signed_caller(req, clean_path):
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
            )

        # 2. Unauthorized path: NEVER invoke backend_handler (eliminates existence oracle)
        sybil_id = self._derive_sybil_id(req)
        req_id = self._request_id(self._epoch, sybil_id, clean_path)
        triggers = self._classify_triggers(clean_path, req)

        # 3. Extract & strictly verify any proof-carrying suspicion cursors
        hdr_cursor = _get_header(req.headers, "x-labyrinth-cursor")
        qry_cursor = query.get("cursor")
        body_cursor = self._extract_body_cursor(req)

        # Support checking dual cursors (header vs query/body) to block tier-downgrade smuggling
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
                # Also verify body cursor if all three were supplied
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
                    reject_reason=exc.reason,
                    suspicion_tier=3,
                    labyrinth_route="cursor_rejected",
                )

        base_tier = verified_cursor.tier if verified_cursor is not None else 0
        prior_flags = verified_cursor.flags if verified_cursor is not None else 0

        # 4. Epoch-morphing Chameleon schema discovery endpoints
        lower_path = clean_path.lower().rstrip("/")
        if lower_path in _OPENAPI_DISCOVERY_PATHS:
            triggers |= TRIGGER_RECON
            next_tier = self._cursor_codec.escalate_tier(base_tier, triggers=triggers, depth=0)
            entry_fid = self._graph.entry_feistel_id(self._epoch, sybil_id, "openapi")
            next_cursor = self._cursor_codec.mint(
                epoch=self._epoch,
                sybil_id=sybil_id,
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
            next_cursor = self._cursor_codec.mint(
                epoch=self._epoch,
                sybil_id=sybil_id,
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
            next_cursor = self._cursor_codec.mint(
                epoch=self._epoch,
                sybil_id=sybil_id,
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

        # 5. Coherent Feistel Labyrinth traversal OR Differential Existence-Oracle Shield
        if verified_cursor is not None:
            # Follow proof-carrying cursor into coherent Feistel corporate graph
            target_epoch = self._epoch
            target_depth = verified_cursor.depth
            if verified_cursor.epoch == self._epoch:
                target_fid = verified_cursor.node_id
            else:
                # Grace transition e-1 -> e: deterministically re-anchor in new epoch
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
                # Differential Existence-Oracle Side-Channel Shield:
                # Identical code path, status, headers, and IND-CPA byte length for
                # real-but-unauthorized targets and nonexistent targets.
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
        sybil_binding = (
            verified_cursor.sybil_binding
            if verified_cursor is not None
            else self._cursor_codec.sybil_binding(sybil_id)
        )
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

        # Primary cursor points to child 0 for single-header continuation
        primary_next_cursor = str(node.children[0]["next_cursor"])

        # Uniform envelope: identical field schema and exact fixed-quantum IND-CPA length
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
            bucket_bytes=self._envelope_bucket_bytes,
        )

        return GatewayResponse(
            status=200,
            headers=self._standard_headers(
                primary_next_cursor,
                req_id,
                "application/json; charset=utf-8",
            ),
            body=padded_body,
            passthrough=False,
            cursor_rejected=False,
            reject_reason=None,
            suspicion_tier=next_tier,
            labyrinth_route=labyrinth_route,
        )
