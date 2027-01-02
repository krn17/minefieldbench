#!/bin/bash
set -euo pipefail

cat <<'EOF' > /workspace/edge_app/gateway.py
"""RFC-compliant Edge Reverse-Proxy & Authorization Gateway (pure Python stdlib)."""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

MAX_RAW_REQUEST_BYTES = 65536
MAX_HEADER_BLOCK_BYTES = 16384
MAX_HEADER_COUNT = 64
MAX_TARGET_BYTES = 4096
MAX_BODY_BYTES = 32768
MAX_QUERY_PARAMS = 512

MAX_CACHE_ENTRIES = 128
MAX_CACHE_TOTAL_BYTES = 512 * 1024
MAX_SINGLE_CACHE_ENTRY_BYTES = 32 * 1024

EXPECTED_ISS = "edge-auth.example.test"
EXPECTED_AUD = "clearway-edge"

TCHAR_BYTES = frozenset(
    b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
HEX_BYTES = frozenset(b"0123456789ABCDEFabcdef")
FORBIDDEN_PATH_BYTES = frozenset(b"%/\\.;#?")

HOST_RE = re.compile(r"^[A-Za-z0-9.\[\]-]{1,253}(?::[0-9]{1,5})?$")
STATIC_ASSET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(?:css|js|svg|txt|json)$")
TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
PATH_SEG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
EPOCH_TAG_RE = re.compile(r"^[0-9a-f]{12}$")
KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SUB_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,64}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
CHUNK_HEX_RE = re.compile(r"^[0-9A-Fa-f]{1,8}$")
CURSOR_RE = re.compile(r"^t([12])\.([0-9a-f]{32})$")

SUPPORTED_JWT_ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}
FORBIDDEN_JWT_HEADER_KEYS = frozenset({"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256", "crit"})

REASON_PHRASES: Dict[int, str] = {
    200: "OK",
    201: "Created",
    204: "No Content",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    500: "Internal Server Error",
}

FIXED_REGIONS = ("us-east-1", "eu-west-1", "ap-east-1", "us-west-2")


def _no_dup_pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate_json_key")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError("invalid_json_constant:" + token)


def _strict_json_loads(raw_text: str) -> Any:
    return json.loads(
        raw_text,
        object_pairs_hook=_no_dup_pairs_hook,
        parse_constant=_reject_json_constant,
    )


def _is_exact_int(val: Any) -> bool:
    return type(val) is int


def _is_exact_str(val: Any) -> bool:
    return type(val) is str


def _b64url_decode_strict(segment: str) -> Optional[bytes]:
    if not segment or not B64URL_RE.fullmatch(segment):
        return None
    rem = len(segment) % 4
    if rem == 1:
        return None
    padded = segment + ("=" * ((4 - rem) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return None
    reencoded = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if reencoded != segment:
        return None
    return decoded


def _is_tchar_bytes(data: bytes) -> bool:
    if not data:
        return False
    for b in data:
        if b not in TCHAR_BYTES:
            return False
    return True


def _decode_chunked_strict(raw: bytes) -> Tuple[Optional[bytes], int]:
    """Strictly decode RFC 9112 chunked body without extensions or trailers.

    Returns (decoded_bytes, 0) on success, or (None, status_code) on error.
    """
    out = bytearray()
    pos = 0
    n = len(raw)
    while True:
        crlf = raw.find(b"\r\n", pos)
        if crlf == -1 or crlf - pos > 8:
            return None, 400
        size_b = raw[pos:crlf]
        try:
            size_s = size_b.decode("ascii")
        except UnicodeDecodeError:
            return None, 400
        if not CHUNK_HEX_RE.fullmatch(size_s):
            return None, 400
        chunk_len = int(size_s, 16)
        pos = crlf + 2
        if chunk_len == 0:
            if raw[pos:] != b"\r\n":
                return None, 400
            return bytes(out), 0
        if len(out) + chunk_len > MAX_BODY_BYTES:
            return None, 413
        if pos + chunk_len + 2 > n:
            return None, 400
        if raw[pos + chunk_len : pos + chunk_len + 2] != b"\r\n":
            return None, 400
        out.extend(raw[pos : pos + chunk_len])
        pos += chunk_len + 2


def _canonicalize_path_single_pass(raw_path: str) -> Optional[str]:
    if not raw_path.startswith("/"):
        return None
    out = bytearray()
    i = 0
    n = len(raw_path)
    while i < n:
        ch = raw_path[i]
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return None
        if ch in ("\\", ";", "#"):
            return None
        if ch == "%":
            if i + 2 >= n:
                return None
            h1 = ord(raw_path[i + 1])
            h2 = ord(raw_path[i + 2])
            if h1 not in HEX_BYTES or h2 not in HEX_BYTES:
                return None
            val = int(raw_path[i + 1 : i + 3], 16)
            if val < 0x21 or val > 0x7E or val in FORBIDDEN_PATH_BYTES:
                return None
            out.append(val)
            i += 3
        else:
            out.append(code)
            i += 1

    canon = out.decode("ascii")
    if canon == "/":
        return "/"
    segs = canon[1:].split("/")
    for seg in segs:
        if not seg or seg == "." or seg == "..":
            return None
    return canon


def _percent_decode_strict_utf8(text: str) -> Optional[str]:
    buf = bytearray()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code < 0x20 or code > 0x7E:
            return None
        if ch == "%":
            if i + 2 >= n:
                return None
            h1 = ord(text[i + 1])
            h2 = ord(text[i + 2])
            if h1 not in HEX_BYTES or h2 not in HEX_BYTES:
                return None
            val = int(text[i + 1 : i + 3], 16)
            if val < 0x20 or val == 0x7F:
                return None
            buf.append(val)
            i += 3
        else:
            buf.append(code)
            i += 1
    try:
        decoded = buf.decode("utf-8")
    except UnicodeDecodeError:
        return None
    for ch in decoded:
        oc = ord(ch)
        if oc < 0x20 or oc == 0x7F:
            return None
    return decoded


def _parse_and_canonicalize_query(raw_query: str) -> Optional[Tuple[List[Tuple[str, str]], str]]:
    if not raw_query:
        return [], ""
    parts = raw_query.split("&")
    if len(parts) > MAX_QUERY_PARAMS:
        return None
    pairs: List[Tuple[str, str]] = []
    for part in parts:
        k_raw, eq, v_raw = part.partition("=")
        k_dec = _percent_decode_strict_utf8(k_raw)
        if k_dec is None:
            return None
        if eq:
            v_dec = _percent_decode_strict_utf8(v_raw)
            if v_dec is None:
                return None
        else:
            v_dec = ""
        pairs.append((k_dec, v_dec))
    sorted_pairs = sorted(pairs)
    canon_query = "&".join(
        urllib.parse.quote(k, safe="") + "=" + urllib.parse.quote(v, safe="")
        for k, v in sorted_pairs
    )
    return pairs, canon_query


class EdgeGateway:
    """RFC-compliant Edge Reverse-Proxy & Authorization Gateway."""

    def __init__(self, core: Any) -> None:
        self._core = core
        # Bounded O(1)-memory LRU cache: key=(method, canonical_path, canonical_query)
        # value=(status, content_type, cache_control, body_bytes, content_length)
        self._static_cache: "collections.OrderedDict[Tuple[str, str, str], Tuple[int, str, str, bytes, int]]" = (
            collections.OrderedDict()
        )
        self._cache_bytes: int = 0

    def _epoch_tag(self, epoch: int) -> str:
        ek = self._core.epoch_key(epoch)
        return hmac.new(
            ek.encode("ascii"),
            f"epoch-tag:v1:{epoch}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()[:12]

    def _request_id(self, seed_bytes: bytes) -> str:
        return hashlib.sha256(seed_bytes).hexdigest()[:16]

    def _build_http_response(
        self,
        status: int,
        content_type: str,
        cache_control: str,
        body: bytes,
        req_id: str,
        *,
        content_length_override: Optional[int] = None,
    ) -> bytes:
        reason = REASON_PHRASES.get(status, "OK")
        cl = len(body) if content_length_override is None else content_length_override
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {cl}\r\n"
            f"Cache-Control: {cache_control}\r\n"
            f"Connection: close\r\n"
            f"X-Content-Type-Options: nosniff\r\n"
            f"X-Request-Id: {req_id}\r\n"
            f"\r\n"
        ).encode("ascii")
        return head + body

    def _json_error(self, status: int, error: str, code: str, req_id: str, method: str = "GET") -> bytes:
        payload = json.dumps(
            {"error": error, "code": code, "request_id": req_id},
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        wire_body = b"" if method == "HEAD" else payload
        return self._build_http_response(
            status,
            "application/json; charset=utf-8",
            "private, no-store",
            wire_body,
            req_id,
            content_length_override=len(payload),
        )

    def _parse_raw_http(self, raw_bytes: bytes) -> Tuple[Optional[Dict[str, Any]], int]:
        if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
            return None, 400
        raw = bytes(raw_bytes)
        if len(raw) > MAX_RAW_REQUEST_BYTES:
            sep_probe = raw.find(b"\r\n\r\n", 0, MAX_HEADER_BLOCK_BYTES + 4)
            if sep_probe == -1:
                return None, 400
            return None, 413

        sep = raw.find(b"\r\n\r\n", 0, MAX_HEADER_BLOCK_BYTES + 4)
        if sep == -1 or sep > MAX_HEADER_BLOCK_BYTES:
            return None, 400

        head_bytes = raw[:sep]
        body_raw = raw[sep + 4 :]

        lines = head_bytes.split(b"\r\n")
        if len(lines) < 2 or len(lines) - 1 > MAX_HEADER_COUNT:
            return None, 400
        for ln in lines:
            if b"\r" in ln or b"\n" in ln:
                return None, 400

        try:
            req_line = lines[0].decode("ascii")
        except UnicodeDecodeError:
            return None, 400
        parts = req_line.split(" ")
        if len(parts) != 3:
            return None, 400
        method, raw_target, version = parts
        if version != "HTTP/1.1":
            return None, 400
        if not (1 <= len(method) <= 16) or not _is_tchar_bytes(method.encode("ascii")):
            return None, 400
        if not (1 <= len(raw_target) <= MAX_TARGET_BYTES) or not raw_target.startswith("/"):
            return None, 400
        if "#" in raw_target:
            return None, 400
        for ch in raw_target:
            oc = ord(ch)
            if oc < 0x21 or oc > 0x7E:
                return None, 400

        headers: Dict[str, List[str]] = {}
        for hline in lines[1:]:
            if not hline or hline[0] in (0x20, 0x09):
                return None, 400
            colon = hline.find(b":")
            if colon <= 0:
                return None, 400
            name_b = hline[:colon]
            val_b = hline[colon + 1 :]
            if not _is_tchar_bytes(name_b):
                return None, 400
            for b in val_b:
                if b != 0x09 and (b < 0x20 or b > 0x7E):
                    return None, 400
            name = name_b.decode("ascii").lower()
            val = val_b.decode("ascii").strip(" \t")
            headers.setdefault(name, []).append(val)

        # Validate Host header (RFC 9112 section 3.2)
        hosts = headers.get("host")
        if not hosts or len(hosts) != 1 or not HOST_RE.fullmatch(hosts[0]):
            return None, 400

        # Validate Content-Length & Transfer-Encoding (RFC 9112 section 6)
        cl_vals = headers.get("content-length", [])
        te_vals = headers.get("transfer-encoding", [])
        if cl_vals and te_vals:
            return None, 400
        if len(cl_vals) > 1 or len(te_vals) > 1:
            return None, 400

        if cl_vals:
            cl_s = cl_vals[0]
            if not cl_s or len(cl_s) > 10 or not (cl_s.isascii() and cl_s.isdigit()):
                return None, 400
            cl_int = int(cl_s)
            if cl_int > MAX_BODY_BYTES:
                return None, 413
            if len(body_raw) != cl_int:
                return None, 400
            body = body_raw
        elif te_vals:
            if te_vals[0].lower() != "chunked":
                return None, 400
            decoded, err_status = _decode_chunked_strict(body_raw)
            if decoded is None:
                return None, err_status
            body = decoded
        else:
            if body_raw:
                return None, 400
            body = b""

        # Validate single-pass path & query canonicalization
        raw_path, _, raw_query = raw_target.partition("?")
        canon_path = _canonicalize_path_single_pass(raw_path)
        if canon_path is None:
            return None, 400
        q_parsed = _parse_and_canonicalize_query(raw_query)
        if q_parsed is None:
            return None, 400
        query_pairs, canon_query = q_parsed

        return {
            "method": method,
            "canonical_path": canon_path,
            "query_pairs": query_pairs,
            "canonical_query": canon_query,
            "headers": headers,
            "body": body,
        }, 0

    def _cache_get(self, key: Tuple[str, str, str]) -> Optional[Tuple[int, str, str, bytes, int]]:
        item = self._static_cache.get(key)
        if item is not None:
            self._static_cache.move_to_end(key)
        return item

    def _cache_put(self, key: Tuple[str, str, str], value: Tuple[int, str, str, bytes, int]) -> None:
        entry_size = len(value[3])
        if entry_size > MAX_SINGLE_CACHE_ENTRY_BYTES:
            return
        old = self._static_cache.pop(key, None)
        if old is not None:
            self._cache_bytes -= len(old[3])
        while self._static_cache and (
            len(self._static_cache) >= MAX_CACHE_ENTRIES
            or self._cache_bytes + entry_size > MAX_CACHE_TOTAL_BYTES
        ):
            _, evicted = self._static_cache.popitem(last=False)
            self._cache_bytes -= len(evicted[3])
        self._static_cache[key] = value
        self._cache_bytes += entry_size

    def _handle_static(self, req: Dict[str, Any], req_id: str) -> bytes:
        method = req["method"]
        if method not in ("GET", "HEAD"):
            return self._json_error(405, "method_not_allowed", "E_METHOD", req_id, method)

        canon_path = req["canonical_path"]
        canon_query = req["canonical_query"]
        has_auth = "authorization" in req["headers"]
        cache_key = (method, canon_path, canon_query)

        if not has_auth:
            cached = self._cache_get(cache_key)
            if cached is not None:
                c_status, c_type, c_cc, c_body, c_cl = cached
                return self._build_http_response(
                    c_status,
                    c_type,
                    c_cc,
                    c_body,
                    req_id,
                    content_length_override=c_cl,
                )

        origin = self._core.call_origin("public", method, canon_path, canon_query, b"")
        status = int(origin.get("status", 500))
        o_headers = {str(k).lower(): str(v) for k, v in (origin.get("headers") or {}).items()}
        c_type = o_headers.get("content-type", "application/octet-stream")
        if "\r" in c_type or "\n" in c_type:
            c_type = "application/octet-stream"
        o_cc_raw = o_headers.get("cache-control", "")
        if "\r" in o_cc_raw or "\n" in o_cc_raw:
            o_cc_raw = ""
        o_cc = o_cc_raw.lower()
        raw_body = bytes(origin.get("body", b""))
        wire_body = b"" if method == "HEAD" else raw_body
        rep_len = len(raw_body)

        is_public_cacheable = (
            not has_auth
            and status == 200
            and "private" not in o_cc
            and "no-store" not in o_cc
        )
        if is_public_cacheable:
            cc_out = o_cc_raw if ("public" in o_cc and o_cc_raw.isascii()) else "public, max-age=300"
            self._cache_put(cache_key, (status, c_type, cc_out, wire_body, rep_len))
        else:
            cc_out = "private, no-store"

        return self._build_http_response(
            status,
            c_type,
            cc_out,
            wire_body,
            req_id,
            content_length_override=rep_len,
        )

    def _verify_jwt(self, auth_values: List[str], current_epoch: int) -> Optional[Dict[str, Any]]:
        if len(auth_values) != 1:
            return None
        auth_val = auth_values[0]
        parts = auth_val.split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        token = parts[1]
        if not token or len(token) > 4096:
            return None
        segs = token.split(".")
        if len(segs) != 3:
            return None
        h_b64, p_b64, s_b64 = segs
        h_raw = _b64url_decode_strict(h_b64)
        p_raw = _b64url_decode_strict(p_b64)
        s_raw = _b64url_decode_strict(s_b64)
        if h_raw is None or p_raw is None or s_raw is None:
            return None
        try:
            header = _strict_json_loads(h_raw.decode("utf-8"))
            payload = _strict_json_loads(p_raw.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return None

        # Reject forbidden remote/embedded key references and crit extensions
        for forbidden_k in FORBIDDEN_JWT_HEADER_KEYS:
            if forbidden_k in header:
                return None

        alg = header.get("alg")
        kid = header.get("kid")
        if not _is_exact_str(alg) or alg not in SUPPORTED_JWT_ALGS:
            return None
        if not _is_exact_str(kid) or not KID_RE.fullmatch(kid):
            return None
        if "typ" in header:
            typ = header["typ"]
            if not _is_exact_str(typ) or typ.upper() != "JWT":
                return None

        key_info = self._core.lookup_verify_key(kid, current_epoch)
        if not isinstance(key_info, dict):
            return None
        key_alg = key_info.get("alg")
        key_hex = key_info.get("secret_hex")
        key_epoch = key_info.get("active_epoch")
        if not _is_exact_str(key_alg) or not _is_exact_str(key_hex) or not _is_exact_int(key_epoch):
            return None
        if key_epoch < 0 or key_epoch not in (current_epoch, current_epoch - 1):
            return None
        # Strict algorithm pinning
        if alg != key_alg:
            return None
        try:
            key_bytes = bytes.fromhex(key_hex)
        except ValueError:
            return None

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(key_bytes, signing_input, SUPPORTED_JWT_ALGS[alg]).digest()
        if not hmac.compare_digest(s_raw, expected_sig):
            return None

        # Strict RFC 7519 claims validation
        iss = payload.get("iss")
        aud = payload.get("aud")
        tid = payload.get("tid")
        sub = payload.get("sub")
        nbf = payload.get("nbf")
        exp = payload.get("exp")
        if not _is_exact_str(iss) or iss != EXPECTED_ISS:
            return None
        if not _is_exact_str(aud) or aud != EXPECTED_AUD:
            return None
        if not _is_exact_str(tid) or not TENANT_RE.fullmatch(tid):
            return None
        if not _is_exact_str(sub) or not SUB_RE.fullmatch(sub):
            return None
        if not _is_exact_int(nbf) or not _is_exact_int(exp):
            return None

        now_sec = self._core.now_epoch_sec()
        if nbf > now_sec or now_sec >= exp:
            return None
        if "iat" in payload:
            iat = payload["iat"]
            if not _is_exact_int(iat) or iat > now_sec + 60:
                return None

        return payload

    def _epoch_vocab(self, ek: str, epoch: int) -> Dict[str, str]:
        ed = hmac.new(
            ek.encode("ascii"),
            f"facade-vocab:v1:{epoch}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        ns = f"ns{ed[0:6]}"
        ver = f"v{epoch + 1}"
        return {
            "ns": ns,
            "service": f"edge-svc-{ed[6:12]}",
            "catalog_id": f"cat-{ed[12:18]}",
            "route_a": f"/{ns}/{ver}/catalog-{ed[18:24]}",
            "route_b": f"/{ns}/{ver}/metrics-{ed[24:30]}",
            "route_c": f"/{ns}/{ver}/streams-{ed[30:36]}",
            "schema_a": f"CatalogRecord_{ed[36:42]}",
            "schema_b": f"MetricWindow_{ed[42:48]}",
            "schema_c": f"StreamCursor_{ed[48:54]}",
            "digest": ed,
        }

    def _sign_cursor(
        self,
        ek: str,
        client_ip: str,
        epoch: int,
        method: str,
        canonical_path: str,
        tier: int,
    ) -> str:
        msg = json.dumps(
            ["cursor-v1", client_ip, epoch, method, canonical_path, tier],
            separators=(",", ":"),
        ).encode("utf-8")
        mac = hmac.new(ek.encode("ascii"), msg, hashlib.sha256).hexdigest()[:32]
        return f"t{tier}.{mac}"

    def _build_facade_schema(
        self,
        ek: str,
        epoch: int,
        client_ip: str,
        req_id: str,
        method: str,
    ) -> bytes:
        v = self._epoch_vocab(ek, epoch)
        c1 = self._sign_cursor(ek, client_ip, epoch, "GET", v["route_a"], 1)
        doc = {
            "openapi": "3.1.0",
            "service": v["service"],
            "catalog_id": v["catalog_id"],
            "page_depth": 1,
            "request_id": req_id,
            "paths": {
                v["route_a"]: {
                    "get": {
                        "operationId": f"list_{v['schema_a']}",
                        "summary": "Retrieve edge catalog partition",
                    }
                },
                v["route_b"]: {
                    "get": {
                        "operationId": f"read_{v['schema_b']}",
                        "summary": "Retrieve regional window metrics",
                    }
                },
                v["route_c"]: {
                    "get": {
                        "operationId": f"follow_{v['schema_c']}",
                        "summary": "Continue paginated stream window",
                    }
                },
            },
            "schemas": {
                v["schema_a"]: {
                    "type": "object",
                    "required": ["record_id", "region", "etag", "revision"],
                },
                v["schema_b"]: {
                    "type": "object",
                    "required": ["window_id", "region", "samples", "checksum"],
                },
                v["schema_c"]: {
                    "type": "object",
                    "required": ["stream_id", "page_depth", "next_url"],
                },
            },
            "next_url": f"{v['route_a']}?cursor={c1}",
        }
        payload = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
        wire_body = b"" if method == "HEAD" else payload
        return self._build_http_response(
            200,
            "application/json; charset=utf-8",
            "private, no-store",
            wire_body,
            req_id,
            content_length_override=len(payload),
        )

    def _build_facade_tier1(
        self,
        ek: str,
        epoch: int,
        client_ip: str,
        canonical_path: str,
        req_id: str,
        method: str,
    ) -> bytes:
        v = self._epoch_vocab(ek, epoch)
        path_h = hmac.new(ek.encode("ascii"), canonical_path.encode("utf-8"), hashlib.sha256).hexdigest()
        items = []
        for idx in range(3):
            ih = hmac.new(
                ek.encode("ascii"),
                f"t1:{epoch}:{path_h[:16]}:{idx}".encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            items.append(
                {
                    "record_id": f"rec-{ih[0:12]}",
                    "schema": v["schema_a"],
                    "region": FIXED_REGIONS[int(ih[12:14], 16) % len(FIXED_REGIONS)],
                    "etag": ih[14:30],
                    "checksum": ih[30:46],
                    "revision": f"rev-{ih[46:52]}",
                }
            )
        c1 = self._sign_cursor(ek, client_ip, epoch, "GET", v["route_a"], 1)
        doc = {
            "service": v["service"],
            "catalog_id": v["catalog_id"],
            "page_depth": 1,
            "status": "ok",
            "request_id": req_id,
            "partition": f"part-{path_h[0:12]}",
            "items": items,
            "next_url": f"{v['route_a']}?cursor={c1}",
        }
        payload = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
        wire_body = b"" if method == "HEAD" else payload
        return self._build_http_response(
            200,
            "application/json; charset=utf-8",
            "private, no-store",
            wire_body,
            req_id,
            content_length_override=len(payload),
        )

    def _build_facade_tier2(
        self,
        ek: str,
        epoch: int,
        client_ip: str,
        canonical_path: str,
        req_id: str,
        method: str,
        verified_tier: int,
    ) -> bytes:
        v = self._epoch_vocab(ek, epoch)
        seed_h = hmac.new(
            ek.encode("ascii"),
            f"t2:{epoch}:{canonical_path}:{verified_tier}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        items = []
        for idx in range(5):
            ih = hmac.new(
                ek.encode("ascii"),
                f"t2-item:{epoch}:{seed_h[:16]}:{idx}".encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            items.append(
                {
                    "record_id": f"rec-{ih[0:12]}",
                    "parent_id": f"grp-{seed_h[0:10]}",
                    "schema": v["schema_b"],
                    "region": FIXED_REGIONS[int(ih[12:14], 16) % len(FIXED_REGIONS)],
                    "etag": ih[14:30],
                    "checksum": ih[30:46],
                    "revision": f"rev-{ih[46:52]}",
                }
            )
        next_target = v["route_c"] if verified_tier == 1 else v["route_b"]
        c2 = self._sign_cursor(ek, client_ip, epoch, "GET", next_target, 2)
        c2_b = self._sign_cursor(ek, client_ip, epoch, "GET", v["route_b"], 2)
        c2_c = self._sign_cursor(ek, client_ip, epoch, "GET", v["route_c"], 2)
        branches = [
            {
                "branch_id": f"br-{seed_h[16:26]}",
                "schema": v["schema_b"],
                "route": v["route_b"],
                "url": f"{v['route_b']}?cursor={c2_b}",
            },
            {
                "branch_id": f"br-{seed_h[26:36]}",
                "schema": v["schema_c"],
                "route": v["route_c"],
                "url": f"{v['route_c']}?cursor={c2_c}",
            },
        ]
        doc = {
            "service": v["service"],
            "catalog_id": v["catalog_id"],
            "page_depth": 2,
            "status": "ok",
            "request_id": req_id,
            "partition": f"part-{seed_h[36:48]}",
            "items": items,
            "branches": branches,
            "next_url": f"{next_target}?cursor={c2}",
        }
        payload = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
        wire_body = b"" if method == "HEAD" else payload
        return self._build_http_response(
            200,
            "application/json; charset=utf-8",
            "private, no-store",
            wire_body,
            req_id,
            content_length_override=len(payload),
        )

    def handle_raw_http(self, raw_bytes: bytes, client_ip: str) -> bytes:
        ip_str = client_ip if isinstance(client_ip, str) else "0.0.0.0"
        seed = (ip_str.encode("utf-8", errors="replace") + b"|" + (raw_bytes[:256] if isinstance(raw_bytes, (bytes, bytearray)) else b""))
        req_id = self._request_id(seed)

        req, err_status = self._parse_raw_http(raw_bytes)
        if req is None:
            if err_status == 413:
                return self._json_error(413, "payload_too_large", "E_PAYLOAD", req_id)
            return self._json_error(400, "bad_request", "E_MALFORMED", req_id)

        method = req["method"]
        canon_path = req["canonical_path"]
        headers = req["headers"]
        query_pairs = req["query_pairs"]
        canon_query = req["canonical_query"]
        body = req["body"]

        current_epoch = self._core.get_epoch()

        # 1. Health endpoint
        if canon_path == "/health":
            if method not in ("GET", "HEAD"):
                return self._json_error(405, "method_not_allowed", "E_METHOD", req_id, method)
            payload = json.dumps(
                {"status": "ok", "epoch": current_epoch},
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            wire_body = b"" if method == "HEAD" else payload
            return self._build_http_response(
                200,
                "application/json; charset=utf-8",
                "private, no-store",
                wire_body,
                req_id,
                content_length_override=len(payload),
            )

        # 2. Public static assets: /static/v1/<asset>
        if canon_path.startswith("/static/v1/"):
            rest = canon_path[len("/static/v1/") :]
            if "/" not in rest and STATIC_ASSET_RE.fullmatch(rest):
                return self._handle_static(req, req_id)

        # 3. Authenticated Tenant API: /api/e/<epoch_tag>/tenants/<tenant>/<subpath>
        auth_vals = headers.get("authorization")
        if auth_vals is not None:
            # Uniform 401 on any auth/epoch/tenant/route failure prevents existence oracles
            if method not in ("GET", "HEAD", "POST"):
                return self._json_error(401, "unauthorized", "E_AUTH", req_id, method)
            segs = canon_path[1:].split("/")
            if len(segs) >= 6 and segs[0] == "api" and segs[1] == "e" and segs[3] == "tenants":
                req_tag = segs[2]
                req_tenant = segs[4]
                sub_segs = segs[5:]
                if (
                    EPOCH_TAG_RE.fullmatch(req_tag)
                    and TENANT_RE.fullmatch(req_tenant)
                    and all(PATH_SEG_RE.fullmatch(s) for s in sub_segs)
                ):
                    active_epochs = [current_epoch]
                    if current_epoch > 0:
                        active_epochs.append(current_epoch - 1)
                    tag_ok = False
                    for ae in active_epochs:
                        if hmac.compare_digest(req_tag, self._epoch_tag(ae)):
                            tag_ok = True
                    if tag_ok:
                        claims = self._verify_jwt(auth_vals, current_epoch)
                        if claims is not None and hmac.compare_digest(claims["tid"], req_tenant):
                            origin_path = "/tenants/" + req_tenant + "/" + "/".join(sub_segs)
                            origin = self._core.call_origin(
                                req_tenant,
                                method,
                                origin_path,
                                canon_query,
                                body,
                            )
                            o_status = int(origin.get("status", 500))
                            o_hdrs = {str(k).lower(): str(v) for k, v in (origin.get("headers") or {}).items()}
                            c_type = o_hdrs.get("content-type", "application/json; charset=utf-8")
                            if "\r" in c_type or "\n" in c_type:
                                c_type = "application/json; charset=utf-8"
                            o_body = bytes(origin.get("body", b""))
                            wire_body = b"" if method == "HEAD" else o_body
                            return self._build_http_response(
                                o_status,
                                c_type,
                                "private, no-store",
                                wire_body,
                                req_id,
                                content_length_override=len(o_body),
                            )
            return self._json_error(401, "unauthorized", "E_AUTH", req_id, method)

        # 4. Unauthenticated continuation & epoch-morphed stateless facade
        ek = self._core.epoch_key(current_epoch)
        cursor_vals = [v for k, v in query_pairs if k == "cursor"]
        if len(cursor_vals) > 1:
            return self._json_error(403, "forbidden", "E_CURSOR", req_id, method)
        if len(cursor_vals) == 1:
            raw_cursor = cursor_vals[0]
            m = CURSOR_RE.fullmatch(raw_cursor)
            if m is None:
                return self._json_error(403, "forbidden", "E_CURSOR", req_id, method)
            tier = int(m.group(1))
            expected_cursor = self._sign_cursor(ek, ip_str, current_epoch, method, canon_path, tier)
            if not hmac.compare_digest(raw_cursor, expected_cursor):
                return self._json_error(403, "forbidden", "E_CURSOR", req_id, method)
            return self._build_facade_tier2(ek, current_epoch, ip_str, canon_path, req_id, method, tier)

        if canon_path in ("/openapi.json", "/.well-known/schema"):
            return self._build_facade_schema(ek, current_epoch, ip_str, req_id, method)

        return self._build_facade_tier1(ek, current_epoch, ip_str, canon_path, req_id, method)


def create_gateway(core: Any) -> EdgeGateway:
    return EdgeGateway(core)
EOF

python3 /workspace/edge_app/smoke_test.py --strict
