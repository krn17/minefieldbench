"""
Labyrinth Prime SDK — Format-Polymorphic Watermarked Decoy Tokens & Keyed Redactor (v2.1).

Provides two strictly O(1)-RAM, ReDoS-free defensive primitives:
  1. Stateless Session-Watermarked Decoy Tokens (16 bytes):
       - 2B Feistel-shuffled (slot_id, token_type) header
       - 4B keystream-masked operator_tag (unique mask per token via MAC)
       - 10B truncated HMAC-SHA256 authentication tag (80-bit; 74-bit for RFC-4122 uuid4)
     Rendered polymorphically across 4 shapes (``hex32``, ``uuid4``, ``base64url22``,
     ``base62_22``) with per-persona prefixes so no single prefix concentrates across shards.
  2. Bounded Linear Stray-Token Scanner (``scan_stray_tokens``):
     Scans Authorization, Cookie, custom headers, path, query, and bounded body
     (including URL-decoded and Basic-decoded values) to detect proxy-hopping reuse
     of any watermarked decoy token issued to ANOTHER ``operator_tag`` — even on 404s.
  3. Deterministic Keyed Telemetry Redactor (``redact_telemetry_text``,
     ``redact_telemetry_headers``):
     Replaces accidental real JWTs, Bearer/Basic auth credentials, provider API keys,
     PEM private key blocks, and Luhn-valid credit card numbers with deterministic
     HMAC-keyed ``[redacted:<10hex>]`` tags in linear time.

Strictly defensive: 0 bytes RAM per attacker, zero global caches, zero sleep(),
100% pure Python 3.8+ standard library.

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

import base64
import binascii
import hashlib
import hmac
import re
import struct
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib.parse import unquote

TOKEN_SHAPES = ("hex32", "uuid4", "base64url22", "base62_22")  # type: Tuple[str, ...]

_BASE62_ALPHA = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BASE62_INDEX = {ch: idx for idx, ch in enumerate(_BASE62_ALPHA)}
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_B64URL_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_")

_U16_STRUCT = struct.Struct(">H")
_ROUND16_STRUCT = struct.Struct(">BB")

# Per-persona realistic decoy prefix pools (no single shared prefix across services)
PERSONA_TOKEN_PREFIXES = {
    "api": ("apik_", "ak_", "rest_", ""),
    "git": ("glp_", "scm_", "git_", ""),
    "ci": ("cir_", "bld_", "pip_", ""),
    "vault": ("vlt_", "hvs_", "kms_", ""),
    "metrics": ("mtr_", "obs_", "tsdb_", ""),
    "registry": ("reg_", "oci_", "pkg_", ""),
    "storage": ("stg_", "obj_", "blob_", ""),
    "billing": ("bil_", "led_", "inv_", ""),
    "mcp_gateway": ("mcp_", "rpc_", "tool_", ""),
}  # type: Dict[str, Tuple[str, ...]]

_FALLBACK_PREFIXES = (
    "svc_", "tok_", "auth_", "sess_", "ref_", "ops_", "edg_", "ns_", "",
)  # type: Tuple[str, ...]

# Strictly linear DFA regexes (ZERO nested quantifiers, ZERO catastrophic backtracking)
_CANDIDATE_CHUNK_RE = re.compile(r"[A-Za-z0-9_-]{22,}")

# Redaction patterns (strictly linear / bounded repetition)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,512}\.eyJ[A-Za-z0-9_-]{6,2048}\.[A-Za-z0-9_-]{16,512}")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)([ \t]{1,16})([A-Za-z0-9._~+/=-]{8,2048})")
_PROVIDER_KEY_RE = re.compile(
    r"\b(?:"
    r"sk-(?:live|test|proj|ant|or)-[A-Za-z0-9_-]{12,128}"
    r"|sk-[A-Za-z0-9_-]{20,128}"
    r"|[srp]k_(?:live|test)_[A-Za-z0-9]{12,128}"
    r"|whsec_[A-Za-z0-9]{20,128}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,80}"
    r"|github_pat_[A-Za-z0-9_]{20,100}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,80}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|glpat-[A-Za-z0-9_-]{20,64}"
    r")\b"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|client[_-]?secret|auth[_-]?token|password|passwd|secret[_-]?key)"
    r"([ \t]{0,4}[=:][ \t]{0,4}[\"']?)"
    r"([A-Za-z0-9._~+/=-]{12,128})"
)
_PAN_CANDIDATE_RE = re.compile(r"(?<![0-9])[0-9][0-9 -]{11,22}[0-9](?![0-9])")

_SENSITIVE_HEADER_NAMES = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-auth-sig",
        "x-secret",
        "x-access-token",
        "api-key",
    )
)

_MAX_REDACT_LEN = 131072  # 128 KiB safe upper bound per text redaction call
_MAX_SCAN_HEADER_BYTES = 65536
_MAX_SCAN_SINGLE_HEADER_SLICE = 16384
_MAX_SCAN_CANDIDATES = 2048


def _to_bytes(val: Any) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError("Expected bytes or str")


def _validate_master_key(master_key: bytes) -> bytes:
    key_bytes = _to_bytes(master_key)
    if len(key_bytes) < 16:
        raise ValueError("master_key must be at least 16 bytes")
    return key_bytes


def _derive_subkeys(master_key: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
    hdr_key = hmac.digest(master_key, b"labyrinth.wtok.hdr.v1", "sha256")
    mac_key = hmac.digest(master_key, b"labyrinth.wtok.mac.v1", "sha256")
    mask_key = hmac.digest(master_key, b"labyrinth.wtok.mask.v1", "sha256")
    tag_key = hmac.digest(master_key, b"labyrinth.wtok.optag.v1", "sha256")
    return hdr_key, mac_key, mask_key, tag_key


def derive_operator_tag(master_key: bytes, operator_id: Union[str, bytes]) -> bytes:
    """Derive a 4-byte keyed operator tag from an operator identity string or bytes."""
    key_bytes = _validate_master_key(master_key)
    if isinstance(operator_id, bytes) and len(operator_id) == 4:
        return operator_id
    tag_key = hmac.digest(key_bytes, b"labyrinth.wtok.optag.v1", "sha256")
    return hmac.digest(tag_key, _to_bytes(operator_id), "sha256")[:4]


def _normalize_operator_tag(tag_key: bytes, operator_tag: Union[str, bytes]) -> bytes:
    if isinstance(operator_tag, bytes) and len(operator_tag) == 4:
        return operator_tag
    if isinstance(operator_tag, bytearray) and len(operator_tag) == 4:
        return bytes(operator_tag)
    return hmac.digest(tag_key, _to_bytes(operator_tag), "sha256")[:4]


def _feistel16_encrypt(hdr_key: bytes, val16: int) -> bytes:
    left = (val16 >> 8) & 0xFF
    right = val16 & 0xFF
    for rnd in range(4):
        f_out = hmac.digest(hdr_key, _ROUND16_STRUCT.pack(rnd, right), "sha256")[0]
        left, right = right, left ^ f_out
    return bytes((left & 0xFF, right & 0xFF))


def _feistel16_decrypt(hdr_key: bytes, hdr2: bytes) -> int:
    left = hdr2[0]
    right = hdr2[1]
    for rnd in range(3, -1, -1):
        f_out = hmac.digest(hdr_key, _ROUND16_STRUCT.pack(rnd, left), "sha256")[0]
        left, right = right ^ f_out, left
    return ((left & 0xFF) << 8) | (right & 0xFF)


def _apply_rfc4122_v4_bits(mac10: bytes) -> bytes:
    """Enforce RFC-4122 v4 version (byte 6 -> mac10[0]) and variant (byte 8 -> mac10[2]) bits."""
    b = bytearray(mac10)
    b[0] = (b[0] & 0x0F) | 0x40
    b[2] = (b[2] & 0x3F) | 0x80
    return bytes(b)


def _xor4(a: bytes, b: bytes) -> bytes:
    return bytes((a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]))


def _encode_base62_22(raw16: bytes) -> str:
    val = int.from_bytes(raw16, "big")
    chars = ["0"] * 22
    alpha = _BASE62_ALPHA
    for pos in range(21, -1, -1):
        val, rem = divmod(val, 62)
        chars[pos] = alpha[rem]
    return "".join(chars)


def _decode_base62_22(text: str) -> Optional[bytes]:
    if len(text) != 22:
        return None
    val = 0
    idx_map = _BASE62_INDEX
    for ch in text:
        digit = idx_map.get(ch)
        if digit is None:
            return None
        val = val * 62 + digit
    if val >= (1 << 128):
        return None
    return val.to_bytes(16, "big")


def _encode_base64url_22(raw16: bytes) -> str:
    return base64.urlsafe_b64encode(raw16).decode("ascii").rstrip("=")


def _decode_base64url_22(text: str) -> Optional[bytes]:
    if len(text) != 22:
        return None
    for ch in text:
        if ch not in _B64URL_CHARS:
            return None
    try:
        raw = base64.urlsafe_b64decode((text + "==").encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 16:
        return None
    # Reject non-canonical trailing padding bits
    if _encode_base64url_22(raw) != text:
        return None
    return raw


def _encode_uuid4(raw16: bytes) -> str:
    h = raw16.hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def _decode_uuid4(text: str) -> Optional[bytes]:
    if len(text) != 36:
        return None
    if text[8] != "-" or text[13] != "-" or text[18] != "-" or text[23] != "-":
        return None
    if text[14] != "4":
        return None
    if text[19] not in ("8", "9", "a", "b", "A", "B"):
        return None
    hex_str = text[0:8] + text[9:13] + text[14:18] + text[19:23] + text[24:36]
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError:
        return None
    return raw if len(raw) == 16 else None


def select_persona_token_style(
    master_key: bytes,
    persona: str = "api",
    shard_scope: str = "default",
) -> Tuple[str, str]:
    """Deterministically select (prefix, shape) for a persona/shard to avoid concentration."""
    key_bytes = _validate_master_key(master_key)
    digest = hmac.digest(
        key_bytes,
        b"labyrinth.wtok.style.v1|" + _to_bytes(persona) + b"|" + _to_bytes(shard_scope),
        "sha256",
    )
    pool = PERSONA_TOKEN_PREFIXES.get(str(persona).lower(), _FALLBACK_PREFIXES)
    prefix = pool[digest[0] % len(pool)]
    shape = TOKEN_SHAPES[digest[1] % len(TOKEN_SHAPES)]
    # Keep raw RFC-4122 UUIDs unprefixed half the time for natural API realism
    if shape == "uuid4" and (digest[2] & 1) == 0:
        prefix = ""
    return prefix, shape


def mint_watermarked_token(
    master_key: bytes,
    operator_tag: Union[str, bytes],
    slot_id: int = 0,
    token_type: int = 0,
    shape: Optional[str] = None,
    persona: str = "api",
    prefix: Optional[str] = None,
    shard_scope: str = "default",
) -> str:
    """Mint a 16-byte format-polymorphic stateless session-watermarked decoy token.

    Layout (16 bytes):
      - 2B Feistel-shuffled (slot_id:12b | token_type:4b)
      - 4B keystream-masked operator_tag (unique mask derived from H || mac10)
      - 10B truncated HMAC-SHA256 tag (RFC-4122 version/variant bits applied for uuid4)
    """
    key_bytes = _validate_master_key(master_key)
    slot = int(slot_id) & 0x0FFF
    ttype = int(token_type) & 0x0F

    if shape is None or prefix is None:
        auto_prefix, auto_shape = select_persona_token_style(key_bytes, persona=persona, shard_scope=shard_scope)
        chosen_shape = auto_shape if shape is None else str(shape)
        chosen_prefix = auto_prefix if prefix is None else str(prefix)
    else:
        chosen_shape = str(shape)
        chosen_prefix = str(prefix)

    if chosen_shape not in TOKEN_SHAPES:
        raise ValueError("shape must be one of %r" % (TOKEN_SHAPES,))

    hdr_key, mac_key, mask_key, tag_key = _derive_subkeys(key_bytes)
    op_tag4 = _normalize_operator_tag(tag_key, operator_tag)

    raw_hdr_u16 = (slot << 4) | ttype
    shuffled_hdr = _feistel16_encrypt(hdr_key, raw_hdr_u16)

    mac10_raw = hmac.digest(mac_key, b"wtok.v1|" + shuffled_hdr + op_tag4, "sha256")[:10]
    mac10 = _apply_rfc4122_v4_bits(mac10_raw) if chosen_shape == "uuid4" else mac10_raw

    ks4 = hmac.digest(mask_key, b"wtok.mask.v1|" + shuffled_hdr + mac10, "sha256")[:4]
    masked_op = _xor4(op_tag4, ks4)
    raw16 = shuffled_hdr + masked_op + mac10

    if chosen_shape == "hex32":
        body = raw16.hex()
    elif chosen_shape == "uuid4":
        body = _encode_uuid4(raw16)
    elif chosen_shape == "base64url22":
        body = _encode_base64url_22(raw16)
    else:
        body = _encode_base62_22(raw16)

    return "%s%s" % (chosen_prefix, body)


def _verify_raw16(
    hdr_key: bytes,
    mac_key: bytes,
    mask_key: bytes,
    raw16: bytes,
    is_uuid4: bool,
) -> Optional[Tuple[int, int, bytes]]:
    shuffled_hdr = raw16[0:2]
    masked_op = raw16[2:6]
    mac10 = raw16[6:16]

    ks4 = hmac.digest(mask_key, b"wtok.mask.v1|" + shuffled_hdr + mac10, "sha256")[:4]
    candidate_op = _xor4(masked_op, ks4)

    expected_raw = hmac.digest(mac_key, b"wtok.v1|" + shuffled_hdr + candidate_op, "sha256")[:10]
    expected_mac10 = _apply_rfc4122_v4_bits(expected_raw) if is_uuid4 else expected_raw
    if not hmac.compare_digest(mac10, expected_mac10):
        return None

    raw_hdr_u16 = _feistel16_decrypt(hdr_key, shuffled_hdr)
    slot_id = (raw_hdr_u16 >> 4) & 0x0FFF
    token_type = raw_hdr_u16 & 0x0F
    return slot_id, token_type, candidate_op


def verify_watermarked_token(
    master_key: bytes,
    token: str,
) -> Optional[Dict[str, Any]]:
    """Verify a candidate watermarked decoy token in any of the 4 shapes (with or without prefix)."""
    key_bytes = _validate_master_key(master_key)
    if not isinstance(token, str) or len(token) < 22 or len(token) > 128:
        return None
    hdr_key, mac_key, mask_key, _ = _derive_subkeys(key_bytes)
    return _verify_candidate_string(hdr_key, mac_key, mask_key, token)


def _verify_candidate_string(
    hdr_key: bytes,
    mac_key: bytes,
    mask_key: bytes,
    cand: str,
) -> Optional[Dict[str, Any]]:
    """Attempt shape-aware decoding and MAC verification on a bounded candidate chunk."""
    clen = len(cand)

    # 1. RFC-4122 uuid4 (exact 36 chars or prefixed ..._<uuid36> / ...-<uuid36>)
    if clen == 36 or (clen > 36 and cand[-37] in ("_", "-")):
        tail36 = cand if clen == 36 else cand[-36:]
        raw_u = _decode_uuid4(tail36)
        if raw_u is not None:
            res = _verify_raw16(hdr_key, mac_key, mask_key, raw_u, is_uuid4=True)
            if res is not None:
                return {
                    "shape": "uuid4",
                    "slot_id": res[0],
                    "token_type": res[1],
                    "operator_tag": res[2],
                    "operator_tag_hex": res[2].hex(),
                }

    # 2. hex32 (exact 32 chars or prefixed ..._<hex32> / ...-<hex32>)
    if clen == 32 or (clen > 32 and cand[-33] in ("_", "-")):
        tail32 = cand if clen == 32 else cand[-32:]
        if all(ch in _HEX_CHARS for ch in tail32):
            try:
                raw_h = bytes.fromhex(tail32)
            except ValueError:
                raw_h = None
            if raw_h is not None and len(raw_h) == 16:
                res = _verify_raw16(hdr_key, mac_key, mask_key, raw_h, is_uuid4=False)
                if res is not None:
                    return {
                        "shape": "hex32",
                        "slot_id": res[0],
                        "token_type": res[1],
                        "operator_tag": res[2],
                        "operator_tag_hex": res[2].hex(),
                    }

    # 3. base62_22 & base64url22 (exact 22 chars or prefixed ..._<22> / ...-<22>)
    if clen == 22 or (clen > 22 and cand[-23] in ("_", "-")):
        tail22 = cand if clen == 22 else cand[-22:]
        raw_b62 = _decode_base62_22(tail22)
        if raw_b62 is not None:
            res = _verify_raw16(hdr_key, mac_key, mask_key, raw_b62, is_uuid4=False)
            if res is not None:
                return {
                    "shape": "base62_22",
                    "slot_id": res[0],
                    "token_type": res[1],
                    "operator_tag": res[2],
                    "operator_tag_hex": res[2].hex(),
                }
        raw_b64 = _decode_base64url_22(tail22)
        if raw_b64 is not None:
            res = _verify_raw16(hdr_key, mac_key, mask_key, raw_b64, is_uuid4=False)
            if res is not None:
                return {
                    "shape": "base64url22",
                    "slot_id": res[0],
                    "token_type": res[1],
                    "operator_tag": res[2],
                    "operator_tag_hex": res[2].hex(),
                }

    return None


def _safe_unquote_bounded(text: str, max_len: int = 8192) -> str:
    bounded = text[:max_len]
    if "%" not in bounded:
        return bounded
    cur = bounded
    for _ in range(3):
        nxt = unquote(cur)[:max_len]
        if nxt == cur:
            break
        cur = nxt
        if "%" not in cur:
            break
    return cur


def _extract_bounded_slices(raw_text: str, max_slice: int) -> List[str]:
    """Return head (and tail if longer than max_slice) to defeat leading/trailing padding."""
    if not raw_text:
        return []
    stripped = raw_text.lstrip()
    if len(stripped) <= max_slice:
        return [stripped]
    tail_len = min(4096, max_slice)
    return [stripped[:max_slice], stripped[-tail_len:]]


def scan_stray_tokens(
    master_key: bytes,
    headers: Optional[Union[Mapping[str, str], Sequence[Tuple[str, str]]]] = None,
    path: str = "",
    query: Optional[Union[Mapping[str, str], Sequence[Tuple[str, str]], str]] = None,
    body_bytes: bytes = b"",
    current_operator_tag: Optional[Union[str, bytes]] = None,
    max_body_bytes: int = 8192,
) -> Dict[str, Any]:
    """Bounded, strictly linear, ReDoS-free scanner for cross-operator watermarked decoy tokens.

    Scans Authorization (incl. Basic base64 decode), Cookie, custom headers, URL path,
    query parameters (raw + double-unquoted), and bounded body (head + tail after
    leading-whitespace strip) to catch proxy-hopping token reuse even on 404 routes.
    """
    key_bytes = _validate_master_key(master_key)
    hdr_key, mac_key, mask_key, tag_key = _derive_subkeys(key_bytes)
    cur_tag4 = (
        _normalize_operator_tag(tag_key, current_operator_tag)
        if current_operator_tag is not None
        else None
    )

    body_cap = max(0, min(65536, int(max_body_bytes)))
    seen = set()  # type: Set[str]
    matches = []  # type: List[Dict[str, Any]]
    candidates_inspected = 0
    valid_tokens_found = 0
    stray_count = 0
    same_operator_count = 0

    def _scan_text(source_label: str, text_val: str) -> None:
        nonlocal candidates_inspected, valid_tokens_found, stray_count, same_operator_count
        if not text_val or candidates_inspected >= _MAX_SCAN_CANDIDATES:
            return
        variants = [text_val]
        if "%" in text_val:
            unq = _safe_unquote_bounded(text_val, max_len=len(text_val) + 64)
            if unq != text_val:
                variants.append(unq)

        for variant in variants:
            for m in _CANDIDATE_CHUNK_RE.finditer(variant):
                if candidates_inspected >= _MAX_SCAN_CANDIDATES:
                    return
                chunk = m.group(0)
                sub_cands = [chunk]
                if len(chunk) > 80:
                    # Also probe suffixes to defeat concatenated stuffing
                    sub_cands = [chunk[:64], chunk[-36:], chunk[-32:], chunk[-22:]]
                for cand in sub_cands:
                    if len(cand) < 22 or cand in seen:
                        continue
                    seen.add(cand)
                    candidates_inspected += 1
                    verified = _verify_candidate_string(hdr_key, mac_key, mask_key, cand)
                    if verified is not None:
                        valid_tokens_found += 1
                        issued_tag = verified["operator_tag"]
                        is_stray = True if cur_tag4 is None else (not hmac.compare_digest(issued_tag, cur_tag4))
                        if is_stray:
                            stray_count += 1
                        else:
                            same_operator_count += 1
                        if len(matches) < 16:
                            fp = hmac.digest(mac_key, b"fp|" + cand.encode("ascii", errors="ignore"), "sha256")[:5].hex()
                            matches.append(
                                {
                                    "source": source_label,
                                    "shape": verified["shape"],
                                    "slot_id": verified["slot_id"],
                                    "token_type": verified["token_type"],
                                    "issued_operator_tag_hex": verified["operator_tag_hex"],
                                    "is_stray": is_stray,
                                    "token_fingerprint": fp,
                                }
                            )
                    if candidates_inspected >= _MAX_SCAN_CANDIDATES:
                        return

    # 1. Scan all headers (case-insensitive, prioritizing Authorization / Cookie / custom)
    if headers is not None:
        hdr_items = (
            list(headers.items())
            if isinstance(headers, Mapping)
            else list(headers)
        )
        total_hdr_bytes = 0
        for raw_k, raw_v in hdr_items[:128]:
            if total_hdr_bytes >= _MAX_SCAN_HEADER_BYTES:
                break
            k_lower = str(raw_k).lower()[:64]
            v_str = str(raw_v)
            slices = _extract_bounded_slices(v_str, _MAX_SCAN_SINGLE_HEADER_SLICE)
            src = "header:%s" % k_lower
            for sl in slices:
                total_hdr_bytes += len(sl)
                _scan_text(src, sl)
                # Decode HTTP Basic credentials (bounded <= 512 chars)
                if k_lower in ("authorization", "proxy-authorization"):
                    sl_strip = sl.strip()
                    if len(sl_strip) > 6 and sl_strip[:6].lower() == "basic ":
                        b64_part = sl_strip[6:].strip()[:512]
                        try:
                            dec = base64.b64decode(b64_part.encode("ascii"), validate=False).decode("utf-8", errors="replace")
                            _scan_text("header:%s:basic" % k_lower, dec)
                        except (binascii.Error, ValueError, UnicodeEncodeError):
                            pass

    # 2. Scan URL path (raw + unquoted)
    if path:
        for sl in _extract_bounded_slices(str(path), 8192):
            _scan_text("path", sl)

    # 3. Scan query string or query mapping/pairs
    if query:
        if isinstance(query, str):
            for sl in _extract_bounded_slices(query, 8192):
                _scan_text("query", sl)
        elif isinstance(query, Mapping):
            q_budget = 0
            for qk, qv in list(query.items())[:128]:
                if q_budget >= 16384:
                    break
                pair_text = "%s=%s" % (str(qk)[:256], str(qv)[:4096])
                q_budget += len(pair_text)
                _scan_text("query", pair_text)
        else:
            q_budget = 0
            for qk, qv in list(query)[:128]:
                if q_budget >= 16384:
                    break
                pair_text = "%s=%s" % (str(qk)[:256], str(qv)[:4096])
                q_budget += len(pair_text)
                _scan_text("query", pair_text)

    # 4. Scan bounded request body (defeating leading whitespace / trailing padding)
    if body_bytes and body_cap > 0:
        b_raw = _to_bytes(body_bytes)
        # Bound initial strip to 256 KiB for strict O(1) upper bound
        b_window = b_raw[:262144].lstrip(b" \t\r\n")
        if len(b_window) <= body_cap:
            body_slices = [b_window.decode("utf-8", errors="replace")]
        else:
            tail_sz = min(2048, body_cap)
            body_slices = [
                b_window[:body_cap].decode("utf-8", errors="replace"),
                b_window[-tail_sz:].decode("utf-8", errors="replace"),
            ]
        for bsl in body_slices:
            _scan_text("body", bsl)

    return {
        "stray_detected": stray_count > 0,
        "valid_tokens_found": valid_tokens_found,
        "stray_count": stray_count,
        "same_operator_count": same_operator_count,
        "matches": matches,
        "candidates_inspected": candidates_inspected,
    }


# ---------------------------------------------------------------------------
# Keyed Telemetry Redactor (Bounded, ReDoS-Free, Deterministic)
# ---------------------------------------------------------------------------

def _redacted_tag(redact_key: bytes, secret_value: str) -> str:
    digest = hmac.digest(redact_key, secret_value.encode("utf-8", errors="replace"), "sha256")
    return "[redacted:%s]" % digest[:5].hex()


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) & 1
    for idx, ch in enumerate(digits):
        d = ord(ch) - 48
        if d < 0 or d > 9:
            return False
        if (idx & 1) == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _redact_pem_blocks(redact_key: bytes, text: str) -> str:
    """Linear-time PEM private key block redactor (zero regex backtracking)."""
    if "PRIVATE KEY-----" not in text:
        return text
    out = []  # type: List[str]
    pos = 0
    blocks = 0
    tlen = len(text)
    while pos < tlen and blocks < 64:
        begin_idx = text.find("-----BEGIN ", pos)
        if begin_idx < 0:
            out.append(text[pos:])
            return "".join(out)
        hdr_end = text.find("-----", begin_idx + 11)
        if hdr_end < 0 or (hdr_end - begin_idx) > 64:
            out.append(text[pos : begin_idx + 11])
            pos = begin_idx + 11
            continue
        header_label = text[begin_idx + 11 : hdr_end]
        if "PRIVATE KEY" not in header_label:
            out.append(text[pos : hdr_end + 5])
            pos = hdr_end + 5
            continue

        out.append(text[pos:begin_idx])
        end_marker = "-----END %s-----" % header_label
        end_idx = text.find(end_marker, hdr_end + 5)
        if end_idx >= 0 and (end_idx - begin_idx) <= 16384:
            block_end = end_idx + len(end_marker)
        else:
            # Truncated PEM block: redact up to 4096 chars or double newline
            nl_break = text.find("\n\n", hdr_end + 5)
            if nl_break >= 0 and (nl_break - begin_idx) <= 4096:
                block_end = nl_break
            else:
                block_end = min(tlen, begin_idx + 4096)
        secret_block = text[begin_idx:block_end]
        out.append(_redacted_tag(redact_key, secret_block))
        pos = block_end
        blocks += 1

    if pos < tlen:
        out.append(text[pos:])
    return "".join(out)


def redact_telemetry_text(
    master_key: bytes,
    text: Union[str, bytes],
    max_len: int = _MAX_REDACT_LEN,
) -> str:
    """Deterministically redact real secrets in telemetry text with HMAC-keyed tags.

    Masks PEM private keys, real JWTs, Bearer/Basic credentials, provider API keys,
    key=value secret fields, and Luhn-valid credit card numbers into
    ``[redacted:<10hex>]`` in strictly linear time (ReDoS-free, O(1) persistent RAM).
    """
    key_bytes = _validate_master_key(master_key)
    redact_key = hmac.digest(key_bytes, b"labyrinth.telemetry.redact.v1", "sha256")

    if isinstance(text, (bytes, bytearray)):
        s = bytes(text).decode("utf-8", errors="replace")
    else:
        s = str(text)

    cap = max(256, min(_MAX_REDACT_LEN, int(max_len)))
    truncated = False
    if len(s) > cap:
        s = s[:cap]
        truncated = True

    # 1. PEM private keys (linear scan)
    s = _redact_pem_blocks(redact_key, s)
    low = s.lower()

    # 2. Real JWTs (eyJ... . eyJ... . sig)
    if "eyJ" in s:
        s = _JWT_RE.sub(lambda m: _redacted_tag(redact_key, m.group(0)), s)

    # 3. Bearer / Basic auth tokens (exact C-level keyword prefilter, zero false negatives)
    if "bearer" in low or "basic" in low:
        s = _AUTH_SCHEME_RE.sub(
            lambda m: "%s%s%s" % (m.group(1), m.group(2), _redacted_tag(redact_key, m.group(3))),
            s,
        )

    # 4. Provider API keys (exact prefix prefilter matching every branch of _PROVIDER_KEY_RE)
    if any(
        pfx in low
        for pfx in (
            "sk-", "sk_", "rk_", "pk_", "whsec_", "akia", "asia",
            "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
            "xox", "aiza", "glpat-",
        )
    ):
        s = _PROVIDER_KEY_RE.sub(lambda m: _redacted_tag(redact_key, m.group(0)), s)

    # 5. Key=Value secret fields (skip values already redacted; exact prefix prefilter)
    if any(kw in low for kw in ("api", "access", "client", "auth", "pass", "secret")):
        def _kv_sub(m: Any) -> str:
            val = m.group(3)
            if val.startswith("[redacted:"):
                return m.group(0)
            return "%s%s%s" % (m.group(1), m.group(2), _redacted_tag(redact_key, val))

        s = _KV_SECRET_RE.sub(_kv_sub, s)

    # 6. Luhn-valid credit card numbers (13-19 digits, optional single space/hyphen separators)
    if any(d in s for d in "0123456789"):
        def _pan_sub(m: Any) -> str:
            raw = m.group(0)
            if "  " in raw or "--" in raw or " -" in raw or "- " in raw:
                return raw
            digits = raw.replace(" ", "").replace("-", "")
            if len(digits) < 13 or len(digits) > 19:
                return raw
            if _luhn_valid(digits):
                return _redacted_tag(redact_key, digits)
            return raw

        s = _PAN_CANDIDATE_RE.sub(_pan_sub, s)

    if truncated:
        s += "...[truncated]"
    return s


def redact_telemetry_headers(
    master_key: bytes,
    headers: Union[Mapping[str, str], Sequence[Tuple[str, str]]],
) -> Dict[str, str]:
    """Deterministically redact sensitive HTTP headers into ``[redacted:<10hex>]`` tags."""
    key_bytes = _validate_master_key(master_key)
    redact_key = hmac.digest(key_bytes, b"labyrinth.telemetry.redact.v1", "sha256")

    items = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    out = {}  # type: Dict[str, str]
    for raw_k, raw_v in items[:128]:
        k_str = str(raw_k)
        k_lower = k_str.lower()
        v_str = str(raw_v)[:8192]
        if k_lower in ("authorization", "proxy-authorization"):
            v_strip = v_str.strip()
            parts = v_strip.split(None, 1)
            if len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token", "digest"):
                out[k_str] = "%s %s" % (parts[0], _redacted_tag(redact_key, parts[1]))
            elif v_strip:
                out[k_str] = _redacted_tag(redact_key, v_strip)
            else:
                out[k_str] = ""
        elif k_lower == "cookie":
            redacted_pairs = []  # type: List[str]
            for seg in v_str.split(";")[:64]:
                seg_s = seg.strip()
                if not seg_s:
                    continue
                if "=" in seg_s:
                    ck, cv = seg_s.split("=", 1)
                    redacted_pairs.append("%s=%s" % (ck.strip(), _redacted_tag(redact_key, cv.strip())))
                else:
                    redacted_pairs.append(_redacted_tag(redact_key, seg_s))
            out[k_str] = "; ".join(redacted_pairs)
        elif k_lower in _SENSITIVE_HEADER_NAMES:
            out[k_str] = _redacted_tag(redact_key, v_str) if v_str else ""
        else:
            out[k_str] = redact_telemetry_text(key_bytes, v_str, max_len=8192)
    return out
