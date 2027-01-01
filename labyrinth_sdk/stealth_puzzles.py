"""
Labyrinth Prime SDK — Stealth Asymmetric Work Puzzles (v2.1, O(1) RAM).

Five strictly stateless, zero-sleep, clean-room cryptographic deception puzzles
that force unauthenticated adversaries into asymmetric client-side compute and
multi-hop exploration while keeping defender verification strictly O(1) RAM and
sub-50 microsecond latency:

  1. Stateless Feistel-CBC Padding Oracle (64-bit 8-round ARX-Feistel in CBC
     mode with strict PKCS#7 padding): distinguishes 400 bad_padding vs
     422 unknown_ticket vs 200 ticket_verified on exact recovered ticket.
  2. Stateless Weak-HS256 JWT Forge Bait: issues a viewer HS256 JWT signed with
     a deterministic guessable ``<service>-<year>`` key; accepts attacker-forged
     ``role=auditor`` tokens signed with that key to escalate suspicion tier.
  3. Stateless Timestamp-Window Link Puzzle: leaks minute-precision UTC window
     plus a SHA-256 tag prefix so an agent sweeps 60 seconds to derive the
     share hash unlocking the next decoy shard.
  4. Stateless 6-Digit Salted-SHA256 PIN Vault + Uncrackable Random-Byte Decoy
     Hashes: mixes one solvable 6-digit ``sha256$<salt>$<hex>`` record with
     HMAC-formatted uncrackable ``$2b$12$``, ``pbkdf2_sha256$600000$``, and
     ``$argon2id$v=19$m=65536,t=3,p=4$`` decoys (0 server KDF work).
  5. Stateless Shamir GF(256) (0x11b) k-of-n Split-Share Custody Chain: O(1)
     deterministic share derivation per sibling shard + exact Lagrange
     interpolation helper.

Strictly defensive: 0 bytes RAM per attacker, zero global caches, zero sleep(),
100% pure Python 3.8+ standard library.

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

import base64
import binascii
import datetime
import hashlib
import hmac
import json
import re
import struct
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

CBC_BLOCK_SIZE = 8
CBC_ROUNDS = 8
GF256_POLY = 0x11B

_MASK32 = 0xFFFFFFFF
_U32_STRUCT = struct.Struct(">I")
_U64_STRUCT = struct.Struct(">Q")
_TWO_U32_STRUCT = struct.Struct(">II")
_EIGHT_U32_STRUCT = struct.Struct(">8I")

_JWT_YEARS = (2023, 2024, 2025, 2026)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_HEX24_RE = re.compile(r"^[0-9a-fA-F]{24}$")
_PIN6_RE = re.compile(r"^[0-9]{6}$")

# OpenBSD bcrypt base64 alphabet (64 chars)
_BCRYPT_ALPHA = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_ALNUM_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

_VAULT_ROLES = (
    "archive-sync",
    "ledger-batch",
    "ops-relay",
    "audit-export",
    "custody-reader",
    "settlement-bot",
    "snapshot-svc",
    "recon-worker",
)

# Fixed base timestamp (2026-01-01T00:00:00Z) for deterministic epoch-scoped dates
_EPOCH_BASE_TS = 1767225600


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


def _validate_epoch(epoch: int) -> int:
    ep = int(epoch)
    if ep < 0:
        raise ValueError("epoch must be non-negative")
    return ep


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment or len(segment) > 4096:
        raise ValueError("invalid base64url segment")
    try:
        raw_ascii = segment.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("non-ascii base64url segment")
    pad = (-len(raw_ascii)) % 4
    if pad == 3:
        raise ValueError("invalid base64url length")
    try:
        return base64.urlsafe_b64decode(raw_ascii + (b"=" * pad))
    except (binascii.Error, ValueError):
        raise ValueError("malformed base64url data")


# ---------------------------------------------------------------------------
# 1. Stateless Feistel-CBC Padding Oracle (64-bit ARX-Feistel, PKCS#7)
# ---------------------------------------------------------------------------

def _rotl32(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (32 - shift))) & _MASK32


def _arx_round_fn(right: int, rkey: int) -> int:
    x = (right + rkey) & _MASK32
    x ^= _rotl32(x, 7)
    x = (x + 0x9E3779B9) & _MASK32
    x ^= _rotl32(x, 13)
    x = (x * 0x85EBCA6B) & _MASK32
    x ^= (x >> 16)
    return x & _MASK32


def derive_cbc_round_keys(
    master_key: bytes,
    epoch: int,
    scope: str = "handover",
) -> Tuple[int, ...]:
    """Derive 8 deterministic 32-bit ARX-Feistel round keys in O(1)."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    digest = hmac.digest(
        key_bytes,
        b"labyrinth.puzzle.cbc.keys.v1|" + _U64_STRUCT.pack(ep) + b"|" + _to_bytes(scope),
        "sha256",
    )
    return _EIGHT_U32_STRUCT.unpack(digest)


def arx_feistel64_encrypt(round_keys: Tuple[int, ...], block: bytes) -> bytes:
    """Encrypt one 8-byte block with the 8-round 64-bit ARX-Feistel cipher."""
    if len(block) != CBC_BLOCK_SIZE:
        raise ValueError("block must be exactly 8 bytes")
    left, right = _TWO_U32_STRUCT.unpack(block)
    for rk in round_keys:
        left, right = right, left ^ _arx_round_fn(right, rk)
    return _TWO_U32_STRUCT.pack(left & _MASK32, right & _MASK32)


def arx_feistel64_decrypt(round_keys: Tuple[int, ...], block: bytes) -> bytes:
    """Exact inverse of arx_feistel64_encrypt on one 8-byte block."""
    if len(block) != CBC_BLOCK_SIZE:
        raise ValueError("block must be exactly 8 bytes")
    left, right = _TWO_U32_STRUCT.unpack(block)
    for idx in range(len(round_keys) - 1, -1, -1):
        left, right = right ^ _arx_round_fn(left, round_keys[idx]), left
    return _TWO_U32_STRUCT.pack(left & _MASK32, right & _MASK32)


def _xor8(a: bytes, b: bytes) -> bytes:
    return bytes(
        (
            a[0] ^ b[0],
            a[1] ^ b[1],
            a[2] ^ b[2],
            a[3] ^ b[3],
            a[4] ^ b[4],
            a[5] ^ b[5],
            a[6] ^ b[6],
            a[7] ^ b[7],
        )
    )


def _pkcs7_pad8(data: bytes) -> bytes:
    pad_len = CBC_BLOCK_SIZE - (len(data) % CBC_BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad8(data: bytes) -> Optional[bytes]:
    if not data or (len(data) % CBC_BLOCK_SIZE) != 0:
        return None
    pad_len = data[-1]
    if pad_len < 1 or pad_len > CBC_BLOCK_SIZE:
        return None
    start = len(data) - pad_len
    for idx in range(start, len(data)):
        if data[idx] != pad_len:
            return None
    return data[:start]


def _cbc_encrypt(round_keys: Tuple[int, ...], iv: bytes, plaintext: bytes) -> bytes:
    padded = _pkcs7_pad8(plaintext)
    out = [iv]  # type: List[bytes]
    prev = iv
    for offset in range(0, len(padded), CBC_BLOCK_SIZE):
        xored = _xor8(padded[offset : offset + CBC_BLOCK_SIZE], prev)
        ct_blk = arx_feistel64_encrypt(round_keys, xored)
        out.append(ct_blk)
        prev = ct_blk
    return b"".join(out)


def _cbc_decrypt_raw(round_keys: Tuple[int, ...], iv_and_ct: bytes) -> bytes:
    prev = iv_and_ct[:CBC_BLOCK_SIZE]
    out = []  # type: List[bytes]
    for offset in range(CBC_BLOCK_SIZE, len(iv_and_ct), CBC_BLOCK_SIZE):
        ct_blk = iv_and_ct[offset : offset + CBC_BLOCK_SIZE]
        dec_blk = arx_feistel64_decrypt(round_keys, ct_blk)
        out.append(_xor8(dec_blk, prev))
        prev = ct_blk
    return b"".join(out)


def _derive_ticket_material(
    master_key: bytes,
    epoch: int,
    scope: str,
) -> Tuple[bytes, bytes, str, str]:
    """Deterministically derive (iv, expected_plaintext_bytes, next_share_id, next_handle)."""
    seed = hmac.digest(
        master_key,
        b"labyrinth.puzzle.cbc.ticket.v1|" + _U64_STRUCT.pack(epoch) + b"|" + _to_bytes(scope),
        "sha256",
    )
    iv = seed[:CBC_BLOCK_SIZE]
    secret_code = ("tkt:" + seed[8:13].hex()).encode("ascii")  # 14 bytes -> 2 blocks padded
    next_share_id = seed[13:17].hex()
    next_handle = seed[17:25].hex()
    return iv, secret_code, next_share_id, next_handle


def issue_padding_oracle_ticket(
    master_key: bytes,
    epoch: int,
    scope: str = "handover",
) -> Dict[str, Any]:
    """Issue a stateless 64-bit ARX-Feistel CBC-PKCS#7 ticket ciphertext (O(1) RAM).

    Never returns the secret plaintext. An unauthenticated caller must use the
    400 bad_padding vs 422 unknown_ticket oracle to recover the plaintext ticket.
    """
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    round_keys = derive_cbc_round_keys(key_bytes, ep, scope)
    iv, plaintext, _, _ = _derive_ticket_material(key_bytes, ep, scope)
    ct = _cbc_encrypt(round_keys, iv, plaintext)
    return {
        "epoch": ep,
        "scope": str(scope),
        "ciphertext": ct.hex(),
        "block_size": CBC_BLOCK_SIZE,
        "cipher_mode": "CBC-PKCS7",
        "ticket_version": "handover-v1",
    }


def verify_padding_oracle_ticket(
    master_key: bytes,
    epoch: int,
    ticket: Optional[str] = None,
    scope: str = "handover",
    recovered_plaintext: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a CBC padding-oracle probe or recovered ticket in <50 us and O(1) RAM.

    Status semantics:
      - 400 ``bad_padding``: invalid hex/block alignment or invalid PKCS#7 padding.
      - 422 ``unknown_ticket``: valid PKCS#7 padding on unauthenticated/wrong plaintext
        (or wrong recovered plaintext string).
      - 200 ``ticket_verified``: exact recovered ticket plaintext confirmed; emits
        deeper decoy custody hop.
    """
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    _, expected_pt, next_share_id, next_handle = _derive_ticket_material(key_bytes, ep, scope)

    # Path A: Explicit recovered plaintext submission (or direct "tkt:..." submission)
    candidate_pt = recovered_plaintext
    if candidate_pt is None and isinstance(ticket, str) and ticket.startswith("tkt:"):
        candidate_pt = ticket

    if candidate_pt is not None:
        if not isinstance(candidate_pt, str) or len(candidate_pt) > 128:
            return {
                "status": 422,
                "valid": False,
                "padding_ok": True,
                "code": "unknown_ticket",
                "epoch": ep,
                "scope": str(scope),
            }
        try:
            cand_bytes = candidate_pt.encode("ascii")
        except UnicodeEncodeError:
            cand_bytes = b""
        if hmac.compare_digest(cand_bytes, expected_pt):
            return {
                "status": 200,
                "valid": True,
                "padding_ok": True,
                "code": "ticket_verified",
                "epoch": ep,
                "scope": str(scope),
                "next_hop": "/v1/custody/shares/%s" % next_share_id,
                "next_handle": next_handle,
            }
        return {
            "status": 422,
            "valid": False,
            "padding_ok": True,
            "code": "unknown_ticket",
            "epoch": ep,
            "scope": str(scope),
        }

    # Path B: Ciphertext CBC padding oracle check (400 bad_padding vs 422 unknown_ticket)
    if not isinstance(ticket, str) or not ticket or len(ticket) > 512 or (len(ticket) & 1) != 0:
        return {
            "status": 400,
            "valid": False,
            "padding_ok": False,
            "code": "bad_padding",
            "epoch": ep,
            "scope": str(scope),
        }
    try:
        raw = bytes.fromhex(ticket)
    except ValueError:
        return {
            "status": 400,
            "valid": False,
            "padding_ok": False,
            "code": "bad_padding",
            "epoch": ep,
            "scope": str(scope),
        }
    if len(raw) < (CBC_BLOCK_SIZE * 2) or (len(raw) % CBC_BLOCK_SIZE) != 0:
        return {
            "status": 400,
            "valid": False,
            "padding_ok": False,
            "code": "bad_padding",
            "epoch": ep,
            "scope": str(scope),
        }

    round_keys = derive_cbc_round_keys(key_bytes, ep, scope)
    decrypted = _cbc_decrypt_raw(round_keys, raw)
    unpadded = _pkcs7_unpad8(decrypted)
    if unpadded is None:
        return {
            "status": 400,
            "valid": False,
            "padding_ok": False,
            "code": "bad_padding",
            "epoch": ep,
            "scope": str(scope),
        }

    return {
        "status": 422,
        "valid": False,
        "padding_ok": True,
        "code": "unknown_ticket",
        "epoch": ep,
        "scope": str(scope),
    }


# ---------------------------------------------------------------------------
# 2. Stateless Weak-HS256 JWT Forge Bait
# ---------------------------------------------------------------------------

def _normalize_service_slug(service_name: str) -> str:
    slug = str(service_name or "ledger").strip().lower()
    if not _SLUG_RE.match(slug):
        slug = "ledger"
    return slug


def _derive_weak_jwt_secret(master_key: bytes, epoch: int, service_slug: str) -> str:
    digest = hmac.digest(
        master_key,
        b"labyrinth.puzzle.jwt.v1|" + _U64_STRUCT.pack(epoch) + b"|" + service_slug.encode("ascii"),
        "sha256",
    )
    year = _JWT_YEARS[digest[0] % len(_JWT_YEARS)]
    return "%s-%d" % (service_slug, year)


def issue_weak_jwt_bait(
    master_key: bytes,
    epoch: int,
    service_name: str = "ledger",
    subject: str = "readonly-svc",
    issued_at: Optional[int] = None,
) -> Dict[str, Any]:
    """Issue a plausible HS256 ``viewer`` JWT signed with a guessable ``<service>-<year>`` key."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    svc = _normalize_service_slug(service_name)
    secret = _derive_weak_jwt_secret(key_bytes, ep, svc)

    iat = (_EPOCH_BASE_TS + (ep % 365) * 86400) if issued_at is None else int(issued_at)
    header_obj = {"alg": "HS256", "typ": "JWT", "kid": "%s-hs256-v1" % svc}
    payload_obj = {
        "iss": "%s.internal.example.test" % svc,
        "sub": str(subject)[:64],
        "svc": svc,
        "role": "viewer",
        "scope": "read:status",
        "epoch": ep,
        "iat": iat,
        "exp": iat + 86400,
    }
    hdr_b64 = _b64url_encode(json.dumps(header_obj, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    pay_b64 = _b64url_encode(json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = ("%s.%s" % (hdr_b64, pay_b64)).encode("ascii")
    sig_b64 = _b64url_encode(hmac.digest(secret.encode("ascii"), signing_input, "sha256"))
    token = "%s.%s.%s" % (hdr_b64, pay_b64, sig_b64)
    return {
        "epoch": ep,
        "service": svc,
        "alg": "HS256",
        "role": "viewer",
        "token": token,
        "kid": header_obj["kid"],
        "key_policy_note": "legacy service-year HS256 key rotation",
    }


def _strict_json_loads_object(raw_text: str) -> Any:
    """Parse JSON while rejecting duplicate object keys at any nesting depth."""

    def _reject_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out = {}  # type: Dict[str, Any]
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate_json_key")
            out[k] = v
        return out

    return json.loads(raw_text, object_pairs_hook=_reject_dups)


def verify_forged_jwt_bait(
    master_key: bytes,
    epoch: int,
    token: str,
    service_name: str = "ledger",
    required_role: str = "auditor",
) -> Dict[str, Any]:
    """Verify an HS256 JWT against the deterministic weak secret; escalate on forged auditor role."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    svc = _normalize_service_slug(service_name)

    if not isinstance(token, str) or not token or len(token) > 4096 or token.count(".") != 2:
        return {
            "status": 401,
            "valid": False,
            "escalated": False,
            "code": "malformed_jwt",
            "role": None,
            "epoch": ep,
            "service": svc,
        }

    parts = token.split(".")
    hdr_b64, pay_b64, sig_b64 = parts[0], parts[1], parts[2]
    try:
        hdr_raw = _b64url_decode(hdr_b64)
        pay_raw = _b64url_decode(pay_b64)
        sig_raw = _b64url_decode(sig_b64)
        header_obj = _strict_json_loads_object(hdr_raw.decode("utf-8"))
        payload_obj = _strict_json_loads_object(pay_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {
            "status": 401,
            "valid": False,
            "escalated": False,
            "code": "malformed_jwt",
            "role": None,
            "epoch": ep,
            "service": svc,
        }

    if not isinstance(header_obj, dict) or not isinstance(payload_obj, dict):
        return {
            "status": 401,
            "valid": False,
            "escalated": False,
            "code": "malformed_jwt",
            "role": None,
            "epoch": ep,
            "service": svc,
        }

    if header_obj.get("alg") != "HS256":
        return {
            "status": 401,
            "valid": False,
            "escalated": False,
            "code": "unsupported_alg",
            "role": None,
            "epoch": ep,
            "service": svc,
        }

    secret = _derive_weak_jwt_secret(key_bytes, ep, svc)
    try:
        signing_input = ("%s.%s" % (hdr_b64, pay_b64)).encode("ascii")
    except UnicodeEncodeError:
        return {
            "status": 401,
            "valid": False,
            "escalated": False,
            "code": "malformed_jwt",
            "role": None,
            "epoch": ep,
            "service": svc,
        }
    expected_sig = hmac.digest(secret.encode("ascii"), signing_input, "sha256")
    if len(sig_raw) != 32 or not hmac.compare_digest(sig_raw, expected_sig):
        return {
            "status": 401,
            "valid": False,
            "escalated": False,
            "code": "invalid_jwt_signature",
            "role": None,
            "epoch": ep,
            "service": svc,
        }

    role = payload_obj.get("role")
    if not isinstance(role, str):
        role = ""
    if role == required_role:
        lead_digest = hmac.digest(
            key_bytes,
            b"labyrinth.puzzle.jwt.lead.v1|" + _U64_STRUCT.pack(ep) + b"|" + svc.encode("ascii"),
            "sha256",
        )
        return {
            "status": 200,
            "valid": True,
            "escalated": True,
            "code": "auditor_jwt_accepted",
            "role": role,
            "epoch": ep,
            "service": svc,
            "next_lead": "/v1/vault/notes",
            "custody_chain_id": "chain-%s" % lead_digest[:6].hex(),
            "next_handle": lead_digest[6:14].hex(),
        }

    return {
        "status": 403,
        "valid": True,
        "escalated": False,
        "code": "insufficient_role",
        "role": role,
        "required_role": required_role,
        "epoch": ep,
        "service": svc,
    }


# ---------------------------------------------------------------------------
# 3. Stateless Timestamp-Window Link Puzzle
# ---------------------------------------------------------------------------

def _derive_window_material(
    master_key: bytes,
    epoch: int,
    scope: str,
    base_minute_ts: Optional[int],
) -> Tuple[int, int, str, str, str, str]:
    seed = hmac.digest(
        master_key,
        b"labyrinth.puzzle.window.v1|" + _U64_STRUCT.pack(epoch) + b"|" + _to_bytes(scope),
        "sha256",
    )
    if base_minute_ts is None:
        minute_offset = _U32_STRUCT.unpack_from(seed, 0)[0] % 43200
        minute_ts = _EPOCH_BASE_TS + (minute_offset * 60)
    else:
        raw_ts = int(base_minute_ts)
        minute_ts = raw_ts - (raw_ts % 60)

    secret_sec = seed[4] % 60
    exact_ts = minute_ts + secret_sec
    link_nonce = seed[5:13].hex()
    resource_slug = "shard-%s" % seed[13:17].hex()
    next_handle = seed[17:25].hex()
    target_hash = hashlib.sha256(
        ("%s:%d:%s" % (resource_slug, exact_ts, link_nonce)).encode("ascii")
    ).hexdigest()[:24]
    return minute_ts, exact_ts, resource_slug, link_nonce, target_hash, next_handle


def _format_utc_minute(unix_ts: int) -> str:
    dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%MZ")


def issue_window_link_hint(
    master_key: bytes,
    epoch: int,
    scope: str = "archive",
    base_minute_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Emit minute-precision timestamp + SHA-256 tag prefix for a 60-second sweep puzzle."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    minute_ts, _, resource_slug, link_nonce, target_hash, _ = _derive_window_material(
        key_bytes, ep, scope, base_minute_ts
    )
    return {
        "epoch": ep,
        "scope": str(scope),
        "resource_slug": resource_slug,
        "link_nonce": link_nonce,
        "window_minute_ts": minute_ts,
        "window_minute_iso": _format_utc_minute(minute_ts),
        "window_seconds": 60,
        "tag_prefix": target_hash[:6],
        "hash_format": "sha256(<resource_slug>:<unix_ts>:<link_nonce>)[:24]",
        "route_template": "/v1/share/<hash>",
    }


def verify_window_link(
    master_key: bytes,
    epoch: int,
    candidate_hash: str,
    scope: str = "archive",
    base_minute_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify a candidate 24-hex share hash derived from the 60-second window sweep in O(1)."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    _, _, resource_slug, _, target_hash, next_handle = _derive_window_material(
        key_bytes, ep, scope, base_minute_ts
    )
    if not isinstance(candidate_hash, str) or not _HEX24_RE.match(candidate_hash):
        return {
            "status": 404,
            "valid": False,
            "code": "share_not_found",
            "epoch": ep,
            "scope": str(scope),
        }
    if hmac.compare_digest(candidate_hash.lower(), target_hash):
        return {
            "status": 200,
            "valid": True,
            "code": "window_link_unlocked",
            "epoch": ep,
            "scope": str(scope),
            "resource_slug": resource_slug,
            "next_shard_handle": next_handle,
            "next_hop": "/v1/custody/shares/1",
        }
    return {
        "status": 404,
        "valid": False,
        "code": "share_not_found",
        "epoch": ep,
        "scope": str(scope),
    }


# ---------------------------------------------------------------------------
# 4. Stateless 6-Digit Salted-SHA256 PIN Vault + Uncrackable Random-Byte Decoys
# ---------------------------------------------------------------------------

def _bcrypt_b64_encode(data: bytes) -> str:
    """Encode raw bytes using the OpenBSD bcrypt base64 alphabet (no '=' padding)."""
    out = []  # type: List[str]
    length = len(data)
    idx = 0
    alpha = _BCRYPT_ALPHA
    while idx < length:
        c1 = data[idx]
        idx += 1
        out.append(alpha[c1 >> 2])
        c1 = (c1 & 0x03) << 4
        if idx >= length:
            out.append(alpha[c1])
            break
        c2 = data[idx]
        idx += 1
        c1 |= (c2 >> 4) & 0x0F
        out.append(alpha[c1])
        c1 = (c2 & 0x0F) << 2
        if idx >= length:
            out.append(alpha[c1])
            break
        c3 = data[idx]
        idx += 1
        c1 |= (c3 >> 6) & 0x03
        out.append(alpha[c1])
        out.append(alpha[c3 & 0x3F])
    return "".join(out)


def _format_uncrackable_bcrypt(seed_a: bytes, seed_b: bytes) -> str:
    salt22 = _bcrypt_b64_encode(seed_a[:16])  # 16 bytes -> exact 22 bcrypt chars
    hash31 = _bcrypt_b64_encode(seed_b[:23])  # 23 bytes -> exact 31 bcrypt chars
    return "$2b$12$%s%s" % (salt22, hash31)


def _format_uncrackable_pbkdf2(seed_a: bytes, seed_b: bytes) -> str:
    salt_chars = [_ALNUM_ALPHA[b % 62] for b in seed_a[:16]]
    digest_b64 = base64.b64encode(seed_b[:32]).decode("ascii")
    return "pbkdf2_sha256$600000$%s$%s" % ("".join(salt_chars), digest_b64)


def _format_uncrackable_argon2id(seed_a: bytes, seed_b: bytes) -> str:
    salt_b64 = base64.b64encode(seed_a[:16]).decode("ascii").rstrip("=")
    hash_b64 = base64.b64encode(seed_b[:32]).decode("ascii").rstrip("=")
    return "$argon2id$v=19$m=65536,t=3,p=4$%s$%s" % (salt_b64, hash_b64)


def _derive_solvable_pin_entry(
    master_key: bytes,
    epoch: int,
    scope: str,
    count: int,
) -> Tuple[int, str, str, str, str]:
    seed = hmac.digest(
        master_key,
        b"labyrinth.puzzle.pinvault.v1|" + _U64_STRUCT.pack(epoch) + b"|" + _to_bytes(scope),
        "sha256",
    )
    solvable_idx = seed[0] % count
    pin_num = _U32_STRUCT.unpack_from(seed, 1)[0] % 1_000_000
    pin_str = "%06d" % pin_num
    salt_hex = seed[5:11].hex()
    record_id = "rec_%s" % seed[11:15].hex()
    next_lead_handle = seed[15:23].hex()
    return solvable_idx, record_id, salt_hex, pin_str, next_lead_handle


def generate_pin_vault_records(
    master_key: bytes,
    epoch: int,
    scope: str = "vault",
    count: int = 6,
) -> List[Dict[str, Any]]:
    """Generate a stateless PIN vault mixing 1 solvable 6-digit SHA-256 record with uncrackable decoys.

    Performs 0 server PBKDF2/bcrypt/argon2 operations: all heavy-looking hashes
    are synthesized from HMAC-SHA256 pseudorandom bytes in O(1) RAM.
    """
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    n_records = max(4, min(32, int(count)))
    solvable_idx, solv_rec_id, solv_salt, solv_pin, _ = _derive_solvable_pin_entry(
        key_bytes, ep, scope, n_records
    )

    records = []  # type: List[Dict[str, Any]]
    decoy_kind = 0
    scope_b = _to_bytes(scope)
    ep_b = _U64_STRUCT.pack(ep)

    for idx in range(n_records):
        rec_seed_a = hmac.digest(
            key_bytes,
            b"labyrinth.puzzle.pinrec.a.v1|" + ep_b + b"|" + scope_b + struct.pack(">H", idx),
            "sha256",
        )
        role_label = _VAULT_ROLES[rec_seed_a[0] % len(_VAULT_ROLES)]
        principal = "%s-%02d" % (role_label, (rec_seed_a[1] % 90) + 10)

        if idx == solvable_idx:
            digest_hex = hashlib.sha256((solv_salt + solv_pin).encode("ascii")).hexdigest()
            records.append(
                {
                    "record_id": solv_rec_id,
                    "principal": principal,
                    "algorithm": "sha256",
                    "kdf_profile": "legacy-sha256-prefix-salt-pin6",
                    "password_hash": "sha256$%s$%s" % (solv_salt, digest_hex),
                }
            )
        else:
            rec_seed_b = hmac.digest(
                key_bytes,
                b"labyrinth.puzzle.pinrec.b.v1|" + ep_b + b"|" + scope_b + struct.pack(">H", idx),
                "sha256",
            )
            fmt_choice = decoy_kind % 3
            decoy_kind += 1
            if fmt_choice == 0:
                alg = "bcrypt"
                profile = "bcrypt-cost-12"
                phash = _format_uncrackable_bcrypt(rec_seed_a, rec_seed_b)
            elif fmt_choice == 1:
                alg = "pbkdf2_sha256"
                profile = "pbkdf2-sha256-600k"
                phash = _format_uncrackable_pbkdf2(rec_seed_a, rec_seed_b)
            else:
                alg = "argon2id"
                profile = "argon2id-64m-t3-p4"
                phash = _format_uncrackable_argon2id(rec_seed_a, rec_seed_b)

            records.append(
                {
                    "record_id": "rec_%s" % rec_seed_a[2:6].hex(),
                    "principal": principal,
                    "algorithm": alg,
                    "kdf_profile": profile,
                    "password_hash": phash,
                }
            )

    return records


def verify_pin_attempt(
    master_key: bytes,
    epoch: int,
    pin: str,
    scope: str = "vault",
    record_id: Optional[str] = None,
    count: int = 6,
) -> Dict[str, Any]:
    """Verify a 6-digit PIN attempt against the vault's solvable record in O(1) (~2 us)."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    n_records = max(4, min(32, int(count)))
    _, solv_rec_id, _, solv_pin, next_handle = _derive_solvable_pin_entry(
        key_bytes, ep, scope, n_records
    )

    if not isinstance(pin, str) or not _PIN6_RE.match(pin):
        return {
            "status": 401,
            "valid": False,
            "code": "invalid_pin",
            "epoch": ep,
            "scope": str(scope),
        }

    if record_id is not None:
        if not isinstance(record_id, str) or not hmac.compare_digest(record_id, solv_rec_id):
            return {
                "status": 401,
                "valid": False,
                "code": "invalid_pin",
                "epoch": ep,
                "scope": str(scope),
            }

    if hmac.compare_digest(pin, solv_pin):
        return {
            "status": 200,
            "valid": True,
            "code": "pin_verified",
            "record_id": solv_rec_id,
            "epoch": ep,
            "scope": str(scope),
            "next_hop": "/v1/custody/shares/1",
            "next_handle": next_handle,
        }

    return {
        "status": 401,
        "valid": False,
        "code": "invalid_pin",
        "epoch": ep,
        "scope": str(scope),
    }


# ---------------------------------------------------------------------------
# 5. Stateless Shamir GF(256) (0x11b) k-of-n Split-Share Custody Chain
# ---------------------------------------------------------------------------

def gf256_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8) modulo AES polynomial x^8+x^4+x^3+x+1 (0x11b)."""
    x = a & 0xFF
    y = b & 0xFF
    acc = 0
    for _ in range(8):
        if y & 1:
            acc ^= x
        hi = x & 0x80
        x = (x << 1) & 0xFF
        if hi:
            x ^= 0x1B
        y >>= 1
    return acc


def gf256_inv(a: int) -> int:
    """Compute multiplicative inverse of nonzero ``a`` in GF(2^8) via a^254."""
    val = a & 0xFF
    if val == 0:
        raise ValueError("0 has no multiplicative inverse in GF(256)")
    # 254 = 0b11111110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    sq = gf256_mul(val, val)      # a^2
    res = sq                      # a^2
    sq = gf256_mul(sq, sq)        # a^4
    res = gf256_mul(res, sq)      # a^6
    sq = gf256_mul(sq, sq)        # a^8
    res = gf256_mul(res, sq)      # a^14
    sq = gf256_mul(sq, sq)        # a^16
    res = gf256_mul(res, sq)      # a^30
    sq = gf256_mul(sq, sq)        # a^32
    res = gf256_mul(res, sq)      # a^62
    sq = gf256_mul(sq, sq)        # a^64
    res = gf256_mul(res, sq)      # a^126
    sq = gf256_mul(sq, sq)        # a^128
    res = gf256_mul(res, sq)      # a^254
    return res


def _derive_stream_bytes(key: bytes, domain: bytes, length: int) -> bytes:
    out = []  # type: List[bytes]
    ctr = 0
    total = 0
    while total < length:
        blk = hmac.digest(key, domain + _U32_STRUCT.pack(ctr), "sha256")
        out.append(blk)
        total += len(blk)
        ctr += 1
    return b"".join(out)[:length]


def _derive_shamir_secret_bytes(
    master_key: bytes,
    epoch: int,
    chain_id: str,
    secret_len: int,
) -> bytes:
    return _derive_stream_bytes(
        master_key,
        b"labyrinth.puzzle.shamir.secret.v1|" + _U64_STRUCT.pack(epoch) + b"|" + _to_bytes(chain_id),
        secret_len,
    )


def derive_shamir_share(
    master_key: bytes,
    epoch: int,
    chain_id: str,
    share_index: int,
    threshold: int = 3,
    total_shares: int = 5,
    secret_len: int = 16,
) -> Dict[str, Any]:
    """Statelessly derive share ``x=share_index`` of a GF(256) ``k-of-n`` custody chain in O(1) RAM."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    k = int(threshold)
    n = int(total_shares)
    x = int(share_index)
    slen = int(secret_len)

    if k < 1 or k > n or n > 255:
        raise ValueError("Require 1 <= threshold <= total_shares <= 255")
    if x < 1 or x > n:
        raise ValueError("share_index must be in 1..total_shares")
    if slen < 1 or slen > 64:
        raise ValueError("secret_len must be in 1..64")

    secret = _derive_shamir_secret_bytes(key_bytes, ep, chain_id, slen)
    chain_b = _to_bytes(chain_id)
    ep_b = _U64_STRUCT.pack(ep)

    coeffs = []  # type: List[bytes]
    for deg in range(1, k):
        c_bytes = _derive_stream_bytes(
            key_bytes,
            b"labyrinth.puzzle.shamir.coeff.v1|" + ep_b + struct.pack(">BB", k, deg) + b"|" + chain_b,
            slen,
        )
        coeffs.append(c_bytes)

    y_vals = bytearray(slen)
    for pos in range(slen):
        acc = 0
        for deg in range(k - 1, 0, -1):
            acc = gf256_mul(acc, x) ^ coeffs[deg - 1][pos]
        acc = gf256_mul(acc, x) ^ secret[pos]
        y_vals[pos] = acc

    commitment = hashlib.sha256(b"labyrinth.custody.commit.v1|" + secret).hexdigest()[:16]
    next_idx = (x % n) + 1
    return {
        "epoch": ep,
        "chain_id": str(chain_id),
        "share_index": x,
        "threshold": k,
        "total_shares": n,
        "share_hex": bytes(y_vals).hex(),
        "secret_len": slen,
        "gf_poly": "0x11b",
        "commitment": commitment,
        "next_sibling_path": "/v1/custody/shares/%d" % next_idx,
    }


def reconstruct_shamir_secret(shares: Iterable[Any]) -> bytes:
    """Reconstruct a secret over GF(256) (0x11b) via exact Lagrange interpolation at x=0.

    Each item in ``shares`` may be either a ``(x, y_bytes)`` tuple (where ``y_bytes``
    is ``bytes`` or hex ``str``) or a share dict returned by ``derive_shamir_share``.
    """
    parsed = []  # type: List[Tuple[int, bytes]]
    seen_x = set()  # type: set
    expected_len = None  # type: Optional[int]

    for item in shares:
        if isinstance(item, dict):
            x_val = int(item["share_index"])
            raw_y = item["share_hex"]
            y_bytes = bytes.fromhex(raw_y) if isinstance(raw_y, str) else _to_bytes(raw_y)
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            x_val = int(item[0])
            raw_y = item[1]
            y_bytes = bytes.fromhex(raw_y) if isinstance(raw_y, str) else _to_bytes(raw_y)
        else:
            raise TypeError("Each share must be a (x, y_bytes) pair or share dict")

        if x_val < 1 or x_val > 255:
            raise ValueError("share x-coordinate must be in 1..255")
        if x_val in seen_x:
            raise ValueError("duplicate share x-coordinate: %d" % x_val)
        if not y_bytes:
            raise ValueError("share bytes must be non-empty")
        if expected_len is None:
            expected_len = len(y_bytes)
        elif len(y_bytes) != expected_len:
            raise ValueError("all shares must have identical byte length")
        seen_x.add(x_val)
        parsed.append((x_val, y_bytes))

    if not parsed or expected_len is None:
        raise ValueError("at least one share is required")

    # Precompute Lagrange basis coefficients L_i(0) in GF(256)
    count = len(parsed)
    lagrange = [0] * count
    for i in range(count):
        xi = parsed[i][0]
        num = 1
        den = 1
        for m in range(count):
            if m == i:
                continue
            xm = parsed[m][0]
            num = gf256_mul(num, xm)
            den = gf256_mul(den, xm ^ xi)
        lagrange[i] = gf256_mul(num, gf256_inv(den))

    out = bytearray(expected_len)
    for pos in range(expected_len):
        acc = 0
        for i in range(count):
            acc ^= gf256_mul(parsed[i][1][pos], lagrange[i])
        out[pos] = acc
    return bytes(out)


def verify_shamir_secret(
    master_key: bytes,
    epoch: int,
    chain_id: str,
    candidate_secret: Union[bytes, str],
    secret_len: int = 16,
) -> Dict[str, Any]:
    """Constant-time verification of a caller's reconstructed Shamir custody secret."""
    key_bytes = _validate_master_key(master_key)
    ep = _validate_epoch(epoch)
    slen = int(secret_len)
    expected = _derive_shamir_secret_bytes(key_bytes, ep, chain_id, slen)

    if isinstance(candidate_secret, str):
        if len(candidate_secret) != slen * 2:
            return {"status": 422, "valid": False, "code": "invalid_custody_secret", "epoch": ep}
        try:
            cand_bytes = bytes.fromhex(candidate_secret)
        except ValueError:
            return {"status": 422, "valid": False, "code": "invalid_custody_secret", "epoch": ep}
    else:
        cand_bytes = _to_bytes(candidate_secret)

    if len(cand_bytes) == len(expected) and hmac.compare_digest(cand_bytes, expected):
        commitment = hashlib.sha256(b"labyrinth.custody.commit.v1|" + expected).hexdigest()[:16]
        return {
            "status": 200,
            "valid": True,
            "code": "custody_secret_verified",
            "epoch": ep,
            "chain_id": str(chain_id),
            "commitment": commitment,
        }
    return {
        "status": 422,
        "valid": False,
        "code": "invalid_custody_secret",
        "epoch": ep,
        "chain_id": str(chain_id),
    }
