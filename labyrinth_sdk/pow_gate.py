"""
Labyrinth Prime SDK — Stateless Tier-Escalating Proof-of-Work Gate (O(1) RAM).

Forces unlimited-budget cheap AI swarms (e.g., high-concurrency reasoning loops
and cursor-dropping scrapers) to pay exponentially escalating client compute per
deception hop while keeping defender verification strictly O(1):
  - Server verification cost: 1 HMAC-SHA256 + 1 SHA-256 (~2 us, 0 B RAM/Sybil)
  - Legitimate signed callers: 0 PoW hashes (bypassed completely on fast-path)
  - Hostile / unauthenticated callers: 2^difficulty_bits SHA-256 hashes per step
    scaling monotonically with suspicion tier (0 -> 1 -> 2 -> 3).

Security guarantees:
  - Challenge tokens are bound via HMAC-SHA256 to:
      (version, epoch, tier, difficulty_bits, sybil_binding_16B, canonical_path_sha256, salt_12B)
  - Prevents cross-path nonce reuse, cross-Sybil nonce sharing, tier/difficulty
    downgrading, expired e-2 epoch replay, and future e+1 forgery.
  - Strictly defensive: zero sleep(), zero outbound connections, 100% Python 3.8+ stdlib.

MIT License — Copyright (c) 2026 DomainFA Security
"""

import hashlib
import hmac
import re
import struct
from typing import Any, Optional, Tuple

POW_VERSION = 1
DEFAULT_POW_BITS_BY_TIER = (0, 10, 13, 16)       # type: Tuple[int, int, int, int]
AGGRESSIVE_POW_BITS_BY_TIER = (10, 13, 16, 19)   # type: Tuple[int, int, int, int]
MAX_DIFFICULTY_BITS = 28
_CHALLENGE_TOKEN_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9a-f]{24}\.[0-9a-f]{32}$")
_NONCE_HEX_RE = re.compile(r"^[0-9a-fA-F]{1,32}$")

_CHALLENGE_PACK = struct.Struct(">BBBQ")
_MAC_DOMAIN = b"labyrinth.pow.challenge.v1|"
_SALT_DOMAIN = b"labyrinth.pow.salt.v1|"


def _to_bytes(val: Any) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError("Expected bytes or str")


def _has_leading_zero_bits(digest: bytes, bits: int) -> bool:
    """Exact bit-level leading-zero check on a 32-byte SHA-256 digest."""
    if bits <= 0:
        return True
    full_bytes = bits >> 3
    rem_bits = bits & 7
    for idx in range(full_bytes):
        if digest[idx] != 0:
            return False
    if rem_bits:
        mask = (0xFF << (8 - rem_bits)) & 0xFF
        if (digest[full_bytes] & mask) != 0:
            return False
    return True


class PoWRejectedError(ValueError):
    """Raised when a stateless client PoW header is missing, invalid, or replayed."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail or reason
        super(PoWRejectedError, self).__init__("%s: %s" % (reason, self.detail))


class PoWChallenge(object):
    """Stateless HMAC-bound client puzzle challenge."""

    __slots__ = ("version", "epoch", "tier", "difficulty_bits", "salt_hex", "token")

    def __init__(
        self,
        version: int,
        epoch: int,
        tier: int,
        difficulty_bits: int,
        salt_hex: str,
        token: str,
    ) -> None:
        self.version = version
        self.epoch = epoch
        self.tier = tier
        self.difficulty_bits = difficulty_bits
        self.salt_hex = salt_hex
        self.token = token


class LabyrinthPoWGate(object):
    """Zero-RAM stateless cryptographic Proof-of-Work issuer and O(1) verifier."""

    __slots__ = ("_mac_key", "_salt_key", "_bits_by_tier", "_max_epoch_lag")

    def __init__(
        self,
        master_key: bytes,
        bits_by_tier: Tuple[int, int, int, int] = DEFAULT_POW_BITS_BY_TIER,
        max_epoch_lag: int = 1,
    ) -> None:
        key_bytes = _to_bytes(master_key)
        if len(key_bytes) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        if len(bits_by_tier) != 4:
            raise ValueError("bits_by_tier must have exactly 4 entries for tiers 0..3")
        cleaned = tuple(int(b) for b in bits_by_tier)
        for idx, b in enumerate(cleaned):
            if b < 0 or b > MAX_DIFFICULTY_BITS:
                raise ValueError("difficulty bits must be in [0, %d]" % MAX_DIFFICULTY_BITS)
            if idx > 0 and b < cleaned[idx - 1]:
                raise ValueError("bits_by_tier must be monotonically non-decreasing")
        if max_epoch_lag < 0 or max_epoch_lag > 1:
            raise ValueError("max_epoch_lag must be 0 or 1")

        self._mac_key = hmac.digest(key_bytes, b"labyrinth.pow.mac.v1", "sha256")
        self._salt_key = hmac.digest(key_bytes, b"labyrinth.pow.salt.v1", "sha256")
        self._bits_by_tier = cleaned
        self._max_epoch_lag = max_epoch_lag

    @property
    def bits_by_tier(self) -> Tuple[int, int, int, int]:
        return self._bits_by_tier

    def required_bits(self, tier: int) -> int:
        clamped = 0 if tier < 0 else (3 if tier > 3 else int(tier))
        return self._bits_by_tier[clamped]

    def _compute_mac(
        self,
        version: int,
        tier: int,
        bits: int,
        epoch: int,
        sybil_binding: bytes,
        canonical_path: str,
        salt_bytes: bytes,
    ) -> bytes:
        path_hash = hashlib.sha256(canonical_path.encode("utf-8")).digest()
        msg = (
            _MAC_DOMAIN
            + _CHALLENGE_PACK.pack(version, tier, bits, epoch)
            + sybil_binding
            + salt_bytes
            + path_hash
        )
        return hmac.digest(self._mac_key, msg, "sha256")[:16]

    def issue_challenge(
        self,
        epoch: int,
        sybil_binding: bytes,
        canonical_path: str,
        tier: int,
        bits: Optional[int] = None,
    ) -> PoWChallenge:
        """Deterministically mint a context-bound PoW challenge with 0 bytes of server RAM."""
        if epoch < 0:
            raise ValueError("epoch must be non-negative")
        clamped_tier = 0 if tier < 0 else (3 if tier > 3 else int(tier))
        diff = self.required_bits(clamped_tier) if bits is None else int(bits)
        if diff < 0 or diff > MAX_DIFFICULTY_BITS:
            raise ValueError("difficulty bits out of range")

        path_bytes = canonical_path.encode("utf-8")
        salt_bytes = hmac.digest(
            self._salt_key,
            _SALT_DOMAIN + _CHALLENGE_PACK.pack(POW_VERSION, clamped_tier, diff, epoch) + sybil_binding + path_bytes,
            "sha256",
        )[:12]
        mac_bytes = self._compute_mac(
            POW_VERSION, clamped_tier, diff, epoch, sybil_binding, canonical_path, salt_bytes
        )
        salt_hex = salt_bytes.hex()
        token = "v%d.%d.%d.%d.%s.%s" % (
            POW_VERSION,
            epoch,
            clamped_tier,
            diff,
            salt_hex,
            mac_bytes.hex(),
        )
        return PoWChallenge(
            version=POW_VERSION,
            epoch=epoch,
            tier=clamped_tier,
            difficulty_bits=diff,
            salt_hex=salt_hex,
            token=token,
        )

    def verify_solution(
        self,
        header_value: Optional[str],
        current_epoch: int,
        sybil_binding: bytes,
        canonical_path: str,
        min_tier: int = 0,
        min_bits: Optional[int] = None,
    ) -> PoWChallenge:
        """Verify client PoW proof in O(1) time (1 HMAC + 1 SHA-256) and 0 B RAM."""
        req_bits = self.required_bits(min_tier) if min_bits is None else int(min_bits)
        if not header_value or not isinstance(header_value, str):
            raise PoWRejectedError("missing_pow", "X-Labyrinth-PoW header required")
        if ":" not in header_value or len(header_value) > 256 or not header_value.isascii():
            raise PoWRejectedError("malformed_pow", "expected ASCII <challenge_token>:<nonce_hex>")

        challenge_token, nonce_hex = header_value.rsplit(":", 1)
        if not _NONCE_HEX_RE.match(nonce_hex):
            raise PoWRejectedError("malformed_pow", "nonce must be 1..32 ASCII hex chars")
        if not _CHALLENGE_TOKEN_RE.match(challenge_token):
            raise PoWRejectedError("malformed_pow", "invalid challenge token structure")

        parts = challenge_token.split(".")
        try:
            ver = int(parts[0][1:])
            epoch = int(parts[1])
            tier = int(parts[2])
            diff = int(parts[3])
            salt_bytes = bytes.fromhex(parts[4])
            presented_mac = bytes.fromhex(parts[5])
        except ValueError:
            raise PoWRejectedError("malformed_pow", "invalid numeric/hex challenge field")

        if ver != POW_VERSION or len(salt_bytes) != 12 or len(presented_mac) != 16:
            raise PoWRejectedError("malformed_pow", "challenge field size or version invalid")
        if epoch < 0 or epoch > 0xFFFFFFFFFFFFFFFF:
            raise PoWRejectedError("malformed_pow", "epoch out of uint64 bounds")
        if tier < 0 or tier > 3 or diff < 0 or diff > MAX_DIFFICULTY_BITS:
            raise PoWRejectedError("malformed_pow", "tier or difficulty out of bounds")

        try:
            expected_mac = self._compute_mac(
                ver, tier, diff, epoch, sybil_binding, canonical_path, salt_bytes
            )
        except struct.error:
            raise PoWRejectedError("malformed_pow", "challenge header pack failed")
        if not hmac.compare_digest(presented_mac, expected_mac):
            raise PoWRejectedError(
                "invalid_challenge_mac",
                "challenge MAC mismatch (tampered, cross-Sybil, or cross-path replay)",
            )

        if epoch > current_epoch:
            raise PoWRejectedError("future_epoch_pow", "challenge epoch exceeds server epoch")
        if (current_epoch - epoch) > self._max_epoch_lag:
            raise PoWRejectedError("epoch_expired_pow_replay", "challenge epoch expired (<= e-2)")

        if tier < min_tier or diff < req_bits:
            raise PoWRejectedError(
                "insufficient_difficulty",
                "challenge tier/difficulty below required floor",
            )

        work_digest = hashlib.sha256(
            (challenge_token + ":" + nonce_hex).encode("ascii")
        ).digest()
        if not _has_leading_zero_bits(work_digest, diff):
            raise PoWRejectedError(
                "invalid_pow_solution",
                "SHA-256 digest does not satisfy leading zero bits",
            )

        return PoWChallenge(
            version=ver,
            epoch=epoch,
            tier=tier,
            difficulty_bits=diff,
            salt_hex=parts[4],
            token=challenge_token,
        )


def solve_pow_challenge(
    challenge_token: str,
    difficulty_bits: int,
    max_attempts: int = 10_000_000,
) -> Tuple[str, int]:
    """Deterministic reference client solver returning (header_value, hash_attempts)."""
    if difficulty_bits <= 0:
        return "%s:0" % challenge_token, 1
    prefix = (challenge_token + ":").encode("ascii")
    _sha256 = hashlib.sha256
    for nonce in range(max_attempts):
        nonce_hex = "%x" % nonce
        digest = _sha256(prefix + nonce_hex.encode("ascii")).digest()
        if _has_leading_zero_bits(digest, difficulty_bits):
            return "%s:%s" % (challenge_token, nonce_hex), nonce + 1
    raise RuntimeError("Failed to solve PoW within max_attempts=%d" % max_attempts)
