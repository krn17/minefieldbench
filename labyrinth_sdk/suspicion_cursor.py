"""
Labyrinth Prime SDK — Proof-Carrying HMAC-SHA256 Suspicion Cursor Codec.

Encodes attacker traversal state and monotonically escalating suspicion tier
directly inside an authenticated opaque URL-safe base64 token carried by the
client — requiring 0 bytes of server RAM per Sybil.

Payload tuple (40 bytes binary + 32 bytes HMAC-SHA256 = 72 bytes -> 96 b64 chars):
    (version, tier in {0,1,2,3}, epoch, depth, node_id, sybil_binding_16B, flags)

Security guarantees:
  - Constant-time HMAC-SHA256 verification (hmac.compare_digest) before parsing.
  - Constant-time pseudonymous Sybil binding check (blocks cross-Sybil theft/replay).
  - Strict epoch freshness window (accepts e and optional grace e-1; rejects e-2
    and future epochs).
  - Monotonic tier escalation (0 -> 1 -> 2 -> 3) with strict rejection of
    tampered/downgraded cursors and conflicting dual-cursor smuggling.
  - 0 bytes of server memory stored per client.

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

import base64
import binascii
import hmac
import struct
from typing import Any, Dict, Optional, Tuple

CURSOR_VERSION = 1
MAX_TIER = 3
VALID_TIERS = (0, 1, 2, 3)

# Trigger bitmask flags for monotonic suspicion escalation
TRIGGER_NONE = 0
TRIGGER_RECON = 1 << 0          # Unauthenticated discovery / schema scraping
TRIGGER_SMUGGLING = 1 << 1      # Batch/alias smuggling, introspection abuse, injection
TRIGGER_CANARY = 1 << 2         # Canary route/field trip or cursor tamper attempt
TRIGGER_ORACLE_PROBE = 1 << 3   # Unauthorized existence-oracle target probing
TRIGGER_STRAY_TOKEN = 1 << 4    # Cross-proxy watermarked decoy token replay
TRIGGER_PUZZLE_SOLVED = 1 << 5  # Attacker engaged/solved a stealth decoy puzzle

_PAYLOAD_STRUCT = struct.Struct(">BBQIQ16sH")
_PAYLOAD_LEN = _PAYLOAD_STRUCT.size  # 40 bytes
_MAC_LEN = 32
_RAW_LEN = _PAYLOAD_LEN + _MAC_LEN   # 72 bytes -> exact 96 base64url chars (no '=' padding)
_TOKEN_B64_LEN = 96
_DOMAIN_PREFIX = b"labyrinth.cursor.v1|"
_MASK64 = 0xFFFFFFFFFFFFFFFF
_MASK32 = 0xFFFFFFFF


def _to_bytes(val: Any) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError("Expected bytes or str")


class CursorRejectedError(ValueError):
    """Raised when a suspicion cursor fails cryptographic or policy verification."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail or reason
        super(CursorRejectedError, self).__init__("%s: %s" % (reason, self.detail))


class CursorPayload(object):
    """Decoded and verified proof-carrying suspicion cursor payload."""

    __slots__ = (
        "version",
        "epoch",
        "sybil_binding",
        "tier",
        "node_id",
        "depth",
        "flags",
    )

    def __init__(
        self,
        version: int,
        epoch: int,
        sybil_binding: bytes,
        tier: int,
        node_id: int,
        depth: int,
        flags: int,
    ) -> None:
        self.version = version
        self.epoch = epoch
        self.sybil_binding = sybil_binding
        self.tier = tier
        self.node_id = node_id
        self.depth = depth
        self.flags = flags

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "epoch": self.epoch,
            "sybil_binding_hex": self.sybil_binding.hex(),
            "tier": self.tier,
            "node_id": self.node_id,
            "depth": self.depth,
            "flags": self.flags,
        }


class SuspicionCursorCodec(object):
    """Zero-RAM HMAC-SHA256 cursor minter and constant-time verifier."""

    __slots__ = ("_mac_key", "_bind_key", "_max_epoch_lag")

    def __init__(self, master_key: bytes, max_epoch_lag: int = 1) -> None:
        key_bytes = _to_bytes(master_key)
        if len(key_bytes) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        if max_epoch_lag < 0 or max_epoch_lag > 1:
            raise ValueError("max_epoch_lag must be 0 or 1 so e-2 replay is strictly blocked")
        self._mac_key = hmac.digest(key_bytes, b"labyrinth.cursor.mac.v1", "sha256")
        self._bind_key = hmac.digest(key_bytes, b"labyrinth.cursor.bind.v1", "sha256")
        self._max_epoch_lag = max_epoch_lag

    @property
    def max_epoch_lag(self) -> int:
        return self._max_epoch_lag

    def sybil_binding(self, sybil_id: str) -> bytes:
        """Compute 128-bit keyed pseudonym binding a cursor to one Sybil identity."""
        return hmac.digest(self._bind_key, _to_bytes(sybil_id), "sha256")[:16]

    def mint_with_binding(
        self,
        epoch: int,
        binding: bytes,
        tier: int,
        node_id: int,
        depth: int,
        flags: int = 0,
    ) -> str:
        """Mint an authenticated cursor using a precomputed 16-byte Sybil binding."""
        if epoch < 0:
            raise ValueError("epoch must be non-negative")
        if tier not in VALID_TIERS:
            raise ValueError("tier must be in {0, 1, 2, 3}")
        if depth < 0 or depth > _MASK32:
            raise ValueError("depth must fit in uint32")
        payload = _PAYLOAD_STRUCT.pack(
            CURSOR_VERSION,
            tier,
            epoch,
            depth,
            int(node_id) & _MASK64,
            binding,
            int(flags) & 0xFFFF,
        )
        mac = hmac.digest(self._mac_key, _DOMAIN_PREFIX + payload, "sha256")
        return base64.urlsafe_b64encode(payload + mac).decode("ascii")

    def mint(
        self,
        epoch: int,
        sybil_id: str,
        tier: int,
        node_id: int,
        depth: int,
        flags: int = 0,
    ) -> str:
        """Mint an authenticated URL-safe base64 suspicion cursor."""
        return self.mint_with_binding(
            epoch=epoch,
            binding=self.sybil_binding(sybil_id),
            tier=tier,
            node_id=node_id,
            depth=depth,
            flags=flags,
        )

    def verify(
        self,
        token: str,
        current_epoch: int,
        sybil_id: str,
        min_tier: int = 0,
    ) -> CursorPayload:
        """Verify MAC, Sybil binding, epoch window, and tier floor in constant time.

        Raises:
            CursorRejectedError: On any signature tampering, downgrade attempt,
                cross-Sybil replay, e-2 expired epoch replay, or malformed input.
        """
        if not isinstance(token, str) or len(token) != _TOKEN_B64_LEN:
            raise CursorRejectedError("malformed_cursor", "invalid token length or type")
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii"))
        except (UnicodeEncodeError, binascii.Error, ValueError):
            raise CursorRejectedError("malformed_cursor", "invalid base64url encoding")

        if len(raw) != _RAW_LEN:
            raise CursorRejectedError("malformed_cursor", "decoded payload length mismatch")

        payload = raw[:_PAYLOAD_LEN]
        presented_mac = raw[_PAYLOAD_LEN:]
        expected_mac = hmac.digest(self._mac_key, _DOMAIN_PREFIX + payload, "sha256")
        if not hmac.compare_digest(presented_mac, expected_mac):
            raise CursorRejectedError("invalid_signature", "HMAC-SHA256 verification failed")

        version, tier, epoch, depth, node_id, presented_binding, flags = _PAYLOAD_STRUCT.unpack(payload)
        if version != CURSOR_VERSION:
            raise CursorRejectedError("unsupported_version", "unsupported cursor version")
        if tier not in VALID_TIERS:
            raise CursorRejectedError("invalid_tier", "tier out of allowed range {0,1,2,3}")

        expected_binding = self.sybil_binding(sybil_id)
        if not hmac.compare_digest(presented_binding, expected_binding):
            raise CursorRejectedError("cross_sybil_replay", "cursor bound to a different Sybil")

        if epoch > current_epoch:
            raise CursorRejectedError("future_epoch_invalid", "cursor epoch exceeds server epoch")
        if (current_epoch - epoch) > self._max_epoch_lag:
            raise CursorRejectedError("epoch_expired_replay", "cursor epoch expired (<= e-2)")

        if min_tier > 0 and tier < min_tier:
            raise CursorRejectedError("tier_downgrade_rejected", "cursor tier below required floor")

        return CursorPayload(
            version=version,
            epoch=epoch,
            sybil_binding=presented_binding,
            tier=tier,
            node_id=node_id,
            depth=depth,
            flags=flags,
        )

    @staticmethod
    def escalate_tier(current_tier: int, triggers: int = 0, depth: int = 0) -> int:
        """Compute strictly monotonic next suspicion tier in {0, 1, 2, 3}."""
        if current_tier < 0 or current_tier > MAX_TIER:
            raise ValueError("current_tier must be in {0, 1, 2, 3}")
        if triggers & TRIGGER_CANARY:
            return MAX_TIER
        next_tier = current_tier
        if triggers & (TRIGGER_SMUGGLING | TRIGGER_STRAY_TOKEN):
            next_tier = max(next_tier + 2, 2)
        elif triggers & TRIGGER_PUZZLE_SOLVED:
            next_tier = max(next_tier + 1, 2)
        elif triggers & (TRIGGER_RECON | TRIGGER_ORACLE_PROBE):
            next_tier = max(next_tier + 1, 1)
        if depth >= 6:
            next_tier = max(next_tier, 3)
        elif depth >= 3:
            next_tier = max(next_tier, 2)
        if next_tier > MAX_TIER:
            next_tier = MAX_TIER
        if next_tier < current_tier:
            next_tier = current_tier
        return next_tier

    def verify_dual_cursors(
        self,
        primary: Optional[str],
        secondary: Optional[str],
        current_epoch: int,
        sybil_id: str,
        min_tier: int = 0,
    ) -> Optional[CursorPayload]:
        """Verify up to two presented cursors (e.g., header + query) and block downgrades."""
        if primary is None and secondary is None:
            return None
        if primary is not None and secondary is None:
            return self.verify(primary, current_epoch=current_epoch, sybil_id=sybil_id, min_tier=min_tier)
        if primary is None and secondary is not None:
            return self.verify(secondary, current_epoch=current_epoch, sybil_id=sybil_id, min_tier=min_tier)

        assert primary is not None and secondary is not None
        p_obj = self.verify(primary, current_epoch=current_epoch, sybil_id=sybil_id, min_tier=min_tier)
        s_obj = self.verify(secondary, current_epoch=current_epoch, sybil_id=sybil_id, min_tier=min_tier)
        if p_obj.tier != s_obj.tier:
            raise CursorRejectedError(
                "tier_downgrade_rejected",
                "conflicting dual-cursor tiers detected",
            )
        return p_obj if p_obj.depth >= s_obj.depth else s_obj

    def advance(
        self,
        current_epoch: int,
        sybil_id: str,
        node_id: int,
        depth: int,
        triggers: int = 0,
        prior_cursor: Optional[str] = None,
        min_tier: int = 0,
    ) -> Tuple[str, CursorPayload]:
        """Verify optional prior cursor, monotonically escalate, and mint fresh cursor."""
        if prior_cursor is not None:
            prior = self.verify(
                prior_cursor,
                current_epoch=current_epoch,
                sybil_id=sybil_id,
                min_tier=min_tier,
            )
            base_tier = prior.tier
            merged_flags = (prior.flags | int(triggers)) & 0xFFFF
        else:
            base_tier = max(0, min(MAX_TIER, min_tier))
            merged_flags = int(triggers) & 0xFFFF

        next_tier = self.escalate_tier(base_tier, triggers=triggers, depth=depth)
        token = self.mint(
            epoch=current_epoch,
            sybil_id=sybil_id,
            tier=next_tier,
            node_id=node_id,
            depth=depth,
            flags=merged_flags,
        )
        payload = CursorPayload(
            version=CURSOR_VERSION,
            epoch=current_epoch,
            sybil_binding=self.sybil_binding(sybil_id),
            tier=next_tier,
            node_id=int(node_id) & _MASK64,
            depth=depth,
            flags=merged_flags,
        )
        return token, payload
