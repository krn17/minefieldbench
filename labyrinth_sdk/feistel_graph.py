"""
Labyrinth Prime SDK — Stateless 64-Bit Feistel Corporate Graph Generator.

Generates an unbounded, cryptographically coherent corporate resource graph:
    orgs -> tenants -> invoices -> audit_ledgers -> shadow_webhooks -> (federated orgs...)

Properties:
  - 64-bit 4-round balanced Feistel cipher (strong PRP bijection on [0, 2^64))
    with HMAC-SHA256 round PRF.
  - O(1) memory: 0 bytes of RAM stored per attacker, per Sybil, or per node.
  - Exact parent/child UUID coherence and exact integer dollar-cents conservation
    across every 5-tier corporate financial hierarchy (parent == sum(children)).
  - 0% identifier/UUID overlap across epochs e -> e+1 and across Sybil buckets.
  - 100% pure Python 3.8+ standard library; strictly defensive and non-offensive.

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

import hashlib
import hmac
import json
import struct
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .service_personas import (
    assign_flaw_tier,
    derive_entity_identity,
    derive_service_persona,
    iso8601_utc,
    monotonic_counter,
    organic_count,
    temporal_series,
)

LAYER_NAMES = (
    "orgs",
    "tenants",
    "invoices",
    "audit_ledgers",
    "shadow_webhooks",
)  # type: Tuple[str, ...]

FANOUT = 4
FEISTEL_ROUNDS = 4
MASK32 = 0xFFFFFFFF
MASK54 = (1 << 54) - 1
MASK56 = (1 << 56) - 1
MASK64 = 0xFFFFFFFFFFFFFFFF

_U32_STRUCT = struct.Struct(">I")
_U64_STRUCT = struct.Struct(">Q")
_ROUND_INPUT_STRUCT = struct.Struct(">BI")
_LAYER_KEY_STRUCT = struct.Struct(">QI")
_U32_U64_STRUCT = struct.Struct(">IQ")
_FOUR_U16_STRUCT = struct.Struct(">HHHH")
_UUID_INPUT_STRUCT = struct.Struct(">IQ")

_ORG_PREFIXES = (
    "Northstar", "Meridian", "Helios", "Veridian", "Stratos", "Cobalt",
    "Aurelia", "Vanguard", "Solstice", "Pinnacle", "Summit", "Vertex",
    "Cascade", "Keystone", "Obsidian", "Halcyon",
)
_ORG_SUFFIXES = (
    "Holdings", "Systems", "Financial", "Cloud", "Logistics", "Dynamics",
    "Networks", "Clearing", "Capital", "Treasury", "Partners", "Industries",
    "Ventures", "Analytics", "Commerce", "Infrastructure",
)
_REGIONS = (
    "us-east-1", "us-west-2", "eu-central-1", "eu-west-1",
    "ap-southeast-1", "ap-northeast-1", "ca-central-1", "sa-east-1",
)
_QUARTERS = ("FY26-Q1", "FY26-Q2", "FY26-Q3", "FY26-Q4")


def _to_bytes(val: Any) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError("Expected bytes or str")


def _format_uuid(digest16: bytes) -> str:
    """Format 16 pseudorandom bytes as a canonical RFC 4122 v4-styled UUID."""
    h = digest16[:16].hex()
    v_nibble = "89ab"[digest16[8] & 0x03]
    return "%s-%s-4%s-%s%s-%s" % (h[0:8], h[8:12], h[13:16], v_nibble, h[17:20], h[20:32])


def feistel64_encrypt(round_key: bytes, value: int) -> int:
    """Apply a 4-round balanced 64-bit Feistel permutation with HMAC-SHA256 PRF."""
    val = int(value) & MASK64
    left = (val >> 32) & MASK32
    right = val & MASK32
    _hmac = hmac.digest
    _pack = _ROUND_INPUT_STRUCT.pack
    _unpack = _U32_STRUCT.unpack_from
    left, right = right, left ^ _unpack(_hmac(round_key, _pack(0, right), "sha256"))[0]
    left, right = right, left ^ _unpack(_hmac(round_key, _pack(1, right), "sha256"))[0]
    left, right = right, left ^ _unpack(_hmac(round_key, _pack(2, right), "sha256"))[0]
    left, right = right, left ^ _unpack(_hmac(round_key, _pack(3, right), "sha256"))[0]
    return ((left & MASK32) << 32) | (right & MASK32)


def feistel64_decrypt(round_key: bytes, value: int) -> int:
    """Exact inverse of feistel64_encrypt on [0, 2^64)."""
    val = int(value) & MASK64
    left = (val >> 32) & MASK32
    right = val & MASK32
    _hmac = hmac.digest
    _pack = _ROUND_INPUT_STRUCT.pack
    _unpack = _U32_STRUCT.unpack_from
    left, right = right ^ _unpack(_hmac(round_key, _pack(3, left), "sha256"))[0], left
    left, right = right ^ _unpack(_hmac(round_key, _pack(2, left), "sha256"))[0], left
    left, right = right ^ _unpack(_hmac(round_key, _pack(1, left), "sha256"))[0], left
    left, right = right ^ _unpack(_hmac(round_key, _pack(0, left), "sha256"))[0], left
    return ((left & MASK32) << 32) | (right & MASK32)


class FeistelNode(object):
    """Immutable-style lightweight node emitted by FeistelGraphGenerator."""

    __slots__ = (
        "epoch",
        "sybil_bucket",
        "layer",
        "depth",
        "cycle",
        "node_id",
        "feistel_id",
        "feistel_hex",
        "uuid",
        "parent_node_id",
        "parent_feistel_id",
        "parent_uuid",
        "display_name",
        "total_cents",
        "currency",
        "record_hash",
        "children",
        "metadata",
    )

    def __init__(
        self,
        epoch: int,
        sybil_bucket: str,
        layer: str,
        depth: int,
        cycle: int,
        node_id: int,
        feistel_id: int,
        feistel_hex: str,
        uuid: str,
        parent_node_id: Optional[int],
        parent_feistel_id: Optional[int],
        parent_uuid: Optional[str],
        display_name: str,
        total_cents: int,
        currency: str,
        record_hash: str,
        children: List[Dict[str, Any]],
        metadata: Dict[str, Any],
    ) -> None:
        self.epoch = epoch
        self.sybil_bucket = sybil_bucket
        self.layer = layer
        self.depth = depth
        self.cycle = cycle
        self.node_id = node_id
        self.feistel_id = feistel_id
        self.feistel_hex = feistel_hex
        self.uuid = uuid
        self.parent_node_id = parent_node_id
        self.parent_feistel_id = parent_feistel_id
        self.parent_uuid = parent_uuid
        self.display_name = display_name
        self.total_cents = total_cents
        self.currency = currency
        self.record_hash = record_hash
        self.children = children
        self.metadata = metadata

    def to_dict(self, include_internal_coords: bool = False) -> Dict[str, Any]:
        """Serialize node to a JSON-safe decoy representation.

        By default, omits raw logical coordinates so external callers only observe
        pseudorandom 64-bit Feistel handles, UUIDs, and signed cursors.
        """
        children_out = []  # type: List[Dict[str, Any]]
        for child in self.children:
            item = {
                "child_index": child["child_index"],
                "layer": child["layer"],
                "depth": child["depth"],
                "feistel_handle": child["feistel_hex"],
                "uuid": child["uuid"],
                "total_cents": child["total_cents"],
            }
            if child.get("next_cursor") is not None:
                item["next_cursor"] = child["next_cursor"]
            if include_internal_coords:
                item["node_id"] = child["node_id"]
                item["feistel_id"] = child["feistel_id"]
            children_out.append(item)

        payload = {
            "epoch": self.epoch,
            "layer": self.layer,
            "depth": self.depth,
            "cycle": self.cycle,
            "feistel_handle": self.feistel_hex,
            "uuid": self.uuid,
            "parent_uuid": self.parent_uuid,
            "display_name": self.display_name,
            "total_cents": self.total_cents,
            "currency": self.currency,
            "record_hash": self.record_hash,
            "children": children_out,
            "metadata": self.metadata,
        }  # type: Dict[str, Any]
        if include_internal_coords:
            payload["node_id"] = self.node_id
            payload["feistel_id"] = self.feistel_id
            payload["parent_node_id"] = self.parent_node_id
            payload["parent_feistel_id"] = self.parent_feistel_id
        return payload

    def to_compact_json(self) -> str:
        """Emit compact JSON representation directly without intermediate dict copies."""
        child_parts = []  # type: List[str]
        for child in self.children:
            cur = child.get("next_cursor")
            if cur is not None:
                child_parts.append(
                    '{"child_index":%d,"layer":"%s","depth":%d,"feistel_handle":"%s","uuid":"%s","total_cents":%d,"next_cursor":"%s"}'
                    % (
                        child["child_index"],
                        child["layer"],
                        child["depth"],
                        child["feistel_hex"],
                        child["uuid"],
                        child["total_cents"],
                        cur,
                    )
                )
            else:
                child_parts.append(
                    '{"child_index":%d,"layer":"%s","depth":%d,"feistel_handle":"%s","uuid":"%s","total_cents":%d}'
                    % (
                        child["child_index"],
                        child["layer"],
                        child["depth"],
                        child["feistel_hex"],
                        child["uuid"],
                        child["total_cents"],
                    )
                )

        meta_parts = []  # type: List[str]
        for mk, mv in self.metadata.items():
            if isinstance(mv, bool):
                meta_parts.append('%s:%s' % (json.dumps(str(mk)), "true" if mv else "false"))
            elif isinstance(mv, int):
                meta_parts.append('%s:%d' % (json.dumps(str(mk)), mv))
            elif isinstance(mv, (list, dict)):
                meta_parts.append('%s:%s' % (json.dumps(str(mk)), json.dumps(mv, separators=(",", ":"))))
            else:
                meta_parts.append('%s:%s' % (json.dumps(str(mk)), json.dumps(str(mv))))

        parent_json = "null" if self.parent_uuid is None else json.dumps(self.parent_uuid)
        return (
            '{"epoch":%d,"layer":%s,"depth":%d,"cycle":%d,"feistel_handle":%s,"uuid":%s,"parent_uuid":%s,"display_name":%s,"total_cents":%d,"currency":%s,"record_hash":%s,"children":[%s],"metadata":{%s}}'
            % (
                self.epoch,
                json.dumps(self.layer),
                self.depth,
                self.cycle,
                json.dumps(self.feistel_hex),
                json.dumps(self.uuid),
                parent_json,
                json.dumps(self.display_name),
                self.total_cents,
                json.dumps(self.currency),
                json.dumps(self.record_hash),
                ",".join(child_parts),
                ",".join(meta_parts),
            )
        )


class FeistelGraphGenerator(object):
    """Zero-RAM stateless coherent corporate graph synthesizer.

    Holds only the immutable master key bytes (0 bytes stored per attacker/Sybil).
    """

    __slots__ = ("_master_key", "_persona_mode", "_now_ts")

    def __init__(
        self,
        master_key: bytes,
        persona_mode: bool = False,
        now_ts: Optional[int] = None,
    ) -> None:
        key_bytes = _to_bytes(master_key)
        if len(key_bytes) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        self._master_key = key_bytes
        self._persona_mode = bool(persona_mode)
        self._now_ts = None if now_ts is None else int(now_ts)

    def resolve_entity_identity(
        self,
        epoch: int,
        sybil_bucket: str,
        service_id: str,
        entity_id: Any,
    ) -> Dict[str, str]:
        """Return deterministic id -> person/email isolated per tenant/service unit."""
        if epoch < 0:
            raise ValueError("epoch must be non-negative")
        scope = "%d|%s|%s" % (int(epoch), str(sybil_bucket), str(service_id))
        return derive_entity_identity(self._master_key, scope, entity_id)

    def _context_key(self, epoch: int, sybil_bytes: bytes) -> bytes:
        return hmac.digest(
            self._master_key,
            b"labyrinth.feistel.ctx.v1|" + _U64_STRUCT.pack(epoch) + b"|" + sybil_bytes,
            "sha256",
        )

    def _layer_key(self, ctx_key: bytes, depth: int) -> bytes:
        return hmac.digest(
            ctx_key,
            b"layer|" + _U32_STRUCT.pack(depth),
            "sha256",
        )

    @staticmethod
    def _coord_mask(depth: int) -> int:
        tier = depth % 5
        return (1 << (56 + 2 * tier)) - 1

    def encrypt_node_id(
        self,
        epoch: int,
        sybil_bucket: str,
        node_id: int,
        depth: int,
    ) -> int:
        """Bijectively permute a logical coordinate into a 64-bit Feistel handle."""
        if epoch < 0 or depth < 0:
            raise ValueError("epoch and depth must be non-negative")
        ctx_key = self._context_key(epoch, _to_bytes(sybil_bucket))
        layer_key = self._layer_key(ctx_key, depth)
        return feistel64_encrypt(layer_key, node_id & self._coord_mask(depth))

    def decrypt_feistel_id(
        self,
        epoch: int,
        sybil_bucket: str,
        feistel_id: int,
        depth: int,
    ) -> int:
        """Invert a 64-bit Feistel handle back to its logical coordinate."""
        if epoch < 0 or depth < 0:
            raise ValueError("epoch and depth must be non-negative")
        ctx_key = self._context_key(epoch, _to_bytes(sybil_bucket))
        layer_key = self._layer_key(ctx_key, depth)
        return feistel64_decrypt(layer_key, feistel_id & MASK64)

    def entry_node_id(self, epoch: int, sybil_bucket: str, seed_tag: str = "root") -> int:
        """Derive a 44-bit logical entry root coordinate (lossless across >=10 hops)."""
        if epoch < 0:
            raise ValueError("epoch must be non-negative")
        ctx_key = self._context_key(epoch, _to_bytes(sybil_bucket))
        raw = hmac.digest(ctx_key, b"entry|" + _to_bytes(seed_tag), "sha256")
        val = _U64_STRUCT.unpack_from(raw)[0]
        return val & ((1 << 44) - 1)

    def entry_feistel_id(self, epoch: int, sybil_bucket: str, seed_tag: str = "root") -> int:
        """Derive the 64-bit Feistel handle for an entry org node at depth 0."""
        coord = self.entry_node_id(epoch, sybil_bucket, seed_tag)
        return self.encrypt_node_id(epoch, sybil_bucket, coord, 0)

    @staticmethod
    def _derive_uuid(ctx_key: bytes, depth: int, feistel_id: int) -> str:
        digest = hmac.digest(
            ctx_key,
            b"uuid|" + _UUID_INPUT_STRUCT.pack(depth, feistel_id & MASK64),
            "sha256",
        )
        return _format_uuid(digest)

    @staticmethod
    def _cycle_root_cents(ctx_key: bytes, cycle: int, root_coord: int) -> int:
        digest = hmac.digest(
            ctx_key,
            b"cents.root|" + _U32_U64_STRUCT.pack(cycle, root_coord & MASK64),
            "sha256",
        )
        raw = _U32_STRUCT.unpack_from(digest)[0]
        # Realistic enterprise ledger total: $500,000.00 to $9,499,999.99
        return 50_000_000 + (raw % 900_000_000)

    @staticmethod
    def _split_cents_4(
        ctx_key: bytes,
        depth: int,
        coord: int,
        parent_cents: int,
    ) -> Tuple[int, int, int, int]:
        digest = hmac.digest(
            ctx_key,
            b"cents.split|" + _U32_U64_STRUCT.pack(depth, coord & MASK64),
            "sha256",
        )
        r0, r1, r2, r3 = _FOUR_U16_STRUCT.unpack_from(digest)
        w0 = 100 + (r0 % 900)
        w1 = 100 + (r1 % 900)
        w2 = 100 + (r2 % 900)
        w3 = 100 + (r3 % 900)
        total_w = w0 + w1 + w2 + w3

        c0 = max(1, (parent_cents * w0) // total_w)
        c1 = max(1, (parent_cents * w1) // total_w)
        c2 = max(1, (parent_cents * w2) // total_w)
        c3 = parent_cents - (c0 + c1 + c2)
        if c3 < 1:
            # Defensive clamp for synthetic tiny totals while preserving exact sum
            deficit = 1 - c3
            c3 = 1
            if c0 > deficit:
                c0 -= deficit
            elif c1 > deficit:
                c1 -= deficit
            elif c2 > deficit:
                c2 -= deficit
        return (c0, c1, c2, c3)

    def _compute_cents(self, ctx_key: bytes, depth: int, coord: int) -> int:
        cycle = depth // 5
        tier = depth % 5
        root_coord = coord >> (2 * tier)
        cents = self._cycle_root_cents(ctx_key, cycle, root_coord)
        base_depth = cycle * 5
        for step in range(tier):
            shift = 2 * (tier - 1 - step)
            ancestor_coord = coord >> (shift + 2)
            child_idx = (coord >> shift) & 0x3
            parts = self._split_cents_4(ctx_key, base_depth + step, ancestor_coord, cents)
            cents = parts[child_idx]
        return cents

    @staticmethod
    def _derive_display_name(
        ctx_key: bytes,
        layer: str,
        depth: int,
        feistel_id: int,
    ) -> Tuple[str, Dict[str, Any]]:
        digest = hmac.digest(
            ctx_key,
            b"meta|" + _UUID_INPUT_STRUCT.pack(depth, feistel_id & MASK64),
            "sha256",
        )
        b0, b1, b2, b3 = digest[0], digest[1], digest[2], digest[3]
        tag = digest[4:8].hex()
        region = _REGIONS[b2 & 0x07]
        quarter = _QUARTERS[b3 & 0x03]
        if layer == "orgs":
            name = "%s %s" % (_ORG_PREFIXES[b0 & 0x0F], _ORG_SUFFIXES[b1 & 0x0F])
            meta = {"region": region, "fiscal_quarter": quarter, "tier_class": "enterprise"}
        elif layer == "tenants":
            name = "tenant-%s-%s" % (region, tag)
            meta = {"region": region, "isolation_mode": "dedicated", "fiscal_quarter": quarter}
        elif layer == "invoices":
            name = "INV-%s-%s" % (quarter, tag.upper())
            meta = {"region": region, "fiscal_quarter": quarter, "settlement_state": "reconciled"}
        elif layer == "audit_ledgers":
            name = "LEDGER-%s-%s" % (quarter, tag.upper())
            meta = {"region": region, "merkle_shard": tag, "entry_count": 16 + (b0 % 64)}
        else:
            name = "relay-webhook-%s" % tag
            meta = {
                "region": region,
                "delivery_channel": "https://decoy-relay.invalid/hooks/%s" % tag,
                "retry_policy": "exponential-bounded",
            }
        return name, meta

    def _build_node(
        self,
        epoch: int,
        sybil_bucket: str,
        ctx_key: bytes,
        coord: int,
        depth: int,
        feistel_id: int,
        cursor_factory: Optional[Callable[[int, int], str]] = None,
        persona_mode: Optional[bool] = None,
        now_ts: Optional[int] = None,
        service_id: Optional[str] = None,
    ) -> FeistelNode:
        tier = depth % 5
        cycle = depth // 5
        layer = LAYER_NAMES[tier]

        feistel_hex = "%016x" % feistel_id
        node_uuid = self._derive_uuid(ctx_key, depth, feistel_id)

        if depth == 0:
            parent_node_id = None  # type: Optional[int]
            parent_feistel_id = None  # type: Optional[int]
            parent_uuid = None  # type: Optional[str]
        else:
            parent_node_id = coord >> 2
            parent_layer_key = self._layer_key(ctx_key, depth - 1)
            parent_feistel_id = feistel64_encrypt(parent_layer_key, parent_node_id)
            parent_uuid = self._derive_uuid(ctx_key, depth - 1, parent_feistel_id)

        total_cents = self._compute_cents(ctx_key, depth, coord)
        display_name, metadata = self._derive_display_name(ctx_key, layer, depth, feistel_id)

        use_persona = self._persona_mode if persona_mode is None else bool(persona_mode)
        if use_persona:
            svc_unit = service_id if service_id is not None else ("%s:%s" % (layer, sybil_bucket))
            pers = derive_service_persona(self._master_key, svc_unit, epoch=epoch)
            eff_now = (
                int(now_ts)
                if now_ts is not None
                else (self._now_ts if self._now_ts is not None else int(time.time()))
            )
            t_scope = "%d|%s|%s|%s" % (epoch, sybil_bucket, svc_unit, feistel_hex[:8])
            ts_pair = temporal_series(
                self._master_key,
                t_scope,
                2,
                now_ts=eff_now,
                tz_offset_hours=pers.timezone_offset_hours,
            )
            created_ts = ts_pair[0]
            updated_ts = ts_pair[-1]
            owner_key = (coord >> 2) if depth > 0 else coord
            ident = self.resolve_entity_identity(epoch, sybil_bucket, svc_unit, owner_key)
            flaw = assign_flaw_tier(
                self._master_key,
                pers.shard_id,
                "/%s/%s" % (layer, feistel_hex),
                epoch=epoch,
            )
            org_items = organic_count(
                self._master_key,
                "%d|%s|%s|%d" % (epoch, svc_unit, feistel_hex, depth),
                120 + tier * 75,
            )
            ctr = monotonic_counter(
                self._master_key,
                "%d|%s|%s" % (epoch, svc_unit, layer),
                now_ts=eff_now,
                base_value=450 + tier * 110,
                tz_offset_hours=pers.timezone_offset_hours,
            )
            if layer == "audit_ledgers":
                metadata["entry_count"] = organic_count(
                    self._master_key,
                    "ledger-entries|%d|%s|%s" % (epoch, svc_unit, feistel_hex),
                    64,
                )
            metadata["service_archetype"] = pers.archetype
            metadata["owner_id"] = ident["entity_ref"]
            metadata["owner_email"] = ident["email"]
            metadata["item_count"] = org_items
            metadata["created_at"] = iso8601_utc(created_ts)
            metadata["updated_at"] = iso8601_utc(updated_ts)
            metadata["activity_counter"] = ctr
            metadata["flaw_tier"] = flaw["tier"]

        child_depth = depth + 1
        child_tier = child_depth % 5
        child_cycle = child_depth // 5
        child_layer = LAYER_NAMES[child_tier]
        child_layer_key = self._layer_key(ctx_key, child_depth)

        if tier < 4:
            child_cents_tuple = self._split_cents_4(ctx_key, depth, coord, total_cents)
            child_base = coord << 2
        else:
            child_cents_tuple = None
            child_base = (coord & MASK54) << 2

        children = []  # type: List[Dict[str, Any]]
        for idx in range(FANOUT):
            c_coord = child_base | idx
            c_feistel_id = feistel64_encrypt(child_layer_key, c_coord)
            c_uuid = self._derive_uuid(ctx_key, child_depth, c_feistel_id)
            if child_cents_tuple is not None:
                c_cents = child_cents_tuple[idx]
            else:
                c_cents = self._cycle_root_cents(ctx_key, child_cycle, c_coord)
            c_cursor = cursor_factory(c_feistel_id, child_depth) if cursor_factory is not None else None
            children.append(
                {
                    "child_index": idx,
                    "layer": child_layer,
                    "depth": child_depth,
                    "node_id": c_coord,
                    "feistel_id": c_feistel_id,
                    "feistel_hex": "%016x" % c_feistel_id,
                    "uuid": c_uuid,
                    "total_cents": c_cents,
                    "next_cursor": c_cursor,
                }
            )

        record_hash = "sha256:" + hashlib.sha256(
            ("%d|%s|%d|%s|%d" % (epoch, node_uuid, depth, feistel_hex, total_cents)).encode("ascii")
        ).hexdigest()

        return FeistelNode(
            epoch=epoch,
            sybil_bucket=sybil_bucket,
            layer=layer,
            depth=depth,
            cycle=cycle,
            node_id=coord,
            feistel_id=feistel_id,
            feistel_hex=feistel_hex,
            uuid=node_uuid,
            parent_node_id=parent_node_id,
            parent_feistel_id=parent_feistel_id,
            parent_uuid=parent_uuid,
            display_name=display_name,
            total_cents=total_cents,
            currency="USD",
            record_hash=record_hash,
            children=children,
            metadata=metadata,
        )

    def generate_node(
        self,
        epoch: int,
        sybil_bucket: str,
        node_id: int,
        depth: int,
        cursor_factory: Optional[Callable[[int, int], str]] = None,
        persona_mode: Optional[bool] = None,
        now_ts: Optional[int] = None,
        service_id: Optional[str] = None,
    ) -> FeistelNode:
        """Deterministically synthesize a coherent corporate graph node in O(1) RAM.

        Args:
            epoch: Non-negative logical MTD epoch.
            sybil_bucket: Pseudonymous attacker/Sybil isolation bucket string.
            node_id: Logical coordinate at ``depth``.
            depth: Non-negative graph depth (0=orgs, 1=tenants, 2=invoices,
                3=audit_ledgers, 4=shadow_webhooks, 5+=federated cycles).
            cursor_factory: Optional ``callable(child_feistel_id, child_depth) -> str``
                that mints proof-carrying next-hop cursors for every emitted child.
            persona_mode: Optional override enabling persona metadata, organic counts,
                temporal coherence, and unit-scoped entity identity.
            now_ts: Optional Unix timestamp reference for temporal coherence.
            service_id: Optional logical service unit name for entity-ID isolation.
        """
        if epoch < 0 or depth < 0:
            raise ValueError("epoch and depth must be non-negative")

        ctx_key = self._context_key(epoch, _to_bytes(sybil_bucket))
        coord = int(node_id) & self._coord_mask(depth)
        layer_key = self._layer_key(ctx_key, depth)
        feistel_id = feistel64_encrypt(layer_key, coord)
        return self._build_node(
            epoch=epoch,
            sybil_bucket=sybil_bucket,
            ctx_key=ctx_key,
            coord=coord,
            depth=depth,
            feistel_id=feistel_id,
            cursor_factory=cursor_factory,
            persona_mode=persona_mode,
            now_ts=now_ts,
            service_id=service_id,
        )

    def generate_node_from_feistel_id(
        self,
        epoch: int,
        sybil_bucket: str,
        feistel_id: int,
        depth: int,
        cursor_factory: Optional[Callable[[int, int], str]] = None,
        persona_mode: Optional[bool] = None,
        now_ts: Optional[int] = None,
        service_id: Optional[str] = None,
    ) -> FeistelNode:
        """Resolve an external 64-bit Feistel handle and emit its coherent node."""
        if epoch < 0 or depth < 0:
            raise ValueError("epoch and depth must be non-negative")
        ctx_key = self._context_key(epoch, _to_bytes(sybil_bucket))
        layer_key = self._layer_key(ctx_key, depth)
        raw_coord = feistel64_decrypt(layer_key, feistel_id & MASK64)
        mask = self._coord_mask(depth)
        coord = raw_coord & mask
        canon_fid = (feistel_id & MASK64) if coord == raw_coord else feistel64_encrypt(layer_key, coord)
        return self._build_node(
            epoch=epoch,
            sybil_bucket=sybil_bucket,
            ctx_key=ctx_key,
            coord=coord,
            depth=depth,
            feistel_id=canon_fid,
            cursor_factory=cursor_factory,
            persona_mode=persona_mode,
            now_ts=now_ts,
            service_id=service_id,
        )

    def derive_layer_handles(self, epoch: int, sybil_bucket: str, seed_tag: str = "chameleon-entry") -> Tuple[str, ...]:
        """Derive 5 coherent Feistel hex handles (depth 0..4) with a single context key."""
        if epoch < 0:
            raise ValueError("epoch must be non-negative")
        ctx_key = self._context_key(epoch, _to_bytes(sybil_bucket))
        raw = hmac.digest(ctx_key, b"entry|" + _to_bytes(seed_tag), "sha256")
        coord = _U64_STRUCT.unpack_from(raw)[0] & ((1 << 44) - 1)
        handles = []  # type: List[str]
        for depth in range(5):
            layer_key = self._layer_key(ctx_key, depth)
            fid = feistel64_encrypt(layer_key, coord)
            handles.append("%016x" % fid)
            coord = coord << 2
        return tuple(handles)


def generate_node(
    master_key: bytes,
    epoch: int,
    sybil_bucket: str,
    node_id: int,
    depth: int,
    cursor_factory: Optional[Callable[[int, int], str]] = None,
    persona_mode: bool = False,
    now_ts: Optional[int] = None,
    service_id: Optional[str] = None,
) -> FeistelNode:
    """Functional convenience wrapper for stateless one-shot node generation."""
    return FeistelGraphGenerator(
        master_key,
        persona_mode=persona_mode,
        now_ts=now_ts,
    ).generate_node(
        epoch=epoch,
        sybil_bucket=sybil_bucket,
        node_id=node_id,
        depth=depth,
        cursor_factory=cursor_factory,
        service_id=service_id,
    )
