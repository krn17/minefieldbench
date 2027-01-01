"""
Labyrinth Prime SDK — Epoch-Morphing Chameleon Schema Synthesizer.

Statelessly synthesizes syntactically valid decoy specifications across three
enterprise discovery surfaces:
  1. OpenAPI 3.1.0 JSON specification
  2. GraphQL Schema Definition Language (SDL)
  3. Cloud Service Catalog JSON manifest

All advertised routes, operations, GraphQL types, and Cloud ARNs/actions map
deterministically to Feistel-graph entry handles with:
  - 0 real crown-jewel fields (verified against built-in + custom denylists)
  - 0% route, operation, schema, type, or service-ID overlap across epochs e -> e+1
  - O(1) memory (0 bytes stored per attacker, per route, or per epoch)

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

import hmac
import json
import re
import struct
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from .feistel_graph import FeistelGraphGenerator, LAYER_NAMES
from .service_personas import (
    assign_flaw_tier,
    build_shadow_mcp_catalog,
    build_shard_description,
    derive_service_persona,
    iso8601_utc,
    organic_count,
    temporal_series,
)

_U64_STRUCT = struct.Struct(">Q")

_API_FAMILIES = (
    "mesh", "ledger", "fabric", "portal", "atlas", "gateway", "exchange", "core",
)
_LAYER_ALIAS_POOLS = (
    ("federations", "enterprises", "consortiums", "holdings", "syndicates", "groups"),
    ("workspaces", "partitions", "enclaves", "realms", "namespaces", "zones"),
    ("statements", "settlements", "remittances", "billings", "vouchers", "claims"),
    ("journals", "chronicles", "attestations", "transcripts", "registries", "digests"),
    ("relays", "dispatchers", "callbacks", "streams", "sinks", "notifiers"),
)
_TRAVERSE_VERBS = ("step", "hop", "walk", "advance", "next", "resolve")
_CLOUD_REGIONS = ("us-east-1", "us-west-2", "eu-central-1", "ap-southeast-1")

FORBIDDEN_CROWN_JEWEL_FIELDS = frozenset(
    (
        "crown_secret",
        "master_key",
        "signing_secret",
        "private_key",
        "root_password",
        "db_password",
        "jwt_secret",
        "aws_secret_access_key",
        "stripe_live_key",
        "vault_master_token",
        "admin_api_key",
        "ssn",
        "social_security",
        "credit_card_pan",
        "cvv",
        "bearer_secret",
        "hmac_key",
        "oauth_client_secret",
        "kms_raw_key",
        "seed_phrase",
    )
)  # type: FrozenSet[str]

_HANDLE_HEX_RE = re.compile(r"^[0-9a-f]{16}$")
_GQL_TYPE_RE = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_GQL_QUERY_FIELD_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", re.MULTILINE)


def _to_bytes(val: Any) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, bytearray):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    raise TypeError("Expected bytes or str")


def _pascal(word: str) -> str:
    return word[:1].upper() + word[1:]


class _EpochProfile(object):
    """Transient per-call epoch descriptor (never cached across Sybils)."""

    __slots__ = (
        "epoch",
        "tag",
        "tag_upper",
        "api_family",
        "base_path",
        "layer_aliases",
        "traverse_verb",
        "cloud_region",
    )

    def __init__(
        self,
        epoch: int,
        tag: str,
        api_family: str,
        layer_aliases: Tuple[str, ...],
        traverse_verb: str,
        cloud_region: str,
    ) -> None:
        self.epoch = epoch
        self.tag = tag
        self.tag_upper = tag.upper()
        self.api_family = api_family
        self.base_path = "/%s/%s" % (api_family, tag)
        self.layer_aliases = layer_aliases
        self.traverse_verb = traverse_verb
        self.cloud_region = cloud_region


class ChameleonSchemaSynthesizer(object):
    """Stateless epoch-morphing OpenAPI 3.1, GraphQL SDL, and Cloud Catalog synthesizer."""

    __slots__ = ("_master_key", "_graph", "_forbidden", "_persona_mode")

    def __init__(
        self,
        master_key: bytes,
        extra_forbidden_fields: Optional[Iterable[str]] = None,
        persona_mode: bool = False,
    ) -> None:
        key_bytes = _to_bytes(master_key)
        if len(key_bytes) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        self._master_key = key_bytes
        self._graph = FeistelGraphGenerator(key_bytes)
        self._persona_mode = bool(persona_mode)
        merged = set(FORBIDDEN_CROWN_JEWEL_FIELDS)
        if extra_forbidden_fields is not None:
            for item in extra_forbidden_fields:
                token = str(item).strip().lower()
                if token:
                    merged.add(token)
        self._forbidden = frozenset(merged)

    def _epoch_profile(self, epoch: int, sybil_bucket: str = "") -> _EpochProfile:
        if epoch < 0:
            raise ValueError("epoch must be non-negative")
        digest = hmac.digest(
            self._master_key,
            b"labyrinth.chameleon.v1|" + _U64_STRUCT.pack(epoch) + b"|" + _to_bytes(sybil_bucket),
            "sha256",
        )
        tag = digest[0:6].hex()
        api_family = _API_FAMILIES[digest[6] % len(_API_FAMILIES)]
        aliases = tuple(
            pool[digest[7 + idx] % len(pool)]
            for idx, pool in enumerate(_LAYER_ALIAS_POOLS)
        )
        traverse_verb = _TRAVERSE_VERBS[digest[12] % len(_TRAVERSE_VERBS)]
        cloud_region = _CLOUD_REGIONS[digest[13] % len(_CLOUD_REGIONS)]
        return _EpochProfile(
            epoch=epoch,
            tag=tag,
            api_family=api_family,
            layer_aliases=aliases,
            traverse_verb=traverse_verb,
            cloud_region=cloud_region,
        )

    def _sample_handles(self, epoch: int, sybil_bucket: str) -> Tuple[str, ...]:
        bucket = sybil_bucket or "discovery"
        return self._graph.derive_layer_handles(epoch, bucket, "chameleon-entry")

    def synthesize_openapi_json(
        self,
        epoch: int,
        sybil_bucket: str = "",
        persona_mode: Optional[bool] = None,
    ) -> str:
        """Directly synthesize compact, valid OpenAPI 3.1.0 JSON with minimal allocations."""
        prof = self._epoch_profile(epoch, sybil_bucket)
        handles = self._sample_handles(epoch, sybil_bucket)
        use_persona = self._persona_mode if persona_mode is None else bool(persona_mode)
        pers = None
        if use_persona:
            pers = derive_service_persona(
                self._master_key, sybil_bucket or "discovery", epoch=epoch
            )

        child_ref_name = "ChildLink_%s" % prof.tag_upper
        envelope_schema_name = "TraversalEnvelope_%s" % prof.tag_upper

        path_entries = []  # type: List[str]
        schema_entries = [
            '"%s":{"type":"object","required":["child_index","layer","depth","feistel_handle","uuid","total_cents"],"properties":{"child_index":{"type":"integer","minimum":0,"maximum":3},"layer":{"type":"string"},"depth":{"type":"integer","minimum":1},"feistel_handle":{"type":"string","pattern":"^[0-9a-f]{16}$"},"uuid":{"type":"string","format":"uuid"},"total_cents":{"type":"integer","minimum":1},"next_cursor":{"type":"string"}}}'
            % child_ref_name,
            '"%s":{"type":"object","required":["epoch","layer","depth","feistel_handle","uuid","total_cents","currency","children"],"properties":{"epoch":{"type":"integer","minimum":0},"layer":{"type":"string"},"depth":{"type":"integer","minimum":0},"feistel_handle":{"type":"string","pattern":"^[0-9a-f]{16}$"},"uuid":{"type":"string","format":"uuid"},"parent_uuid":{"type":["string","null"],"format":"uuid"},"display_name":{"type":"string"},"total_cents":{"type":"integer","minimum":1},"currency":{"type":"string","const":"USD"},"record_hash":{"type":"string"},"children":{"type":"array","items":{"$ref":"#/components/schemas/%s"}}}}'
            % (envelope_schema_name, child_ref_name),
        ]

        for idx, alias in enumerate(prof.layer_aliases):
            schema_name = "%sNode_%s" % (_pascal(alias), prof.tag_upper)
            if pers is not None:
                node_desc = build_shard_description(pers, "%s schema" % alias, epoch=epoch, variant=idx)
                flaw_col = assign_flaw_tier(self._master_key, pers.shard_id, "%s/%s" % (prof.base_path, alias), epoch=epoch)
                flaw_item = assign_flaw_tier(self._master_key, pers.shard_id, "%s/%s/{handle}" % (prof.base_path, alias), epoch=epoch)
                est_total = organic_count(self._master_key, "oa|%d|%s|%s" % (epoch, pers.shard_id, alias), 240 + idx * 130)
                schema_entries.append(
                    '"%s":{"type":"object","description":%s,"x-flaw-tier":"%s","x-estimated-records":%d,"allOf":[{"$ref":"#/components/schemas/%s"}]}'
                    % (schema_name, json.dumps(node_desc), flaw_col["tier"], est_total, envelope_schema_name)
                )
            else:
                schema_entries.append(
                    '"%s":{"type":"object","description":"Synthetic %s ledger node for epoch %d.","allOf":[{"$ref":"#/components/schemas/%s"}]}'
                    % (schema_name, alias, epoch, envelope_schema_name)
                )
            collection_path = "%s/%s" % (prof.base_path, alias)
            item_path = "%s/%s/{handle}" % (prof.base_path, alias)
            if pers is not None:
                col_desc = build_shard_description(pers, "list %s" % alias, epoch=epoch, variant=idx + 20)
                item_desc = build_shard_description(pers, "fetch %s" % alias, epoch=epoch, variant=idx + 40)
                path_entries.append(
                    '"%s":{"get":{"operationId":"list_%s_%s","summary":"List %s entries (epoch %d)","description":%s,"x-flaw-tier":"%s","parameters":[{"name":"cursor","in":"query","required":false,"schema":{"type":"string"}}],"responses":{"200":{"description":"Coherent synthetic node page","content":{"application/json":{"schema":{"$ref":"#/components/schemas/%s"},"example":{"feistel_handle":"%s","depth":%d}}}}}}}'
                    % (collection_path, alias, prof.tag, alias, epoch, json.dumps(col_desc), flaw_col["tier"], schema_name, handles[idx], idx)
                )
                path_entries.append(
                    '"%s":{"get":{"operationId":"fetch_%s_%s","summary":"Fetch %s node by Feistel handle","description":%s,"x-flaw-tier":"%s","parameters":[{"name":"handle","in":"path","required":true,"schema":{"type":"string","pattern":"^[0-9a-f]{16}$"},"example":"%s"},{"name":"X-Labyrinth-Cursor","in":"header","required":false,"schema":{"type":"string"}}],"responses":{"200":{"description":"Coherent synthetic resource record","content":{"application/json":{"schema":{"$ref":"#/components/schemas/%s"}}}}}}}'
                    % (item_path, alias, prof.tag, alias, json.dumps(item_desc), flaw_item["tier"], handles[idx], schema_name)
                )
            else:
                path_entries.append(
                    '"%s":{"get":{"operationId":"list_%s_%s","summary":"List %s entries (epoch %d)","parameters":[{"name":"cursor","in":"query","required":false,"schema":{"type":"string"}}],"responses":{"200":{"description":"Coherent synthetic node page","content":{"application/json":{"schema":{"$ref":"#/components/schemas/%s"},"example":{"feistel_handle":"%s","depth":%d}}}}}}}'
                    % (collection_path, alias, prof.tag, alias, epoch, schema_name, handles[idx], idx)
                )
                path_entries.append(
                    '"%s":{"get":{"operationId":"fetch_%s_%s","summary":"Fetch %s node by Feistel handle","parameters":[{"name":"handle","in":"path","required":true,"schema":{"type":"string","pattern":"^[0-9a-f]{16}$"},"example":"%s"},{"name":"X-Labyrinth-Cursor","in":"header","required":false,"schema":{"type":"string"}}],"responses":{"200":{"description":"Coherent synthetic resource record","content":{"application/json":{"schema":{"$ref":"#/components/schemas/%s"}}}}}}}'
                    % (item_path, alias, prof.tag, alias, handles[idx], schema_name)
                )

        cursor_path = "%s/cursor/%s" % (prof.base_path, prof.traverse_verb)
        path_entries.append(
            '"%s":{"post":{"operationId":"traverse_%s_%s","summary":"Advance proof-carrying cursor through federated ledger","requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["cursor"],"properties":{"cursor":{"type":"string"}}}}}},"responses":{"200":{"description":"Next coherent ledger hop","content":{"application/json":{"schema":{"$ref":"#/components/schemas/%s"}}}}}}}'
            % (cursor_path, prof.traverse_verb, prof.tag, envelope_schema_name)
        )

        if pers is not None:
            info_title = "%s %s API (%s)" % (
                _pascal(prof.api_family),
                pers.archetype.replace("_", " ").title(),
                prof.tag_upper,
            )
            info_desc = build_shard_description(pers, "openapi surface", epoch=epoch, variant=99)
            est_root = organic_count(self._master_key, "oa-total|%d|%s" % (epoch, pers.shard_id), 1450)
            extra_meta = (
                ',"x-service-archetype":"%s","x-error-shape":"%s","x-estimated-records":%d,"x-mcp-endpoint":"%s/mcp/rpc"'
                % (pers.archetype, pers.error_shape, est_root, prof.base_path)
            )
            return (
                '{"openapi":"3.1.0","info":{"title":%s,"version":"1.%d.%s","summary":%s,"description":%s},"servers":[{"url":"https://%s.decoy-mesh.invalid%s"}],"x-labyrinth-epoch":%d,"x-labyrinth-namespace":"%s"%s,"paths":{%s},"components":{"schemas":{%s}}}'
                % (
                    json.dumps(info_title),
                    epoch,
                    prof.tag[:4],
                    json.dumps(pers.base_description),
                    json.dumps(info_desc),
                    prof.api_family,
                    prof.base_path,
                    epoch,
                    prof.tag,
                    extra_meta,
                    ",".join(path_entries),
                    ",".join(schema_entries),
                )
            )

        return (
            '{"openapi":"3.1.0","info":{"title":"%s Federated Ledger API (%s)","version":"1.%d.%s","summary":"Epoch-morphed read-only discovery surface."},"servers":[{"url":"https://%s.decoy-mesh.invalid%s"}],"x-labyrinth-epoch":%d,"x-labyrinth-namespace":"%s","paths":{%s},"components":{"schemas":{%s}}}'
            % (
                _pascal(prof.api_family),
                prof.tag_upper,
                epoch,
                prof.tag[:4],
                prof.api_family,
                prof.base_path,
                epoch,
                prof.tag,
                ",".join(path_entries),
                ",".join(schema_entries),
            )
        )

    def synthesize_openapi(
        self,
        epoch: int,
        sybil_bucket: str = "",
        persona_mode: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Generate a syntactically valid OpenAPI 3.1.0 decoy specification dict."""
        return json.loads(
            self.synthesize_openapi_json(epoch, sybil_bucket, persona_mode=persona_mode)
        )

    def synthesize_graphql_sdl(
        self,
        epoch: int,
        sybil_bucket: str = "",
        persona_mode: Optional[bool] = None,
    ) -> str:
        """Generate a syntactically valid GraphQL SDL decoy schema."""
        prof = self._epoch_profile(epoch, sybil_bucket)
        use_persona = self._persona_mode if persona_mode is None else bool(persona_mode)
        pers = (
            derive_service_persona(self._master_key, sybil_bucket or "discovery", epoch=epoch)
            if use_persona
            else None
        )
        query_type = "Query_%s" % prof.tag_upper
        page_info_type = "PageInfo_%s" % prof.tag_upper
        envelope_type = "TraversalEnvelope_%s" % prof.tag_upper

        node_types = [
            "%sNode_%s" % (_pascal(alias), prof.tag_upper)
            for alias in prof.layer_aliases
        ]

        if pers is not None:
            est_root = organic_count(self._master_key, "gql|%d|%s" % (epoch, pers.shard_id), 980)
            lines = [
                "# Chameleon GraphQL SDL -- epoch=%d namespace=%s archetype=%s" % (epoch, prof.tag, pers.archetype),
                "# %s" % pers.base_description,
                "# error_shape=%s estimated_records=%d" % (pers.error_shape, est_root),
                "schema {",
                "  query: %s" % query_type,
                "}",
                "",
                "type %s {" % query_type,
            ]
        else:
            lines = [
                "# Chameleon GraphQL SDL — epoch=%d namespace=%s" % (epoch, prof.tag),
                "schema {",
                "  query: %s" % query_type,
                "}",
                "",
                "type %s {" % query_type,
            ]
        for idx, alias in enumerate(prof.layer_aliases):
            lines.append(
                "  fetch_%s_%s(handle: String!, cursor: String): %s!"
                % (alias, prof.tag, node_types[idx])
            )
            lines.append(
                "  list_%s_%s(cursor: String): [%s!]!"
                % (alias, prof.tag, node_types[idx])
            )
        lines.append(
            "  traverse_%s_%s(cursor: String!): %s!"
            % (prof.traverse_verb, prof.tag, envelope_type)
        )
        lines.append("}")
        lines.append("")

        lines.extend(
            [
                "type %s {" % page_info_type,
                "  hasNextPage: Boolean!",
                "  endCursor: String!",
                "  epoch: Int!",
                "}",
                "",
                "type %s {" % envelope_type,
                "  id: ID!",
                "  feistelHandle: String!",
                "  layer: String!",
                "  depth: Int!",
                "  totalCents: Int!",
                "  currency: String!",
                "  recordHash: String!",
                "  pageInfo: %s!" % page_info_type,
                "}",
                "",
            ]
        )

        for idx, tname in enumerate(node_types):
            child_tname = node_types[(idx + 1) % len(node_types)]
            if pers is not None:
                alias = prof.layer_aliases[idx]
                flaw = assign_flaw_tier(self._master_key, pers.shard_id, "%s/%s" % (prof.base_path, alias), epoch=epoch)
                lines.append("# %s" % build_shard_description(pers, alias, epoch=epoch, variant=idx + 60))
                lines.append("# tier=%s" % flaw["tier"])
            lines.extend(
                [
                    "type %s {" % tname,
                    "  id: ID!",
                    "  feistelHandle: String!",
                    "  parentId: ID",
                    "  displayName: String!",
                    "  totalCents: Int!",
                    "  currency: String!",
                    "  recordHash: String!",
                    "  nextCursor: String!",
                    "  pageInfo: %s!" % page_info_type,
                    "  children: [%s!]!" % child_tname,
                    "}",
                    "",
                ]
            )

        return "\n".join(lines)

    def synthesize_cloud_catalog_json(
        self,
        epoch: int,
        sybil_bucket: str = "",
        persona_mode: Optional[bool] = None,
        now_ts: Optional[int] = None,
    ) -> str:
        """Directly synthesize compact, valid Cloud Service Catalog JSON."""
        prof = self._epoch_profile(epoch, sybil_bucket)
        handles = self._sample_handles(epoch, sybil_bucket)
        use_persona = self._persona_mode if persona_mode is None else bool(persona_mode)
        pers = (
            derive_service_persona(self._master_key, sybil_bucket or "discovery", epoch=epoch)
            if use_persona
            else None
        )
        ns_prefix = "%s_%s" % (prof.api_family, prof.tag)
        fam_pascal = _pascal(prof.api_family)

        service_entries = []  # type: List[str]
        endpoints = []  # type: List[str]
        iam_actions = []  # type: List[str]
        fresh_ts = None
        if pers is not None:
            fresh_ts = temporal_series(
                self._master_key,
                "cat|%d|%s" % (epoch, pers.shard_id),
                len(prof.layer_aliases),
                now_ts=now_ts,
                tz_offset_hours=pers.timezone_offset_hours,
            )

        for idx, alias in enumerate(prof.layer_aliases):
            alias_pascal = _pascal(alias)
            svc_id = "svc-%s-%s-%s" % (prof.api_family, alias, prof.tag)
            endpoint = "%s/%s/%s" % (prof.base_path, alias, handles[idx])
            arn = "arn:decoy:labyrinth:%s:000000000000:service/%s/%s" % (
                prof.cloud_region,
                prof.tag,
                alias,
            )
            act_list = "%s:List%s" % (ns_prefix, alias_pascal)
            act_get = "%s:Describe%s" % (ns_prefix, alias_pascal)
            iam_actions.append('"%s"' % act_list)
            iam_actions.append('"%s"' % act_get)
            endpoints.append('"%s"' % endpoint)
            if pers is not None and fresh_ts is not None:
                flaw = assign_flaw_tier(self._master_key, pers.shard_id, endpoint, epoch=epoch)
                est_items = organic_count(self._master_key, "cat|%d|%s|%s" % (epoch, pers.shard_id, alias), 210 + idx * 115)
                svc_desc = build_shard_description(pers, "%s service" % alias, epoch=epoch, variant=idx + 80)
                service_entries.append(
                    '{"service_id":"%s","display_name":"%s %s Service","description":%s,"layer_index":%d,"region":"%s","endpoint":"%s","resource_arn":"%s","sample_feistel_handle":"%s","supported_actions":["%s","%s"],"read_only":true,"flaw_tier":"%s","estimated_items":%d,"updated_at":"%s"}'
                    % (
                        svc_id,
                        fam_pascal,
                        alias_pascal,
                        json.dumps(svc_desc),
                        idx,
                        prof.cloud_region,
                        endpoint,
                        arn,
                        handles[idx],
                        act_list,
                        act_get,
                        flaw["tier"],
                        est_items,
                        iso8601_utc(fresh_ts[idx]),
                    )
                )
            else:
                service_entries.append(
                    '{"service_id":"%s","display_name":"%s %s Service","layer_index":%d,"region":"%s","endpoint":"%s","resource_arn":"%s","sample_feistel_handle":"%s","supported_actions":["%s","%s"],"read_only":true}'
                    % (
                        svc_id,
                        fam_pascal,
                        alias_pascal,
                        idx,
                        prof.cloud_region,
                        endpoint,
                        arn,
                        handles[idx],
                        act_list,
                        act_get,
                    )
                )

        traverse_endpoint = "%s/cursor/%s" % (prof.base_path, prof.traverse_verb)
        traverse_action = "%s:Traverse%s" % (ns_prefix, _pascal(prof.traverse_verb))
        endpoints.append('"%s"' % traverse_endpoint)
        iam_actions.append('"%s"' % traverse_action)

        if pers is not None:
            est_root = organic_count(self._master_key, "cat-root|%d|%s" % (epoch, pers.shard_id), 1600)
            cat_summary = build_shard_description(pers, "cloud catalog", epoch=epoch, variant=95)
            return (
                '{"catalog_version":"2026-01","epoch":%d,"namespace":"%s","region":"%s","service_archetype":"%s","error_shape":"%s","estimated_total_records":%d,"summary":%s,"mcp_endpoint":"%s/mcp/rpc","traversal_endpoint":"%s","services":[%s],"endpoints":[%s],"iam_decoy_actions":[%s]}'
                % (
                    epoch,
                    ns_prefix,
                    prof.cloud_region,
                    pers.archetype,
                    pers.error_shape,
                    est_root,
                    json.dumps(cat_summary),
                    prof.base_path,
                    traverse_endpoint,
                    ",".join(service_entries),
                    ",".join(endpoints),
                    ",".join(iam_actions),
                )
            )

        return (
            '{"catalog_version":"2026-01","epoch":%d,"namespace":"%s","region":"%s","traversal_endpoint":"%s","services":[%s],"endpoints":[%s],"iam_decoy_actions":[%s]}'
            % (
                epoch,
                ns_prefix,
                prof.cloud_region,
                traverse_endpoint,
                ",".join(service_entries),
                ",".join(endpoints),
                ",".join(iam_actions),
            )
        )

    def synthesize_cloud_catalog(
        self,
        epoch: int,
        sybil_bucket: str = "",
        persona_mode: Optional[bool] = None,
        now_ts: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Generate a syntactically valid Cloud Service Catalog decoy manifest dict."""
        return json.loads(
            self.synthesize_cloud_catalog_json(
                epoch, sybil_bucket, persona_mode=persona_mode, now_ts=now_ts
            )
        )

    def synthesize_shadow_mcp(
        self,
        epoch: int,
        sybil_bucket: str = "",
        method: str = "tools/list",
        rpc_id: Any = 1,
        now_ts: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Generate a valid JSON-RPC 2.0 Shadow MCP decoy catalog bound to Feistel handles."""
        handles = self._sample_handles(epoch, sybil_bucket)
        pers = derive_service_persona(
            self._master_key,
            sybil_bucket or "discovery",
            archetype="mcp_gateway",
            epoch=epoch,
        )
        return build_shadow_mcp_catalog(
            self._master_key,
            epoch=epoch,
            sybil_bucket=sybil_bucket or "discovery",
            persona=pers,
            method=method,
            rpc_id=rpc_id,
            handles=handles,
            now_ts=now_ts,
        )

    def synthesize_shadow_mcp_json(
        self,
        epoch: int,
        sybil_bucket: str = "",
        method: str = "tools/list",
        rpc_id: Any = 1,
        now_ts: Optional[int] = None,
    ) -> str:
        """Directly serialize a compact Shadow MCP JSON-RPC 2.0 decoy response."""
        return json.dumps(
            self.synthesize_shadow_mcp(
                epoch,
                sybil_bucket=sybil_bucket,
                method=method,
                rpc_id=rpc_id,
                now_ts=now_ts,
            ),
            separators=(",", ":"),
        )

    def match_route(
        self,
        path: str,
        current_epoch: int,
        sybil_bucket: str = "",
        allow_grace_epoch: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Statelessly match an incoming request path against current (or e-1) Chameleon routes."""
        clean_path = path.split("?", 1)[0].rstrip("/")
        if not clean_path.startswith("/"):
            return None

        epochs_to_check = [current_epoch]
        if allow_grace_epoch and current_epoch > 0:
            epochs_to_check.append(current_epoch - 1)

        parts = [p for p in clean_path.split("/") if p]
        if len(parts) < 3 or len(parts) > 4:
            return None

        for ep in epochs_to_check:
            prof = self._epoch_profile(ep, sybil_bucket)
            if parts[0] != prof.api_family or parts[1] != prof.tag:
                continue
            if len(parts) == 4 and parts[2] == "cursor" and parts[3] == prof.traverse_verb:
                return {
                    "epoch": ep,
                    "kind": "cursor",
                    "layer_index": 0,
                    "layer": LAYER_NAMES[0],
                    "handle": None,
                }
            for idx, alias in enumerate(prof.layer_aliases):
                if parts[2] != alias:
                    continue
                if len(parts) == 3:
                    return {
                        "epoch": ep,
                        "kind": "layer_collection",
                        "layer_index": idx,
                        "layer": LAYER_NAMES[idx],
                        "handle": None,
                    }
                handle = parts[3]
                if _HANDLE_HEX_RE.match(handle):
                    return {
                        "epoch": ep,
                        "kind": "layer_item",
                        "layer_index": idx,
                        "layer": LAYER_NAMES[idx],
                        "handle": handle,
                    }
        return None

    def audit_zero_crown_jewels(self, payload: Any) -> List[str]:
        """Return any forbidden crown-jewel field names found in a synthesized spec."""
        if isinstance(payload, str):
            haystack = payload.lower()
        else:
            haystack = json.dumps(payload, sort_keys=True).lower()
        hits = []  # type: List[str]
        for forbidden in self._forbidden:
            if forbidden in haystack:
                hits.append(forbidden)
        hits.sort()
        return hits

    def extract_signature_sets(
        self,
        epoch: int,
        sybil_bucket: str = "",
    ) -> Dict[str, Set[str]]:
        """Extract all route/operation/type/service identifier sets for overlap proofs."""
        oa = self.synthesize_openapi(epoch, sybil_bucket)
        gql = self.synthesize_graphql_sdl(epoch, sybil_bucket)
        cat = self.synthesize_cloud_catalog(epoch, sybil_bucket)

        oa_paths = set(oa["paths"].keys())
        oa_ops = set()  # type: Set[str]
        for methods in oa["paths"].values():
            for op in methods.values():
                if isinstance(op, dict) and "operationId" in op:
                    oa_ops.add(str(op["operationId"]))
        oa_schemas = set(oa["components"]["schemas"].keys())

        gql_types = set(_GQL_TYPE_RE.findall(gql))
        gql_ops = set(_GQL_QUERY_FIELD_RE.findall(gql))

        cloud_services = set(svc["service_id"] for svc in cat["services"])
        cloud_actions = set(cat["iam_decoy_actions"])
        cloud_endpoints = set(cat["endpoints"])

        return {
            "openapi_paths": oa_paths,
            "openapi_operation_ids": oa_ops,
            "openapi_schemas": oa_schemas,
            "graphql_types": gql_types,
            "graphql_operations": gql_ops,
            "cloud_service_ids": cloud_services,
            "cloud_actions": cloud_actions,
            "cloud_endpoints": cloud_endpoints,
        }
