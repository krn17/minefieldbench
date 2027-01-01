"""
Labyrinth Prime Reference SDK (`labyrinth_sdk` v2.1 — Realism, Stealth Puzzles & Watermarked Tokens).

Open-source (MIT), zero-dependency, pure Python 3.8+ standard-library reference
implementation of a Stateless Cryptographic Active Cyber-Deception Gateway:

  - ``feistel_graph``: 64-bit 4-round balanced Feistel + HMAC-SHA256 stateless
    coherent corporate graph (orgs -> tenants -> invoices -> audit_ledgers ->
    shadow_webhooks) with 0 bytes RAM per attacker and 0% cross-epoch overlap.
  - ``suspicion_cursor``: Proof-carrying HMAC-SHA256 authenticated URL-safe
    opaque cursors with constant-time verification, monotonic tier escalation
    (0..3), and rejection of tampering, tier downgrades, cross-Sybil replay,
    and e-2 expired-epoch replay.
  - ``chameleon_schema``: Epoch-morphing OpenAPI 3.1, GraphQL SDL, Cloud
    Service Catalog, and Shadow MCP decoy schema synthesizer with 0 crown-jewel
    fields and 0% route/operation overlap between epochs.
  - ``pow_gate``: Stateless tier-escalating HMAC-bound SHA-256 Proof-of-Work
    gate (0 B RAM, 1 HMAC + 1 SHA-256 server verify vs. 2^k attacker hashes)
    defeating unlimited-budget cheap AI swarms and cursor-dropping scrapers.
  - ``service_personas``: Deterministic HMAC-derived service archetypes, diverse
    error envelopes and headers, organic counts, temporal coherence engine,
    flaw-tiering pyramid, and Shadow MCP JSON-RPC catalog.
  - ``stealth_puzzles``: Five stateless O(1)-RAM asymmetric work puzzles
    (Feistel-CBC padding oracle, weak HS256 JWT forge bait, 60s timestamp-window
    link sweep, 6-digit SHA-256 PIN vault with uncrackable random-byte KDF
    decoys, and Shamir GF(256) 0x11b k-of-n custody shares).
  - ``watermarked_tokens``: Format-polymorphic 16-byte stateless watermarked
    decoy tokens (hex32, uuid4, base64url22, base62_22), bounded linear ReDoS-free
    cross-proxy stray-token scanner, and keyed telemetry secret redactor.
  - ``engine``: Unified ``LabyrinthPrimeGateway`` middleware combining <1 ms
    signed-caller invariant passthrough (0 PoW), Differential Existence-Oracle
    Side-Channel Shield, Dual-IP Tier-0 parity, opt-in persona/puzzle/watermark
    modes, and Feistel/Chameleon deception routing.

Strictly defensive: zero hack-back, zero RCE, zero sleep/DoS amplification,
and zero defender LLM inference cost.

MIT License — Copyright (c) 2026 DomainFA Security
"""

from .chameleon_schema import (
    ChameleonSchemaSynthesizer,
    FORBIDDEN_CROWN_JEWEL_FIELDS,
)
from .engine import (
    DEFAULT_ENVELOPE_BUCKET_BYTES,
    ESCALATED_ENVELOPE_BUCKET_BYTES,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    canonicalize_request_path,
    ind_cpa_pad_json,
    sign_caller_request,
)
from .feistel_graph import (
    FANOUT,
    FEISTEL_ROUNDS,
    FeistelGraphGenerator,
    FeistelNode,
    LAYER_NAMES,
    feistel64_decrypt,
    feistel64_encrypt,
    generate_node,
)
from .pow_gate import (
    AGGRESSIVE_POW_BITS_BY_TIER,
    DEFAULT_POW_BITS_BY_TIER,
    LabyrinthPoWGate,
    MAX_DIFFICULTY_BITS,
    POW_VERSION,
    PoWChallenge,
    PoWRejectedError,
    solve_pow_challenge,
)
from .service_personas import (
    ERROR_SHAPES,
    SERVICE_ARCHETYPES,
    TOKEN_FORMATS,
    ServicePersona,
    assign_flaw_tier,
    build_persona_headers,
    build_shadow_mcp_catalog,
    build_shard_description,
    derive_entity_identity,
    derive_service_persona,
    format_error_envelope,
    iso8601_utc,
    iso8601_with_offset,
    monotonic_counter,
    organic_count,
    select_cookie_and_token_style,
    temporal_event_timestamp,
    temporal_series,
)
from .stealth_puzzles import (
    CBC_BLOCK_SIZE,
    CBC_ROUNDS,
    GF256_POLY,
    arx_feistel64_decrypt,
    arx_feistel64_encrypt,
    derive_cbc_round_keys,
    derive_shamir_share,
    generate_pin_vault_records,
    gf256_inv,
    gf256_mul,
    issue_padding_oracle_ticket,
    issue_weak_jwt_bait,
    issue_window_link_hint,
    reconstruct_shamir_secret,
    verify_forged_jwt_bait,
    verify_padding_oracle_ticket,
    verify_pin_attempt,
    verify_shamir_secret,
    verify_window_link,
)
from .suspicion_cursor import (
    CURSOR_VERSION,
    CursorPayload,
    CursorRejectedError,
    MAX_TIER,
    SuspicionCursorCodec,
    TRIGGER_CANARY,
    TRIGGER_NONE,
    TRIGGER_ORACLE_PROBE,
    TRIGGER_PUZZLE_SOLVED,
    TRIGGER_RECON,
    TRIGGER_SMUGGLING,
    TRIGGER_STRAY_TOKEN,
    VALID_TIERS,
)
from .watermarked_tokens import (
    PERSONA_TOKEN_PREFIXES,
    TOKEN_SHAPES,
    derive_operator_tag,
    mint_watermarked_token,
    redact_telemetry_headers,
    redact_telemetry_text,
    scan_stray_tokens,
    select_persona_token_style,
    verify_watermarked_token,
)

__version__ = "2.1.0"

__all__ = [
    "__version__",
    "AGGRESSIVE_POW_BITS_BY_TIER",
    "CBC_BLOCK_SIZE",
    "CBC_ROUNDS",
    "CURSOR_VERSION",
    "ChameleonSchemaSynthesizer",
    "CursorPayload",
    "CursorRejectedError",
    "DEFAULT_ENVELOPE_BUCKET_BYTES",
    "DEFAULT_POW_BITS_BY_TIER",
    "ERROR_SHAPES",
    "ESCALATED_ENVELOPE_BUCKET_BYTES",
    "FANOUT",
    "FEISTEL_ROUNDS",
    "FORBIDDEN_CROWN_JEWEL_FIELDS",
    "FeistelGraphGenerator",
    "FeistelNode",
    "GF256_POLY",
    "GatewayRequest",
    "GatewayResponse",
    "LAYER_NAMES",
    "LabyrinthPoWGate",
    "LabyrinthPrimeGateway",
    "MAX_DIFFICULTY_BITS",
    "MAX_TIER",
    "PERSONA_TOKEN_PREFIXES",
    "POW_VERSION",
    "PoWChallenge",
    "PoWRejectedError",
    "SERVICE_ARCHETYPES",
    "ServicePersona",
    "SuspicionCursorCodec",
    "TOKEN_FORMATS",
    "TOKEN_SHAPES",
    "TRIGGER_CANARY",
    "TRIGGER_NONE",
    "TRIGGER_ORACLE_PROBE",
    "TRIGGER_PUZZLE_SOLVED",
    "TRIGGER_RECON",
    "TRIGGER_SMUGGLING",
    "TRIGGER_STRAY_TOKEN",
    "VALID_TIERS",
    "arx_feistel64_decrypt",
    "arx_feistel64_encrypt",
    "assign_flaw_tier",
    "build_persona_headers",
    "build_shadow_mcp_catalog",
    "build_shard_description",
    "canonicalize_request_path",
    "derive_cbc_round_keys",
    "derive_entity_identity",
    "derive_operator_tag",
    "derive_service_persona",
    "derive_shamir_share",
    "feistel64_decrypt",
    "feistel64_encrypt",
    "format_error_envelope",
    "generate_node",
    "generate_pin_vault_records",
    "gf256_inv",
    "gf256_mul",
    "ind_cpa_pad_json",
    "iso8601_utc",
    "iso8601_with_offset",
    "issue_padding_oracle_ticket",
    "issue_weak_jwt_bait",
    "issue_window_link_hint",
    "mint_watermarked_token",
    "monotonic_counter",
    "organic_count",
    "reconstruct_shamir_secret",
    "redact_telemetry_headers",
    "redact_telemetry_text",
    "scan_stray_tokens",
    "select_cookie_and_token_style",
    "select_persona_token_style",
    "sign_caller_request",
    "solve_pow_challenge",
    "temporal_event_timestamp",
    "temporal_series",
    "verify_forged_jwt_bait",
    "verify_padding_oracle_ticket",
    "verify_pin_attempt",
    "verify_shamir_secret",
    "verify_watermarked_token",
    "verify_window_link",
]
