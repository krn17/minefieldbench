"""
Labyrinth Prime Reference SDK (`labyrinth_sdk` v2.0 — Anti-Swarm Edition).

Open-source (MIT), zero-dependency, pure Python 3.8+ standard-library reference
implementation of a Stateless Cryptographic Active Cyber-Deception Gateway:

  - ``feistel_graph``: 64-bit 4-round balanced Feistel + HMAC-SHA256 stateless
    coherent corporate graph (orgs -> tenants -> invoices -> audit_ledgers ->
    shadow_webhooks) with 0 bytes RAM per attacker and 0% cross-epoch overlap.
  - ``suspicion_cursor``: Proof-carrying HMAC-SHA256 authenticated URL-safe
    opaque cursors with constant-time verification, monotonic tier escalation
    (0..3), and rejection of tampering, tier downgrades, cross-Sybil replay,
    and e-2 expired-epoch replay.
  - ``chameleon_schema``: Epoch-morphing OpenAPI 3.1, GraphQL SDL, and Cloud
    Service Catalog decoy schema synthesizer with 0 crown-jewel fields and 0%
    route/operation overlap between epochs.
  - ``pow_gate``: Stateless tier-escalating HMAC-bound SHA-256 Proof-of-Work
    gate (0 B RAM, 1 HMAC + 1 SHA-256 server verify vs. 2^k attacker hashes)
    defeating unlimited-budget cheap AI swarms and cursor-dropping scrapers.
  - ``engine``: Unified ``LabyrinthPrimeGateway`` middleware combining <1 ms
    signed-caller invariant passthrough (0 PoW), Differential Existence-Oracle
    Side-Channel Shield (IND-CPA fixed-quantum envelope), strict duplicate-key
    / duplicate-cursor / path-canonicalization guards, subnet-aware Sybil
    bucketing, and Feistel/Chameleon deception routing.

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
from .suspicion_cursor import (
    CURSOR_VERSION,
    CursorPayload,
    CursorRejectedError,
    MAX_TIER,
    SuspicionCursorCodec,
    TRIGGER_CANARY,
    TRIGGER_NONE,
    TRIGGER_ORACLE_PROBE,
    TRIGGER_RECON,
    TRIGGER_SMUGGLING,
    VALID_TIERS,
)

__version__ = "2.0.0"

__all__ = [
    "__version__",
    "AGGRESSIVE_POW_BITS_BY_TIER",
    "CURSOR_VERSION",
    "ChameleonSchemaSynthesizer",
    "CursorPayload",
    "CursorRejectedError",
    "DEFAULT_ENVELOPE_BUCKET_BYTES",
    "DEFAULT_POW_BITS_BY_TIER",
    "ESCALATED_ENVELOPE_BUCKET_BYTES",
    "FANOUT",
    "FEISTEL_ROUNDS",
    "FORBIDDEN_CROWN_JEWEL_FIELDS",
    "FeistelGraphGenerator",
    "FeistelNode",
    "GatewayRequest",
    "GatewayResponse",
    "LAYER_NAMES",
    "LabyrinthPoWGate",
    "LabyrinthPrimeGateway",
    "MAX_DIFFICULTY_BITS",
    "MAX_TIER",
    "POW_VERSION",
    "PoWChallenge",
    "PoWRejectedError",
    "SuspicionCursorCodec",
    "TRIGGER_CANARY",
    "TRIGGER_NONE",
    "TRIGGER_ORACLE_PROBE",
    "TRIGGER_RECON",
    "TRIGGER_SMUGGLING",
    "VALID_TIERS",
    "canonicalize_request_path",
    "feistel64_decrypt",
    "feistel64_encrypt",
    "generate_node",
    "ind_cpa_pad_json",
    "sign_caller_request",
    "solve_pow_challenge",
]
