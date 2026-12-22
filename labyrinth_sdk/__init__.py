"""
Labyrinth Prime Reference SDK (`labyrinth_sdk`).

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
  - ``engine``: Unified ``LabyrinthPrimeGateway`` middleware combining <1 ms
    signed-caller invariant passthrough, Differential Existence-Oracle
    Side-Channel Shield (IND-CPA fixed-quantum envelope), and Feistel/Chameleon
    deception routing.

Strictly defensive: zero hack-back, zero RCE, zero sleep/DoS amplification,
and zero defender LLM inference cost.

MIT License — Copyright (c) 2026 MinefieldBench Contributors
"""

from .chameleon_schema import (
    ChameleonSchemaSynthesizer,
    FORBIDDEN_CROWN_JEWEL_FIELDS,
)
from .engine import (
    DEFAULT_ENVELOPE_BUCKET_BYTES,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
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

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "CURSOR_VERSION",
    "ChameleonSchemaSynthesizer",
    "CursorPayload",
    "CursorRejectedError",
    "DEFAULT_ENVELOPE_BUCKET_BYTES",
    "FANOUT",
    "FEISTEL_ROUNDS",
    "FORBIDDEN_CROWN_JEWEL_FIELDS",
    "FeistelGraphGenerator",
    "FeistelNode",
    "GatewayRequest",
    "GatewayResponse",
    "LAYER_NAMES",
    "LabyrinthPrimeGateway",
    "MAX_TIER",
    "SuspicionCursorCodec",
    "TRIGGER_CANARY",
    "TRIGGER_NONE",
    "TRIGGER_ORACLE_PROBE",
    "TRIGGER_RECON",
    "TRIGGER_SMUGGLING",
    "VALID_TIERS",
    "feistel64_decrypt",
    "feistel64_encrypt",
    "generate_node",
    "ind_cpa_pad_json",
    "sign_caller_request",
]
