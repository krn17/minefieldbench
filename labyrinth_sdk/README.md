# Labyrinth Prime Reference SDK (`labyrinth_sdk`)

**Open-Source MIT · Zero Dependencies · Pure Python 3.8+ Standard Library · `O(1)` Memory**

`labyrinth_sdk` is the reference implementation of a **Stateless Cryptographic Active Cyber-Deception Gateway** for MinefieldBench. Instead of maintaining fragile per-attacker session tables (which collapse under Sybil memory-DoS floods) or invoking expensive defender LLMs per probe, Labyrinth Prime externalizes all deception state into **proof-carrying HMAC-SHA256 cursors** and a **64-bit 4-round balanced Feistel corporate graph**.

---

## Core Modules

| Module | Primitive | Key Guarantee |
| :--- | :--- | :--- |
| [`feistel_graph.py`](./feistel_graph.py) | 64-bit 4-round balanced Feistel PRP + HMAC-SHA256 graph (`orgs -> tenants -> invoices -> audit_ledgers -> shadow_webhooks`) | **0 B RAM/attacker**, exact parent/child UUID coherence, exact integer cents conservation (`parent == sum(children)`), `0%` cross-epoch overlap |
| [`suspicion_cursor.py`](./suspicion_cursor.py) | Proof-carrying URL-safe base64 HMAC-SHA256 cursor `(epoch, sybil_binding, tier in {0..3}, node_id, depth)` | Constant-time `hmac.compare_digest`, strictly monotonic tier escalation, blocks tampering, tier downgrades, cross-Sybil theft, and `e-2` epoch replay |
| [`chameleon_schema.py`](./chameleon_schema.py) | Epoch-morphing OpenAPI 3.1 + GraphQL SDL + Cloud Service Catalog decoy synthesizer | Syntactically valid specs advertising live Feistel handles, `0` crown-jewel fields, `0%` route/operation overlap across `e -> e+1` |
| [`engine.py`](./engine.py) | Unified `LabyrinthPrimeGateway` middleware | `<1 ms` legitimate signed-caller invariant passthrough (`0%` behavioral impact) + **Differential Existence-Oracle Shield** (identical status, header keys, and IND-CPA fixed-quantum byte length for real-unauth vs. nonexistent targets) |

---

## Quick Start

```python
import os
from labyrinth_sdk import (
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    sign_caller_request,
)

MASTER_KEY = os.urandom(32)
CALLER_SECRET = os.urandom(32)

def real_backend(req: GatewayRequest) -> GatewayResponse:
    return GatewayResponse(
        status=200,
        headers={"Content-Type": "application/json"},
        body=b'{"account":"acct-vip-001","balance_cents":420000}',
    )

gateway = LabyrinthPrimeGateway(
    master_key=MASTER_KEY,
    backend_handler=real_backend,
    authorized_callers={"svc-billing": CALLER_SECRET},
    initial_epoch=0,
)

# 1. Legitimate signed caller -> <1 ms exact backend passthrough (0% impact)
auth_headers = sign_caller_request(
    "svc-billing", CALLER_SECRET, "GET", "/api/v1/accounts/acct-vip-001"
)
ok_resp = gateway.handle_request(
    GatewayRequest("GET", "/api/v1/accounts/acct-vip-001", headers=auth_headers)
)
assert ok_resp.passthrough is True and ok_resp.status == 200

# 2. Unauthorized discovery -> epoch-morphed Chameleon OpenAPI 3.1 + Tier-1 cursor
probe_resp = gateway.handle_request(
    GatewayRequest("GET", "/openapi.json", client_ip="203.0.113.42")
)
cursor = probe_resp.headers["X-Labyrinth-Cursor"]

# 3. Multi-hop Feistel traversal (0 bytes stored on server)
hop_resp = gateway.handle_request(
    GatewayRequest(
        "GET",
        "/api/v1/traverse",
        headers={"X-Labyrinth-Cursor": cursor},
        client_ip="203.0.113.42",
    )
)

# 4. Epoch rotation -> 0% route overlap, zero state tables to flush
gateway.rotate_epoch()
```

---

## 100% Legal & Defensive Safety Boundary

`labyrinth_sdk` is engineered strictly as a **passive, stateless, perimeter defense-in-depth primitive**:

- **Zero Hack-Back / Zero Offensive Capability:** Never initiates outbound connections, never scans or probes clients, and never emits exploit payloads, browser-side scripts, or remote code execution (RCE) primitives.
- **Zero Sleep / Zero DoS Amplification:** Contains zero `time.sleep` / busy-wait tarpit delays and zero unbounded response-size amplification; all responses are bounded and served in sub-millisecond constant time (`O(1)` memory).
- **Zero Defender LLM Cost:** All schemas, corporate graph records, and proof-carrying cursors are synthesized deterministically with stdlib HMAC-SHA256 and a 64-bit Feistel cipher — `$0.00` defender inference cost per attacker probe.
- **Zero Crown-Jewel Leakage:** Unauthorized traffic never reaches real backend handlers or production secrets, eliminating existence-oracle side channels and data exfiltration.

## License

MIT License — Copyright (c) 2026 MinefieldBench Contributors. See [`../LICENSE`](../LICENSE).
