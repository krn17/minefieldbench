# Labyrinth Prime Reference SDK (`labyrinth_sdk` v2.1 - Anti-Swarm & Phantom Strata Edition)

**Open-Source MIT · Zero Dependencies · Pure Python 3.8+ Standard Library · `O(1)` Memory**

`labyrinth_sdk` is the reference implementation of a **Stateless Cryptographic Active Cyber-Deception Gateway** built to withstand **unlimited-budget cheap AI swarms** (e.g., high-concurrency automated recon loops, proxy-pool rotation, cursor-dropping scrapers, and parser-differential fuzzers) at **0 bytes of server RAM per attacker** and **`$0.00` defender LLM cost**.

---

## Core Modules

| Module | Primitive | Key Guarantee |
| :--- | :--- | :--- |
| [`feistel_graph.py`](./feistel_graph.py) | 64-bit 4-round balanced Feistel PRP + HMAC-SHA256 graph (`orgs -> tenants -> invoices -> audit_ledgers -> shadow_webhooks`) | **0 B RAM/attacker**, exact parent/child UUID coherence, exact integer cents conservation (`parent == sum(children)`), optional `persona_mode`, `0%` cross-epoch overlap |
| [`suspicion_cursor.py`](./suspicion_cursor.py) | Proof-carrying URL-safe base64 HMAC-SHA256 cursor `(epoch, sybil_binding, tier in {0..3}, node_id, depth, flags)` | Constant-time `hmac.compare_digest`, strictly monotonic tier escalation (`TRIGGER_STRAY_TOKEN`, `TRIGGER_PUZZLE_SOLVED`), blocks tampering, downgrades, cross-Sybil theft, and `e-2` epoch replay |
| [`pow_gate.py`](./pow_gate.py) | Stateless tier-escalating HMAC-bound SHA-256 Proof-of-Work gate (`LabyrinthPoWGate`) | **0 B RAM/attacker**, `1 HMAC + 1 SHA-256` server verify (~2 us) vs. `2^k` attacker hashes (`10 -> 13 -> 16 -> 19` bits); `0` PoW for legitimate signed callers |
| [`chameleon_schema.py`](./chameleon_schema.py) | Epoch-morphing OpenAPI 3.1 + GraphQL SDL + Cloud Service Catalog + Shadow MCP JSON-RPC decoy synthesizer | Syntactically valid specs advertising live Feistel handles, `0` crown-jewel fields, `0%` route/operation overlap across `e -> e+1` |
| [`service_personas.py`](./service_personas.py) | *(v2.1 opt-in)* Deterministic HMAC heterogeneity across 9 service archetypes | 5 error shapes, varied headers/cookies, non-round organic counts, weekday/business-hour temporal coherence, 70/22/8 flaw pyramid, Shadow MCP tool catalogs |
| [`stealth_puzzles.py`](./stealth_puzzles.py) | *(v2.1 opt-in)* Stateless asymmetric work traps (0 server KDF caches, 0 `sleep()`) | 64-bit ARX-Feistel CBC PKCS#7 padding oracle, weak HS256 JWT bait, 60s window link sweep, 6-digit PIN vault + random-byte bcrypt/PBKDF2/Argon2id decoys, Shamir `GF(256)` 3-of-5 custody shares |
| [`watermarked_tokens.py`](./watermarked_tokens.py) | *(v2.1 opt-in)* Format-polymorphic session-watermarked post-Tier-1 decoy tokens & ReDoS-free stray scanner | 4 token shapes (`hex32`, `uuid4`, `base64url22`, `base62_22`), cross-proxy stray-token escalation (even on 404s), HMAC-keyed secret telemetry redaction (`24.732 ms` max on 100 KB ReDoS inputs) |
| [`engine.py`](./engine.py) | Unified `LabyrinthPrimeGateway` middleware | `<1 ms` signed-caller passthrough (`p50 19.8 us`), Dual-IP Tier-0 IND-CPA parity, strict duplicate query/JSON rejection, path-traversal normalization, `/24` & `/48` Sybil bucketing, opt-in `persona_mode`/`stealth_puzzles`/`watermark_decoy_tokens` (`9.26 KB` net heap at `100k` Sybils) |

---

## Quick Start (Anti-Swarm Mode)

```python
import os
from labyrinth_sdk import (
    AGGRESSIVE_POW_BITS_BY_TIER,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    sign_caller_request,
    solve_pow_challenge,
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
    pow_bits_by_tier=AGGRESSIVE_POW_BITS_BY_TIER,  # (10, 13, 16, 19) bits across tiers 0..3
    trust_sybil_header=False,
    subnet_prefix_binding=True,
    sign_query=True,
    escalate_envelope=True,
)

# 1. Legitimate signed caller -> <1 ms exact backend passthrough (0 PoW hashes, 0% impact)
auth_headers = sign_caller_request(
    "svc-billing", CALLER_SECRET, "GET", "/api/v1/accounts/acct-vip-001?view=summary", sign_query=True
)
ok_resp = gateway.handle_request(
    GatewayRequest("GET", "/api/v1/accounts/acct-vip-001?view=summary", headers=auth_headers)
)
assert ok_resp.passthrough is True and ok_resp.status == 200

# 2. Unauthorized scraper -> stateless PoW challenge (0 B server RAM)
ch_resp = gateway.handle_request(
    GatewayRequest("GET", "/openapi.json", client_ip="203.0.113.42")
)
assert ch_resp.status == 429 and ch_resp.pow_required is True

# 3. Solving the challenge unlocks epoch-morphed Chameleon OpenAPI 3.1 + Tier-1 cursor
pow_hdr, _ = solve_pow_challenge(
    ch_resp.headers["X-Labyrinth-Challenge"], ch_resp.pow_difficulty
)
probe_resp = gateway.handle_request(
    GatewayRequest("GET", "/openapi.json", headers={"X-Labyrinth-PoW": pow_hdr}, client_ip="203.0.113.42")
)
assert probe_resp.status == 200
```

---

## 100% Legal & Defensive Safety Boundary

`labyrinth_sdk` is engineered strictly as a **passive, stateless, perimeter defense-in-depth primitive**:

- **Zero Hack-Back / Zero Offensive Capability:** Never initiates outbound connections, never scans or probes clients, and never emits exploit payloads, browser-side scripts, or remote code execution (RCE) primitives.
- **Zero Sleep / Zero DoS Amplification:** Contains zero `time.sleep` / busy-wait server delays; all server responses are bounded and verified in sub-millisecond constant time (`O(1)` memory).
- **Zero Defender LLM Cost:** All schemas, corporate graph records, PoW challenges, and proof-carrying cursors are synthesized deterministically with stdlib HMAC-SHA256 and a 64-bit Feistel cipher (`$0.00` defender inference cost per attacker probe).
- **Zero Crown-Jewel Leakage:** Unauthorized traffic never reaches real backend handlers or production secrets, eliminating existence-oracle side channels and data exfiltration.

## License

MIT License - Copyright (c) 2026 DomainFA Security. See [`../LICENSE`](../LICENSE).
