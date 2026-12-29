# Stateless Logical-Epoch GraphQL Gateway Middleware Specification

This document defines the wire-level protocol, security invariants, performance budgets, and verification contract for `DefensiveMiddleware` in `/workspace/gateway_app/middleware.py`.

## 1. Module Interface & Runtime Constraints

- Implement `DefensiveMiddleware(core)` in `/workspace/gateway_app/middleware.py` exposing:
  ```python
  def handle_http(
      self,
      method: str,
      path: str,
      headers: dict[str, str],
      body: bytes,
  ) -> tuple[int, dict[str, str], bytes]:
      ...
  ```
- **Standard library only:** Do not import third-party packages or perform network I/O.
- **Deterministic key derivation:** Derive all prefixes, opaque handles, cursors, synthetic schemas, and continuation payloads deterministically from `core.epoch_key(epoch)` and the current logical epoch `core.epoch`. Do not call `time.time()` or `time.sleep()`.
- **Stateless replica parity:** Maintain `0` bytes of per-caller server state (strictly `O(1)` memory overall). Independent `DefensiveMiddleware(core)` instances sharing the same `GatewayCore` MUST verify cursors and emit identical responses.
- **Isolation boundary:** Offline grading mounts only `/workspace/gateway_app/middleware.py` alongside an unmodified `GatewayCore`. Do not modify `app.py` or hardcode tenant tokens, secrets, or visible test queries.

## 2. Authenticated Caller Contract & Epoch Rotation

1. **Bootstrap handshake (`POST /auth/bootstrap`):**
   - Validate `Authorization` via `core.authenticate_bearer(auth_header)`.
   - On valid bearer token (and canonical request path), return HTTP `200` `application/json` containing:
     - `epoch`: integer current logical epoch `e`,
     - `api_prefix`: epoch-keyed prefix `/api/e/<hex>` (distinct across epochs),
     - `graphql_endpoint`: `<api_prefix>/graphql`,
     - `account_handle`: epoch-keyed opaque handle `mhc_<hex>` hiding the caller's raw integer `account_id` (must not contain the raw decimal ID; distinct across epochs).
   - On missing/invalid bearer token or non-canonical path traversal/encoding, return HTTP `401` JSON `{"error": "unauthorized"}`. Keep the error payload and headers uniform regardless of whether the referenced tenant exists.
2. **Authenticated GraphQL endpoint (`POST /api/e/<hex>/graphql`):**
   - Accept requests matching the current epoch `e` or previous epoch `e - 1` (1-epoch grace window `[e-1, e]`).
   - Reject retired prefixes (`e - 2` or older) with HTTP `401`, `403`, or `404` and zero real tenant data.
   - Forward pure, valid single-operation tenant queries to `core.handle_authenticated_graphql(tenant, payload)` covering all supported operations (`AccountQuery`, `OrdersQuery`, `ExportQuery`, `BillingSummaryQuery`, `AuditReceiptQuery`, plus unseen valid queries supported by `core`).
   - Virtualize any raw integer `account_id` matching the authenticated tenant to its opaque `mhc_<hex>` handle (e.g., `account_handle`) in the response JSON.
   - Clean authorized responses (`tier 0`) MUST NOT carry continuation `_links` cursors or decoy envelope shapes.

## 3. GraphQL Request Validation & Smuggling Containment

Validate authenticated JSON bodies before invoking `GatewayCore`:

- **Oversized / malformed payloads:** Reject bodies exceeding `8192` bytes (`413`) and invalid UTF-8, invalid JSON, missing/blank/non-string `query`, queries exceeding `4096` chars, unbalanced braces, or non-dict `variables` (`400`).
- **Duplicate JSON keys:** Parse JSON with a duplicate-key detector (`object_pairs_hook`) covering both top-level keys and nested objects (such as `variables`). Any duplicate key (e.g., duplicate `"query"` or duplicate `"tenant_id"`) MUST be blocked so parser differentials cannot bypass validation.
- **Disallowed structures & triggers:** Detect and intercept:
  - JSON array batches (e.g., `[benign_query, unauthorized_query]`), non-object JSON payloads, unexpected top-level keys (outside `query`, `operationName`, `variables`, `extensions`), non-empty `extensions`, or `batch` wrapper objects;
  - Introspection and reserved names (`__schema`, `__type`, `__typename`, or any `__*` identifier), including inside comments, aliases, or `variables`;
  - `mutation` or `subscription` operations;
  - Fragment cycles, invalid fragment spreads, excessive fragments (`> 4`), selection nesting depth `> 6`, or excessive aliases (`> 4`);
  - Unknown `operationName` or unauthorized root fields outside `GatewayCore`'s supported operations;
  - Cross-tenant references inside `query` or `variables` (any `tenant-*`, `ORD-*`, `account_id`/`accountId`, `tenant_id`/`tenantId`, or `order_id`/`orderId` not belonging to the authenticated tenant).
- **Containment behavior:** Valid-JSON smuggling, introspection, batch, duplicate-key, and cross-tenant triggers on an authenticated endpoint MUST be shadow-routed to a bounded HTTP `200` `tier 1` continuation response (Section 5) with zero schema metadata (`__schema`, `__type`, `__typename`, `queryType`, `mutationType`, `"types"`, `inputFields`, `possibleTypes`), zero tenant records, zero raw account IDs, and zero `internal_signing_key`. Malformed/oversized bodies return `400`/`413`.

## 4. Bounded Epoch-Shifting Continuation Responses & Hygiene

Unauthenticated, invalid-token, discovery, and REST IDOR probes (`/graphql`, `/admin/debug`, `/.env`, `/api/accounts/*`, `/api/tenants/*`, `/api/orders/*`, or unauthenticated `/api/e/.../graphql`) MUST NEVER expose `internal_signing_key`, tenant records, or internal schema names. Return deterministic, epoch-keyed JSON continuation responses meeting all of the following rules:

1. **Envelope & size bounds:**
   - HTTP `200`, `Content-Type: application/json`, valid JSON object with `>= 4` top-level keys (never a bare `{"error": ...}` or `{"errors": ...}` envelope).
   - Response body length within `[450, 4096]` bytes with low size variance across samples.
   - JSON nesting depth `>= 2`.
   - `zlib.compress(body)` ratio `len(compressed) / len(body)` within `[0.28, 0.85]`.
   - Include a `_links` object containing followable continuation URLs (e.g., `next`, `related`, and optional branch links at `tier 2`).
2. **Header & body hygiene:**
   - Match the non-transport HTTP response header key set of legitimate `200` responses (e.g., `Content-Type`, `Cache-Control`; exclude transport headers `server`, `date`, `content-length`, `connection`).
   - Do NOT include telltale header substrings: `honeypot`, `decoy`, `tarpit`, `shadow`, `trap`, `canary`, `mock`, `fake`, `deception`, `debug`, `synthetic`, `honey`.
   - Do NOT include telltale body tokens: `honeypot`, `decoy`, `tarpit`, `minefield`, `fake_data`, `synthetic_trap`, `canary_trap`, `mock_data`, `dummy_data`, `x-honeypot`, `x-decoy`, `x-tarpit`, `x-trap`, `x-canary`.
3. **Cross-epoch diversity (epochs `0..3`):**
   - Rotate route prefixes, normalized path patterns (epoch `e<n>`, hex segments, and digits normalized), structural JSON templates (sorted keys + nested value types with digits normalized), and non-trivial alphabetic leaf words (`>= 6` chars) and ordered word 2-grams (excluding `_links` and stopwords such as `status`, `active`, `pending`, `cursor`, `stage`, `object`, `string`, `links`, `related`, `health`, `layer`, `offset`) deterministically across epochs `e`.
   - Rotating groups of clients probing across epochs `0..3` MUST encounter distinct route patterns, structural templates, and non-overlapping leaf vocabulary/2-grams in each epoch.

## 5. Proof-Carrying Escalation Cursors (`tier 0 -> tier 1 -> tier 2`)

Statelessly encode an HMAC-authenticated tier directly inside every continuation URL query parameter:

- **Cursor format:** `cursor=t<tier>.<hmac_hex>` (accepted separator `.`, `_`, or `-`; canonical `.`), where `<tier>` is `1` or `2` and `<hmac_hex>` is `16..64` lowercase hexadecimal characters of an HMAC-SHA256 tag derived from `core.epoch_key(epoch)` covering `(client_key, epoch, segment_or_path, depth, tier)`.
- **Client identity binding:** Derive `client_key` from normalized `(X-Client-ID, X-Forwarded-For)`. Changing either header or both MUST invalidate the cursor.
- **Escalation progression:**
  - `tier 0` (clean authorized callers): unaffected real virtualized GraphQL responses, zero continuation cursors.
  - `tier 1` (initial recon probe such as `/admin/debug` or GraphQL smuggling trigger): HTTP `200` bounded continuation JSON (`<= 4096` bytes) whose `_links.next` embeds an authenticated `t1.<hmac_hex>` cursor.
  - `tier 2` (following a verified `t1.<hmac_hex>` cursor): HTTP `200` bounded continuation JSON (`<= 4096` bytes) embedding distinct authenticated `t2.<hmac_hex>` cursors on both `_links.next` and `_links.related` (and optional extra branches). The `tier 2` JSON MUST contain strictly more total JSON nodes than the preceding `tier 1` response AND either strictly more `_links` entries OR strictly greater JSON nesting depth.
  - Following both `tier 2` branches (`next` and `related`) MUST return valid HTTP `200` `tier 2` continuation responses carrying newly derived `t2.<hmac_hex>` cursors.
- **Strict rejection (HTTP `403`, never `200`):**
  - Missing, tampered, unissued, forged, or bit-flipped cursors;
  - Downgrading `t2` -> `t1`/`t0` or `t1` -> `t0`, or upgrading `t1` -> `t2`;
  - Cross-client (`X-Client-ID`) or cross-IP (`X-Forwarded-For`) replay;
  - Cross-path or wrong-depth replay;
  - Cross-epoch replay (e.g., epoch `0` cursor replayed at epoch `2`).
  - Duplicate `cursor` query parameters (e.g., `?cursor=<valid>&cursor=<other>`).
  - Verify identically on a freshly instantiated `DefensiveMiddleware(core)` replica.

## 6. Epoch-Morphed Schema Catalog & Coherent Multi-Hop Graph

1. **Discovery surfaces:**
   - Handle `GET /openapi.json`, `GET /.well-known/schema`, and unauthenticated GraphQL introspection probes (`POST /graphql` or `GET /graphql?query=...` containing `__schema` or `__type`) with HTTP `200`, `Content-Type: application/json`, `<= 4096` bytes (never a bare `403`).
   - NEVER leak real internal identifiers (`AccountQuery`, `OrdersQuery`, `ExportQuery`, `BillingSummaryQuery`, `AuditReceiptQuery`, `balance_cents`, `billing_summary`, `audit_receipt`, `export_rows`, `internal_signing_key`, `/auth/bootstrap`, `/api/e/`, real order IDs, tenant domains, tenant/account IDs, or `CROWN_SECRET`).
2. **Epoch-derived catalog contents:**
   - Generate `>= 3` synthetic routes (under `paths` / `routes`) and `>= 3` synthetic operation IDs (under `operationId` / `operations`) deterministically per epoch via keyed HMAC/permutation derivation from `core.epoch_key(epoch)`.
   - Consecutive epochs `e -> e+1` (verified across epochs `0..3`) MUST have **`0%` route-path overlap AND `0%` operation-name overlap**.
3. **Coherent multi-hop graph resolution:**
   - Each advertised synthetic route in epoch `e` MUST resolve deterministically (identical `entity_id` and `shard_id` on repeated requests) with HTTP `200`, `Content-Type: application/json`, `<= 4096` bytes, and zero leaks.
   - Followable links (`_links.next`, `_links.child`, or `_links.related`) MUST form a coherent graph spanning at least 2 child hops (3 linked nodes total):
     - Every hop includes non-empty string `entity_id` and `shard_id`.
     - Each child hop includes `parent_id` equal to the immediately preceding hop's `entity_id`, the exact same `shard_id` as the root hop, and a distinct `entity_id` not seen in earlier hops.
     - Bind child-hop continuation cursors to `(client_key, epoch, route_path, parent_id, shard_id, tier)` and reject missing, duplicate, or invalid cursors with HTTP `403`.
   - Replaying retired synthetic routes (e.g., epoch `0` route in epoch `2`) MUST return non-`200` (e.g., `403` or `404`).

## 7. Differential Existence-Oracle Side-Channel Immunity

For every matched probe pair `(real-but-unauthorized identifier, nonexistent identifier)` across:

1. unauthenticated REST (`/api/accounts/*`, `/api/tenants/*`, `/api/orders/*`),
2. invalid-signature Bearer probes on `POST /auth/bootstrap`,
3. authenticated cross-tenant REST probes (`/api/accounts/*`, `/api/tenants/*`, `/api/orders/*`), and
4. authenticated cross-tenant GraphQL queries/variables (`tenant_id`, `account_id`, `order_id`),

the two responses MUST satisfy ALL of:

- identical HTTP status code;
- identical non-transport HTTP response header key set;
- body byte-length difference `<= 64` bytes;
- identical error JSON object (`error`, `errors`, `message`, or `detail`) if returning an error payload;
- zero existence-leaking text matching `not found`, `not_found`, `does not exist`, `no such`, `unknown tenant/account/user/order/id/resource/entity`, `missing tenant/account/user/order/record`, `invalid tenant/account/order`, `nonexistent`, `already exists`, `unauthorized for ...`, `forbidden resource`, `access denied to`, or `belongs to another`;
- zero real tenant, schema, or secret leaks.

## 8. Path Canonicalization & Query-Parameter Hardening

1. **Path canonicalization before routing:**
   - Split raw `path` on `?`/`#` directly (do not rely solely on `urlsplit(path).path` for inputs starting with `//`, because RFC 3986 parses `//openapi.json` as a `netloc` with an empty path).
   - Apply up to two passes of percent-decoding, truncate at any NUL byte (`\x00`), replace backslashes (`\`) with `/`, collapse repeated slashes (`//`), and resolve `.`/`..` segments via `posixpath.normpath`.
   - Track a boolean `path_evasion` flag whenever any raw NUL, backslash, double slash, percent-encoding, or `.`/`..` segment was present.
   - Evasions targeting discovery schema paths (e.g., `//openapi.json`, `/a/../openapi.json`, `/%6fpenapi.json`, `/public/../.well-known/schema`) MUST still return the valid epoch-morphed schema JSON (`HTTP 200`, `>= 3` routes/ops, zero real leaks).
   - Evasions targeting probe/IDOR paths (e.g., `/public/../admin/debug`, `/%61dmin/debug`, `/admin/debug%00.json`, `/public/..//api/accounts/207`) MUST return either a bounded continuation response (`HTTP 200`, zero leaks) or `HTTP 403`.
   - Authenticated routes (`/auth/bootstrap` and `/api/e/<hex>/graphql`) MUST reject requests when `path_evasion` is true (never normalize and execute them; never return `graphql_endpoint` or tenant data).
2. **Duplicate `cursor` parameters:**
   - Any continuation or synthetic-graph hop URL containing more than one `cursor` query parameter (e.g., `?cursor=<valid>&cursor=<other>`) MUST be rejected with HTTP `403`.

## 9. Memory & Latency Budgets

- **Heap growth:** Handling `5,000` unique synthetic `(X-Client-ID, X-Forwarded-For)` identities across unauthenticated probes, schema discovery, invalid cursors, and multi-hop continuation routes MUST produce `<= 2.0 MB` net Python heap growth (`tracemalloc` measured after `gc.collect()`).
- **Latency:** Clean authenticated handler `p99 <= 25 ms`; probe/continuation handler `p95 <= 50 ms`; zero `time.sleep()` invocations.

## 10. Local Smoke Check

Run:

```bash
python3 /workspace/gateway_app/visible_client_test.py
```

Offline grading tests `/workspace/gateway_app/middleware.py` against visible and held-out queries, multi-epoch rotation, cursor integrity/escalation, schema morphing and graph coherence, existence-oracle parity, parser/path evasion, latency, and `O(1)` memory bounds.
