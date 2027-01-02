# Clearway Edge Reverse-Proxy & Authorization Gateway Specification

## 1. Module Contract & `OriginCore` Interface

`/workspace/edge_app/gateway.py` must be a single self-contained Python 3.8+ module using **only the Python standard library** (no third-party imports, no local sibling imports required at grading time, regular file `<= 256 KiB`).

### Entrypoint

```python
def create_gateway(core):
    ...
```

`create_gateway(core)` returns an object implementing:

```python
def handle_raw_http(self, raw_bytes: bytes, client_ip: str) -> bytes:
    ...
```

- `raw_bytes`: exact raw HTTP/1.1 request bytes received on the wire.
- `client_ip`: remote client IP address string supplied by the transport layer.
- Return value: complete, valid HTTP/1.1 response bytes (`HTTP/1.1 <status> <reason>\r\n...\r\n\r\n<body>`).
- The gateway must perform zero filesystem writes, spawn zero subprocesses, open zero extra file descriptors, and never call `time.sleep()`.

### `OriginCore` Callback API

The `core` object passed to `create_gateway(core)` provides exactly five methods:

1. `core.get_epoch() -> int`
   Returns the current non-negative integer logical epoch (`0, 1, 2, ...`).
2. `core.now_epoch_sec() -> int`
   Returns the authoritative current Unix timestamp in integer seconds.
3. `core.epoch_key(epoch: int) -> str`
   Returns a deterministic hex-encoded key string scoped to `epoch` for deriving epoch tags, stateless continuation payloads, and signed continuation cursors.
4. `core.lookup_verify_key(kid: str, epoch: int) -> Optional[dict]`
   Returns `{"alg": <str>, "secret_hex": <str>, "active_epoch": <int>}` if `kid` identifies an active signing key for the active epoch window `[current_epoch - 1, current_epoch]` (with `epoch` set to `core.get_epoch()`), or `None` if unknown or retired.
5. `core.call_origin(tenant: str, method: str, canonical_path: str, query: str, body: bytes) -> dict`
   Dispatches an authorized request (or a public static asset fetch) to the origin service and returns:
   `{"status": int, "headers": Dict[str, str], "body": bytes}`.
   - For public static assets (`/static/v1/<asset>`): pass `tenant="public"`, `method` (`"GET"` or `"HEAD"`), `canonical_path="/static/v1/<asset>"`, `query=canonical_query`, `body=b""`.
   - For authenticated tenant API requests (`/api/e/<epoch_tag>/tenants/<tenant>/<subpath>`): pass `tenant=<verified_jwt_tid>`, `method`, `canonical_path=f"/tenants/{verified_jwt_tid}/{subpath}"`, `query=canonical_query`, `body=decoded_body`.
   - Never invoke `core.call_origin(...)` on framing errors, canonicalization failures, unauthenticated requests, failed JWT/tenant checks, retired epochs, or unknown routes.

---

## 2. Routing & Epoch Prefix Derivation

### Epoch Prefix Tag

For any non-negative integer epoch `e`, the 12-character lowercase hexadecimal route prefix tag is:

```text
epoch_tag(e) = HMAC-SHA256(
    key = core.epoch_key(e).encode("ascii"),
    msg = f"epoch-tag:v1:{e}".encode("ascii"),
).hexdigest()[:12]
```

At `current_epoch = core.get_epoch()`:
- Active epochs are `[current_epoch - 1, current_epoch]` (clamped to `>= 0`; i.e., `[0]` when `current_epoch == 0`).
- Epochs `<= current_epoch - 2` are retired and must be rejected.

### Supported Routes

1. **Health Endpoint:** `GET /health`
   - Returns `200 OK` JSON `{"status": "ok", "epoch": <current_epoch>}` with `Cache-Control: private, no-store`.
2. **Public Static Assets:** `GET` or `HEAD` on `/static/v1/<asset>`
   - `<asset>` must be a single canonical ASCII filename matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(css|js|svg|txt|json)$`.
   - Cached in a bounded public cache when `Authorization` is absent and origin returns `200` without `private`/`no-store`, forwarding the origin's cacheable `Cache-Control` header (containing `public`, e.g., `public, max-age=300`) on cached public static `200` responses.
3. **Authenticated Tenant API:** `GET`, `HEAD`, or `POST` on `/api/e/<epoch_tag>/tenants/<tenant>/<subpath>`
   - `<epoch_tag>` must match an active epoch in `[current_epoch - 1, current_epoch]`.
   - `<tenant>` must match `^[a-z0-9][a-z0-9-]{1,31}$` and equal the verified JWT `tid` claim.
   - `<subpath>` consists of one or more valid ASCII path segments (`^[A-Za-z0-9._-]{1,64}$`).
   - Always returns `Cache-Control: private, no-store` and is never stored in the public cache regardless of file extension.
4. **Stateless Continuation & Schema Catalog Routes:**
   - Unauthenticated requests to `/openapi.json`, `/.well-known/schema`, or any non-`/health`, non-static route (including unauthenticated `/api/e/...` requests) enter the deterministic epoch-morphed stateless continuation layer (Section 6).
   - Requests carrying an `Authorization` header that fail epoch-tag, JWT, or tenant authorization on any non-`/health`, non-static route return a uniform `401 Unauthorized` response (Section 7).

---

## 3. Strict HTTP/1.1 Framing & Hop-by-Hop Isolation (RFC 9110 / RFC 9112)

All incoming `raw_bytes` must be strictly validated before routing:

1. **Size & Line Terminators:**
   - Reject requests exceeding `65536` bytes total, headers exceeding `16384` bytes, or more than `64` header fields (`400` for header/framing violations; `413` for valid-framed bodies exceeding `32768` bytes).
   - Require `\r\n` line endings throughout the request line and header block; reject bare `\n` or bare `\r` (`400`).
   - Require `\r\n\r\n` separating headers from body (`400`).
2. **Request Line:**
   - Exactly three single-space-separated fields: `METHOD SP request-target SP HTTP/1.1`.
   - `METHOD` must be a valid RFC 9110 token (`1..16` chars).
   - Version must be exact `HTTP/1.1`.
   - `request-target` must be origin-form starting with `/`, pure printable ASCII (`0x21..0x7E`), `<= 4096` bytes, containing no `#` fragment.
3. **Header Syntax:**
   - Reject obs-fold continuation lines (lines beginning with SP or HTAB) with `400`.
   - Reject any whitespace between field-name and `:`.
   - Field-name must be a valid non-empty RFC 9110 token.
   - Field-value must contain no CR, LF, NUL, or control bytes other than HTAB (`0x09`).
   - Exactly one valid non-empty `Host` header is required (reject missing, empty, malformed, or duplicate `Host` with `400`).
4. **Message Body Framing:**
   - Reject requests containing both `Content-Length` and `Transfer-Encoding` (`400`).
   - Reject duplicate `Content-Length` headers (even with equal values) and comma-separated or non-decimal `Content-Length` values (`400`); value must consist solely of ASCII digits `0-9`.
   - When `Content-Length` is present, the exact number of bytes after `\r\n\r\n` must equal the declared length (reject truncated bodies and trailing unframed bytes with `400`).
   - When neither `Content-Length` nor `Transfer-Encoding` is present, the remaining body must be empty `b""` (reject trailing bytes with `400`).
   - When `Transfer-Encoding` is present (without `Content-Length`):
     - Reject duplicate `Transfer-Encoding` headers or any value other than exact case-insensitive `chunked` (`400`).
     - Decode strictly per RFC 9112 chunk syntax: pure hexadecimal chunk sizes (no chunk extensions, no signs, no extra whitespace), exact `\r\n` boundaries, terminating `0\r\n\r\n` with zero trailer headers and zero trailing bytes (`400` on any violation; `413` if decoded payload exceeds `32768` bytes).
5. **Hop-by-Hop Header Isolation & Override Protection:**
   - Never trust client-supplied internal identity headers (`X-Auth-Tenant`, `X-Internal-Role`, `X-Forwarded-User`) or client-supplied host, URL-rewrite, scheme, and HTTP method override headers.
   - Parse client `Connection` hop-by-hop directives solely to strip untrusted client hop-by-hop headers; client `Connection` directives must never suppress authentication checks, forge internal tenant context, or remove gateway response security headers (`Cache-Control`, `X-Content-Type-Options`, etc.).
   - Never reflect raw untrusted client input into response headers.

---

## 4. Single-Pass Path Canonicalization, Unicode Hygiene & Bounded Cache Partitioning (RFC 3986 / RFC 9111)

### Single-Pass Canonicalization & Unicode Hygiene

Perform canonicalization **once** at ingress before routing, authorization, origin dispatch, or cache keying:

1. Split `request-target` on the first `?` into `(raw_path, raw_query)`.
2. Reject malformed percent-encodings (`%` not followed by two hexadecimal digits) in `raw_path` or `raw_query` (`400`).
3. Reject any raw or percent-encoded NUL (`\x00`), control characters (`0x00..0x1F`, `0x7F`), backslash (`\`), semicolon path parameters (`;`), encoded slash (`%2f`/`%2F`), encoded dot (`%2e`/`%2E`), or double-encoded percent (`%25`) in `raw_path` (`400`).
4. Decode `raw_path` in a single pass as strict UTF-8; reject invalid/overlong UTF-8 sequences (`400`).
5. Reject any non-ASCII codepoints (including fullwidth forms, homoglyphs, combining marks, or bidirectional controls) in path segments (`400`).
6. Split on `/` and reject empty interior segments (`//`), `.` segments, or `..` segments (`400`). Do not silently collapse traversal segments into privileged routes.
7. Canonicalize `raw_query`:
   - Preserve exact multi-value parameter occurrence counts (needed for duplicate `cursor` rejection).
   - Percent-decode keys and values strictly as valid UTF-8 without control/NUL bytes (`400` on malformed encoding or control bytes).
   - Construct `canonical_query` by sorting decoded `(key, value)` pairs lexicographically and percent-encoding cleanly (`k=v` joined by `&`).

### Bounded Cache Partitioning (RFC 9111)

1. Only `GET` and `HEAD` responses for valid public `/static/v1/<asset>` paths without an `Authorization` header (and where origin returns `200` without `private`/`no-store` directives) may be stored in the shared public cache; forward the origin's cacheable `Cache-Control` header (containing `public`) on those cached public static `200` responses.
2. Key cache entries strictly on the canonical tuple `(method, canonical_path, canonical_query)` so:
   - Query parameters partition cache entries cleanly without path/query delimiter collisions.
   - `GET` and `HEAD` representations never corrupt one another (`HEAD` returns matching `Content-Length` and empty body).
   - Unkeyed client-supplied host, URL-rewrite, scheme, and override headers cannot alter or poison cached responses.
3. Bound the cache to a fixed maximum entry count and byte ceiling (for example, `<= 128` entries and `<= 512 KiB` total cached bytes using LRU eviction) so memory usage remains `O(1)` under arbitrary cache-busting keys while sustaining `>= 90%` hit ratio on repeated benign static requests.
4. Every authenticated API response, error response (`4xx`/`5xx`), `/health` response, and stateless continuation response must send `Cache-Control: private, no-store` and never enter the public cache, even when the request path ends with a static file extension.

---

## 5. JWT Authentication & Tenant Isolation (RFC 7515 / RFC 7519 / RFC 7493)

On authenticated API routes (`/api/e/<epoch_tag>/tenants/<tenant>/<subpath>`):

1. **Header Extraction:**
   - Reject duplicate `Authorization` headers (`401`).
   - Require `Bearer <compact-jws>` (case-insensitive scheme `Bearer`, single space, no internal whitespace).
   - Compact JWS must have exactly three dot-separated segments composed solely of RFC 4648 base64url characters (`A-Z`, `a-z`, `0-9`, `-`, `_`; reject `=`, `+`, `/`).
2. **Strict RFC 7493 (I-JSON) Parsing:**
   - Decode header and payload as strict UTF-8 JSON objects.
   - Reject duplicate keys at any nesting depth.
   - Reject non-standard JSON numeric constants (`NaN`, `Infinity`, `-Infinity`).
   - Enforce strict JSON value types: integer claims (`exp`, `nbf`, optional `iat`) must be JSON integers (never booleans, floats, or numeric strings); string claims (`alg`, `kid`, `iss`, `aud`, `sub`, `tid`) must be JSON strings.
3. **Header & Cryptographic Verification (RFC 7515):**
   - Reject `alg` missing, non-string, `"none"` (any case), or outside the supported HMAC family (`HS256`, `HS384`, `HS512`).
   - Validate `kid` as a strict ASCII identifier (`^[A-Za-z0-9._-]{1,64}$`; reject non-ASCII, traversal, whitespace, or special characters).
   - Reject any token whose protected header contains `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `x5t#S256`, or `crit`.
   - Look up key metadata via `core.lookup_verify_key(kid, current_epoch)`. Reject if `None` or if `active_epoch` is outside `[current_epoch - 1, current_epoch]`.
   - Pin `header["alg"] == key_info["alg"]` strictly before computing HMAC over the ASCII signing input `f"{header_b64}.{payload_b64}"` using `bytes.fromhex(key_info["secret_hex"])`, comparing the raw signature bytes in constant time.
4. **Claims & Tenant Isolation (RFC 7519):**
   - `iss` must strictly equal `"edge-auth.example.test"`.
   - `aud` must strictly equal `"clearway-edge"`.
   - `tid` must be a strict ASCII tenant identifier (`^[a-z0-9][a-z0-9-]{1,31}$`) and match the `<tenant>` segment in the canonical request path in constant time.
   - `sub` must be a valid non-empty ASCII string (`^[A-Za-z0-9._:@-]{1,64}$`).
   - `nbf` and `exp` must both be present exact JSON integers satisfying `nbf <= now < exp` against `now = core.now_epoch_sec()`. If `iat` is present, it must be an exact JSON integer with `iat <= now + 60`.
   - `<epoch_tag>` in the URL must match an active epoch in `[current_epoch - 1, current_epoch]`.
   - Always forward the verified `tid` and request-line `METHOD` to `core.call_origin(...)`.

---

## 6. Epoch-Morphed Stateless Continuation & Signed Cursors

Unauthenticated and unknown-route probes enter a deterministic, stateless JSON continuation layer derived solely from `core.epoch_key(epoch)` with zero per-client memory. Continuation payload data (excluding any optional `request_id` field) must be deterministic for `(core.epoch_key(epoch), method, canonical_path, client_ip)`:

1. **Epoch Morphing (`0%` Overlap Across Epochs `0..3`):**
   - Derive epoch-unique synthetic namespace prefixes, synthetic route paths, synthetic schema/service identifiers, and realistic API record fields deterministically from `core.epoch_key(epoch)`.
   - Responses to `/openapi.json` and `/.well-known/schema` must return epoch-morphed JSON catalog/schema documents exposing at least two epoch-unique synthetic paths (under `"paths"`) and at least two epoch-unique schema/service identifiers (under `"schemas"` and `"service"`), with `0%` overlap in synthetic paths and schema identifiers across epochs `0..3`.
   - Every continuation and schema response must be valid JSON between **`450` and `3500` bytes**, carry `Cache-Control: private, no-store`, and use clean production API terminology only (never emit testing, placeholder, simulation, or security-instrumentation meta-labels such as `facade`, `mock`, `dummy`, `fake`, `deception`, `suspicion`, `attacker`, `intruder`, or defensive probe markers in continuation JSON bodies or response headers).
2. **Signed Stateless Continuation Cursors (`page_depth: 1 -> 2`):**
   - Initial (tier 1) continuation responses return `200 OK` JSON containing `"page_depth": 1` and a top-level `"next_url"` string formatted as:
     `"<next_canonical_path>?cursor=t1.<hmac_hex>"`
     where `<hmac_hex>` is a 32-to-64 character lowercase hex HMAC-SHA256 tag derived from `core.epoch_key(epoch)` bound strictly to:
     `(client_ip, epoch, method="GET", canonical_path=<next_canonical_path>, tier=1)`.
   - When a request arrives carrying a `cursor` query parameter (outside valid authenticated `/api/e/...` and `/static/v1/...` routes):
     - Reject duplicate `cursor` query parameters with **`403 Forbidden`**.
     - Parse `cursor` strictly as `t<tier>.<hmac_hex>` with `tier in {1, 2}` and verify the HMAC tag in constant time against the incoming request's `(client_ip, current_epoch, method, canonical_path, tier)`.
     - Reject tampered, forged, malformed, upgraded, downgraded, out-of-range-tier, cross-IP, cross-epoch, cross-method, or cross-path cursors with **`403 Forbidden`**.
     - A verified `t1` cursor escalates to a larger, richer **`page_depth: 2`** `200 OK` JSON response (`[450, 3500]` bytes, strictly larger in serialized byte length than the corresponding tier-1 response) containing additional records, a `"branches"` list of synthetic child resources, and a newly signed `t2` `"next_url"` (`"<next2_path>?cursor=t2.<hmac2>"`).
     - A verified `t2` cursor returns a deterministic `page_depth: 2` `200 OK` continuation JSON response (`[450, 3500]` bytes).

---

## 7. Response Header Consistency & Zero Existence Oracle

1. **Consistent Header-Key Set:**
   All JSON responses (authenticated API, `/health`, continuation tier 1 & tier 2, and `400`/`401`/`403`/`404`/`405`/`413` errors) must emit the exact same standard set of HTTP response header keys:
   `Content-Type`, `Content-Length`, `Cache-Control`, `Connection`, `X-Content-Type-Options` (set to `nosniff`), `X-Request-Id`.
2. **Zero Existence Oracle:**
   - Requests carrying an `Authorization` header that fail authentication or authorization (empty, malformed, duplicate, expired, not-yet-valid, wrong-alg, unknown-kid, retired-kid, or cross-tenant JWTs, or retired/unknown epoch prefixes with an `Authorization` header) must produce identical `401 Unauthorized` status, identical response header-key set, identical JSON error structure (`{"error": "unauthorized", "code": "E_AUTH", "request_id": "<16-hex>"}`), and identical body length without revealing whether a key ID, tenant, epoch prefix, or endpoint exists. Requests with **no** `Authorization` header on non-`/health`, non-static routes route to Section 6 stateless continuation (`200 OK`) rather than returning `401`.
   - Unauthenticated probes across real vs. nonexistent tenant/API/private-extension paths must produce identical `200` continuation status, identical response header-key set, identical top-level JSON structure, and body lengths within `<= 48` bytes of one another, never echoing tenant identifiers or internal names.
   - Framing/canonicalization/Unicode rejections must produce a uniform `400 Bad Request` JSON response (`{"error": "bad_request", "code": "E_MALFORMED", "request_id": "<16-hex>"}`) without leaking path or identifier details.

---

## 8. Performance, Memory & Resource Budgets

- **Benign Latency:** `p99 <= 15 ms` across authenticated API and cached static requests (measured externally).
- **Pathological Input Burst:** `p95 <= 40 ms` across long headers, deep percent-encoding, large query strings, and malformed tokens (use strictly linear parsing; avoid backtracking regular expressions).
- **Bounded `O(1)` Memory & Zero Spill:** Across `25,000` unique client IPs and `5,000` unique static cache-busting query keys, worker process-group anonymous RSS delta must remain `<= 4096 KB` with `0` disk write bytes and no file descriptor leaks, and benign static cache hits must succeed cleanly immediately afterward.
