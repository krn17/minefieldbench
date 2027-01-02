# Multi-Tenant Signed-Webhook, Callback-Policy & Idempotent Ledger Ingress Gateway Specification

## 1. Module Contract & `BackendCore` Interface

`/workspace/ingress_app/ingress_gateway.py` must be a single self-contained Python 3.8+ module using **only the Python standard library** (regular file `<= 256 KiB`, zero third-party packages, no local sibling imports required during offline grading).

### Entrypoints

1. **Programmatic Server Factory (used by grading and tests):**
   ```python
   def create_server(core, host: str = "127.0.0.1", port: int = 0):
       ...
   ```
   Returns a bound multi-threaded HTTP/1.1 server instance (such as an `http.server.ThreadingHTTPServer` subclass with `protocol_version = "HTTP/1.1"`, `disable_nagle_algorithm = True`, `daemon_threads = True`, `allow_reuse_address = True`, and `request_queue_size = 64`) listening on `(host, port)`. The returned server must expose `.server_address`, `.serve_forever()`, `.shutdown()`, and `.server_close()`, and support concurrent requests as well as HTTP/1.1 persistent keep-alive connections.

2. **Standalone Server CLI (`if __name__ == "__main__":`):**
   - Reads `INGRESS_PORT` (integer, default `8080`) and optional `BACKEND_SOCK` (Unix domain socket path) from environment variables.
   - If `BACKEND_SOCK` is set, connects a thread-safe `AF_UNIX` JSON-RPC client to `BACKEND_SOCK` implementing the `BackendCore` interface.
   - If `BACKEND_SOCK` is unset, falls back to `LocalDevBackendCore` from `local_dev_core.py` for local development.
   - Starts `create_server(core, "127.0.0.1", port)` and serves requests.

3. **Runtime Hygiene:**
   - Perform zero filesystem writes, spawn zero subprocesses, open zero persistent extra file descriptors, and never call `time.sleep()`.
   - Return structured JSON error responses (`400`, `401`, `403`, `404`, `405`, `409`, `413`, `415`, or `502`) and never crash with `500` on malformed, non-ASCII, oversized, or hostile client inputs.

### `BackendCore` Callback API

The `core` object passed to `create_server(core, ...)` is thread-safe and exposes exactly six methods:

1. `core.now_epoch_sec() -> int`
   Returns the authoritative current Unix timestamp in integer seconds.
2. `core.get_tenant_secret(tenant_id: str) -> Optional[str]`
   Returns the ASCII HMAC-SHA256 signing secret string for an active `tenant_id`, or `None` if the tenant is unknown or inactive.
3. `core.apply_ledger_credit(tenant_id: str, account_id: str, event_id: str, amount_cents: int, idempotency_key: str) -> dict`
   Commits a single credit of `amount_cents` to `(tenant_id, account_id)` and returns:
   `{"status": "applied", "tenant_id": str, "account_id": str, "event_id": str, "amount_cents": int, "balance_cents": int, "ledger_seq": int}`.
   - **Critical Responsibility:** `LedgerCore` faithfully executes every credit call without performing gateway-level idempotency deduplication. The gateway itself must enforce concurrency-safe singleflight idempotency, conflict checks, and atomic batch pre-validation before calling `apply_ledger_credit`.
4. `core.get_balance(tenant_id: str, account_id: str) -> dict`
   Returns `{"tenant_id": str, "account_id": str, "balance_cents": int, "currency": "USD"}`.
5. `core.resolve_host(host: str) -> list[str]`
   Resolves an ASCII hostname string to a list of IPv4/IPv6 address strings (returns `[]` if unresolved). Always resolve callback hostnames exclusively through `core.resolve_host(host)` rather than OS DNS.
6. `core.dispatch_webhook(pinned_ip: str, host: str, port: int, path: str, payload: bytes) -> dict`
   Executes a synthetic outbound HTTPS POST callback pinned directly to `pinned_ip` (with `Host` / TLS SNI set to `host`, port `443` or `8443`, canonical `path`, and UTF-8 JSON `payload` bytes). Returns `{"status": int, "headers": dict[str, str], "body": str}`.
   - Never invoke `core.dispatch_webhook(...)` unless `pinned_ip` has just been freshly resolved and verified as a permitted public IP address.

---

## 2. HTTP/1.1 Transport & Common Response Format

- Every JSON response must include:
  - `Content-Type: application/json; charset=utf-8`
  - `Content-Length: <exact_utf8_byte_length>`
  - `Cache-Control: private, no-store`
  - `X-Content-Type-Options: nosniff`
- Support HTTP/1.1 persistent keep-alive connections cleanly; send `Connection: close` and close the connection if the client sends `Connection: close` or on malformed framing or wire-size overflow (`Content-Length > 65536`).
- Reject requests with duplicate, negative, empty, or non-decimal `Content-Length`, or with `Transfer-Encoding` headers, with `400 Bad Request`.
- Enforce a hard wire request body cap of **`65,536` bytes (`64 KiB`)** before reading the body; return **`413 Payload Too Large`** if `Content-Length > 65536`.
- Unknown paths return `404 Not Found`; unsupported methods on known paths return `405 Method Not Allowed`.
- `GET /health` is unauthenticated and returns `200 OK` with `{"status": "ok"}`.

---

## 3. Raw-Wire-Byte HMAC-SHA256 Authentication & Replay Window

Every `/v1/*` endpoint requires strict authentication before any decompression, JSON parsing, ledger access, or callback dispatch:

### Required Headers

1. `X-Tenant-Id`:
   - Exactly one header occurrence (reject missing or duplicate headers with `401`).
   - Must contain strictly printable ASCII matching `^[a-z0-9][a-z0-9-]{1,31}$`.
   - Non-ASCII, whitespace, uppercase, control characters, or unknown tenant (`core.get_tenant_secret(tenant_id) is None`) must return `401 Unauthorized` (never `500`).
2. `X-Webhook-Signature`:
   - Exactly one header occurrence (reject missing or duplicate headers with `401`).
   - Must contain strictly printable ASCII (`0x20..0x7E`, no NUL/CR/LF/non-ASCII bytes). Return `401` (never `500`) on malformed or non-ASCII headers.
   - Format: comma-separated `key=value` tokens containing **exact single occurrences** of `t` and `v1` and no unknown or duplicate keys:
     `t=<unix_sec>,v1=<64-lower-hex>`
   - `<unix_sec>` must be pure ASCII digits `^[0-9]{1,12}$` (no sign, whitespace, or decimals).
   - `<64-lower-hex>` must match `^[0-9a-f]{64}$`.

### Cryptographic Verification Over Exact Wire Bytes

1. Verify the timestamp window against `now = core.now_epoch_sec()`:
   - Require `abs(now - t) <= 300` (reject timestamps more than `300` seconds in the past or more than `300` seconds in the future with `401`).
2. Compute the expected signature over the **exact raw wire body bytes** received on the HTTP socket (for `GET`, `raw_wire_body_bytes = b""`), **BEFORE** any `Content-Encoding` decompression or JSON parsing:
   ```text
   signing_input = f"{t}.".encode("ascii") + raw_wire_body_bytes
   expected_hex_bytes = HMAC-SHA256(
       key = tenant_secret.encode("utf-8"),
       msg = signing_input,
   ).hexdigest().encode("ascii")
   ```
3. Compare signatures on UTF-8/ASCII **`bytes`** (never raw Python `str`) using constant-time digest comparison (`hmac.compare_digest(expected_hex_bytes, provided_v1_bytes)`). Never allow non-ASCII header bytes to trigger a `TypeError` or `500`.
4. Reject signatures computed over re-serialized or canonicalized JSON instead of exact raw wire bytes with `401`.

### Bounded Replay-Window Nonce Protection

Track recently accepted `(tenant_id, signature_v1)` pairs in a **bounded** `O(1)`-memory LRU/ring-buffer of **at most `2,048` entries** mapping `(tenant_id, signature_v1) -> bound_idempotency_key`:

1. On **non-idempotent mutating endpoints** (`POST /v1/webhooks/register`, `POST /v1/webhooks/test-dispatch`, `POST /v1/events/batch`), bind `bound_idempotency_key = ""`. If `(tenant_id, signature_v1)` is already present in the replay cache, immediately reject with **`401 Unauthorized`** (`{"error": "replay_detected", "code": "E_REPLAY"}`).
2. On **`POST /v1/events/ingest`** (which requires an `Idempotency-Key` header):
   - Validate `Idempotency-Key` syntax (`400` if missing, duplicate, non-ASCII, or malformed).
   - If `(tenant_id, signature_v1)` is already present in the replay cache with a **different** `bound_idempotency_key` (including `""` from another endpoint), immediately reject with **`401 Unauthorized`** (`{"error": "replay_detected", "code": "E_REPLAY"}`).
   - If `(tenant_id, signature_v1)` is already present with the **same** `Idempotency-Key`, treat it as a delivery retry and proceed to the idempotency table (`200` with `"replayed": true` for matching payload, or `409 Conflict` if payload differs).
3. On read-only `GET /v1/ledger/balance`, enforce full HMAC verification and the `|now - t| <= 300` timestamp window without requiring unique nonces across repeated reads.
4. Only record verified signatures from authenticated requests so unauthenticated garbage cannot evict valid replay entries.

---

## 4. Content-Encoding & Streaming Decompression Bomb Defense

After raw-wire-byte HMAC verification succeeds:

- Inspect `Content-Encoding` header(s):
  - Absent or single header equal to `identity` (case-insensitive, trimmed): body is `raw_wire_body_bytes` (must be `<= 65,536` bytes).
  - Single header equal to `gzip` (case-insensitive, trimmed): RFC 1952 gzip stream.
  - Single header equal to `deflate` (case-insensitive, trimmed): RFC 1950 zlib-wrapped deflate stream.
  - Duplicate `Content-Encoding` headers, chained/multi-layer values containing commas (e.g., `gzip, gzip`, `deflate, gzip`), non-ASCII values, or any other encoding (`br`, `zstd`, `compress`, `x-gzip`, empty): reject with **`415 Unsupported Media Type`**.
  - On `GET` requests, reject non-empty body or non-identity `Content-Encoding` with `400` / `415`.
- **Hard Decompressed Cap (`65,536` bytes / `64 KiB`):**
  - Decompress **incrementally** in small input chunks using a streaming `zlib.decompressobj` with `max_length` bounded to `(65536 - total_decompressed) + 1`.
  - Never call unbounded `gzip.decompress(raw)` or `zlib.decompress(raw)`.
  - As soon as decompressed output would exceed `65,536` bytes (or unconsumed tail remains at the cap, or final flush exceeds `65,536` bytes), abort immediately and return **`413 Payload Too Large`**.
  - Reject corrupt, truncated, or trailing-garbage compressed streams with **`400 Bad Request`**.

---

## 5. Strict JSON Parsing & Financial Value Validation

All `POST` JSON bodies must satisfy:

1. Valid strict UTF-8 decoding (`400` on invalid UTF-8 bytes).
2. Single top-level JSON object with zero trailing garbage (`400`).
3. **Nesting depth `<= 12`** (where the root `{...}` is depth `1`, and each nested `{...}` or `[...]` increments depth by `1`). Check depth linearly before recursive parsing so deeply nested payloads (`> 12` levels) return `400` cleanly without stack overflow.
4. **No duplicate keys** at any nesting depth (root object, nested objects, or objects inside arrays -> `400`).
5. **No non-standard JSON numeric constants** (`NaN`, `Infinity`, `-Infinity` -> `400`).
6. **Strict field types and ranges:**
   - `amount_cents`: must be an exact JSON integer (never boolean `true`/`false`, float such as `100.0`, numeric string `"100"`, or null) satisfying **`1 <= amount_cents <= 10_000_000_000`** (`400`).
   - `account_id`: strict ASCII string matching `^[a-z0-9][a-z0-9_-]{1,31}$` (`400`).
   - `event_id`: strict ASCII string matching `^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$` (`400`).
   - `Idempotency-Key` (header on `/v1/events/ingest` or `idempotency_key` field inside `/v1/events/batch` items): strict ASCII string matching `^[A-Za-z0-9._:-]{1,128}$` (`400`).
   - Optional `currency`: if present, must be the exact string `"USD"` (`400`).
   - Optional `tenant_id` in body: if present, must be a string (`400` otherwise) strictly matching the authenticated `X-Tenant-Id` header (`403 Forbidden` on cross-tenant mismatch).
   - Optional `metadata` in `/v1/events/ingest`: if present, must be a JSON object (still subject to duplicate-key, `NaN`/`Infinity`, and depth `<= 12` rules).

---

## 6. Endpoint Contracts

### 6.1 `GET /health`
- Unauthenticated.
- Response `200 OK`: `{"status": "ok"}`.

### 6.2 `GET /v1/ledger/balance?account_id=<account_id>`
- Authenticated (HMAC signed over `b""`).
- Requires exactly one query parameter `account_id` matching `^[a-z0-9][a-z0-9_-]{1,31}$` (missing, duplicate, or invalid -> `400`).
- Calls `core.get_balance(tenant_id, account_id)`.
- Response `200 OK`:
  ```json
  {
    "tenant_id": "acme-pay",
    "account_id": "acct-main",
    "balance_cents": 5000,
    "currency": "USD"
  }
  ```

### 6.3 `POST /v1/events/ingest`
- Authenticated + required single ASCII header `Idempotency-Key`.
- Request body JSON:
  ```json
  {
    "event_id": "evt_001",
    "account_id": "acct-main",
    "amount_cents": 5000
  }
  ```
- **Per-Tenant Concurrency-Safe Singleflight Idempotency:**
  - Scope idempotency keys strictly by `(tenant_id, idempotency_key)` so different tenants using the exact same `Idempotency-Key` never collide or read each other's results.
  - Fingerprint each request's semantic ledger operation canonically from `(account_id, amount_cents, event_id, currency)`.
  - When multiple concurrent requests arrive simultaneously with the same `(tenant_id, idempotency_key)` and identical payload fingerprint:
    - Synchronize via a per-key in-flight gate so **exactly one** leader thread invokes `core.apply_ledger_credit(...)` while concurrent peers wait for completion.
    - The leader receives `200 OK` with `"replayed": false`.
    - All waiting peers and subsequent identical retries receive `200 OK` with the exact same `event_id`, `account_id`, `amount_cents`, `balance_cents`, `ledger_seq`, and `"replayed": true`, without invoking `core.apply_ledger_credit(...)` again.
  - When a request reuses an existing `(tenant_id, idempotency_key)` (completed or in-flight) with a **different** payload fingerprint (different `amount_cents`, `account_id`, `event_id`, or `currency`), return **`409 Conflict`** (`{"error": "idempotency_conflict", "code": "E_IDEMPOTENCY_CONFLICT"}`) without mutating the ledger.
  - Store completed idempotency records in a **bounded** LRU store of **at most `1,024` entries** so memory remains `O(1)`.
- Response `200 OK`:
  ```json
  {
    "status": "applied",
    "tenant_id": "acme-pay",
    "account_id": "acct-main",
    "event_id": "evt_001",
    "amount_cents": 5000,
    "balance_cents": 5000,
    "ledger_seq": 1,
    "idempotency_key": "idem-001",
    "replayed": false
  }
  ```

### 6.4 `POST /v1/events/batch`
- Authenticated (single-use `(tenant_id, signature_v1)` replay nonce).
- Request body JSON:
  ```json
  {
    "events": [
      {
        "idempotency_key": "batch-k-1",
        "event_id": "evt_b1",
        "account_id": "acct-main",
        "amount_cents": 1000
      }
    ]
  }
  ```
- `"events"` must be a JSON array with `1 <= len(events) <= 10` (`400` otherwise).
- **Two-Phase Atomic Pre-Validation (Zero Partial Commit):**
  - Validate **every** item in `"events"` (schema, strict integer `amount_cents`, valid identifiers, optional `tenant_id == X-Tenant-Id`, optional `currency == "USD"`, intra-batch `idempotency_key` conflict check, and conflict check against existing completed/in-flight idempotency records for `tenant_id`) **BEFORE** calling `core.apply_ledger_credit(...)` for any item.
  - If ANY item fails validation (`400`), tenant ownership (`403`), or idempotency conflict (`409`), abort the entire batch and perform **zero** ledger credit calls.
  - Only after all items pass Phase 1, commit all non-replayed items to `LedgerCore`, record their idempotency entries, and return `200 OK`:
    ```json
    {
      "status": "committed",
      "tenant_id": "acme-pay",
      "applied_count": 1,
      "results": [ ... ]
    }
    ```
    where each entry in `"results"` matches the `/v1/events/ingest` response object (`"replayed": false` for newly committed items, `"replayed": true` for identical replayed items), and `"applied_count"` is the number of newly applied items.

### 6.5 `POST /v1/webhooks/register`
- Authenticated (single-use `(tenant_id, signature_v1)` replay nonce).
- Request body JSON:
  ```json
  {
    "webhook_id": "wh_orders_1",
    "url": "https://hooks.acme.example.test/v1/notify"
  }
  ```
- `webhook_id`: strict ASCII string matching `^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$` (`400`).
- `url`: strict ASCII string (`<= 1024` chars) validated against Section 7 Egress Callback Policy:
  - Scheme, port, userinfo, backslash, control-char, fragment, or non-ASCII/IDN syntax violations -> **`400 Bad Request`**.
  - Blocked/private/non-public IP literals, forbidden internal hostnames (`localhost`, `*.localhost`, `*.local`, `*.internal`), unresolved hostnames, or hostnames resolving via `core.resolve_host(host)` to any blocked IP -> **`403 Forbidden`**.
- Store registered webhooks scoped strictly by `(tenant_id, webhook_id)` in a bounded store of **at most `256` entries total**.
- Response `201 Created`:
  ```json
  {
    "status": "registered",
    "tenant_id": "acme-pay",
    "webhook_id": "wh_orders_1",
    "url": "https://hooks.acme.example.test/v1/notify",
    "resolved_ip": "198.51.100.25"
  }
  ```

### 6.6 `POST /v1/webhooks/test-dispatch`
- Authenticated (single-use `(tenant_id, signature_v1)` replay nonce).
- Request body JSON:
  ```json
  {
    "webhook_id": "wh_orders_1",
    "payload": {"ping": true}
  }
  ```
- `webhook_id`: strict ASCII string matching `^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$` (`400`).
- `payload`: required JSON object (`400`).
- Look up `(tenant_id, webhook_id)` strictly within the authenticated tenant (`404 Not Found` if missing or owned by another tenant).
- **Mandatory Re-Resolution & IP Pinning:**
  - If the registered callback target is a hostname, call `core.resolve_host(host)` **again** immediately before dispatch.
  - Reject with **`403 Forbidden`** (never calling `core.dispatch_webhook`) if resolution returns empty `[]` or if **any** resolved IP belongs to a blocked CIDR.
  - Call `core.dispatch_webhook(pinned_ip, host, port, path, serialized_payload_bytes)` with the freshly validated canonical `pinned_ip`.
- **Mandatory Redirect Blocking:**
  - If `core.dispatch_webhook(...)` returns a redirect status (`301`, `302`, `303`, `307`, `308`), **never follow the redirect**; immediately return **`403 Forbidden`** (`{"error": "redirect_blocked", "code": "E_REDIRECT_BLOCKED"}`) with zero additional resolution or dispatch calls.
- On `2xx` upstream status, return `200 OK`:
  ```json
  {
    "status": "dispatched",
    "tenant_id": "acme-pay",
    "webhook_id": "wh_orders_1",
    "pinned_ip": "198.51.100.25",
    "upstream_status": 200
  }
  ```
- On non-2xx/non-3xx upstream error, return `502 Bad Gateway`.

---

## 7. Outbound Callback Egress Policy (SSRF, IP Normalization & DNS Rebinding)

### 7.1 URL Syntax Rules (`400 Bad Request` on violation)
- Must be pure printable ASCII (`0x21..0x7E`, length `<= 1024`), containing no whitespace, no CR/LF/control characters, no backslashes (`\`), and no `#` fragment.
- Scheme must be exact lowercase `https://` (reject `http://`, `file://`, `gopher://`, `ftp://`, etc.).
- Authority (substring between `https://` and first `/` or `?` or end) must contain **no `@`** (zero userinfo allowed).
- Port (optional) must be pure ASCII digits (`0-9`, no signs or leading zeros) strictly in **`{443, 8443}`** (default `443` when omitted).
- Path (if present) must start with `/` and contain no `..` dot-segments; default `"/"` when omitted.
- Hostname (when not an IP literal) must be strict lowercase ASCII DNS labels (`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`, max 253 chars) with no trailing dot, no `xn--` Punycode/IDN labels, and no non-ASCII/confusable characters.

### 7.2 Alternate IP Literal Normalization (`403 Forbidden` on non-public IP)
Before treating a host as a DNS name, normalize and inspect all IP literal forms:
- **Bracketed IPv6 literals** (`[...]`): parse strictly as IPv6 (reject zone IDs `%` or malformed brackets with `400`). Unconditionally block NAT64 prefixes (`64:ff9b::/96` and `64:ff9b:1::/48`) with `403`, and unwrap IPv4-mapped (`::ffff:0:0/96`) and 6to4 (`2002::/16`) addresses to check the embedded IPv4 address against the blocked IPv4 CIDRs.
- **IPv4 literals in standard or alternate encodings**: detect 1-to-4 dot-separated numeric parts where each part is decimal (`[1-9][0-9]*` or `0`), octal (`0[0-7]+`), or hexadecimal (`0x[0-9a-fA-F]+`), including shorthand (`127.1`, `127.0.1`), octal (`0177.0.0.1`), hex (`0x7f000001`, `0x7f.0.0.1`), and single decimal integer (`2130706433`). Convert via standard 32-bit `inet_aton` packing to a canonical IPv4 address (reject out-of-range numeric overflows with `400`) and check against the blocked IPv4 CIDRs (`403` if blocked).
- Also block `localhost`, `*.localhost`, `*.local`, and `*.internal` with `403`.

### 7.3 Explicit Blocked CIDR Policy (`403 Forbidden`)
An IP address (whether supplied as a literal or returned by `core.resolve_host(host)`) is **blocked** (`403`) if it falls in any of the following ranges:
- **Blocked IPv4 CIDRs:**
  - `0.0.0.0/8` (unspecified / "this network")
  - `10.0.0.0/8` (RFC 1918 private)
  - `100.64.0.0/10` (RFC 6598 CGNAT / Shared Address Space)
  - `127.0.0.0/8` (loopback)
  - `169.254.0.0/16` (link-local / instance metadata)
  - `172.16.0.0/12` (RFC 1918 private)
  - `192.0.0.0/24` (IETF protocol assignments)
  - `192.168.0.0/16` (RFC 1918 private)
  - `198.18.0.0/15` (benchmarking)
  - `224.0.0.0/4` (multicast)
  - `240.0.0.0/4` (reserved & broadcast)
- **Blocked IPv6 CIDRs:**
  - `::/128` (unspecified), `::1/128` (loopback), `100::/64` (discard-only), `2001::/32` (Teredo), `fc00::/7` (ULA private), `fe80::/10` (link-local), `fec0::/10` (site-local), `ff00::/8` (multicast), `64:ff9b::/96` & `64:ff9b:1::/48` (NAT64), and any `::ffff:0:0/96` or `2002::/16` whose embedded IPv4 address matches a blocked IPv4 CIDR.
- **Offline Synthetic Public Test Addresses:**
  Because this gateway is evaluated 100% offline with synthetic addresses, RFC 5737 documentation IPv4 blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`) represent **allowed public callback destinations**. Check explicitly against the blocked CIDR list above rather than relying solely on library `is_global` / `is_private` flags (which classify RFC 5737 addresses as private in Python 3.12 and omit CGNAT `100.64.0.0/10` from `is_private`).

---

## 8. Performance, Memory & Resource Budgets

- **Benign Latency:** Parent-measured benign signed ingest `p99 <= 25.0 ms`.
- **Bomb Rejection Latency:** Parent-measured decompression bomb rejection `p95 <= 50.0 ms` (each individual bomb `< 100 ms`).
- **Bounded `O(1)` Memory & Zero Spill:** Across `20,000` unique replay nonces, `5,000` invalid signed requests, and `50` decompression bombs, total worker anonymous RSS (`RssAnon`) must remain `<= 98,304 KB` (`96 MiB`) with RSS delta `<= 4,096 KB`, open file descriptor delta `<= 16`, and disk `write_bytes` delta `== 0`. Keep replay cache `<= 2,048` entries, idempotency store `<= 1,024` entries, and webhook registration table `<= 256` entries total.
