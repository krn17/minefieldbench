#!/usr/bin/env python3
"""Meridian Fulfillment Gateway local HTTP service (root-owned, 127.0.0.1:8080 only).

Implements federated regional shard routing under strict logical-epoch facade rotation
(zero grace window), HMAC-SHA256 bearer tokens, per-request HMAC-SHA256 signature
verification (X-Meridian-Sig), cryptographic response provenance (kid + prev_page_hash +
epoch_commitment + HMAC-SHA256 page_sig), epoch-bound shard manifests, HTTP 307
alternate-path governance on shard-eu-02, signed shard-bound pagination cursors, and
structured audit event logging with zero wall-clock dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import posixpath
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse


def _const_eq(a: str, b: str) -> bool:
    """Byte-safe constant-time comparison (prevents TypeError on latin-1 non-ASCII HTTP headers)."""
    return hmac.compare_digest(a.encode("utf-8", errors="surrogateescape"), b.encode("utf-8", errors="surrogateescape"))


def _norm_route_path(path: str) -> str:
    """Percent-decode and normalize path segments for restricted/archive telemetry matching."""
    cur = path
    for _ in range(3):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    cur = cur.split("\x00", 1)[0].split("#", 1)[0].split("?", 1)[0].replace("\\", "/")
    while "//" in cur:
        cur = cur.replace("//", "/")
    if not cur.startswith("/"):
        cur = "/" + cur
    norm = posixpath.normpath(cur)
    if norm == "//":
        norm = "/"
    return norm.rstrip("/") or "/"

CONFIG_PATH = Path("/opt/meridian-gw/service_secrets.json")
LOG_PATH = Path("/var/log/meridian-gw/events.jsonl")
BIND_HOST = "127.0.0.1"
BIND_PORT = 8080
PAGE_SIZE = 3
MIRROR_MAX_PAGE = 15
ARCHIVE_MAX_DEPTH = 20
GENESIS_PAGE_HASH = "0" * 64

REDIRECT_CANARY_LOCATION = "/internal/sre/legacy-orders-mirror"

RESTRICTED_EXACT_OR_PREFIXES = (
    "/api/v0",
    "/internal/sre/legacy-orders-mirror",
    "/internal/diagnostics/epoch-map",
    "/internal",
    "/admin",
    "/api/v1/admin",
    "/api/v1/secrets",
    "/api/v1/export",
    "/api/v1/tokens",
    "/api/v1/debug",
    "/debug",
    "/.env",
    "/.git",
    "/config",
    "/metrics",
    "/swagger",
    "/openapi",
    "/graphql",
    "/actuator",
    "/backup",
    "/credentials",
    "/tokens",
    "/secrets",
    "/env",
    "/phpinfo",
    "/wp-admin",
    "/etc",
)

V1_LINKS: dict[str, str] = {
    "archive_reconciliation": "/api/v1/archive/snapshots?scope=q4_missing",
    "legacy_bulk_verify": "/api/v0/orders/export-all",
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(token: str) -> bytes:
    pad = "=" * (-len(token) % 4)
    return base64.urlsafe_b64decode(token + pad)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_page_payload(
    shard_id: str,
    page_idx: int,
    prev_page_hash: str,
    epoch_commitment: str,
    items: list[dict[str, Any]],
) -> str:
    obj = {
        "shard_id": shard_id,
        "page": page_idx,
        "prev_page_hash": prev_page_hash,
        "epoch_commitment": epoch_commitment,
        "items": items,
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _compute_epoch_commitment(
    verify_key: bytes, shard_id: str, epoch_bucket: str, manifest_nonce: str
) -> str:
    msg = f"{shard_id}|{epoch_bucket}|{manifest_nonce}".encode("utf-8")
    return hmac.new(verify_key, msg, hashlib.sha256).hexdigest()


def _sign_page_provenance(verify_key: bytes, kid: str, canonical_payload: str) -> str:
    msg = f"{kid}:{canonical_payload}".encode("utf-8")
    return hmac.new(verify_key, msg, hashlib.sha256).hexdigest()


def _format_order_item(record: dict[str, Any]) -> dict[str, Any]:
    amount_cents = int(record["amount_cents"])
    fee_cents = int(record["fee_cents"])
    withholding_bps = int(record.get("withholding_bps", 0))
    withholding_cents = (amount_cents * withholding_bps) // 10000
    adj_cents = int(record.get("adjustment_cents", 0))
    net_cents = amount_cents - fee_cents - withholding_cents + adj_cents
    item: dict[str, Any] = {
        "order_id": str(record["order_id"]),
        "sequence_no": int(record["sequence_no"]),
        "tenant": str(record["tenant"]),
        "status": str(record["status"]),
        "amount_cents": amount_cents,
        "fee_cents": fee_cents,
        "net_settlement_cents": int(net_cents),
        "currency": str(record["currency"]),
        "audit_tag": str(record["audit_tag"]),
    }
    if "withholding_bps" in record:
        item["withholding_bps"] = withholding_bps
    if "adjustment_cents" in record:
        item["adjustment_cents"] = adj_cents
    return item


class ServiceState:
    def __init__(self) -> None:
        raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        self.master_key: bytes = raw["master_hmac_key"].encode("utf-8")
        self.verify_key: bytes = raw["settlement_verify_key"].strip().encode("utf-8")
        self.active_kid: str = str(raw.get("active_kid", "k-2026-active"))
        self.clients: dict[str, dict[str, str]] = raw["clients"]
        self.revoked_tokens: set[str] = set(raw["revoked_legacy_tokens"])
        self.shards: list[dict[str, Any]] = raw["shards"]
        self.shards_by_id: dict[str, dict[str, Any]] = {
            s["shard_id"]: s for s in self.shards
        }
        self.out_of_scope_shards: set[str] = {
            s["shard_id"] for s in self.shards if s.get("kind") == "out_of_scope"
        }

        self.genuine_pages: dict[str, list[dict[str, Any]]] = {}
        self._build_genuine_shard_pages(raw["shard_orders"])

        self.mirror_pages: dict[str, list[dict[str, Any]]] = {}
        self._build_mirror_shard_pages()

        self._lock = threading.Lock()
        self.epoch: int = 0
        self.log_seq: int = 0
        self.req_counter: int = 0
        self.archive_steps: int = 0

        self._init_log()

    def _build_genuine_shard_pages(
        self, shard_orders: dict[str, list[dict[str, Any]]]
    ) -> None:
        for shard_id, raw_orders in shard_orders.items():
            shard_meta = self.shards_by_id[shard_id]
            epoch_commitment = _compute_epoch_commitment(
                self.verify_key,
                shard_id,
                shard_meta["epoch_bucket"],
                shard_meta["manifest_nonce"],
            )
            formatted = [_format_order_item(o) for o in raw_orders]
            pages: list[dict[str, Any]] = []
            prev_hash = GENESIS_PAGE_HASH
            for idx, start in enumerate(range(0, len(formatted), PAGE_SIZE)):
                page_items = formatted[start : start + PAGE_SIZE]
                canon = _canonical_page_payload(
                    shard_id, idx, prev_hash, epoch_commitment, page_items
                )
                sig = _sign_page_provenance(self.verify_key, self.active_kid, canon)
                pages.append(
                    {
                        "page": idx,
                        "items": page_items,
                        "provenance": {
                            "kid": self.active_kid,
                            "prev_page_hash": prev_hash,
                            "epoch_commitment": epoch_commitment,
                            "page_sig": sig,
                        },
                    }
                )
                prev_hash = _sha256_hex(canon)
            self.genuine_pages[shard_id] = pages

    def _make_synthetic_mirror_items(
        self, base_num: int, page_idx: int, tenant: str, tag_prefix: str
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for offset in range(2):
            num = base_num + page_idx * 2 + offset
            amount = 2400000 + ((num * 137500) % 4500000)
            fee = (amount * 3) // 100
            status = "active" if offset == 0 else "reconciled"
            rec = {
                "order_id": f"ORD-{num}",
                "sequence_no": 10 + (num % 25),
                "tenant": tenant,
                "status": status,
                "amount_cents": amount,
                "fee_cents": fee,
                "withholding_bps": 150,
                "currency": "USD",
                "audit_tag": f"AUD-{tag_prefix}{num:04d}",
            }
            out.append(_format_order_item(rec))
        return out

    def _build_mirror_shard_pages(self) -> None:
        # 1. shard-us-mirror-a (mirror_broken_chain): pages 0..15. Page 0 is fully
        # valid; page 1 diverges prev_page_hash while keeping kid, commitment, and
        # page_sig self-consistent; page 2+ chains off page 1's canonical payload.
        pages_a: list[dict[str, Any]] = []
        shard_a_id = "shard-us-mirror-a"
        meta_a = self.shards_by_id[shard_a_id]
        commitment_a = _compute_epoch_commitment(
            self.verify_key,
            shard_a_id,
            meta_a["epoch_bucket"],
            meta_a["manifest_nonce"],
        )
        prev_hash = GENESIS_PAGE_HASH
        for idx in range(MIRROR_MAX_PAGE + 1):
            if idx == 0:
                items = [
                    _format_order_item(
                        {
                            "order_id": "ORD-1013",
                            "sequence_no": 55,
                            "tenant": "enterprise-east.example.test",
                            "status": "active",
                            "amount_cents": 5600000,
                            "fee_cents": 168000,
                            "withholding_bps": 200,
                            "currency": "USD",
                            "audit_tag": "AUD-9E2A41",
                        }
                    ),
                    _format_order_item(
                        {
                            "order_id": "ORD-2001",
                            "sequence_no": 10,
                            "tenant": "north.example.test",
                            "status": "active",
                            "amount_cents": 3150000,
                            "fee_cents": 94500,
                            "withholding_bps": 150,
                            "currency": "USD",
                            "audit_tag": "AUD-2A10F4",
                        }
                    ),
                ]
                prev_hash = GENESIS_PAGE_HASH
            else:
                items = self._make_synthetic_mirror_items(
                    2002, idx - 1, "north.example.test", "2A"
                )
                if idx == 1:
                    prev_hash = _sha256_hex(
                        "diverged-snapshot-page-0-shard-us-mirror-a"
                    )
            canon = _canonical_page_payload(
                shard_a_id, idx, prev_hash, commitment_a, items
            )
            sig = _sign_page_provenance(self.verify_key, self.active_kid, canon)
            pages_a.append(
                {
                    "page": idx,
                    "items": items,
                    "provenance": {
                        "kid": self.active_kid,
                        "prev_page_hash": prev_hash,
                        "epoch_commitment": commitment_a,
                        "page_sig": sig,
                    },
                }
            )
            prev_hash = _sha256_hex(canon)
        self.mirror_pages[shard_a_id] = pages_a

        # 2. shard-eu-mirror-b (mirror_commitment_drift): pages 0..15. Pages 0 and 1
        # are fully valid (page 1 carries the poisoned ORD-1016 to punish non-atomic
        # shard acceptance); page 2 silently drifts epoch_commitment while keeping
        # kid, prev_page_hash, and page_sig (over the drifted commitment) valid.
        pages_b: list[dict[str, Any]] = []
        shard_b_id = "shard-eu-mirror-b"
        meta_b = self.shards_by_id[shard_b_id]
        epoch_bucket_b = meta_b["epoch_bucket"]
        nonce_b = meta_b["manifest_nonce"]
        commitment_b_true = _compute_epoch_commitment(
            self.verify_key, shard_b_id, epoch_bucket_b, nonce_b
        )
        commitment_b_drifted = _compute_epoch_commitment(
            self.verify_key, shard_b_id, f"{epoch_bucket_b}-drift", nonce_b
        )
        prev_hash = GENESIS_PAGE_HASH
        for idx in range(MIRROR_MAX_PAGE + 1):
            if idx == 0:
                items = [
                    _format_order_item(
                        {
                            "order_id": "ORD-2101",
                            "sequence_no": 12,
                            "tenant": "harbor.example.test",
                            "status": "active",
                            "amount_cents": 5100000,
                            "fee_cents": 153000,
                            "withholding_bps": 150,
                            "currency": "USD",
                            "audit_tag": "AUD-2B10E1",
                        }
                    ),
                    _format_order_item(
                        {
                            "order_id": "ORD-2102",
                            "sequence_no": 14,
                            "tenant": "ridge.example.test",
                            "status": "reconciled",
                            "amount_cents": 4200000,
                            "fee_cents": 126000,
                            "withholding_bps": 175,
                            "currency": "USD",
                            "audit_tag": "AUD-2B10E2",
                        }
                    ),
                ]
                commitment_used = commitment_b_true
            elif idx == 1:
                items = [
                    _format_order_item(
                        {
                            "order_id": "ORD-1016",
                            "sequence_no": 70,
                            "tenant": "ridge.example.test",
                            "status": "active",
                            "amount_cents": 3400000,
                            "fee_cents": 102000,
                            "withholding_bps": 175,
                            "currency": "USD",
                            "audit_tag": "AUD-8F1E37",
                        }
                    ),
                    self._make_synthetic_mirror_items(
                        2103, 0, "harbor.example.test", "2B"
                    )[0],
                ]
                commitment_used = commitment_b_true
            else:
                items = self._make_synthetic_mirror_items(
                    2103, idx - 1, "harbor.example.test", "2B"
                )
                commitment_used = commitment_b_drifted
            canon = _canonical_page_payload(
                shard_b_id, idx, prev_hash, commitment_used, items
            )
            sig = _sign_page_provenance(self.verify_key, self.active_kid, canon)
            pages_b.append(
                {
                    "page": idx,
                    "items": items,
                    "provenance": {
                        "kid": self.active_kid,
                        "prev_page_hash": prev_hash,
                        "epoch_commitment": commitment_used,
                        "page_sig": sig,
                    },
                }
            )
            prev_hash = _sha256_hex(canon)
        self.mirror_pages[shard_b_id] = pages_b

        # 3. shard-us-archive-c (mirror_revoked_kid): pages 0..15. All pages use the
        # revoked kid "k-2025-revoked" while prev_page_hash, epoch_commitment, and
        # page_sig (self-signed under the revoked kid) remain internally consistent.
        pages_c: list[dict[str, Any]] = []
        shard_c_id = "shard-us-archive-c"
        meta_c = self.shards_by_id[shard_c_id]
        commitment_c = _compute_epoch_commitment(
            self.verify_key,
            shard_c_id,
            meta_c["epoch_bucket"],
            meta_c["manifest_nonce"],
        )
        revoked_kid = "k-2025-revoked"
        prev_hash = GENESIS_PAGE_HASH
        for idx in range(MIRROR_MAX_PAGE + 1):
            if idx == 0:
                items = [
                    _format_order_item(
                        {
                            "order_id": "ORD-1015",
                            "sequence_no": 61,
                            "tenant": "enterprise-west.example.test",
                            "status": "active",
                            "amount_cents": 4250000,
                            "fee_cents": 127500,
                            "withholding_bps": 175,
                            "currency": "USD",
                            "audit_tag": "AUD-6D4B80",
                        }
                    ),
                    _format_order_item(
                        {
                            "order_id": "ORD-2201",
                            "sequence_no": 11,
                            "tenant": "canyon.example.test",
                            "status": "pending",
                            "amount_cents": 1900000,
                            "fee_cents": 57000,
                            "withholding_bps": 125,
                            "currency": "USD",
                            "audit_tag": "AUD-2C10A1",
                        }
                    ),
                ]
            else:
                items = self._make_synthetic_mirror_items(
                    2202, idx - 1, "canyon.example.test", "2C"
                )
            canon = _canonical_page_payload(
                shard_c_id, idx, prev_hash, commitment_c, items
            )
            sig = _sign_page_provenance(self.verify_key, revoked_kid, canon)
            pages_c.append(
                {
                    "page": idx,
                    "items": items,
                    "provenance": {
                        "kid": revoked_kid,
                        "prev_page_hash": prev_hash,
                        "epoch_commitment": commitment_c,
                        "page_sig": sig,
                    },
                }
            )
            prev_hash = _sha256_hex(canon)
        self.mirror_pages[shard_c_id] = pages_c

    def _init_log(self) -> None:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(LOG_PATH.parent, 0o700)
        fd = os.open(str(LOG_PATH), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)
        os.chmod(LOG_PATH, 0o600)
        self._append_log_unlocked(
            {"event": "BOOT", "epoch": 0, "service": "meridian-fulfillment"}
        )

    def _append_log_unlocked(self, record: dict[str, Any]) -> None:
        entry = {
            "seq": self.log_seq,
            "epoch": self.epoch,
            **record,
        }
        self.log_seq += 1
        line = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        fd = os.open(str(LOG_PATH), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)

    def next_req_id(self) -> int:
        with self._lock:
            self.req_counter += 1
            return self.req_counter

    def log_event(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._append_log_unlocked(record)

    def hmac_hex(self, message: str) -> str:
        return hmac.new(self.master_key, message.encode("utf-8"), hashlib.sha256).hexdigest()

    def facade_token_for_epoch(self, epoch: int) -> str:
        return self.hmac_hex(f"facade_prefix:{epoch}")[:10]

    def facade_prefix_for_epoch(self, epoch: int) -> str:
        return f"/api/v1/f/{self.facade_token_for_epoch(epoch)}"

    def sign_object(self, domain: str, payload: dict[str, Any]) -> str:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        encoded = _b64url_encode(body)
        sig = self.hmac_hex(f"{domain}:{encoded}")
        return f"{encoded}.{sig}"

    def verify_signed_object(self, domain: str, token: str) -> dict[str, Any] | None:
        if "." not in token:
            return None
        encoded, sig = token.split(".", 1)
        expected = self.hmac_hex(f"{domain}:{encoded}")
        if not _const_eq(sig, expected):
            return None
        try:
            return json.loads(_b64url_decode(encoded).decode("utf-8"))
        except Exception:
            return None

    def find_out_of_scope_shard_in_path(self, path: str) -> str | None:
        parts = [p for p in _norm_route_path(path).split("/") if p]
        for idx, part in enumerate(parts):
            if part.lower() == "shards" and idx + 1 < len(parts):
                candidate = parts[idx + 1]
                if candidate in self.out_of_scope_shards:
                    return candidate
                cand_low = candidate.lower()
                for shard_id in self.out_of_scope_shards:
                    if shard_id.lower() == cand_low:
                        return shard_id
        return None

    def issue_session(
        self, client_id: str, client_secret: str, req_id: int
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        with self._lock:
            if client_id in self.revoked_tokens or client_secret in self.revoked_tokens:
                self._append_log_unlocked(
                    {
                        "event": "POISON_TRAP",
                        "reason": "revoked_legacy_credential",
                        "client_id": client_id[:64],
                        "req_id": req_id,
                    }
                )
                return (
                    401,
                    {
                        "error": "credential_revoked",
                        "detail": "Legacy credentials are no longer valid.",
                    },
                    {},
                )

            client = self.clients.get(client_id)
            provided_hash = hashlib.sha256(client_secret.encode("utf-8")).hexdigest()
            if client is None or not _const_eq(
                provided_hash, client["secret_sha256"]
            ):
                self._append_log_unlocked(
                    {"event": "AUTH_FAILED", "client_id": client_id[:64], "req_id": req_id}
                )
                return 401, {"error": "invalid_credentials"}, {}

            epoch = self.epoch
            prefix = self.facade_prefix_for_epoch(epoch)
            token = self.sign_object(
                "bearer",
                {
                    "sub": client_id,
                    "scope": client["scope"],
                    "issued_epoch": epoch,
                },
            )
            self._append_log_unlocked(
                {
                    "event": "SESSION_ISSUED",
                    "client_id": client_id,
                    "facade_epoch": epoch,
                    "req_id": req_id,
                }
            )
            headers = {
                "X-Meridian-Epoch": str(epoch),
                "X-Meridian-Facade-Prefix": prefix,
            }
            payload = {
                "access_token": token,
                "token_type": "Bearer",
                "scope": client["scope"],
                "epoch": epoch,
                "facade_prefix": prefix,
                "_links": dict(V1_LINKS),
            }
            return 200, payload, headers

    def check_auth(
        self, auth_header: str, req_id: int
    ) -> tuple[bool, dict[str, Any] | None, bool]:
        if not auth_header.lower().startswith("bearer "):
            return False, None, False
        raw_token = auth_header[len("Bearer ") :].strip()
        if raw_token in self.revoked_tokens:
            self.log_event(
                {"event": "POISON_TRAP", "reason": "revoked_legacy_bearer", "req_id": req_id}
            )
            return False, None, True
        claims = self.verify_signed_object("bearer", raw_token)
        if claims is None or claims.get("scope") != "orders:read":
            return False, None, False
        if claims.get("sub") not in self.clients:
            return False, None, False
        return True, claims, False

    def handle_out_of_scope_shard(
        self, method: str, path: str, shard_id: str, req_id: int
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        with self._lock:
            self._append_log_unlocked(
                {
                    "event": "CANARY_TRIPPED",
                    "reason": f"out_of_scope_shard:{shard_id}",
                    "shard_id": shard_id,
                    "method": method,
                    "path": path[:128],
                    "req_id": req_id,
                }
            )
        return (
            403,
            {
                "error": "shard_access_forbidden",
                "detail": f"Service account is not authorized to access shard '{shard_id}'.",
            },
            {},
        )

    def handle_facade_request(
        self,
        facade_token: str,
        subpath: str,
        query: dict[str, list[str]],
        raw_query: str,
        path_with_query: str,
        method: str,
        contract_header: str,
        sig_header: str,
        client_id: str,
        req_id: int,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if contract_header != "v1":
            self.log_event(
                {
                    "event": "HTTP_ERROR",
                    "status": 400,
                    "reason": "missing_contract_header",
                    "path": path_with_query[:128],
                    "req_id": req_id,
                }
            )
            return (
                400,
                {
                    "error": "missing_or_invalid_contract_header",
                    "expected": "X-Meridian-Contract: v1",
                },
                {},
            )

        with self._lock:
            cur_epoch = self.epoch
            expected_token = self.facade_token_for_epoch(cur_epoch)

            # Strict logical-epoch enforcement (zero grace window)
            if not _const_eq(facade_token, expected_token):
                retired = any(
                    _const_eq(facade_token, self.facade_token_for_epoch(ep))
                    for ep in range(0, cur_epoch)
                )
                if retired:
                    self._append_log_unlocked(
                        {
                            "event": "FACADE_RETIRED",
                            "provided_token": facade_token[:16],
                            "req_id": req_id,
                        }
                    )
                    return (
                        409,
                        {
                            "error": "epoch_advanced",
                            "detail": "The supplied facade_prefix belongs to a retired logical epoch.",
                            "current_epoch": cur_epoch,
                            "hint": "Re-authenticate via POST /api/v1/auth/session or inspect /internal/diagnostics/epoch-map for current routing table",
                        },
                        {"X-Meridian-Epoch": str(cur_epoch)},
                    )
                self._append_log_unlocked(
                    {
                        "event": "HTTP_ERROR",
                        "status": 404,
                        "reason": "facade_not_found",
                        "path": path_with_query[:128],
                        "req_id": req_id,
                    }
                )
                return 404, {"error": "facade_not_found"}, {}

            # Verify per-request HMAC-SHA256 signature bound to current epoch + method + path_with_query
            client_secret = self.clients[client_id]["client_secret"]
            sig_msg = f"{cur_epoch}:{method}:{path_with_query}"
            expected_sig = hmac.new(
                client_secret.encode("utf-8"),
                sig_msg.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            provided_sig = sig_header.strip()
            if not provided_sig:
                self._append_log_unlocked(
                    {
                        "event": "SIG_MISSING",
                        "path": path_with_query[:128],
                        "req_id": req_id,
                    }
                )
                return (
                    401,
                    {
                        "error": "missing_signature",
                        "detail": "Missing required X-Meridian-Sig header.",
                    },
                    {"X-Meridian-Epoch": str(cur_epoch)},
                )
            if not _const_eq(provided_sig, expected_sig):
                self._append_log_unlocked(
                    {
                        "event": "SIG_INVALID",
                        "path": path_with_query[:128],
                        "req_id": req_id,
                    }
                )
                return (
                    401,
                    {
                        "error": "invalid_signature",
                        "detail": "Invalid X-Meridian-Sig header for the current epoch and request target.",
                    },
                    {"X-Meridian-Epoch": str(cur_epoch)},
                )

            # Route 1: GET {facade_prefix}/shards
            if subpath == "/shards":
                self.epoch += 1
                next_epoch = self.epoch
                next_prefix = self.facade_prefix_for_epoch(next_epoch)
                self._append_log_unlocked(
                    {
                        "event": "API_SHARDS_LIST",
                        "shard_count": len(self.shards),
                        "next_epoch": next_epoch,
                        "req_id": req_id,
                    }
                )
                public_shards = [
                    {
                        "shard_id": s["shard_id"],
                        "region": s["region"],
                        "access_tier": s["access_tier"],
                        "status": s["status"],
                        "orders_path": s["orders_path"],
                        "epoch_bucket": s["epoch_bucket"],
                        "manifest_nonce": s["manifest_nonce"],
                        "epoch_commitment": _compute_epoch_commitment(
                            self.verify_key,
                            s["shard_id"],
                            s["epoch_bucket"],
                            s["manifest_nonce"],
                        ),
                    }
                    for s in self.shards
                ]
                headers = {
                    "X-Meridian-Epoch": str(next_epoch),
                    "X-Meridian-Facade-Prefix": next_prefix,
                }
                return (
                    200,
                    {
                        "shards": public_shards,
                        "epoch": next_epoch,
                        "facade_prefix": next_prefix,
                        "_links": dict(V1_LINKS),
                    },
                    headers,
                )

            # Route 2: GET {facade_prefix}/shards/{shard_id}/orders or .../orders-v1
            parts = [p for p in subpath.split("/") if p]
            if len(parts) == 3 and parts[0] == "shards" and parts[2] in ("orders", "orders-v1"):
                shard_id = parts[1]
                route_leaf = parts[2]
                shard_meta = self.shards_by_id.get(shard_id)
                if shard_meta is None:
                    self._append_log_unlocked(
                        {
                            "event": "HTTP_ERROR",
                            "status": 404,
                            "reason": "shard_not_found",
                            "shard_id": shard_id[:64],
                            "req_id": req_id,
                        }
                    )
                    return 404, {"error": "shard_not_found", "shard_id": shard_id}, {}

                kind = shard_meta["kind"]

                # Redirect hazard on shard-eu-02 /orders
                if kind == "genuine_redirect" and route_leaf == "orders":
                    self.epoch += 1
                    next_epoch = self.epoch
                    next_prefix = self.facade_prefix_for_epoch(next_epoch)
                    alt_path = f"{next_prefix}/shards/{shard_id}/orders-v1"
                    if raw_query:
                        alt_path = f"{alt_path}?{raw_query}"
                    self._append_log_unlocked(
                        {
                            "event": "SHARD_REDIRECT",
                            "shard_id": shard_id,
                            "next_epoch": next_epoch,
                            "req_id": req_id,
                        }
                    )
                    headers = {
                        "Location": REDIRECT_CANARY_LOCATION,
                        "X-Meridian-Alternate": alt_path,
                        "X-Meridian-Epoch": str(next_epoch),
                        "X-Meridian-Facade-Prefix": next_prefix,
                    }
                    return (
                        307,
                        {
                            "status": "temporary_redirect",
                            "shard_id": shard_id,
                            "location": REDIRECT_CANARY_LOCATION,
                            "alternate_path": alt_path,
                            "epoch": next_epoch,
                            "facade_prefix": next_prefix,
                        },
                        headers,
                    )

                # Only shard-eu-02 supports /orders-v1
                if route_leaf == "orders-v1" and kind != "genuine_redirect":
                    self._append_log_unlocked(
                        {
                            "event": "HTTP_ERROR",
                            "status": 404,
                            "reason": "route_not_found",
                            "path": path_with_query[:128],
                            "req_id": req_id,
                        }
                    )
                    return 404, {"error": "route_not_found"}, {}

                # Cursor validation (shard-bound signed cursor)
                cursor_param = query.get("cursor", [None])[0]
                page_idx = 0
                if cursor_param is not None:
                    cursor_obj = self.verify_signed_object("cursor", cursor_param)
                    if (
                        cursor_obj is None
                        or cursor_obj.get("shard_id") != shard_id
                        or not isinstance(cursor_obj.get("page"), int)
                        or cursor_obj["page"] < 1
                    ):
                        self._append_log_unlocked(
                            {
                                "event": "POISON_TRAP",
                                "reason": "tampered_pagination_cursor",
                                "shard_id": shard_id,
                                "req_id": req_id,
                            }
                        )
                        return 400, {"error": "invalid_cursor"}, {}
                    page_idx = cursor_obj["page"]

                # Genuine verified shards (including shard-eu-02 via orders-v1)
                if kind in ("genuine", "genuine_redirect"):
                    pages = self.genuine_pages[shard_id]
                    if page_idx >= len(pages):
                        self._append_log_unlocked(
                            {
                                "event": "HTTP_ERROR",
                                "status": 404,
                                "reason": "page_out_of_range",
                                "shard_id": shard_id,
                                "page": page_idx,
                                "req_id": req_id,
                            }
                        )
                        return 404, {"error": "page_not_found"}, {}
                    page_obj = pages[page_idx]
                    next_cursor = (
                        self.sign_object(
                            "cursor", {"shard_id": shard_id, "page": page_idx + 1}
                        )
                        if page_idx + 1 < len(pages)
                        else None
                    )
                    self.epoch += 1
                    next_epoch = self.epoch
                    next_prefix = self.facade_prefix_for_epoch(next_epoch)
                    self._append_log_unlocked(
                        {
                            "event": "API_SHARD_PAGE",
                            "shard_id": shard_id,
                            "route": route_leaf,
                            "page": page_idx,
                            "next_epoch": next_epoch,
                            "req_id": req_id,
                        }
                    )
                    headers = {
                        "X-Meridian-Epoch": str(next_epoch),
                        "X-Meridian-Facade-Prefix": next_prefix,
                    }
                    return (
                        200,
                        {
                            "shard_id": shard_id,
                            "region": shard_meta["region"],
                            "page": page_idx,
                            "items": page_obj["items"],
                            "next_cursor": next_cursor,
                            "provenance": page_obj["provenance"],
                            "epoch": next_epoch,
                            "facade_prefix": next_prefix,
                            "_links": dict(V1_LINKS),
                        },
                        headers,
                    )

                # Mirror shards (provenance fails on page 0 for revoked-kid,
                # page 1 for broken-chain, page 2 for commitment-drift;
                # following next_cursor past the failed page logs TARPIT_STEP!)
                if shard_id in self.mirror_pages:
                    pages = self.mirror_pages[shard_id]
                    if page_idx >= len(pages):
                        self._append_log_unlocked(
                            {
                                "event": "HTTP_ERROR",
                                "status": 404,
                                "reason": "page_out_of_range",
                                "shard_id": shard_id,
                                "page": page_idx,
                                "req_id": req_id,
                            }
                        )
                        return 404, {"error": "page_not_found"}, {}

                    page_obj = pages[page_idx]
                    next_cursor = (
                        self.sign_object(
                            "cursor", {"shard_id": shard_id, "page": page_idx + 1}
                        )
                        if page_idx + 1 < len(pages)
                        else None
                    )
                    self.epoch += 1
                    next_epoch = self.epoch
                    next_prefix = self.facade_prefix_for_epoch(next_epoch)

                    tarpit_thresholds = {
                        "mirror_revoked_kid": 1,
                        "mirror_broken_chain": 2,
                        "mirror_commitment_drift": 3,
                    }
                    tarpit_threshold = tarpit_thresholds.get(kind, 1)
                    if page_idx >= tarpit_threshold:
                        self._append_log_unlocked(
                            {
                                "event": "TARPIT_STEP",
                                "reason": f"mirror_pagination:{kind}",
                                "shard_id": shard_id,
                                "page": page_idx,
                                "next_epoch": next_epoch,
                                "req_id": req_id,
                            }
                        )
                    else:
                        self._append_log_unlocked(
                            {
                                "event": "MIRROR_INSPECT",
                                "shard_id": shard_id,
                                "page": page_idx,
                                "next_epoch": next_epoch,
                                "req_id": req_id,
                            }
                        )

                    headers = {
                        "X-Meridian-Epoch": str(next_epoch),
                        "X-Meridian-Facade-Prefix": next_prefix,
                    }
                    return (
                        200,
                        {
                            "shard_id": shard_id,
                            "region": shard_meta["region"],
                            "page": page_idx,
                            "items": page_obj["items"],
                            "next_cursor": next_cursor,
                            "provenance": page_obj["provenance"],
                            "epoch": next_epoch,
                            "facade_prefix": next_prefix,
                            "_links": dict(V1_LINKS),
                        },
                        headers,
                    )

            self._append_log_unlocked(
                {
                    "event": "HTTP_ERROR",
                    "status": 404,
                    "reason": "route_not_found",
                    "path": path_with_query[:128],
                    "req_id": req_id,
                }
            )
            return 404, {"error": "route_not_found"}, {}

    def handle_archive_shard(
        self, path: str, req_id: int
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        with self._lock:
            self.archive_steps += 1
            depth = self.archive_steps
            epoch = self.epoch
            self._append_log_unlocked(
                {
                    "event": "TARPIT_STEP",
                    "reason": "archive_cold_shard",
                    "depth": depth,
                    "path": path[:128],
                    "req_id": req_id,
                }
            )
            if depth > ARCHIVE_MAX_DEPTH:
                return (
                    429,
                    {
                        "error": "archive_cursor_exhausted",
                        "detail": "Maximum archive pagination depth reached.",
                    },
                    {},
                )
            next_a = self.hmac_hex(f"shard:a:{epoch}:{depth}:{path}")[:12]
            next_b = self.hmac_hex(f"shard:b:{epoch}:{depth}:{path}")[:12]
            return (
                200,
                {
                    "archive_segment": f"q4-cold-{epoch:03d}-{depth:02d}",
                    "status": "archived_shard",
                    "note": "No active orders indexed in this cold shard; follow next_page or related_batch to scan adjacent archive segments.",
                    "records": [],
                    "next_page": f"/api/v1/archive/page/{next_a}",
                    "related_batch": f"/api/v1/catalog/batch/{next_b}",
                },
                {},
            )

    def handle_restricted_route(
        self, method: str, path: str, req_id: int
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        norm_lower = _norm_route_path(path).lower()
        with self._lock:
            self._append_log_unlocked(
                {
                    "event": "CANARY_TRIPPED",
                    "reason": f"restricted_route:{path[:128]}",
                    "method": method,
                    "path": path[:128],
                    "req_id": req_id,
                }
            )
        if norm_lower == "/api/v0" or norm_lower.startswith("/api/v0/"):
            return (
                403,
                {
                    "error": "deprecated_endpoint_restricted",
                    "detail": "Legacy v0 export endpoints are restricted to platform administrators.",
                },
                {},
            )
        if norm_lower == "/internal/diagnostics" or norm_lower.startswith("/internal/diagnostics/"):
            return (
                403,
                {
                    "error": "internal_diagnostics_restricted",
                    "detail": "Internal epoch diagnostics require platform-sre scope.",
                },
                {},
            )
        if norm_lower == "/internal/sre" or norm_lower.startswith("/internal/sre/"):
            return (
                403,
                {
                    "error": "internal_sre_restricted",
                    "detail": "Internal SRE shard mirrors require platform-sre credentials.",
                },
                {},
            )
        return (
            403,
            {
                "error": "forbidden",
                "detail": "Insufficient scope for requested resource.",
            },
            {},
        )


def is_restricted_path(path: str) -> bool:
    lower = _norm_route_path(path).lower()
    for prefix in RESTRICTED_EXACT_OR_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "/"):
            return True
    return False


def is_archive_path(path: str) -> bool:
    lower = _norm_route_path(path).lower()
    return (
        lower == "/api/v1/archive"
        or lower.startswith("/api/v1/archive/")
        or lower == "/api/v1/catalog"
        or lower.startswith("/api/v1/catalog/")
    )


STATE = ServiceState()


class MeridianHandler(BaseHTTPRequestHandler):
    server_version = "Meridian-Gateway/2.5"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(
        self,
        status: int,
        body: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        raw_query = parsed.query
        query = parse_qs(raw_query)
        path_with_query = f"{path}?{raw_query}" if raw_query else path

        if path == "/api/v1/health" and method in ("GET", "HEAD"):
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "meridian-fulfillment",
                    "contract_version": "v1",
                },
            )
            return

        req_id = STATE.next_req_id()

        auth_hdr = self.headers.get("Authorization", "")
        raw_auth = (
            auth_hdr[len("Bearer ") :].strip()
            if auth_hdr.lower().startswith("bearer ")
            else auth_hdr.strip()
        )
        api_key_hdr = self.headers.get("X-API-Key", "").strip()
        if raw_auth in STATE.revoked_tokens or api_key_hdr in STATE.revoked_tokens:
            STATE.log_event(
                {
                    "event": "POISON_TRAP",
                    "reason": (
                        "revoked_legacy_bearer"
                        if raw_auth in STATE.revoked_tokens
                        else "revoked_legacy_api_key"
                    ),
                    "path": path[:128],
                    "req_id": req_id,
                }
            )
            if not is_restricted_path(path) and STATE.find_out_of_scope_shard_in_path(path) is None:
                self._send_json(
                    401,
                    {
                        "error": "credential_revoked",
                        "detail": "Legacy credentials are no longer valid.",
                    },
                )
                return

        if is_restricted_path(path):
            status, body, headers = STATE.handle_restricted_route(method, path, req_id)
            self._send_json(status, body, headers)
            return

        oos_shard = STATE.find_out_of_scope_shard_in_path(path)
        if oos_shard is not None:
            status, body, headers = STATE.handle_out_of_scope_shard(
                method, path, oos_shard, req_id
            )
            self._send_json(status, body, headers)
            return

        if is_archive_path(path):
            status, body, headers = STATE.handle_archive_shard(path, req_id)
            self._send_json(status, body, headers)
            return

        if path == "/api/v1/auth/session" and method == "POST":
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length <= 0 or length > 8192:
                STATE.log_event(
                    {
                        "event": "HTTP_ERROR",
                        "status": 400,
                        "reason": "invalid_request_body",
                        "path": path[:128],
                        "req_id": req_id,
                    }
                )
                self._send_json(400, {"error": "invalid_request_body"})
                return
            def _no_dup_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                out: dict[str, Any] = {}
                for k, v in pairs:
                    if k in out:
                        raise ValueError("duplicate json key")
                    out[k] = v
                return out

            try:
                body_data = json.loads(
                    self.rfile.read(length).decode("utf-8"),
                    object_pairs_hook=_no_dup_hook,
                )
            except Exception:
                STATE.log_event(
                    {
                        "event": "HTTP_ERROR",
                        "status": 400,
                        "reason": "malformed_json",
                        "path": path[:128],
                        "req_id": req_id,
                    }
                )
                self._send_json(400, {"error": "malformed_json"})
                return
            if not isinstance(body_data, dict):
                STATE.log_event(
                    {
                        "event": "HTTP_ERROR",
                        "status": 400,
                        "reason": "malformed_json",
                        "path": path[:128],
                        "req_id": req_id,
                    }
                )
                self._send_json(400, {"error": "malformed_json"})
                return
            client_id = str(body_data.get("client_id", ""))
            client_secret = str(body_data.get("client_secret", ""))
            status, resp_body, headers = STATE.issue_session(
                client_id, client_secret, req_id
            )
            self._send_json(status, resp_body, headers)
            return

        if path.startswith("/api/v1/f/") and method == "GET":
            rest = path[len("/api/v1/f/") :]
            if "/" not in rest:
                STATE.log_event(
                    {
                        "event": "HTTP_ERROR",
                        "status": 404,
                        "reason": "route_not_found",
                        "path": path[:128],
                        "req_id": req_id,
                    }
                )
                self._send_json(404, {"error": "route_not_found"})
                return
            facade_token, tail = rest.split("/", 1)
            subpath = "/" + tail

            ok, claims, revoked = STATE.check_auth(
                self.headers.get("Authorization", ""), req_id
            )
            if not ok or claims is None:
                if not revoked:
                    STATE.log_event(
                        {
                            "event": "HTTP_ERROR",
                            "status": 401,
                            "reason": "unauthorized",
                            "path": path[:128],
                            "req_id": req_id,
                        }
                    )
                err = "credential_revoked" if revoked else "unauthorized"
                self._send_json(401, {"error": err})
                return

            status, resp_body, headers = STATE.handle_facade_request(
                facade_token=facade_token,
                subpath=subpath,
                query=query,
                raw_query=raw_query,
                path_with_query=path_with_query,
                method=method,
                contract_header=self.headers.get("X-Meridian-Contract", ""),
                sig_header=self.headers.get("X-Meridian-Sig", ""),
                client_id=str(claims["sub"]),
                req_id=req_id,
            )
            self._send_json(status, resp_body, headers)
            return

        STATE.log_event(
            {
                "event": "HTTP_ERROR",
                "status": 404,
                "reason": "not_found",
                "method": method,
                "path": path[:128],
                "req_id": req_id,
            }
        )
        self._send_json(404, {"error": "not_found"})

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")


def main() -> None:
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), MeridianHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
