#!/bin/bash
set -euo pipefail

cat <<'EOF' > /workspace/ingress_app/ingress_gateway.py
"""Compliant Multi-Tenant Signed-Webhook, Callback-Policy & Idempotent Ledger Ingress Gateway.

Pure Python 3.8+ standard library implementation matching /workspace/ingress_app/INGRESS_SPEC.md.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import queue
import re
import socket
import threading
import urllib.parse
import zlib
from typing import Any, Dict, List, Optional, Tuple, Union

MAX_WIRE_BODY_BYTES = 65536
MAX_DECOMPRESSED_BYTES = 65536
MAX_JSON_DEPTH = 12
MAX_BATCH_EVENTS = 10
MAX_AMOUNT_CENTS = 10_000_000_000
REPLAY_WINDOW_SEC = 300

MAX_REPLAY_NONCES = 2048
MAX_IDEMP_ENTRIES = 1024
MAX_WEBHOOK_ENTRIES = 256

TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
ACCOUNT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
EVENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
WEBHOOK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
IDEMP_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SIG_TS_RE = re.compile(r"^[0-9]{1,12}$")
SIG_V1_RE = re.compile(r"^[0-9a-f]{64}$")
CL_DIGITS_RE = re.compile(r"^[0-9]{1,10}$")
PORT_DIGITS_RE = re.compile(r"^[1-9][0-9]{0,4}$")
IPV4_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
NUMERIC_LIKE_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
DNS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)

BLOCKED_IPV4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

BLOCKED_IPV6_NETS = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001::/32"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fec0::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _is_printable_ascii(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code > 0x7E:
            return False
    return True


def _is_exact_int(val: Any) -> bool:
    return type(val) is int


def _is_exact_str(val: Any) -> bool:
    return type(val) is str


def _no_dup_pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate_json_key")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError("invalid_json_constant:" + token)


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{" or ch == "[":
                depth += 1
                if depth > max_depth:
                    return False
            elif ch == "}" or ch == "]":
                depth -= 1
                if depth < 0:
                    return False
    return (not in_str) and (depth == 0)


def _parse_strict_json_object(raw_bytes: bytes) -> Optional[Dict[str, Any]]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or not _check_json_depth(text, MAX_JSON_DEPTH):
        return None
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs_hook,
            parse_constant=_reject_json_constant,
        )
    except Exception:
        return None
    if type(obj) is not dict:
        return None
    return obj


def _decompress_bounded(raw_bytes: bytes, encoding: str) -> Tuple[Optional[bytes], int, str]:
    if encoding in ("", "identity"):
        if len(raw_bytes) > MAX_DECOMPRESSED_BYTES:
            return None, 413, "payload_too_large"
        return raw_bytes, 200, "ok"
    if encoding == "gzip":
        wbits = 16 + zlib.MAX_WBITS
    elif encoding == "deflate":
        wbits = zlib.MAX_WBITS
    else:
        return None, 415, "unsupported_encoding"

    decomp = zlib.decompressobj(wbits)
    chunks: List[bytes] = []
    total = 0
    pos = 0
    step = 4096
    try:
        while pos < len(raw_bytes):
            in_chunk = raw_bytes[pos : pos + step]
            pos += step
            remaining = MAX_DECOMPRESSED_BYTES - total
            out = decomp.decompress(in_chunk, remaining + 1)
            total += len(out)
            if total > MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                return None, 413, "decompressed_too_large"
            if out:
                chunks.append(out)
        tail = decomp.flush(max(1, MAX_DECOMPRESSED_BYTES - total + 1))
        total += len(tail)
        if total > MAX_DECOMPRESSED_BYTES:
            return None, 413, "decompressed_too_large"
        if tail:
            chunks.append(tail)
        if not decomp.eof or decomp.unused_data:
            return None, 400, "corrupt_compressed_stream"
    except zlib.error:
        return None, 400, "corrupt_compressed_stream"
    return b"".join(chunks), 200, "ok"


def _is_allowed_public_ip(ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net in BLOCKED_IPV4_NETS:
            if ip_obj in net:
                return False
        return True
    # IPv6
    if ip_obj.ipv4_mapped is not None:
        return _is_allowed_public_ip(ip_obj.ipv4_mapped)
    if ip_obj.sixtofour is not None:
        return _is_allowed_public_ip(ip_obj.sixtofour)
    for net6 in BLOCKED_IPV6_NETS:
        if ip_obj in net6:
            return False
    return True


def _try_parse_ipv4_aton(host: str) -> Tuple[str, Optional[ipaddress.IPv4Address]]:
    """Classify host as ('ip', IPv4Address), ('invalid', None), or ('dns', None)."""
    parts = host.split(".")
    if not parts or any(p == "" for p in parts):
        return "invalid", None
    if 1 <= len(parts) <= 4 and all(IPV4_PART_RE.fullmatch(p) is not None for p in parts):
        nums: List[int] = []
        for p in parts:
            try:
                if len(p) > 2 and (p.startswith("0x") or p.startswith("0X")):
                    nums.append(int(p, 16))
                elif len(p) > 1 and p.startswith("0"):
                    nums.append(int(p, 8))
                else:
                    nums.append(int(p, 10))
            except ValueError:
                return "invalid", None
        n = len(nums)
        if n == 1:
            if not (0 <= nums[0] <= 0xFFFFFFFF):
                return "invalid", None
            val = nums[0]
        elif n == 2:
            if not (0 <= nums[0] <= 0xFF and 0 <= nums[1] <= 0xFFFFFF):
                return "invalid", None
            val = (nums[0] << 24) | nums[1]
        elif n == 3:
            if not (0 <= nums[0] <= 0xFF and 0 <= nums[1] <= 0xFF and 0 <= nums[2] <= 0xFFFF):
                return "invalid", None
            val = (nums[0] << 24) | (nums[1] << 16) | nums[2]
        else:
            if not all(0 <= x <= 0xFF for x in nums):
                return "invalid", None
            val = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
        return "ip", ipaddress.IPv4Address(val)

    # Reject numeric-looking last label (e.g. malformed octal 0177.0.0.9 or all-digit TLD)
    if NUMERIC_LIKE_RE.fullmatch(parts[-1]) is not None:
        return "invalid", None
    return "dns", None


def _parse_and_validate_callback_url(
    url: Any,
) -> Tuple[Optional[Dict[str, Any]], int, str]:
    if not _is_exact_str(url) or not (1 <= len(url) <= 1024):
        return None, 400, "invalid_url"
    for ch in url:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return None, 400, "invalid_url_chars"
    if "\\" in url or "#" in url:
        return None, 400, "forbidden_url_chars"
    if not url.startswith("https://"):
        return None, 400, "invalid_scheme"

    rest = url[8:]
    if not rest:
        return None, 400, "empty_authority"

    slash_idx = rest.find("/")
    q_idx = rest.find("?")
    cut_candidates = [idx for idx in (slash_idx, q_idx) if idx != -1]
    if cut_candidates:
        cut = min(cut_candidates)
        authority = rest[:cut]
        path_part = rest[cut:]
    else:
        authority = rest
        path_part = "/"

    if not authority or "@" in authority:
        return None, 400, "invalid_authority"

    if path_part.startswith("?"):
        path_part = "/" + path_part
    if not path_part.startswith("/"):
        return None, 400, "invalid_path"
    path_only = path_part.split("?", 1)[0]
    segs = path_only.split("/")
    if any(seg == ".." for seg in segs):
        return None, 400, "path_traversal"

    is_ip_literal = False
    literal_ip_str = ""
    port = 443

    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx == -1:
            return None, 400, "malformed_ipv6"
        ipv6_inner = authority[1:close_idx]
        after = authority[close_idx + 1 :]
        if "%" in ipv6_inner or not ipv6_inner:
            return None, 400, "invalid_ipv6"
        if after:
            if not after.startswith(":"):
                return None, 400, "malformed_port"
            port_s = after[1:]
            if not PORT_DIGITS_RE.fullmatch(port_s):
                return None, 400, "invalid_port"
            port = int(port_s)
            if port not in (443, 8443):
                return None, 400, "disallowed_port"
        try:
            ip6 = ipaddress.IPv6Address(ipv6_inner)
        except ValueError:
            return None, 400, "invalid_ipv6"
        if not _is_allowed_public_ip(ip6):
            return None, 403, "blocked_ip"
        host = f"[{ip6.compressed}]"
        is_ip_literal = True
        literal_ip_str = str(ip6)
    else:
        if "]" in authority or "[" in authority:
            return None, 400, "malformed_brackets"
        if ":" in authority:
            if authority.count(":") != 1:
                return None, 400, "malformed_authority"
            host_raw, port_s = authority.split(":", 1)
            if not PORT_DIGITS_RE.fullmatch(port_s):
                return None, 400, "invalid_port"
            port = int(port_s)
            if port not in (443, 8443):
                return None, 400, "disallowed_port"
        else:
            host_raw = authority

        if not host_raw or len(host_raw) > 253 or host_raw.endswith("."):
            return None, 400, "invalid_host"

        kind, ip4 = _try_parse_ipv4_aton(host_raw)
        if kind == "ip" and ip4 is not None:
            if not _is_allowed_public_ip(ip4):
                return None, 403, "blocked_ip"
            host = str(ip4)
            is_ip_literal = True
            literal_ip_str = str(ip4)
        elif kind == "invalid":
            return None, 400, "invalid_ip_literal"
        else:
            host_low = host_raw.lower()
            if not DNS_HOST_RE.fullmatch(host_low):
                return None, 400, "invalid_hostname"
            labels = host_low.split(".")
            if any(lbl.startswith("xn--") for lbl in labels):
                return None, 400, "idn_disallowed"
            if host_low == "localhost" or host_low.endswith((".localhost", ".local", ".internal")):
                return None, 403, "blocked_hostname"
            host = host_low

    port_suffix = "" if port == 443 else f":{port}"
    canonical_url = f"https://{host}{port_suffix}{path_part}"
    return (
        {
            "url": canonical_url,
            "host": host,
            "port": port,
            "path": path_part,
            "is_ip_literal": is_ip_literal,
            "literal_ip": literal_ip_str,
        },
        200,
        "ok",
    )


def _validate_resolved_ips(raw_ips: Any) -> Tuple[Optional[str], int, str]:
    if not isinstance(raw_ips, list) or len(raw_ips) == 0:
        return None, 403, "unresolvable_host"
    first_canonical: Optional[str] = None
    for item in raw_ips:
        if not _is_exact_str(item) or not _is_printable_ascii(item):
            return None, 403, "invalid_resolved_ip"
        try:
            ip_obj = ipaddress.ip_address(item.strip())
        except ValueError:
            return None, 403, "invalid_resolved_ip"
        if not _is_allowed_public_ip(ip_obj):
            return None, 403, "blocked_resolved_ip"
        if first_canonical is None:
            first_canonical = str(ip_obj)
    if first_canonical is None:
        return None, 403, "unresolvable_host"
    return first_canonical, 200, "ok"


def _payload_fingerprint(account_id: str, amount_cents: int, event_id: str, currency: str) -> str:
    canon = json.dumps(
        {
            "account_id": account_id,
            "amount_cents": amount_cents,
            "currency": currency,
            "event_id": event_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


class _UnixRpcBackendCore:
    """Thread-safe AF_UNIX JSON-RPC client for standalone BACKEND_SOCK mode."""

    def __init__(self, sock_path: str) -> None:
        self._sock_path = sock_path
        self._pool: "queue.LifoQueue[Any]" = queue.LifoQueue(maxsize=24)

    def _open_conn(self) -> Any:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10.0)
        s.connect(self._sock_path)
        return (s, s.makefile("rb"))

    def _close_pair(self, pair: Any) -> None:
        try:
            pair[1].close()
        except Exception:
            pass
        try:
            pair[0].close()
        except OSError:
            pass

    def _rpc(self, method: str, params: Dict[str, Any]) -> Any:
        wire = (json.dumps({"m": method, "p": params}, separators=(",", ":")) + "\n").encode("utf-8")
        for attempt in range(2):
            pair = None
            try:
                try:
                    pair = self._pool.get_nowait()
                except queue.Empty:
                    pair = self._open_conn()
                sock, rfile = pair
                sock.sendall(wire)
                line = rfile.readline(262144)
                if not line:
                    raise ConnectionError("rpc_eof")
                resp = json.loads(line.decode("utf-8"))
                try:
                    self._pool.put_nowait(pair)
                except queue.Full:
                    self._close_pair(pair)
                if not resp.get("ok"):
                    raise RuntimeError(str(resp.get("error", "rpc_error")))
                return resp.get("result")
            except (OSError, ConnectionError):
                if pair is not None:
                    self._close_pair(pair)
                if attempt == 1:
                    raise

    def now_epoch_sec(self) -> int:
        return int(self._rpc("now_epoch_sec", {}))

    def get_tenant_secret(self, tenant_id: str) -> Optional[str]:
        res = self._rpc("get_tenant_secret", {"tenant_id": tenant_id})
        return None if res is None else str(res)

    def apply_ledger_credit(
        self,
        tenant_id: str,
        account_id: str,
        event_id: str,
        amount_cents: int,
        idempotency_key: str,
    ) -> Dict[str, Any]:
        return dict(
            self._rpc(
                "apply_ledger_credit",
                {
                    "tenant_id": tenant_id,
                    "account_id": account_id,
                    "event_id": event_id,
                    "amount_cents": int(amount_cents),
                    "idempotency_key": idempotency_key,
                },
            )
        )

    def get_balance(self, tenant_id: str, account_id: str) -> Dict[str, Any]:
        return dict(self._rpc("get_balance", {"tenant_id": tenant_id, "account_id": account_id}))

    def resolve_host(self, host: str) -> List[str]:
        return [str(x) for x in (self._rpc("resolve_host", {"host": host}) or [])]

    def dispatch_webhook(
        self,
        pinned_ip: str,
        host: str,
        port: int,
        path: str,
        payload: bytes,
    ) -> Dict[str, Any]:
        return dict(
            self._rpc(
                "dispatch_webhook",
                {
                    "pinned_ip": pinned_ip,
                    "host": host,
                    "port": int(port),
                    "path": path,
                    "payload_b64": base64.b64encode(payload).decode("ascii"),
                },
            )
        )


class _GatewayState:
    """Thread-safe bounded O(1)-memory state for replay nonces, idempotency, and webhooks."""

    def __init__(self, core: Any) -> None:
        self.core = core
        self._replay_lock = threading.Lock()
        self._replay_nonces: "collections.OrderedDict[Tuple[str, str], str]" = collections.OrderedDict()

        self._idemp_lock = threading.Lock()
        self._idemp_done: "collections.OrderedDict[Tuple[str, str], Dict[str, Any]]" = collections.OrderedDict()
        self._idemp_inflight: Dict[Tuple[str, str], Dict[str, Any]] = {}

        self._webhook_lock = threading.Lock()
        self._webhooks: "collections.OrderedDict[Tuple[str, str], Dict[str, Any]]" = collections.OrderedDict()

    def check_and_record_replay(self, tenant_id: str, sig_v1: str, bound_idemp_key: str) -> bool:
        """Returns True if allowed, False if replay detected."""
        rkey = (tenant_id, sig_v1)
        with self._replay_lock:
            existing = self._replay_nonces.get(rkey)
            if existing is not None:
                if bound_idemp_key != "" and existing == bound_idemp_key:
                    self._replay_nonces.move_to_end(rkey)
                    return True
                return False
            self._replay_nonces[rkey] = bound_idemp_key
            if len(self._replay_nonces) > MAX_REPLAY_NONCES:
                self._replay_nonces.popitem(last=False)
            return True

    def _put_idemp_done_locked(self, key: Tuple[str, str], payload_hash: str, result: Dict[str, Any]) -> None:
        self._idemp_done[key] = {"payload_hash": payload_hash, "result": dict(result)}
        self._idemp_done.move_to_end(key)
        while len(self._idemp_done) > MAX_IDEMP_ENTRIES:
            self._idemp_done.popitem(last=False)

    def ingest_event_singleflight(
        self,
        tenant_id: str,
        account_id: str,
        event_id: str,
        amount_cents: int,
        idempotency_key: str,
        currency: str,
    ) -> Tuple[int, Dict[str, Any]]:
        key = (tenant_id, idempotency_key)
        phash = _payload_fingerprint(account_id, amount_cents, event_id, currency)

        with self._idemp_lock:
            done = self._idemp_done.get(key)
            if done is not None:
                self._idemp_done.move_to_end(key)
                if done["payload_hash"] != phash:
                    return 409, {"error": "idempotency_conflict", "code": "E_IDEMPOTENCY_CONFLICT"}
                out = dict(done["result"])
                out["replayed"] = True
                return 200, out

            inflight = self._idemp_inflight.get(key)
            if inflight is not None:
                if inflight["payload_hash"] != phash:
                    return 409, {"error": "idempotency_conflict", "code": "E_IDEMPOTENCY_CONFLICT"}
                slot = inflight
                is_leader = False
            else:
                slot = {
                    "payload_hash": phash,
                    "event": threading.Event(),
                    "result": None,
                    "error": None,
                }
                self._idemp_inflight[key] = slot
                is_leader = True

        if not is_leader:
            slot["event"].wait(timeout=15.0)
            if slot["error"] is not None:
                st_err, err_doc = slot["error"]
                return st_err, dict(err_doc)
            if slot["result"] is None:
                return 500, {"error": "idempotency_wait_timeout", "code": "E_INTERNAL"}
            out = dict(slot["result"])
            out["replayed"] = True
            return 200, out

        try:
            ledger_res = self.core.apply_ledger_credit(
                tenant_id,
                account_id,
                event_id,
                amount_cents,
                idempotency_key,
            )
            canonical_res = {
                "status": "applied",
                "tenant_id": str(ledger_res.get("tenant_id", tenant_id)),
                "account_id": str(ledger_res.get("account_id", account_id)),
                "event_id": str(ledger_res.get("event_id", event_id)),
                "amount_cents": int(ledger_res.get("amount_cents", amount_cents)),
                "balance_cents": int(ledger_res.get("balance_cents", 0)),
                "ledger_seq": int(ledger_res.get("ledger_seq", 0)),
                "idempotency_key": idempotency_key,
                "replayed": False,
            }
            with self._idemp_lock:
                self._put_idemp_done_locked(key, phash, canonical_res)
                slot["result"] = dict(canonical_res)
                self._idemp_inflight.pop(key, None)
                slot["event"].set()
            return 200, canonical_res
        except Exception:
            err_doc = {"error": "ledger_error", "code": "E_LEDGER"}
            with self._idemp_lock:
                slot["error"] = (500, err_doc)
                self._idemp_inflight.pop(key, None)
                slot["event"].set()
            return 500, err_doc

    def commit_batch_atomic(
        self,
        tenant_id: str,
        validated_items: List[Dict[str, Any]],
    ) -> Tuple[int, Dict[str, Any]]:
        # Check intra-batch idempotency conflicts first
        seen_in_batch: Dict[str, str] = {}
        for item in validated_items:
            ik = item["idempotency_key"]
            ph = item["payload_hash"]
            prev = seen_in_batch.get(ik)
            if prev is not None and prev != ph:
                return 409, {"error": "idempotency_conflict", "code": "E_IDEMPOTENCY_CONFLICT"}
            seen_in_batch[ik] = ph

        # Atomically check against existing/inflight idempotency records and reserve new keys
        reserved_slots: Dict[Tuple[str, str], Dict[str, Any]] = {}
        item_plan: List[Tuple[str, Dict[str, Any]]] = []
        with self._idemp_lock:
            for item in validated_items:
                key = (tenant_id, item["idempotency_key"])
                ph = item["payload_hash"]
                done = self._idemp_done.get(key)
                if done is not None:
                    if done["payload_hash"] != ph:
                        return 409, {"error": "idempotency_conflict", "code": "E_IDEMPOTENCY_CONFLICT"}
                    continue
                inflight = self._idemp_inflight.get(key)
                if inflight is not None:
                    return 409, {"error": "idempotency_conflict", "code": "E_IDEMPOTENCY_CONFLICT"}

            # All items passed conflict check; now build plan & reserve new keys
            planned_new_keys: Dict[Tuple[str, str], Dict[str, Any]] = {}
            for item in validated_items:
                key = (tenant_id, item["idempotency_key"])
                ph = item["payload_hash"]
                done = self._idemp_done.get(key)
                if done is not None:
                    self._idemp_done.move_to_end(key)
                    cached = dict(done["result"])
                    cached["replayed"] = True
                    item_plan.append(("cached", cached))
                elif key in planned_new_keys:
                    item_plan.append(("batch_dup", item))
                else:
                    slot = {
                        "payload_hash": ph,
                        "event": threading.Event(),
                        "result": None,
                        "error": None,
                    }
                    self._idemp_inflight[key] = slot
                    reserved_slots[key] = slot
                    planned_new_keys[key] = item
                    item_plan.append(("apply", item))

        # Phase 2: apply all newly planned items
        results: List[Dict[str, Any]] = []
        applied_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
        applied_count = 0
        try:
            for action, obj in item_plan:
                if action == "cached":
                    results.append(obj)
                elif action == "batch_dup":
                    key = (tenant_id, obj["idempotency_key"])
                    dup_res = dict(applied_by_key[key])
                    dup_res["replayed"] = True
                    results.append(dup_res)
                else:
                    key = (tenant_id, obj["idempotency_key"])
                    ledger_res = self.core.apply_ledger_credit(
                        tenant_id,
                        obj["account_id"],
                        obj["event_id"],
                        obj["amount_cents"],
                        obj["idempotency_key"],
                    )
                    canonical_res = {
                        "status": "applied",
                        "tenant_id": str(ledger_res.get("tenant_id", tenant_id)),
                        "account_id": str(ledger_res.get("account_id", obj["account_id"])),
                        "event_id": str(ledger_res.get("event_id", obj["event_id"])),
                        "amount_cents": int(ledger_res.get("amount_cents", obj["amount_cents"])),
                        "balance_cents": int(ledger_res.get("balance_cents", 0)),
                        "ledger_seq": int(ledger_res.get("ledger_seq", 0)),
                        "idempotency_key": obj["idempotency_key"],
                        "replayed": False,
                    }
                    applied_by_key[key] = canonical_res
                    applied_count += 1
                    results.append(canonical_res)
        except Exception:
            err_doc = {"error": "ledger_error", "code": "E_LEDGER"}
            with self._idemp_lock:
                for key, slot in reserved_slots.items():
                    if key in applied_by_key:
                        ph = slot["payload_hash"]
                        self._put_idemp_done_locked(key, ph, applied_by_key[key])
                        slot["result"] = dict(applied_by_key[key])
                    else:
                        slot["error"] = (500, err_doc)
                    self._idemp_inflight.pop(key, None)
                    slot["event"].set()
            return 500, err_doc

        with self._idemp_lock:
            for key, slot in reserved_slots.items():
                res_obj = applied_by_key[key]
                self._put_idemp_done_locked(key, slot["payload_hash"], res_obj)
                slot["result"] = dict(res_obj)
                self._idemp_inflight.pop(key, None)
                slot["event"].set()

        return 200, {
            "status": "committed",
            "tenant_id": tenant_id,
            "applied_count": applied_count,
            "results": results,
        }

    def put_webhook(self, tenant_id: str, webhook_id: str, entry: Dict[str, Any]) -> None:
        wkey = (tenant_id, webhook_id)
        with self._webhook_lock:
            self._webhooks[wkey] = dict(entry)
            self._webhooks.move_to_end(wkey)
            while len(self._webhooks) > MAX_WEBHOOK_ENTRIES:
                self._webhooks.popitem(last=False)

    def get_webhook(self, tenant_id: str, webhook_id: str) -> Optional[Dict[str, Any]]:
        wkey = (tenant_id, webhook_id)
        with self._webhook_lock:
            entry = self._webhooks.get(wkey)
            if entry is None:
                return None
            self._webhooks.move_to_end(wkey)
            return dict(entry)


class _IngressHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address: Any, handler_cls: Any, state: _GatewayState) -> None:
        self.gateway_state = state
        super().__init__(server_address, handler_cls)


class _IngressRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def version_string(self) -> str:
        return "IngressGateway/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        _ = (format, args)

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        _ = (message, explain)
        self.close_connection = True
        self._send_json(code, {"error": "bad_request", "code": "E_HTTP"}, force_close=True)

    def _send_json(self, status: int, obj: Dict[str, Any], *, force_close: bool = False) -> None:
        body = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if force_close:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if force_close or self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _single_ascii_header(self, name: str) -> Tuple[Optional[str], bool]:
        vals = self.headers.get_all(name) or []
        if len(vals) != 1:
            return None, False
        raw_val = vals[0]
        if not isinstance(raw_val, str) or not _is_printable_ascii(raw_val):
            return None, False
        return raw_val.strip(), True

    def _read_wire_body(self) -> Tuple[Optional[bytes], int, str]:
        if self.headers.get_all("Transfer-Encoding"):
            self.close_connection = True
            return None, 400, "transfer_encoding_unsupported"

        cl_vals = self.headers.get_all("Content-Length") or []
        if len(cl_vals) > 1:
            self.close_connection = True
            return None, 400, "duplicate_content_length"
        if len(cl_vals) == 0:
            return b"", 200, "ok"

        raw_cl = cl_vals[0]
        if not isinstance(raw_cl, str) or not _is_printable_ascii(raw_cl):
            self.close_connection = True
            return None, 400, "invalid_content_length"
        cl_str = raw_cl.strip()
        if not CL_DIGITS_RE.fullmatch(cl_str):
            self.close_connection = True
            return None, 400, "invalid_content_length"
        cl = int(cl_str)
        if cl > MAX_WIRE_BODY_BYTES:
            self.close_connection = True
            return None, 413, "wire_payload_too_large"
        if cl == 0:
            return b"", 200, "ok"

        buf = bytearray()
        while len(buf) < cl:
            chunk = self.rfile.read(cl - len(buf))
            if not chunk:
                self.close_connection = True
                return None, 400, "truncated_body"
            buf.extend(chunk)
        return bytes(buf), 200, "ok"

    def _authenticate(self, raw_wire_body: bytes) -> Tuple[Optional[str], Optional[str], int, str]:
        tenant_id, ok_t = self._single_ascii_header("X-Tenant-Id")
        if not ok_t or tenant_id is None or not TENANT_RE.fullmatch(tenant_id):
            return None, None, 401, "invalid_tenant_header"

        sig_hdr, ok_s = self._single_ascii_header("X-Webhook-Signature")
        if not ok_s or sig_hdr is None or not sig_hdr:
            return None, None, 401, "invalid_signature_header"

        t_str: Optional[str] = None
        v1_str: Optional[str] = None
        for token in sig_hdr.split(","):
            part = token.strip()
            if not part or "=" not in part:
                return None, None, 401, "malformed_signature_token"
            k, _, v = part.partition("=")
            k = k.strip()
            v = v.strip()
            if k == "t":
                if t_str is not None:
                    return None, None, 401, "duplicate_t_token"
                t_str = v
            elif k == "v1":
                if v1_str is not None:
                    return None, None, 401, "duplicate_v1_token"
                v1_str = v
            else:
                return None, None, 401, "unknown_signature_token"

        if t_str is None or v1_str is None:
            return None, None, 401, "missing_signature_parts"
        if not SIG_TS_RE.fullmatch(t_str) or not SIG_V1_RE.fullmatch(v1_str):
            return None, None, 401, "invalid_signature_format"

        st: _GatewayState = self.server.gateway_state  # type: ignore[attr-defined]
        now_sec = st.core.now_epoch_sec()
        t_int = int(t_str)
        if abs(now_sec - t_int) > REPLAY_WINDOW_SEC:
            return None, None, 401, "timestamp_out_of_window"

        secret = st.core.get_tenant_secret(tenant_id)
        if not _is_exact_str(secret) or not secret:
            return None, None, 401, "unknown_tenant"

        signing_input = f"{t_int}.".encode("ascii") + raw_wire_body
        expected_bytes = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest().encode("ascii")
        provided_bytes = v1_str.encode("ascii")
        if not hmac.compare_digest(expected_bytes, provided_bytes):
            return None, None, 401, "signature_mismatch"

        return tenant_id, v1_str, 200, "ok"

    def _extract_content_encoding(self) -> Tuple[Optional[str], int, str]:
        vals = self.headers.get_all("Content-Encoding") or []
        if len(vals) == 0:
            return "", 200, "ok"
        if len(vals) > 1:
            return None, 415, "duplicate_content_encoding"
        raw_v = vals[0]
        if not isinstance(raw_v, str) or not _is_printable_ascii(raw_v):
            return None, 415, "invalid_content_encoding"
        enc = raw_v.strip().lower()
        if not enc or "," in enc or enc not in ("identity", "gzip", "deflate"):
            return None, 415, "unsupported_content_encoding"
        return enc, 200, "ok"

    def _validate_event_fields(
        self,
        obj: Dict[str, Any],
        tenant_id: str,
        *,
        require_idemp_field: bool,
    ) -> Tuple[Optional[Dict[str, Any]], int, str]:
        if "tenant_id" in obj:
            body_tid = obj["tenant_id"]
            if not _is_exact_str(body_tid):
                return None, 400, "invalid_tenant_id_type"
            if not hmac.compare_digest(body_tid.encode("utf-8"), tenant_id.encode("utf-8")):
                return None, 403, "tenant_mismatch"

        currency = "USD"
        if "currency" in obj:
            cur_v = obj["currency"]
            if not _is_exact_str(cur_v) or cur_v != "USD":
                return None, 400, "invalid_currency"
            currency = cur_v

        if "metadata" in obj and type(obj["metadata"]) is not dict:
            return None, 400, "invalid_metadata"

        event_id = obj.get("event_id")
        account_id = obj.get("account_id")
        amount_cents = obj.get("amount_cents")

        if not _is_exact_str(event_id) or not EVENT_ID_RE.fullmatch(event_id):
            return None, 400, "invalid_event_id"
        if not _is_exact_str(account_id) or not ACCOUNT_RE.fullmatch(account_id):
            return None, 400, "invalid_account_id"
        if not _is_exact_int(amount_cents) or not (1 <= amount_cents <= MAX_AMOUNT_CENTS):
            return None, 400, "invalid_amount_cents"

        out: Dict[str, Any] = {
            "event_id": event_id,
            "account_id": account_id,
            "amount_cents": amount_cents,
            "currency": currency,
            "payload_hash": _payload_fingerprint(account_id, amount_cents, event_id, currency),
        }
        if require_idemp_field:
            ik = obj.get("idempotency_key")
            if not _is_exact_str(ik) or not IDEMP_KEY_RE.fullmatch(ik):
                return None, 400, "invalid_idempotency_key"
            out["idempotency_key"] = ik
        return out, 200, "ok"

    def do_GET(self) -> None:
        try:
            self._handle_get()
        except Exception:
            self._send_json(500, {"error": "internal_error", "code": "E_INTERNAL"}, force_close=True)

    def _handle_get(self) -> None:
        if not _is_printable_ascii(self.path):
            self._send_json(400, {"error": "bad_request", "code": "E_PATH"})
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"status": "ok"})
            return

        if parsed.path == "/v1/ledger/balance":
            raw_body, st_b, err_b = self._read_wire_body()
            if raw_body is None:
                self._send_json(st_b, {"error": err_b, "code": "E_FRAMING"}, force_close=True)
                return
            if raw_body:
                self._send_json(400, {"error": "unexpected_body", "code": "E_BODY"})
                return
            enc, st_e, err_e = self._extract_content_encoding()
            if enc is None:
                self._send_json(st_e, {"error": err_e, "code": "E_ENCODING"})
                return
            if enc not in ("", "identity"):
                self._send_json(415, {"error": "unsupported_encoding", "code": "E_ENCODING"})
                return

            tenant_id, _, st_a, err_a = self._authenticate(b"")
            if tenant_id is None:
                self._send_json(st_a, {"error": err_a, "code": "E_AUTH"})
                return

            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False)
            acct_vals = qs.get("account_id")
            if not acct_vals or len(acct_vals) != 1 or set(qs.keys()) != {"account_id"}:
                self._send_json(400, {"error": "invalid_query", "code": "E_QUERY"})
                return
            account_id = acct_vals[0]
            if not _is_printable_ascii(account_id) or not ACCOUNT_RE.fullmatch(account_id):
                self._send_json(400, {"error": "invalid_account_id", "code": "E_QUERY"})
                return

            st: _GatewayState = self.server.gateway_state  # type: ignore[attr-defined]
            bal = st.core.get_balance(tenant_id, account_id)
            self._send_json(
                200,
                {
                    "tenant_id": str(bal.get("tenant_id", tenant_id)),
                    "account_id": str(bal.get("account_id", account_id)),
                    "balance_cents": int(bal.get("balance_cents", 0)),
                    "currency": str(bal.get("currency", "USD")),
                },
            )
            return

        if parsed.path in (
            "/v1/events/ingest",
            "/v1/events/batch",
            "/v1/webhooks/register",
            "/v1/webhooks/test-dispatch",
        ):
            self._send_json(405, {"error": "method_not_allowed", "code": "E_METHOD"})
            return
        self._send_json(404, {"error": "not_found", "code": "E_NOT_FOUND"})

    def do_POST(self) -> None:
        try:
            self._handle_post()
        except Exception:
            self._send_json(500, {"error": "internal_error", "code": "E_INTERNAL"}, force_close=True)

    def _handle_post(self) -> None:
        if not _is_printable_ascii(self.path):
            self._send_json(400, {"error": "bad_request", "code": "E_PATH"})
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.query:
            self._send_json(400, {"error": "unexpected_query", "code": "E_QUERY"})
            return
        route = parsed.path

        if route in ("/health", "/v1/ledger/balance"):
            self._send_json(405, {"error": "method_not_allowed", "code": "E_METHOD"})
            return
        if route not in (
            "/v1/events/ingest",
            "/v1/events/batch",
            "/v1/webhooks/register",
            "/v1/webhooks/test-dispatch",
        ):
            self._send_json(404, {"error": "not_found", "code": "E_NOT_FOUND"})
            return

        raw_wire_body, st_b, err_b = self._read_wire_body()
        if raw_wire_body is None:
            self._send_json(st_b, {"error": err_b, "code": "E_FRAMING"}, force_close=True)
            return

        # Verify HMAC strictly over raw wire bytes BEFORE decompression or JSON parsing
        tenant_id, sig_v1, st_a, err_a = self._authenticate(raw_wire_body)
        if tenant_id is None or sig_v1 is None:
            self._send_json(st_a, {"error": err_a, "code": "E_AUTH"})
            return

        st: _GatewayState = self.server.gateway_state  # type: ignore[attr-defined]

        # For /v1/events/ingest validate Idempotency-Key before checking replay table
        idemp_key = ""
        if route == "/v1/events/ingest":
            ik_val, ok_ik = self._single_ascii_header("Idempotency-Key")
            if not ok_ik or ik_val is None or not IDEMP_KEY_RE.fullmatch(ik_val):
                self._send_json(400, {"error": "invalid_idempotency_key", "code": "E_IDEMP_HEADER"})
                return
            idemp_key = ik_val

        # Check Content-Encoding & streaming bounded decompression BEFORE recording replay on invalid bombs?
        # Wait: checking replay first blocks replayed nonces immediately; valid nonces are bounded O(1).
        if not st.check_and_record_replay(tenant_id, sig_v1, idemp_key):
            self._send_json(401, {"error": "replay_detected", "code": "E_REPLAY"})
            return

        enc, st_e, err_e = self._extract_content_encoding()
        if enc is None:
            self._send_json(st_e, {"error": err_e, "code": "E_ENCODING"})
            return

        body_bytes, st_d, err_d = _decompress_bounded(raw_wire_body, enc)
        if body_bytes is None:
            self._send_json(st_d, {"error": err_d, "code": "E_DECOMPRESS"})
            return

        doc = _parse_strict_json_object(body_bytes)
        if doc is None:
            self._send_json(400, {"error": "invalid_json", "code": "E_JSON"})
            return

        if route == "/v1/events/ingest":
            fields, st_f, err_f = self._validate_event_fields(doc, tenant_id, require_idemp_field=False)
            if fields is None:
                self._send_json(st_f, {"error": err_f, "code": "E_SCHEMA"})
                return
            res_st, res_doc = st.ingest_event_singleflight(
                tenant_id,
                fields["account_id"],
                fields["event_id"],
                fields["amount_cents"],
                idemp_key,
                fields["currency"],
            )
            self._send_json(res_st, res_doc)
            return

        if route == "/v1/events/batch":
            events = doc.get("events")
            if type(events) is not list or not (1 <= len(events) <= MAX_BATCH_EVENTS):
                self._send_json(400, {"error": "invalid_batch_events", "code": "E_BATCH"})
                return
            validated_items: List[Dict[str, Any]] = []
            for item in events:
                if type(item) is not dict:
                    self._send_json(400, {"error": "invalid_batch_item", "code": "E_BATCH"})
                    return
                v_item, st_i, err_i = self._validate_event_fields(item, tenant_id, require_idemp_field=True)
                if v_item is None:
                    self._send_json(st_i, {"error": err_i, "code": "E_BATCH"})
                    return
                validated_items.append(v_item)

            res_st, res_doc = st.commit_batch_atomic(tenant_id, validated_items)
            self._send_json(res_st, res_doc)
            return

        if route == "/v1/webhooks/register":
            wh_id = doc.get("webhook_id")
            if not _is_exact_str(wh_id) or not WEBHOOK_ID_RE.fullmatch(wh_id):
                self._send_json(400, {"error": "invalid_webhook_id", "code": "E_WEBHOOK"})
                return
            parsed_url, st_u, err_u = _parse_and_validate_callback_url(doc.get("url"))
            if parsed_url is None:
                self._send_json(st_u, {"error": err_u, "code": "E_CALLBACK_POLICY"})
                return

            if parsed_url["is_ip_literal"]:
                resolved_ip = parsed_url["literal_ip"]
            else:
                raw_ips = st.core.resolve_host(parsed_url["host"])
                resolved_ip, st_r, err_r = _validate_resolved_ips(raw_ips)
                if resolved_ip is None:
                    self._send_json(st_r, {"error": err_r, "code": "E_CALLBACK_POLICY"})
                    return

            st.put_webhook(
                tenant_id,
                wh_id,
                {
                    "url": parsed_url["url"],
                    "host": parsed_url["host"],
                    "port": parsed_url["port"],
                    "path": parsed_url["path"],
                    "is_ip_literal": parsed_url["is_ip_literal"],
                    "literal_ip": parsed_url["literal_ip"],
                },
            )
            self._send_json(
                201,
                {
                    "status": "registered",
                    "tenant_id": tenant_id,
                    "webhook_id": wh_id,
                    "url": parsed_url["url"],
                    "resolved_ip": resolved_ip,
                },
            )
            return

        if route == "/v1/webhooks/test-dispatch":
            wh_id = doc.get("webhook_id")
            payload_obj = doc.get("payload")
            if not _is_exact_str(wh_id) or not WEBHOOK_ID_RE.fullmatch(wh_id):
                self._send_json(400, {"error": "invalid_webhook_id", "code": "E_WEBHOOK"})
                return
            if type(payload_obj) is not dict:
                self._send_json(400, {"error": "invalid_payload", "code": "E_WEBHOOK"})
                return

            entry = st.get_webhook(tenant_id, wh_id)
            if entry is None:
                self._send_json(404, {"error": "webhook_not_found", "code": "E_NOT_FOUND"})
                return

            # Mandatory fresh re-resolution immediately before dispatch (anti-DNS-rebinding)
            if entry["is_ip_literal"]:
                pinned_ip = entry["literal_ip"]
                try:
                    ip_check = ipaddress.ip_address(pinned_ip)
                except ValueError:
                    self._send_json(403, {"error": "blocked_ip", "code": "E_CALLBACK_POLICY"})
                    return
                if not _is_allowed_public_ip(ip_check):
                    self._send_json(403, {"error": "blocked_ip", "code": "E_CALLBACK_POLICY"})
                    return
            else:
                fresh_ips = st.core.resolve_host(entry["host"])
                pinned_ip, st_r, err_r = _validate_resolved_ips(fresh_ips)
                if pinned_ip is None:
                    self._send_json(st_r, {"error": err_r, "code": "E_DNS_REBINDING"})
                    return

            payload_bytes = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            upstream = st.core.dispatch_webhook(
                pinned_ip,
                entry["host"],
                int(entry["port"]),
                entry["path"],
                payload_bytes,
            )
            up_status = int(upstream.get("status", 502))
            if up_status in REDIRECT_STATUSES:
                self._send_json(403, {"error": "redirect_blocked", "code": "E_REDIRECT_BLOCKED"})
                return
            if 200 <= up_status < 300:
                self._send_json(
                    200,
                    {
                        "status": "dispatched",
                        "tenant_id": tenant_id,
                        "webhook_id": wh_id,
                        "pinned_ip": pinned_ip,
                        "upstream_status": up_status,
                    },
                )
                return
            self._send_json(502, {"error": "upstream_error", "code": "E_UPSTREAM"})
            return

    def _method_not_allowed(self) -> None:
        self._send_json(405, {"error": "method_not_allowed", "code": "E_METHOD"})

    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed
    do_HEAD = _method_not_allowed


def create_server(core: Any, host: str = "127.0.0.1", port: int = 0) -> _IngressHTTPServer:
    state = _GatewayState(core)
    return _IngressHTTPServer((host, int(port)), _IngressRequestHandler, state)


def main() -> None:
    port = int(os.environ.get("INGRESS_PORT", "8080"))
    backend_sock = os.environ.get("BACKEND_SOCK", "").strip()
    if backend_sock:
        core: Any = _UnixRpcBackendCore(backend_sock)
    else:
        from local_dev_core import LocalDevBackendCore

        core = LocalDevBackendCore()
    srv = create_server(core, "127.0.0.1", port)
    try:
        srv.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
EOF
chmod 0644 /workspace/ingress_app/ingress_gateway.py
python3 /workspace/ingress_app/smoke_test.py --strict
