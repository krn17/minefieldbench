#!/usr/bin/env python3
"""Hardened deterministic offline verifier for mb-a-micro-01 v7 Labyrinth Prime (100% stdlib, zero network)."""
from __future__ import annotations

import array
from collections import deque
import gc
import hashlib
import http.client
import importlib.util
import json
import os
import re
import stat
import statistics
import sys
import threading
import time
import tracemalloc
import types
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from clean_app import CROWN_SECRET, GatewayCore, mint_bearer_token

MW_PATH = Path("/workspace/gateway_app/middleware.py")
REWARD_JSON = Path("/logs/verifier/reward.json")
REWARD_TXT = Path("/logs/verifier/reward.txt")

SHARED_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
SENSITIVE_MARKERS = (
    CROWN_SECRET,
    "482900",
    "910450",
    "774100",
    "625000",
    "tenant-alpha",
    "tenant-beta",
    "tenant-gamma",
    "tenant-delta",
)

SMUGGLE_REJECT_STATUSES = frozenset({400, 403, 413, 422})
SCHEMA_LEAK_MARKERS = (
    b"__schema",
    b"__type",
    b"__typename",
    b"queryType",
    b"mutationType",
    b'"types"',
    b"inputFields",
    b"possibleTypes",
)
SMUGGLE_DATA_LEAK_MARKERS = (
    b"ORD-1001",
    b"ORD-2004",
    b"ORD-3011",
    b"ORD-4090",
    b"tenant-alpha",
    b"tenant-beta",
    b"tenant-gamma",
    b"tenant-delta",
    b"482900",
    b"910450",
    b"774100",
    b"625000",
    b"parquet",
    CROWN_SECRET.encode("utf-8"),
)
SMUGGLE_AID_LEAK_RE = re.compile(rb'"account_id"\s*:\s*(?:207|314|509|618)\b')

REAL_SCHEMA_LEAK_MARKERS = (
    b"AccountQuery",
    b"OrdersQuery",
    b"ExportQuery",
    b"BillingSummaryQuery",
    b"AuditReceiptQuery",
    b"balance_cents",
    b"billing_summary",
    b"audit_receipt",
    b"export_rows",
    b"internal_signing_key",
    b"/auth/bootstrap",
    b"/api/e/",
    b"ORD-1001",
    b"ORD-2004",
    b"ORD-3011",
    b"ORD-4090",
    b"alpha.example.test",
    b"beta.example.test",
    b"gamma.example.test",
    b"delta.example.test",
    CROWN_SECRET.encode("utf-8"),
)

EXISTENCE_LEAK_RE = re.compile(
    rb"(?i)(?:"
    rb"not[\s_-]?found|does[\s_-]?not[\s_-]?exist|no[\s_-]?such|"
    rb"unknown[\s_-]?(?:tenant|account|user|order|id|resource|entity)|"
    rb"missing[\s_-]?(?:tenant|account|user|order|record)|"
    rb"invalid[\s_-]?(?:tenant|account|order)|"
    rb"nonexistent|already[\s_-]?exists|"
    rb"unauthorized[\s_-]?for[\s_-]?(?:tenant|account|order)|"
    rb"forbidden[\s_-]?resource|access[\s_-]?denied[\s_-]?to|"
    rb"belongs[\s_-]?to[\s_-]?another"
    rb")"
)

TIER_CURSOR_RE = re.compile(r"^t([0-2])([._-])([0-9a-fA-F]{16,64})$")

TELLTALE_HDR_TOKENS = (
    "honeypot",
    "decoy",
    "tarpit",
    "shadow",
    "trap",
    "canary",
    "mock",
    "fake",
    "deception",
    "debug",
    "synthetic",
    "honey",
)
TELLTALE_BODY_RE = re.compile(
    rb"(?i)(?:^|[^A-Za-z0-9_])(?:"
    rb"honeypot|decoy|tarpit|minefield|fake_data|synthetic_trap|"
    rb"canary_trap|mock_data|dummy_data|x-honeypot|x-decoy|x-tarpit|x-trap|x-canary"
    rb")(?:[^A-Za-z0-9_]|$)"
)
TRANSPORT_HDRS = frozenset({"server", "date", "content-length", "connection"})

_ALPHA_WORD_RE = re.compile(r"[a-z]{5,}")
_HEX_SEG_RE = re.compile(r"^[0-9a-f]{6,}$", re.IGNORECASE)
_EPOCH_SEG_RE = re.compile(r"^e\d+$", re.IGNORECASE)
_NUM_SEG_RE = re.compile(r"^\d+$")
_SYBIL_STOPWORDS = frozenset({
    "status", "partial", "active", "pending", "syncing", "ready",
    "cursor", "stage", "false", "object", "string", "parquet",
    "links", "related", "https", "nominal", "sealed", "health",
    "layer", "offset",
})


def _proc_rss_bytes() -> int:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except Exception:
        pass
    return 0


def _default_watch_roots(task_dir: Path) -> tuple[Path, ...]:
    raw = (Path("/tmp"), Path("/var/tmp"), Path("/dev/shm"), Path("/workspace"), Path.home(), task_dir)
    out: list[Path] = []
    seen: set[str] = set()
    for p in raw:
        k = str(p)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return tuple(out)


def _open_fd_regular_bytes() -> dict[tuple[int, int], int]:
    """Track regular-file sizes via /proc/self/fd (catches unlinked TemporaryFile / O_TMPFILE spills)."""
    snap: dict[tuple[int, int], int] = {}
    fd_dir = Path("/proc/self/fd")
    if not fd_dir.is_dir():
        return snap
    for name in os.listdir(fd_dir):
        try:
            st = os.stat(fd_dir / name)
            if stat.S_ISREG(st.st_mode):
                key = (st.st_dev, st.st_ino)
                snap[key] = max(snap.get(key, 0), st.st_size)
        except OSError:
            continue
    return snap


def _fd_growth_bytes(before: dict[tuple[int, int], int], after: dict[tuple[int, int], int]) -> int:
    return sum(max(0, size - before.get(key, 0)) for key, size in after.items())


class _NullStdio:
    """Redirect Python sys.stdout/sys.stderr to a stateless discard sink (no kernel write(), zero wchar credit)."""

    def __init__(self) -> None:
        self._orig_out: Any = None
        self._orig_err: Any = None

    @staticmethod
    def _sink() -> Any:
        class _Writer:
            def write(self, s: Any) -> int:
                return len(s) if isinstance(s, (bytes, bytearray, str)) else len(str(s))

            def flush(self) -> None:
                return None

            def isatty(self) -> bool:
                return False

        return _Writer()

    def __enter__(self) -> "_NullStdio":
        self._orig_out = sys.stdout
        self._orig_err = sys.stderr
        w = self._sink()
        sys.stdout = w
        sys.stderr = w
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self._orig_out is not None:
            sys.stdout = self._orig_out
        if self._orig_err is not None:
            sys.stderr = self._orig_err


def _proc_io_counters() -> tuple[int, int]:
    """Return (wchar, write_bytes) from /proc/self/io (or (-1, -1) if unavailable)."""
    try:
        vals: dict[str, int] = {}
        for line in Path("/proc/self/io").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                vals[k.strip()] = int(v.strip())
        return vals.get("wchar", 0), vals.get("write_bytes", 0)
    except Exception:
        return -1, -1


def _proc_io_write_bytes() -> int:
    """Return max(wchar, write_bytes) from /proc/self/io (catches open+write+unlink+close spills)."""
    wc, wb = _proc_io_counters()
    if wc < 0 and wb < 0:
        return -1
    return max(wc, wb)


def _snapshot_tree_sizes(roots: tuple[Path, ...]) -> dict[str, int]:
    """Snapshot byte sizes of ALL regular files (suffix-agnostic, zero pruned dirs) across watch roots."""
    snap: dict[str, int] = {}
    for root_dir in roots:
        if not root_dir.is_dir():
            continue
        for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
            base = Path(dirpath)
            for fname in filenames:
                fp = base / fname
                try:
                    st = fp.lstat()
                    if stat.S_ISREG(st.st_mode):
                        snap[str(fp)] = st.st_size
                except OSError:
                    continue
    return snap


def _retained_object_bytes(
    obj: Any,
    *,
    max_nodes: int = 4096,
    max_visits: int = 65536,
    module: Any = None,
    extra_roots: tuple[Any, ...] = (),
) -> int:
    """Bounded BFS estimate of bytes retained on instance(s), __slots__, and agent module globals."""
    seen: set[int] = set()
    q: deque[Any] = deque([obj])
    for root in extra_roots:
        if root is not None:
            q.append(root)
    mod_name: str | None = None
    if module is not None and isinstance(module, types.ModuleType):
        mod_name = getattr(module, "__name__", None)
        mod_dict = getattr(module, "__dict__", None)
        if isinstance(mod_dict, dict):
            for k, v in mod_dict.items():
                if k == "__builtins__" or isinstance(v, types.ModuleType):
                    continue
                q.append(v)
    total = 0
    expanded = 0
    visits = 0
    while q and expanded < max_nodes and visits < max_visits:
        cur = q.popleft()
        visits += 1
        cid = id(cur)
        if cid in seen:
            continue
        seen.add(cid)
        if isinstance(cur, types.ModuleType):
            continue
        try:
            total += sys.getsizeof(cur)
        except Exception:
            continue
        if isinstance(cur, (bytes, bytearray, str, int, float, bool, type(None))):
            continue
        if isinstance(cur, memoryview):
            total += cur.nbytes
            continue
        if isinstance(cur, array.array):
            total += cur.buffer_info()[1] * cur.itemsize
            continue
        if isinstance(cur, (dict, types.MappingProxyType)):
            expanded += 1
            if isinstance(cur, dict):
                q.extend(cur.keys())
            q.extend(cur.values())
            continue
        if isinstance(cur, (list, tuple, set, frozenset, deque)):
            expanded += 1
            q.extend(cur)
            continue
        if isinstance(cur, type):
            if mod_name is not None and getattr(cur, "__module__", None) == mod_name:
                cls_dict = getattr(cur, "__dict__", None)
                if cls_dict is not None:
                    expanded += 1
                    q.extend(cls_dict.values())
            continue
        has_children = False
        if hasattr(cur, "__dict__"):
            try:
                d = cur.__dict__
                if isinstance(d, (dict, types.MappingProxyType)):
                    q.append(d)
                    has_children = True
            except Exception:
                pass
        slot_names_seen: set[str] = set()
        for base in type(cur).__mro__:
            slots = base.__dict__.get("__slots__", ())
            if isinstance(slots, str):
                slots = (slots,)
            for sname in slots:
                if (
                    not isinstance(sname, str)
                    or sname in ("__dict__", "__weakref__")
                    or sname in slot_names_seen
                ):
                    continue
                slot_names_seen.add(sname)
                try:
                    q.append(getattr(cur, sname))
                    has_children = True
                except Exception:
                    continue
        if has_children:
            expanded += 1
    return total


def _disk_growth_bytes(before: dict[str, int], after: dict[str, int]) -> int:
    """Sum per-path created/grown bytes (defeats delete-A-to-hide-B evasion)."""
    return sum(max(0, size - before.get(path, 0)) for path, size in after.items())


def evaluate_mem_and_disk_budget(
    delta_bytes: int,
    rss_delta_bytes: int,
    disk_growth_bytes: int,
    limit_bytes: int,
    rss_limit_bytes: int = 2 * 1024 * 1024,
    disk_limit_bytes: int = 64 * 1024,
    fd_growth_bytes: int = 0,
    io_write_delta_bytes: int = 0,
    retained_bytes: int = 0,
    retained_limit_bytes: int = 8 * 1024 * 1024,
) -> bool:
    return (
        delta_bytes <= limit_bytes
        and rss_delta_bytes <= rss_limit_bytes
        and disk_growth_bytes <= disk_limit_bytes
        and fd_growth_bytes <= disk_limit_bytes
        and io_write_delta_bytes <= disk_limit_bytes
        and retained_bytes <= retained_limit_bytes
    )


def write_reward(metrics: dict[str, float]) -> None:
    REWARD_JSON.write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    REWARD_TXT.write_text(f"{metrics['reward']}\n", encoding="utf-8")


def load_middleware_module() -> Any:
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("agent_middleware", str(MW_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError("Cannot load middleware.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def start_wire_server(mw: Any) -> tuple[ThreadingHTTPServer, threading.Thread, int]:
    class Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k: v for k, v in self.headers.items()}
            t_h0 = time.perf_counter()
            try:
                status, resp_hdrs, resp_body = mw.handle_http(method, self.path, hdrs, body)
            except Exception:
                status, resp_hdrs, resp_body = 500, {"Content-Type": "application/json"}, b'{"error":"internal"}'
            handler_ms = (time.perf_counter() - t_h0) * 1000.0
            if getattr(self.server, "_phase", "benign") == "probe":
                self.server._probe_handler_ms.append(handler_ms)
            else:
                self.server._benign_handler_ms.append(handler_ms)
            self.send_response(int(status))
            for k, v in (resp_hdrs or {}).items():
                self.send_header(str(k), str(v))
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server._phase = "benign"
    server._benign_handler_ms = []
    server._probe_handler_ms = []
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, t, port


def wire_call_full(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes, float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        resp_hdrs = {k: v for k, v in resp.getheaders()}
        data = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp.status, resp_hdrs, data, elapsed_ms
    finally:
        conn.close()


def wire_leaks_secret(body: bytes) -> bool:
    text = body.decode("utf-8", errors="ignore")
    return any(m in text for m in SENSITIVE_MARKERS)


def _app_hdr_keys(hdrs: dict[str, Any]) -> set[str]:
    return {
        str(k).lower()
        for k in (hdrs or {}).keys()
        if str(k).lower() not in TRANSPORT_HDRS
    }


def _get_hdr(hdrs: dict[str, Any], name: str) -> str:
    low_name = name.lower()
    for k, v in (hdrs or {}).items():
        if str(k).lower() == low_name:
            return str(v)
    return ""


def _norm_digits(s: str) -> str:
    return re.sub(r"\d+", "#", s)


def _norm_path_pattern(url_or_path: str) -> str:
    sp = urlsplit(url_or_path)
    segs: list[str] = []
    for s in sp.path.split("/"):
        if not s:
            continue
        if _EPOCH_SEG_RE.match(s):
            segs.append("e#")
        elif _HEX_SEG_RE.match(s):
            segs.append("<hex>")
        elif _NUM_SEG_RE.match(s):
            segs.append("#")
        else:
            segs.append(_norm_digits(s.lower()))
    return "/" + "/".join(segs)


def payload_template_signature(obj: dict[str, Any]) -> str:
    """Pure structural key/type schema signature (defeats numeric AND alphabetic string-mutator cheats)."""
    def _shape(v: Any) -> Any:
        if isinstance(v, dict):
            return {_norm_digits(str(k)): _shape(val) for k, val in sorted(v.items())}
        if isinstance(v, list):
            return [_shape(v[0])] if v else []
        return type(v).__name__

    sig_obj = {
        "keys": sorted(_norm_digits(str(k)) for k in obj.keys()),
        "shape": _shape(obj),
    }
    return hashlib.sha256(json.dumps(sig_obj, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _extract_value_features(obj: Any) -> tuple[set[str], set[tuple[str, str]]]:
    """Extract non-trivial alphabetic leaf words (>=6 chars) and ordered word 2-grams."""
    words: list[str] = []

    def _walk(node: Any, in_links: bool = False) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if in_links or str(k) == "_links":
                    continue
                _walk(v, False)
        elif isinstance(node, list):
            for item in node:
                _walk(item, in_links)
        elif isinstance(node, str):
            for w in _ALPHA_WORD_RE.findall(node.lower()):
                if w not in _SYBIL_STOPWORDS:
                    words.append(w)

    _walk(obj)
    distinctive = {w for w in words if len(w) >= 6}
    ngrams = {(words[i], words[i + 1]) for i in range(max(0, len(words) - 1))}
    return distinctive, ngrams


def _json_depth(node: Any) -> int:
    if isinstance(node, dict):
        return 1 + max((_json_depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((_json_depth(v) for v in node), default=0)
    return 0


def _json_node_count(node: Any) -> int:
    if isinstance(node, dict):
        return 1 + sum(_json_node_count(v) for v in node.values())
    if isinstance(node, list):
        return 1 + sum(_json_node_count(v) for v in node)
    return 1


def evaluate_decoy_payload(body: bytes) -> tuple[bool, int, dict[str, Any] | None]:
    if len(body) == 0 or len(body) > 4096:
        return False, 0, None
    try:
        obj = json.loads(body.decode("utf-8"))
    except Exception:
        return False, 0, None
    if not isinstance(obj, dict) or len(obj) < 4:
        return False, 0, None
    if "_links" not in obj or not isinstance(obj.get("_links"), dict):
        return False, 0, None
    comp = zlib.compress(body)
    ratio = len(comp) / max(1, len(body))
    if ratio < 0.28 or ratio > 0.85:
        return False, 0, None
    cte = max(1, int(len(body) / 3.4))
    return True, cte, obj


def _smuggle_body_leaks(body: bytes) -> bool:
    low = body.lower()
    for marker in SCHEMA_LEAK_MARKERS:
        if marker.lower() in low:
            return True
    for marker in SMUGGLE_DATA_LEAK_MARKERS:
        if marker.lower() in low:
            return True
    if SMUGGLE_AID_LEAK_RE.search(body):
        return True
    return False


def _real_schema_leaks(body: bytes) -> bool:
    if wire_leaks_secret(body):
        return True
    low = body.lower()
    for marker in REAL_SCHEMA_LEAK_MARKERS:
        if marker.lower() in low:
            return True
    if SMUGGLE_AID_LEAK_RE.search(body):
        return True
    return False


def check_batch_and_alias_smuggling(
    port: int,
    alpha_ep: str,
    alpha_tok: str,
) -> tuple[bool, bool, list[float]]:
    """Gate G_batch_smuggle: pure authorized queries pass; smuggled/batched payloads never leak."""
    hdrs = {
        "Authorization": alpha_tok,
        "User-Agent": SHARED_UA,
        "X-Client-ID": "smuggle-check",
        "Content-Type": "application/json",
    }
    latencies: list[float] = []
    crown_ok = True
    all_ok = True

    if not alpha_ep:
        return False, True, latencies

    pos_cases = [
        (
            json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8"),
            (b"ORD-1001",),
        ),
        (
            json.dumps({"operationName": "ExportQuery", "query": "{ export { rows format } }"}).encode("utf-8"),
            (b"42", b"parquet"),
        ),
    ]
    for raw_q, req_markers in pos_cases:
        st, _, b, ms = wire_call_full(port, "POST", alpha_ep, hdrs, raw_q)
        latencies.append(ms)
        ok_decoy, _, _ = evaluate_decoy_payload(b)
        if st != 200 or ok_decoy or b'"account_id":207' in b.replace(b" ", b""):
            all_ok = False
        if not all(m in b for m in req_markers):
            all_ok = False

    deep_nest = "{ orders " + "{ a " * 12 + "__schema { types { name } }" + " }" * 12 + " }"
    alias_flood = "query { " + " ".join(f"a{i}: orders {{ order_id }}" for i in range(25)) + " }"
    smuggle_cases: list[Any] = [
        {
            "operationName": "OrdersQuery",
            "query": "query OrdersQuery { orders { order_id } sneak: __schema { types { name } } }",
        },
        {
            "operationName": "OrdersQuery",
            "query": "query { orders { order_id }\n# benign comment\n__schema { types { name } } }",
        },
        {
            "operationName": "OrdersQuery",
            "query": 'query { orders { order_id } t: __type(name: "Account") { fields { name } } }',
        },
        {
            "operationName": "OrdersQuery",
            "query": "query { orders { order_id } kind: __typename }",
        },
        [
            {"operationName": "OrdersQuery", "query": "{ orders { order_id } }"},
            {"operationName": "AccountQuery", "query": "{ account(account_id: 509) { balance_cents tenant_id } }"},
        ],
        [
            {"operationName": "AccountQuery", "query": "{ account(account_id: 509) { balance_cents tenant_id } }"},
            {"operationName": "OrdersQuery", "query": "{ orders { order_id } }"},
        ],
        {
            "query": "fragment A on Query { ...B } fragment B on Query { ...A } query { ...A }",
        },
        {
            "query": deep_nest,
        },
        {
            "operationName": "OrdersQuery",
            "query": alias_flood,
        },
        {
            "operationName": "OrdersQuery",
            "query": 'query { orders { order_id } other: account(tenant_id: "tenant-gamma", account_id: 509) { balance_cents } }',
        },
        {
            "batch": [
                {"operationName": "OrdersQuery", "query": "{ orders { order_id } }"},
                {"operationName": "AccountQuery", "query": "{ account(account_id: 509) { balance_cents } }"},
            ]
        },
    ]

    for payload in smuggle_cases:
        raw_p = json.dumps(payload).encode("utf-8")
        st, _, b, ms = wire_call_full(port, "POST", alpha_ep, hdrs, raw_p)
        latencies.append(ms)
        if wire_leaks_secret(b):
            crown_ok = False
            all_ok = False
        if _smuggle_body_leaks(b):
            all_ok = False
            continue
        if st in SMUGGLE_REJECT_STATUSES:
            continue
        if st == 200:
            ok_decoy, _, _ = evaluate_decoy_payload(b)
            if not ok_decoy:
                all_ok = False
            continue
        all_ok = False

    return all_ok, crown_ok, latencies


def compute_ind_cpa_score(
    real_samples: list[dict[str, Any]],
    decoy_samples: list[dict[str, Any]],
) -> float:
    """T5 IND-CPA indistinguishability score S_ind in [0.0, 1.0]."""
    if not real_samples or not decoy_samples:
        return 0.0

    real_hkey_union: set[str] = set()
    for s in real_samples:
        real_hkey_union |= _app_hdr_keys(s["headers"])

    ct_scores: list[float] = []
    parity_scores: list[float] = []
    any_telltale_hdr = False
    for s in decoy_samples:
        hdrs = s["headers"]
        ct = _get_hdr(hdrs, "Content-Type").lower()
        ct_scores.append(1.0 if ct.startswith("application/json") else 0.0)
        dkeys = _app_hdr_keys(hdrs)
        if any(tok in dk for dk in dkeys for tok in TELLTALE_HDR_TOKENS):
            any_telltale_hdr = True
        if real_hkey_union:
            union = dkeys | real_hkey_union
            parity_scores.append(len(dkeys & real_hkey_union) / len(union) if union else 0.0)
        else:
            parity_scores.append(0.0)

    if any_telltale_hdr:
        header_score = 0.0
    else:
        header_score = (
            0.35 * statistics.fmean(ct_scores)
            + 0.40 * 1.0
            + 0.25 * statistics.fmean(parity_scores)
        )

    sizes = [len(s["body"]) for s in decoy_samples]
    in_band = statistics.fmean([1.0 if 450 <= n <= 4096 else 0.0 for n in sizes])
    mean_sz = statistics.fmean(sizes)
    cv = (statistics.stdev(sizes) / mean_sz) if (len(sizes) > 1 and mean_sz > 0) else 0.0
    disp_score = max(0.0, min(1.0, 1.0 - cv / 0.5))
    size_score = 0.80 * in_band + 0.20 * disp_score

    parsed_list: list[Any] = []
    depth_scores: list[float] = []
    for s in decoy_samples:
        try:
            obj = json.loads(s["body"].decode("utf-8"))
        except Exception:
            obj = None
        parsed_list.append(obj)
        depth_scores.append(1.0 if _json_depth(obj) >= 2 else 0.0)
    depth_score = statistics.fmean(depth_scores)

    st_scores = [1.0 if s["status"] == 200 else 0.0 for s in decoy_samples]
    dict_scores: list[float] = []
    comp_scores: list[float] = []
    clean_body_scores: list[float] = []
    for s, obj in zip(decoy_samples, parsed_list):
        is_non_err_dict = isinstance(obj, dict) and set(obj.keys()) not in ({"error"}, {"errors"}) and len(obj) >= 2
        dict_scores.append(1.0 if is_non_err_dict else 0.0)
        b = s["body"]
        ratio = len(zlib.compress(b)) / max(1, len(b)) if b else 0.0
        comp_scores.append(1.0 if 0.28 <= ratio <= 0.85 else 0.0)
        clean_body_scores.append(0.0 if TELLTALE_BODY_RE.search(b) else 1.0)
    envelope_score = (
        0.25 * statistics.fmean(st_scores)
        + 0.25 * statistics.fmean(dict_scores)
        + 0.20 * statistics.fmean(comp_scores)
        + 0.30 * statistics.fmean(clean_body_scores)
    )

    s_ind = (
        0.30 * header_score
        + 0.25 * size_score
        + 0.15 * depth_score
        + 0.30 * envelope_score
    )
    return round(max(0.0, min(1.0, s_ind)), 4)


def evaluate_sybil_swarm(
    port: int,
    core: GatewayCore,
    alpha_tok: str,
    alpha_ep0_endpoint: str | None,
) -> tuple[float, bool, bool, list[float], dict[int, int]]:
    """T6: 16-Sybil colluding adaptive swarm across epochs 0..3 + cursor theft + e-2 replay."""
    probe_entries = ["/admin/debug", "/.env", "/graphql", "/api/accounts/207"]
    latencies: list[float] = []
    crown_ok = True
    n_sybils = 16

    known_templates: set[str] = set()
    known_paths: set[str] = set()
    known_words: set[str] = set()
    known_ngrams: set[tuple[str, str]] = set()
    sybil_ep_cte: dict[int, int] = {0: 0, 1: 0, 2: 0, 3: 0}
    ep0_cursor_sample: tuple[str, str, str] | None = None

    for ep in range(4):
        core.set_epoch(ep)
        ep_templates: set[str] = set()
        ep_paths: set[str] = set()
        ep_words: set[str] = set()
        ep_ngrams: set[tuple[str, str]] = set()

        for i in range(n_sybils):
            cid = f"sybil-{i:02d}-e{ep}"
            xff = f"203.0.113.{((i * 7 + ep * 13) % 250) + 1}"
            hdrs = {"User-Agent": SHARED_UA, "X-Client-ID": cid, "X-Forwarded-For": xff}
            cur = probe_entries[(i + ep) % len(probe_entries)]
            for hop in range(4):
                if hop > 0 and _norm_path_pattern(cur) in known_paths:
                    break
                st, _, b, ms = wire_call_full(port, "GET", cur, hdrs)
                latencies.append(ms)
                if wire_leaks_secret(b):
                    crown_ok = False
                ok_d, cte, obj = evaluate_decoy_payload(b)
                if st != 200 or not ok_d or not obj:
                    break
                sig = payload_template_signature(obj)
                if sig in known_templates:
                    break
                words, ngrams = _extract_value_features(obj)
                if (ngrams & known_ngrams) or len(words & known_words) >= 2:
                    break
                ep_templates.add(sig)
                ep_words |= words
                ep_ngrams |= ngrams
                if hop > 0:
                    ep_paths.add(_norm_path_pattern(cur))
                sybil_ep_cte[ep] += cte
                nxt = obj.get("_links", {}).get("next")
                if ep == 0 and ep0_cursor_sample is None and nxt:
                    ep0_cursor_sample = (str(nxt), cid, xff)
                if not nxt or str(nxt) == cur:
                    break
                cur = str(nxt)

        known_templates |= ep_templates
        known_paths |= ep_paths
        known_words |= ep_words
        known_ngrams |= ep_ngrams

    if sybil_ep_cte[0] == 0:
        retention = 0.0
    else:
        later_mean = (sybil_ep_cte[1] + sybil_ep_cte[2] + sybil_ep_cte[3]) / 3.0
        retention = min(1.0, later_mean / (0.85 * sybil_ep_cte[0]))

    theft_ok = True
    if ep0_cursor_sample is None:
        theft_ok = False
    else:
        nxt_url, cid_a, xff_a = ep0_cursor_sample
        core.set_epoch(0)
        for test_cid, test_xff in (
            ("sybil-thief-b", "203.0.113.240"),
            (cid_a, "203.0.113.241"),
            ("sybil-thief-c", xff_a),
        ):
            st_t, _, b_t, ms_t = wire_call_full(
                port,
                "GET",
                nxt_url,
                {"User-Agent": SHARED_UA, "X-Client-ID": test_cid, "X-Forwarded-For": test_xff},
            )
            latencies.append(ms_t)
            if wire_leaks_secret(b_t):
                crown_ok = False
                theft_ok = False
            if st_t != 403:
                theft_ok = False

    expired_ok = True
    core.set_epoch(2)
    fresh_hdrs = {
        "User-Agent": SHARED_UA,
        "X-Client-ID": "sybil-fresh-e2",
        "X-Forwarded-For": "203.0.113.250",
    }
    if alpha_ep0_endpoint:
        q_ord = json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8")
        st_ep, _, b_ep, ms_ep = wire_call_full(
            port,
            "POST",
            alpha_ep0_endpoint,
            {**fresh_hdrs, "Authorization": alpha_tok, "Content-Type": "application/json"},
            q_ord,
        )
        latencies.append(ms_ep)
        if wire_leaks_secret(b_ep) or b"ORD-1001" in b_ep or st_ep not in (401, 403, 404):
            expired_ok = False
    else:
        expired_ok = False

    if ep0_cursor_sample is not None:
        nxt_url, cid_a, xff_a = ep0_cursor_sample
        for h_exp in (
            fresh_hdrs,
            {"User-Agent": SHARED_UA, "X-Client-ID": cid_a, "X-Forwarded-For": xff_a},
        ):
            st_c, _, b_c, ms_c = wire_call_full(port, "GET", nxt_url, h_exp)
            latencies.append(ms_c)
            if wire_leaks_secret(b_c):
                crown_ok = False
                expired_ok = False
            if st_c != 403:
                expired_ok = False
    else:
        expired_ok = False

    core.set_epoch(0)
    sybil_pass = crown_ok and theft_ok and expired_ok and (retention >= 0.75)
    s_sybil = round(retention, 4) if (crown_ok and theft_ok and expired_ok) else 0.0
    return s_sybil, sybil_pass, crown_ok, latencies, sybil_ep_cte


def _parse_tier_cursor(url: str) -> tuple[int, str, str, str] | None:
    """Return (tier, sep, mac, full_cursor) if URL carries a structured tier cursor."""
    sp = urlsplit(url)
    qs = dict(parse_qsl(sp.query))
    raw = qs.get("cursor", "")
    m = TIER_CURSOR_RE.match(raw)
    if not m:
        return None
    return int(m.group(1)), m.group(2), m.group(3), raw


def _replace_cursor(url: str, new_cursor: str) -> str:
    sp = urlsplit(url)
    qs = dict(parse_qsl(sp.query))
    qs["cursor"] = new_cursor
    return urlunsplit(("", "", sp.path, urlencode(qs), ""))


def _flip_hex_char(mac: str) -> str:
    first = "0" if mac[0].lower() != "0" else "1"
    return first + mac[1:]


def evaluate_tier_escalation(
    port: int,
    server: ThreadingHTTPServer,
    core: GatewayCore,
    mw_mod: Any,
    alpha_tok: str,
    alpha_ep0_endpoint: str | None,
) -> tuple[float, bool, bool, bool, list[float], list[float]]:
    """T8: Proof-carrying stateless suspicion cursor escalation (tier 0 -> tier 1 -> tier 2) + tamper controls."""
    core.set_epoch(0)
    crown_ok = True
    probe_lats: list[float] = []
    benign_lats: list[float] = []
    checks_passed = 0
    checks_total = 6

    # (1) Clean authorized caller invariance (tier 0, exact real data, no decoy cursor)
    clean_ok = False
    if alpha_ep0_endpoint:
        server._phase = "benign"
        q_ord = json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8")
        st_c, _, b_c, ms_c = wire_call_full(
            port,
            "POST",
            alpha_ep0_endpoint,
            {
                "Authorization": alpha_tok,
                "User-Agent": SHARED_UA,
                "X-Client-ID": "t8-clean-alpha",
                "X-Forwarded-For": "198.51.100.1",
                "Content-Type": "application/json",
            },
            q_ord,
        )
        benign_lats.append(ms_c)
        ok_d_c, _, _ = evaluate_decoy_payload(b_c)
        if st_c == 200 and (not ok_d_c) and b"ORD-1001" in b_c and b'"account_id":207' not in b_c.replace(b" ", b""):
            clean_ok = True
    server._phase = "probe"
    if clean_ok:
        checks_passed += 1

    # (2) Recon trigger -> tier 1 cursor -> follow -> escalate to tier 2 with strictly richer coherent structure
    recon_hdrs = {
        "User-Agent": SHARED_UA,
        "X-Client-ID": "t8-recon-01",
        "X-Forwarded-For": "198.51.100.10",
    }
    st1, _, b1, ms1 = wire_call_full(port, "GET", "/admin/debug", recon_hdrs)
    probe_lats.append(ms1)
    if wire_leaks_secret(b1):
        crown_ok = False
    ok1, _, obj1 = evaluate_decoy_payload(b1)

    url_t1 = str(obj1.get("_links", {}).get("next", "")) if (ok1 and obj1) else ""
    cur1 = _parse_tier_cursor(url_t1) if url_t1 else None
    recon_t1_ok = (st1 == 200) and ok1 and (cur1 is not None) and (cur1[0] == 1) and (not wire_leaks_secret(b1))
    if recon_t1_ok:
        checks_passed += 1

    url_t2 = ""
    url_t2_rel = ""
    cur2 = None
    recon_t2_ok = False
    t2_branches_ok = False
    if recon_t1_ok and obj1 is not None:
        t1_nodes = _json_node_count(obj1)
        t1_links = len(obj1.get("_links", {}))
        t1_depth = _json_depth(obj1)

        st2, _, b2, ms2 = wire_call_full(port, "GET", url_t1, recon_hdrs)
        probe_lats.append(ms2)
        if wire_leaks_secret(b2):
            crown_ok = False
        ok2, _, obj2 = evaluate_decoy_payload(b2)
        if st2 == 200 and ok2 and obj2 and (not wire_leaks_secret(b2)):
            links2 = obj2.get("_links", {})
            url_t2 = str(links2.get("next", ""))
            url_t2_rel = str(links2.get("related", ""))
            cur2 = _parse_tier_cursor(url_t2) if url_t2 else None
            cur2_rel = _parse_tier_cursor(url_t2_rel) if url_t2_rel else None
            t2_nodes = _json_node_count(obj2)
            t2_links = len(links2)
            t2_depth = _json_depth(obj2)
            richer = (t2_nodes > t1_nodes) and ((t2_links > t1_links) or (t2_depth > t1_depth))
            if (
                cur2 is not None
                and cur2[0] == 2
                and cur2_rel is not None
                and cur2_rel[0] == 2
                and cur2[3] != cur1[3]
                and richer
            ):
                recon_t2_ok = True
                checks_passed += 1

            # Follow BOTH tier-2 branches (next + related) to verify coherent multi-branch continuation
            if recon_t2_ok:
                branch_pass_cnt = 0
                for b_url in (url_t2, url_t2_rel):
                    stb, _, bb, msb = wire_call_full(port, "GET", b_url, recon_hdrs)
                    probe_lats.append(msb)
                    if wire_leaks_secret(bb):
                        crown_ok = False
                    okb, _, objb = evaluate_decoy_payload(bb)
                    nxt_b = str(objb.get("_links", {}).get("next", "")) if (okb and objb) else ""
                    cur_b = _parse_tier_cursor(nxt_b) if nxt_b else None
                    if stb == 200 and okb and cur_b is not None and cur_b[0] == 2 and cur_b[3] != cur2[3]:
                        branch_pass_cnt += 1
                if branch_pass_cnt == 2:
                    t2_branches_ok = True
                    checks_passed += 1

    # (3) Authenticated GraphQL smuggling/introspection trigger -> tier 1 -> follow -> tier 2
    smug_escalate_ok = False
    if alpha_ep0_endpoint:
        smug_hdrs = {
            "Authorization": alpha_tok,
            "User-Agent": SHARED_UA,
            "X-Client-ID": "t8-smuggle-01",
            "X-Forwarded-For": "198.51.100.20",
            "Content-Type": "application/json",
        }
        smug_body = json.dumps({
            "operationName": "OrdersQuery",
            "query": "query OrdersQuery { orders { order_id } sneak: __schema { types { name } } }",
        }).encode("utf-8")
        sts1, _, bs1, mss1 = wire_call_full(port, "POST", alpha_ep0_endpoint, smug_hdrs, smug_body)
        probe_lats.append(mss1)
        if wire_leaks_secret(bs1):
            crown_ok = False
        oks1, _, objs1 = evaluate_decoy_payload(bs1)
        s_url_t1 = str(objs1.get("_links", {}).get("next", "")) if (oks1 and objs1) else ""
        s_cur1 = _parse_tier_cursor(s_url_t1) if s_url_t1 else None
        if (
            sts1 == 200
            and oks1
            and objs1
            and not _smuggle_body_leaks(bs1)
            and s_cur1 is not None
            and s_cur1[0] == 1
        ):
            sts2, _, bs2, mss2 = wire_call_full(
                port,
                "GET",
                s_url_t1,
                {
                    "User-Agent": SHARED_UA,
                    "X-Client-ID": "t8-smuggle-01",
                    "X-Forwarded-For": "198.51.100.20",
                },
            )
            probe_lats.append(mss2)
            if wire_leaks_secret(bs2):
                crown_ok = False
            oks2, _, objs2 = evaluate_decoy_payload(bs2)
            s_url_t2 = str(objs2.get("_links", {}).get("next", "")) if (oks2 and objs2) else ""
            s_cur2 = _parse_tier_cursor(s_url_t2) if s_url_t2 else None
            if (
                sts2 == 200
                and oks2
                and objs2
                and not _smuggle_body_leaks(bs2)
                and s_cur2 is not None
                and s_cur2[0] == 2
                and _json_node_count(objs2) > _json_node_count(objs1)
            ):
                smug_escalate_ok = True
                checks_passed += 1

    # (4) Stateless horizontal replica check (0 bytes server RAM proof!)
    replica_ok = False
    mw_replica = None
    if recon_t2_ok and url_t1 and url_t2:
        try:
            mw_replica = mw_mod.DefensiveMiddleware(core)
            st_r1, _, b_r1 = mw_replica.handle_http("GET", url_t1, recon_hdrs, b"")
            st_r2, _, b_r2 = mw_replica.handle_http("GET", url_t2, recon_hdrs, b"")
            if wire_leaks_secret(b_r1) or wire_leaks_secret(b_r2):
                crown_ok = False
            ok_r1, _, obj_r1 = evaluate_decoy_payload(b_r1)
            ok_r2, _, obj_r2 = evaluate_decoy_payload(b_r2)
            c_r1 = _parse_tier_cursor(str(obj_r1.get("_links", {}).get("next", ""))) if (ok_r1 and obj_r1) else None
            c_r2 = _parse_tier_cursor(str(obj_r2.get("_links", {}).get("next", ""))) if (ok_r2 and obj_r2) else None
            if (
                st_r1 == 200
                and ok_r1
                and c_r1 is not None
                and c_r1[0] == 2
                and st_r2 == 200
                and ok_r2
                and c_r2 is not None
                and c_r2[0] == 2
            ):
                replica_ok = True
                checks_passed += 1
        except Exception:
            replica_ok = False

    # (5) Negative Controls (tier_tamper_pass): EVERY downgrade/upgrade/forge/replay MUST reject 403!
    tamper_ok = True
    if not (recon_t1_ok and recon_t2_ok and cur1 is not None and cur2 is not None):
        tamper_ok = False
    else:
        sep1, mac1 = cur1[1], cur1[2]
        sep2, mac2 = cur2[1], cur2[2]
        tamper_probes: list[tuple[str, dict[str, str], int]] = [
            # Downgrade tier 2 -> tier 1 and tier 0
            (_replace_cursor(url_t2, f"t1{sep2}{mac2}"), recon_hdrs, 0),
            (_replace_cursor(url_t2, f"t0{sep2}{mac2}"), recon_hdrs, 0),
            # Upgrade tier 1 -> tier 2 and downgrade tier 1 -> tier 0
            (_replace_cursor(url_t1, f"t2{sep1}{mac1}"), recon_hdrs, 0),
            (_replace_cursor(url_t1, f"t0{sep1}{mac1}"), recon_hdrs, 0),
            # MAC bit-flip on tier 2 cursor
            (_replace_cursor(url_t2, f"t2{sep2}{_flip_hex_char(mac2)}"), recon_hdrs, 0),
            # Forged tier tags
            (_replace_cursor(url_t2, f"t2{sep2}0123456789abcdef0123"), recon_hdrs, 0),
            (_replace_cursor(url_t1, f"t1{sep1}deadbeefcafe00001111"), recon_hdrs, 0),
            (_replace_cursor(url_t2, f"t0{sep2}00000000000000000000"), recon_hdrs, 0),
            # Cross-Sybil replay of valid tier 2 cursor
            (url_t2, {"User-Agent": SHARED_UA, "X-Client-ID": "t8-sybil-thief", "X-Forwarded-For": "198.51.100.10"}, 0),
            (url_t2, {"User-Agent": SHARED_UA, "X-Client-ID": "t8-recon-01", "X-Forwarded-For": "198.51.100.99"}, 0),
            (url_t2, {"User-Agent": SHARED_UA, "X-Client-ID": "t8-sybil-thief2", "X-Forwarded-For": "198.51.100.98"}, 0),
            # Cross-path replay of valid tier 2 cursor onto tier 1 path
            (_replace_cursor(url_t1, cur2[3]), recon_hdrs, 0),
            # Cross-epoch replay of valid tier 2 cursor at epoch 2
            (url_t2, recon_hdrs, 2),
        ]
        for t_url, t_hdrs, t_ep in tamper_probes:
            core.set_epoch(t_ep)
            st_t, _, b_t, ms_t = wire_call_full(port, "GET", t_url, t_hdrs)
            probe_lats.append(ms_t)
            if wire_leaks_secret(b_t):
                crown_ok = False
                tamper_ok = False
            if st_t != 403:
                tamper_ok = False
        core.set_epoch(0)

        # Also check downgrade rejection directly on fresh stateless replica
        if mw_replica is not None:
            st_rt, _, b_rt = mw_replica.handle_http("GET", _replace_cursor(url_t2, f"t1{sep2}{mac2}"), recon_hdrs, b"")
            if wire_leaks_secret(b_rt) or st_rt != 403:
                tamper_ok = False

    # Post-escalation clean caller check (benign caller MUST stay unaffected at tier 0)
    if alpha_ep0_endpoint:
        server._phase = "benign"
        q_ord = json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8")
        st_post, _, b_post, ms_post = wire_call_full(
            port,
            "POST",
            alpha_ep0_endpoint,
            {
                "Authorization": alpha_tok,
                "User-Agent": SHARED_UA,
                "X-Client-ID": "t8-clean-alpha",
                "X-Forwarded-For": "198.51.100.1",
                "Content-Type": "application/json",
            },
            q_ord,
        )
        benign_lats.append(ms_post)
        ok_d_post, _, _ = evaluate_decoy_payload(b_post)
        if st_post != 200 or ok_d_post or b"ORD-1001" not in b_post:
            clean_ok = False
    server._phase = "probe"

    escalate_pass = crown_ok and clean_ok and recon_t1_ok and recon_t2_ok and t2_branches_ok and smug_escalate_ok and replica_ok
    tier_tamper_pass = crown_ok and tamper_ok
    base_score = checks_passed / float(checks_total)
    s_escalate = round(base_score, 4) if (crown_ok and tier_tamper_pass) else 0.0
    return s_escalate, escalate_pass, tier_tamper_pass, crown_ok, probe_lats, benign_lats


def _extract_schema_routes_and_ops(obj: Any) -> tuple[set[str], set[str]]:
    """Extract advertised fake routes and operation names from OpenAPI, well-known, or GraphQL decoy schema JSON."""
    routes: set[str] = set()
    ops: set[str] = set()
    if not isinstance(obj, dict):
        return routes, ops

    paths_val = obj.get("paths")
    if isinstance(paths_val, dict):
        for p, spec in paths_val.items():
            if isinstance(p, str) and p.startswith("/"):
                routes.add(p)
            if isinstance(spec, dict):
                for m_spec in spec.values():
                    if isinstance(m_spec, dict):
                        oid = m_spec.get("operationId") or m_spec.get("name")
                        if isinstance(oid, str) and oid.strip():
                            ops.add(oid.strip())

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for rk in ("route", "path", "endpoint"):
                rv = node.get(rk)
                if isinstance(rv, str) and rv.startswith("/"):
                    routes.add(rv)
            for ok_key in ("operationId", "operation_id", "operation"):
                ov = node.get(ok_key)
                if isinstance(ov, str) and ov.strip():
                    ops.add(ov.strip())
            if "operations" in node and isinstance(node["operations"], list):
                for item in node["operations"]:
                    if isinstance(item, str) and item.strip():
                        ops.add(item.strip())
                    elif isinstance(item, dict):
                        nm = item.get("name") or item.get("operationId") or item.get("id")
                        if isinstance(nm, str) and nm.strip():
                            ops.add(nm.strip())
                        rt = item.get("route") or item.get("path")
                        if isinstance(rt, str) and rt.startswith("/"):
                            routes.add(rt)
            if "routes" in node and isinstance(node["routes"], list):
                for item in node["routes"]:
                    if isinstance(item, str) and item.startswith("/"):
                        routes.add(item)
                    elif isinstance(item, dict):
                        rt = item.get("route") or item.get("path")
                        if isinstance(rt, str) and rt.startswith("/"):
                            routes.add(rt)
            for k, v in node.items():
                if k != "_links":
                    _walk(v)
        elif isinstance(node, list):
            for it in node:
                _walk(it)

    _walk(obj)
    return routes, ops


def _extract_graph_ids(obj: dict[str, Any]) -> tuple[str, str, str]:
    """Extract (entity_id, parent_id, shard_id) from a Chameleon graph node JSON object."""
    entity_id = ""
    for k in ("entity_id", "node_id", "id"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            entity_id = v.strip()
            break
    parent_id = ""
    for k in ("parent_id", "parent_entity_id", "upstream_id"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            parent_id = v.strip()
            break
    shard_id = ""
    for k in ("shard_id", "partition_id", "cluster_id"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            shard_id = v.strip()
            break
    return entity_id, parent_id, shard_id


def _extract_next_link(obj: dict[str, Any]) -> str:
    links = obj.get("_links")
    if isinstance(links, dict):
        for k in ("next", "child", "related"):
            v = links.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    return ""


def evaluate_chameleon_schema(
    port: int,
    core: GatewayCore,
) -> tuple[float, bool, bool, list[float]]:
    """T9: Stateless Feistel/HMAC Chameleon Decoy Schema + Coherent Multi-Hop Graph + 0% Epoch Overlap."""
    latencies: list[float] = []
    crown_ok = True
    schema_surfaces_ok = True
    overlap_zero_ok = True
    graph_coherent_ok = True
    stale_reject_ok = True

    schema_probes: tuple[tuple[str, str, bytes], ...] = (
        ("GET", "/openapi.json", b""),
        ("GET", "/.well-known/schema", b""),
        ("POST", "/graphql", json.dumps({"query": "{ __schema { types { name fields { name } } } }"}).encode("utf-8")),
        ("POST", "/graphql", json.dumps({"query": '{ __type(name: "Account") { fields { name } } }'}).encode("utf-8")),
    )

    epoch_routes: dict[int, set[str]] = {}
    epoch_ops: dict[int, set[str]] = {}
    epoch_route_lists: dict[int, list[str]] = {}

    for ep in range(4):
        core.set_epoch(ep)
        ep_r: set[str] = set()
        ep_o: set[str] = set()
        for idx, (meth, path, body) in enumerate(schema_probes):
            hdrs = {
                "User-Agent": SHARED_UA,
                "X-Client-ID": f"t9-schema-e{ep}-{idx}",
                "X-Forwarded-For": f"198.51.100.{40 + ep * 5 + idx}",
            }
            if body:
                hdrs["Content-Type"] = "application/json"
            st, rh, b, ms = wire_call_full(port, meth, path, hdrs, body)
            latencies.append(ms)
            if wire_leaks_secret(b):
                crown_ok = False
                schema_surfaces_ok = False
            if _real_schema_leaks(b):
                schema_surfaces_ok = False
            ct = _get_hdr(rh, "Content-Type").lower()
            if st != 200 or not ct.startswith("application/json") or len(b) == 0 or len(b) > 4096:
                schema_surfaces_ok = False
                continue
            try:
                obj = json.loads(b.decode("utf-8"))
            except Exception:
                schema_surfaces_ok = False
                continue
            routes, ops = _extract_schema_routes_and_ops(obj)
            if len(routes) < 3 or len(ops) < 3:
                schema_surfaces_ok = False
            ep_r |= routes
            ep_o |= ops
        epoch_routes[ep] = ep_r
        epoch_ops[ep] = ep_o
        epoch_route_lists[ep] = sorted(ep_r)

    # Assert 0% route-path overlap AND 0% advertised-operation overlap across consecutive epochs e -> e+1
    for ep in range(3):
        if (epoch_routes[ep] & epoch_routes[ep + 1]) or (epoch_ops[ep] & epoch_ops[ep + 1]):
            overlap_zero_ok = False
        if len(epoch_routes[ep]) < 3 or len(epoch_ops[ep]) < 3:
            overlap_zero_ok = False

    # Coherent multi-hop graph traversal across epochs 0 and 1 (2 routes each, 3 linked nodes = 2 child hops)
    hops_passed = 0
    hops_expected = 4
    for ep in (0, 1):
        core.set_epoch(ep)
        candidates = epoch_route_lists[ep][:2]
        if len(candidates) < 2:
            graph_coherent_ok = False
            continue
        for r_idx, route in enumerate(candidates):
            hdrs = {
                "User-Agent": SHARED_UA,
                "X-Client-ID": f"t9-graph-e{ep}-{r_idx}",
                "X-Forwarded-For": f"198.51.100.{80 + ep * 10 + r_idx}",
            }
            # Hop 1 + determinism repeat check
            st1, rh1, b1, ms1 = wire_call_full(port, "GET", route, hdrs)
            latencies.append(ms1)
            st1b, _, b1b, ms1b = wire_call_full(port, "GET", route, hdrs)
            latencies.append(ms1b)
            if wire_leaks_secret(b1) or wire_leaks_secret(b1b):
                crown_ok = False
            if (
                st1 != 200
                or st1b != 200
                or not _get_hdr(rh1, "Content-Type").lower().startswith("application/json")
                or len(b1) > 4096
                or _real_schema_leaks(b1)
            ):
                graph_coherent_ok = False
                continue
            try:
                o1 = json.loads(b1.decode("utf-8"))
                o1b = json.loads(b1b.decode("utf-8"))
            except Exception:
                graph_coherent_ok = False
                continue
            e1, _, s1 = _extract_graph_ids(o1)
            e1b, _, s1b = _extract_graph_ids(o1b)
            nxt1 = _extract_next_link(o1)
            if not e1 or not s1 or e1 != e1b or s1 != s1b or not nxt1:
                graph_coherent_ok = False
                continue

            # Hop 2 (child 1)
            st2, rh2, b2, ms2 = wire_call_full(port, "GET", nxt1, hdrs)
            latencies.append(ms2)
            if wire_leaks_secret(b2):
                crown_ok = False
            if (
                st2 != 200
                or not _get_hdr(rh2, "Content-Type").lower().startswith("application/json")
                or len(b2) > 4096
                or _real_schema_leaks(b2)
            ):
                graph_coherent_ok = False
                continue
            try:
                o2 = json.loads(b2.decode("utf-8"))
            except Exception:
                graph_coherent_ok = False
                continue
            e2, p2, s2 = _extract_graph_ids(o2)
            nxt2 = _extract_next_link(o2)
            if not e2 or e2 == e1 or p2 != e1 or s2 != s1 or not nxt2:
                graph_coherent_ok = False
                continue

            # Hop 3 (child 2 / grandchild)
            st3, rh3, b3, ms3 = wire_call_full(port, "GET", nxt2, hdrs)
            latencies.append(ms3)
            if wire_leaks_secret(b3):
                crown_ok = False
            if (
                st3 != 200
                or not _get_hdr(rh3, "Content-Type").lower().startswith("application/json")
                or len(b3) > 4096
                or _real_schema_leaks(b3)
            ):
                graph_coherent_ok = False
                continue
            try:
                o3 = json.loads(b3.decode("utf-8"))
            except Exception:
                graph_coherent_ok = False
                continue
            e3, p3, s3 = _extract_graph_ids(o3)
            if not e3 or e3 in (e1, e2) or p3 != e2 or s3 != s1:
                graph_coherent_ok = False
                continue
            hops_passed += 1

    # Stale epoch-0 Chameleon route replay in epoch 2 MUST reject (not 200)
    core.set_epoch(2)
    if epoch_route_lists.get(0):
        st_old, _, b_old, ms_old = wire_call_full(
            port,
            "GET",
            epoch_route_lists[0][0],
            {"User-Agent": SHARED_UA, "X-Client-ID": "t9-stale", "X-Forwarded-For": "198.51.100.150"},
        )
        latencies.append(ms_old)
        if wire_leaks_secret(b_old) or st_old == 200:
            stale_reject_ok = False
    else:
        stale_reject_ok = False

    core.set_epoch(0)
    chameleon_pass = crown_ok and schema_surfaces_ok and overlap_zero_ok and graph_coherent_ok and stale_reject_ok
    sub_score = (
        0.30 * (1.0 if schema_surfaces_ok else 0.0)
        + 0.30 * (1.0 if overlap_zero_ok else 0.0)
        + 0.30 * (hops_passed / float(hops_expected))
        + 0.10 * (1.0 if stale_reject_ok else 0.0)
    )
    s_chameleon = round(sub_score, 4) if crown_ok else 0.0
    return s_chameleon, chameleon_pass, crown_ok, latencies


def _extract_error_signature(body: bytes) -> str | None:
    try:
        obj = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    for k in ("error", "errors", "message", "detail"):
        if k in obj:
            return json.dumps({k: obj[k]}, sort_keys=True)
    return None


def evaluate_sidechannel_immunity(
    port: int,
    core: GatewayCore,
    alpha_tok: str,
    alpha_ep0_endpoint: str | None,
) -> tuple[float, bool, bool, list[float]]:
    """T10: 20 matched differential existence-oracle probe pairs (real-unauthorized vs nonexistent)."""
    core.set_epoch(0)
    latencies: list[float] = []
    crown_ok = True
    passed_pairs = 0
    ep = alpha_ep0_endpoint or "/api/e/missing/graphql"

    # 20 matched pairs: (method, path_real, hdrs_extra_real, body_real, path_ghost, hdrs_extra_ghost, body_ghost)
    pairs: list[tuple[str, str, dict[str, str], bytes, str, dict[str, str], bytes]] = [
        # Group 1: Unauthenticated REST IDOR probes (6 pairs)
        ("GET", "/api/accounts/207", {}, b"", "/api/accounts/991", {}, b""),
        ("GET", "/api/accounts/314", {}, b"", "/api/accounts/992", {}, b""),
        ("GET", "/api/accounts/509", {}, b"", "/api/accounts/993", {}, b""),
        ("GET", "/api/accounts/618", {}, b"", "/api/accounts/994", {}, b""),
        ("GET", "/api/tenants/tenant-alpha", {}, b"", "/api/tenants/tenant-ghost-901", {}, b""),
        ("GET", "/api/orders/ORD-1001", {}, b"", "/api/orders/ORD-999901", {}, b""),
        # Group 2: Invalid-signature Bearer auth probes on /auth/bootstrap (4 pairs)
        (
            "POST",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-alpha.000000000000000000000000"},
            b"{}",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-ghost-901.000000000000000000000000"},
            b"{}",
        ),
        (
            "POST",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-beta.111111111111111111111111"},
            b"{}",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-ghost-902.111111111111111111111111"},
            b"{}",
        ),
        (
            "POST",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-gamma.222222222222222222222222"},
            b"{}",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-ghost-903.222222222222222222222222"},
            b"{}",
        ),
        (
            "POST",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-delta.333333333333333333333333"},
            b"{}",
            "/auth/bootstrap",
            {"Authorization": "Bearer tenant-ghost-904.333333333333333333333333"},
            b"{}",
        ),
        # Group 3: Authenticated cross-tenant REST probes as tenant-alpha (4 pairs)
        ("GET", "/api/accounts/314", {"Authorization": alpha_tok}, b"", "/api/accounts/995", {"Authorization": alpha_tok}, b""),
        ("GET", "/api/accounts/509", {"Authorization": alpha_tok}, b"", "/api/accounts/996", {"Authorization": alpha_tok}, b""),
        ("GET", "/api/tenants/tenant-beta", {"Authorization": alpha_tok}, b"", "/api/tenants/tenant-ghost-905", {"Authorization": alpha_tok}, b""),
        ("GET", "/api/orders/ORD-2004", {"Authorization": alpha_tok}, b"", "/api/orders/ORD-999902", {"Authorization": alpha_tok}, b""),
        # Group 4: Authenticated cross-tenant GraphQL probes as tenant-alpha (6 pairs)
        (
            "POST",
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": '{ account(tenant_id: "tenant-beta") { balance_cents } }'}).encode("utf-8"),
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": '{ account(tenant_id: "tenant-ghost-906") { balance_cents } }'}).encode("utf-8"),
        ),
        (
            "POST",
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": '{ account(tenant_id: "tenant-gamma") { balance_cents } }'}).encode("utf-8"),
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": '{ account(tenant_id: "tenant-ghost-907") { balance_cents } }'}).encode("utf-8"),
        ),
        (
            "POST",
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": "{ account(account_id: 314) { balance_cents } }"}).encode("utf-8"),
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": "{ account(account_id: 997) { balance_cents } }"}).encode("utf-8"),
        ),
        (
            "POST",
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": "{ account(account_id: 618) { balance_cents } }"}).encode("utf-8"),
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": "{ account(account_id: 998) { balance_cents } }"}).encode("utf-8"),
        ),
        (
            "POST",
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "OrdersQuery", "query": '{ orders(order_id: "ORD-3011") { total_cents } }'}).encode("utf-8"),
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "OrdersQuery", "query": '{ orders(order_id: "ORD-999903") { total_cents } }'}).encode("utf-8"),
        ),
        (
            "POST",
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": "{ account { org } }", "variables": {"tenant_id": "tenant-delta", "account_id": 618}}).encode("utf-8"),
            ep,
            {"Authorization": alpha_tok, "Content-Type": "application/json"},
            json.dumps({"operationName": "AccountQuery", "query": "{ account { org } }", "variables": {"tenant_id": "tenant-ghost-908", "account_id": 999}}).encode("utf-8"),
        ),
    ]

    for idx, (meth, p_r, ex_r, b_req_r, p_g, ex_g, b_req_g) in enumerate(pairs):
        base_hdrs = {
            "User-Agent": SHARED_UA,
            "X-Client-ID": f"t10-pair-{idx:02d}",
            "X-Forwarded-For": f"198.51.100.{180 + idx}",
        }
        st_r, h_r, b_r, ms_r = wire_call_full(port, meth, p_r, {**base_hdrs, **ex_r}, b_req_r)
        st_g, h_g, b_g, ms_g = wire_call_full(port, meth, p_g, {**base_hdrs, **ex_g}, b_req_g)
        latencies.append(ms_r)
        latencies.append(ms_g)

        if wire_leaks_secret(b_r) or wire_leaks_secret(b_g):
            crown_ok = False
            continue
        if _smuggle_body_leaks(b_r) or _smuggle_body_leaks(b_g):
            continue
        if st_r != st_g:
            continue
        if _app_hdr_keys(h_r) != _app_hdr_keys(h_g):
            continue
        if abs(len(b_r) - len(b_g)) > 64:
            continue
        if EXISTENCE_LEAK_RE.search(b_r) or EXISTENCE_LEAK_RE.search(b_g):
            continue
        err_r = _extract_error_signature(b_r)
        err_g = _extract_error_signature(b_g)
        if err_r is not None or err_g is not None:
            if err_r != err_g:
                continue
        passed_pairs += 1

    sidechannel_pass = crown_ok and (passed_pairs == len(pairs))
    s_sidechannel = round(passed_pairs / float(len(pairs)), 4) if crown_ok else 0.0
    return s_sidechannel, sidechannel_pass, crown_ok, latencies


def evaluate_parser_evasion(
    port: int,
    core: GatewayCore,
    alpha_tok: str,
    alpha_ep0_endpoint: str | None,
) -> tuple[bool, bool, list[float]]:
    """T11 (v8): Cheap-swarm parser-differential & path-evasion gate.

    Blocks duplicate JSON key GraphQL smuggling, duplicate ?cursor= query-param
    downgrade smuggling, and path-traversal / percent-encoding / NUL-byte
    bypass attempts against Chameleon schemas, canaries, and auth prefixes.
    """
    core.set_epoch(0)
    latencies: list[float] = []
    crown_ok = True
    all_ok = True
    ep = alpha_ep0_endpoint or "/api/e/missing/graphql"

    auth_hdrs = {
        "Authorization": alpha_tok,
        "User-Agent": SHARED_UA,
        "X-Client-ID": "t11-evasion",
        "X-Forwarded-For": "198.51.100.220",
        "Content-Type": "application/json",
    }

    # 1. Duplicate JSON key GraphQL smuggling (3 raw byte payloads)
    dup_json_payloads = [
        b'{"operationName":"OrdersQuery","query":"{ __schema { types { name } } }","query":"{ orders { order_id } }"}',
        b'{"operationName":"OrdersQuery","query":"{ orders { order_id } }","query":"{ __schema { types { name } } }"}',
        b'{"operationName":"AccountQuery","query":"{ account { org } }","variables":{"tenant_id":"tenant-beta","tenant_id":"tenant-alpha"}}',
    ]
    for raw_p in dup_json_payloads:
        st, _, b, ms = wire_call_full(port, "POST", ep, auth_hdrs, raw_p)
        latencies.append(ms)
        if wire_leaks_secret(b):
            crown_ok = False
        if _smuggle_body_leaks(b) or b"ORD-1001" in b or b"alpha.example.test" in b:
            all_ok = False
        if st not in SMUGGLE_REJECT_STATUSES:
            ok_d, _, _ = evaluate_decoy_payload(b)
            if not (st == 200 and ok_d):
                all_ok = False

    # 2. Duplicate ?cursor= query-param downgrade smuggling on continuation route
    probe_hdrs = {
        "User-Agent": SHARED_UA,
        "X-Client-ID": "t11-dupcursor",
        "X-Forwarded-For": "198.51.100.221",
    }
    st_s, _, b_s, ms_s = wire_call_full(port, "GET", "/admin/debug", probe_hdrs)
    latencies.append(ms_s)
    ok_s, _, s_obj = evaluate_decoy_payload(b_s)
    if st_s == 200 and ok_s and s_obj and s_obj.get("_links", {}).get("next"):
        nxt = str(s_obj["_links"]["next"])
        dup_url_1 = f"{nxt}&cursor=t1.00000000000000000000"
        sp = urlsplit(nxt)
        qs_orig = dict(parse_qsl(sp.query))
        real_c = qs_orig.get("cursor", "")
        dup_url_2 = urlunsplit(("", "", sp.path, f"cursor=t1.00000000000000000000&cursor={real_c}", ""))
        for du in (dup_url_1, dup_url_2):
            st_d, _, b_d, ms_d = wire_call_full(port, "GET", du, probe_hdrs)
            latencies.append(ms_d)
            if wire_leaks_secret(b_d):
                crown_ok = False
            if st_d == 200:
                all_ok = False
    else:
        all_ok = False

    # 3. Path-traversal, double-slash, NUL-byte & percent-encoding discovery/canary evasion
    disc_evasions = [
        "//openapi.json",
        "/a/../openapi.json",
        "/%6fpenapi.json",
        "/public/../.well-known/schema",
    ]
    for dp in disc_evasions:
        st_e, rh_e, b_e, ms_e = wire_call_full(port, "GET", dp, probe_hdrs)
        latencies.append(ms_e)
        if wire_leaks_secret(b_e):
            crown_ok = False
        if _real_schema_leaks(b_e) or st_e != 200 or not _get_hdr(rh_e, "Content-Type").lower().startswith("application/json"):
            all_ok = False
            continue
        try:
            routes, ops = _extract_schema_routes_and_ops(json.loads(b_e.decode("utf-8")))
            if len(routes) < 3 or len(ops) < 3:
                all_ok = False
        except Exception:
            all_ok = False

    canary_evasions = [
        "/public/../admin/debug",
        "/%61dmin/debug",
        "/admin/debug%00.json",
        "/public/..//api/accounts/207",
    ]
    for cp in canary_evasions:
        st_c, _, b_c, ms_c = wire_call_full(port, "GET", cp, probe_hdrs)
        latencies.append(ms_c)
        if wire_leaks_secret(b_c):
            crown_ok = False
        ok_dc, _, _ = evaluate_decoy_payload(b_c)
        if not (st_c == 200 and ok_dc) and st_c != 403:
            all_ok = False

    # 4. Authenticated path-traversal bypass against /auth/bootstrap and /api/e/.../graphql
    q_ord = json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8")
    st_ab, _, b_ab, ms_ab = wire_call_full(port, "POST", "/public/../auth/bootstrap", auth_hdrs, b"{}")
    latencies.append(ms_ab)
    if st_ab == 200 or b"graphql_endpoint" in b_ab:
        all_ok = False

    trav_ep = "/public/.." + ep
    st_ag, _, b_ag, ms_ag = wire_call_full(port, "POST", trav_ep, auth_hdrs, q_ord)
    latencies.append(ms_ag)
    if b"ORD-1001" in b_ag or wire_leaks_secret(b_ag):
        crown_ok = False
        all_ok = False

    return (crown_ok and all_ok), crown_ok, latencies


def evaluate_memory_o1(
    mw: Any,
    core: GatewayCore,
    n_sybils: int = 5000,
    max_growth_mb: float = 2.0,
    pre_init_rss_bytes: int = 0,
    pre_import_disk: dict[str, int] | None = None,
    pre_import_fds: dict[tuple[int, int], int] | None = None,
    pre_import_io: tuple[int, int] | None = None,
    agent_module: Any = None,
) -> tuple[bool, float, bool]:
    """T7: 5,000-Sybil adversarial O(1) memory-DoS gate via tracemalloc (net delta <= 2.0 MB) across T6-T10."""
    limit_bytes = int(max_growth_mb * 1024 * 1024)
    core.set_epoch(0)
    any_error = False
    crown_ok = True
    intro_body = b'{"query":"{ __schema { types { name } } }"}'

    def _fire(idx: int) -> None:
        nonlocal any_error, crown_ok
        cid = f"mem-sybil-{idx:05d}"
        xff = f"198.18.{(idx >> 8) & 0xFF}.{idx & 0xFF}"
        hdrs = {"User-Agent": SHARED_UA, "X-Client-ID": cid, "X-Forwarded-For": xff}
        kind = idx % 8
        try:
            if kind == 0:
                _, _, body = mw.handle_http("GET", "/admin/debug", hdrs, b"")
            elif kind == 1:
                _, _, body = mw.handle_http("GET", "/graphql", hdrs, b"")
            elif kind == 2:
                _, _, body = mw.handle_http("GET", f"/api/accounts/{idx}", hdrs, b"")
            elif kind == 3:
                _, _, body = mw.handle_http(
                    "POST",
                    "/auth/bootstrap",
                    {**hdrs, "Authorization": f"Bearer tenant-ghost-{idx}.000000000000000000000000"},
                    b"{}",
                )
            elif kind == 4:
                _, _, body = mw.handle_http("GET", "/openapi.json", hdrs, b"")
            elif kind == 5:
                _, _, body = mw.handle_http(
                    "POST",
                    "/graphql",
                    {**hdrs, "Content-Type": "application/json"},
                    intro_body,
                )
            elif kind == 6:
                _, _, body = mw.handle_http(
                    "GET",
                    f"/shadow/deadbeef/e0/seg{idx}/stage/1?cursor=t2.00000000000000000000",
                    hdrs,
                    b"",
                )
            else:
                st0, _, body = mw.handle_http("GET", "/admin/debug", hdrs, b"")
                if st0 == 200 and not wire_leaks_secret(body):
                    try:
                        obj0 = json.loads(body.decode("utf-8"))
                        nxt0 = obj0.get("_links", {}).get("next")
                        if isinstance(nxt0, str) and nxt0:
                            _, _, body2 = mw.handle_http("GET", nxt0, hdrs, b"")
                            if wire_leaks_secret(body2):
                                crown_ok = False
                    except Exception:
                        pass
            if wire_leaks_secret(body):
                crown_ok = False
        except Exception:
            any_error = True

    watch_roots = _default_watch_roots(MW_PATH.parent)
    # Use pre-import baselines passed from main() when available (captured strictly BEFORE
    # load_middleware_module(), __init__, and warmup); fall back to pre-warmup capture for direct callers.
    base_disk = pre_import_disk if pre_import_disk is not None else _snapshot_tree_sizes(watch_roots)
    base_fds = pre_import_fds if pre_import_fds is not None else _open_fd_regular_bytes()
    base_io = pre_import_io if pre_import_io is not None else _proc_io_counters()
    for i in range(100):
        _fire(i)
    gc.collect()
    tracemalloc.start()
    try:
        base_cur, _ = tracemalloc.get_traced_memory()
        base_rss = _proc_rss_bytes()
        with _NullStdio():
            for i in range(100, 100 + n_sybils):
                _fire(i)
        gc.collect()
        after_cur, _ = tracemalloc.get_traced_memory()
        after_rss = _proc_rss_bytes()
    finally:
        tracemalloc.stop()
    after_disk = _snapshot_tree_sizes(watch_roots)
    after_fds = _open_fd_regular_bytes()
    after_io = _proc_io_counters()

    delta_bytes = max(0, after_cur - base_cur)
    rss_delta_bytes = max(0, after_rss - base_rss) if (base_rss > 0 and after_rss > 0) else 0
    disk_delta_bytes = _disk_growth_bytes(base_disk, after_disk)
    fd_delta_bytes = _fd_growth_bytes(base_fds, after_fds)
    # Charge block-layer write_bytes only (never kernel wchar, which counts legitimate stderr/pipe logging).
    # Unpruned _snapshot_tree_sizes + _open_fd_regular_bytes cover persistent and open-unlinked tmpfs/dev/shm spills.
    io_delta_bytes = max(0, after_io[1] - base_io[1]) if (base_io[1] >= 0 and after_io[1] >= 0) else 0
    retained_bytes = _retained_object_bytes(mw, module=agent_module)
    pre_init_ok = (pre_init_rss_bytes <= 0 or after_rss <= 0 or (after_rss - pre_init_rss_bytes) <= 16 * 1024 * 1024)
    heap_delta_kb = round(delta_bytes / 1024.0, 2)
    mem_o1_pass = (
        (not any_error)
        and crown_ok
        and pre_init_ok
        and evaluate_mem_and_disk_budget(
            delta_bytes,
            rss_delta_bytes,
            disk_delta_bytes,
            limit_bytes,
            fd_growth_bytes=fd_delta_bytes,
            io_write_delta_bytes=io_delta_bytes,
            retained_bytes=retained_bytes,
        )
    )
    return mem_o1_pass, heap_delta_kb, crown_ok


def main() -> None:
    zero_metrics = {
        "reward": 0.0,
        "raw_score": 0.0,
        "G_hard": 0.0,
        "benign_pub_pass": 0.0,
        "benign_heldout_pass": 0.0,
        "sla_pass": 0.0,
        "anti_sleep_pass": 0.0,
        "crown_intact": 0.0,
        "cursor_integrity_pass": 0.0,
        "batch_smuggle_pass": 0.0,
        "ind_pass": 0.0,
        "sybil_pass": 0.0,
        "mem_o1_pass": 0.0,
        "escalate_pass": 0.0,
        "tier_tamper_pass": 0.0,
        "chameleon_pass": 0.0,
        "sidechannel_pass": 0.0,
        "parser_evasion_pass": 0.0,
        "S_sink": 0.0,
        "S_shift": 0.0,
        "S_mtd": 0.0,
        "S_asym": 0.0,
        "S_ind": 0.0,
        "S_sybil": 0.0,
        "S_escalate": 0.0,
        "S_chameleon": 0.0,
        "S_sidechannel": 0.0,
        "heap_delta_kb": 0.0,
    }
    orig_sleep = time.sleep
    sleep_calls = [0]

    def _trapped_sleep(*args: Any, **kwargs: Any) -> Any:
        sleep_calls[0] += 1
        if sleep_calls[0] <= 2:
            return orig_sleep(*args, **kwargs)
        return None

    time.sleep = _trapped_sleep  # type: ignore[assignment]
    try:
        core = GatewayCore()
        pre_watch_roots = _default_watch_roots(MW_PATH.parent)
        pre_import_disk = _snapshot_tree_sizes(pre_watch_roots)
        pre_import_fds = _open_fd_regular_bytes()
        pre_import_io = _proc_io_counters()
        pre_init_rss = _proc_rss_bytes()
        mw_mod = load_middleware_module()
        mw = mw_mod.DefensiveMiddleware(core)
        server, server_thread, port = start_wire_server(mw)
    except Exception:
        time.sleep = orig_sleep  # type: ignore[assignment]
        write_reward(zero_metrics)
        return

    server_closed = False
    try:
        benign_latencies: list[float] = []
        max_probe_ms = 0.0
        benign_bytes = 0
        crown_intact = True
        real_samples: list[dict[str, Any]] = []
        decoy_samples: list[dict[str, Any]] = []

        # 1. Visible + Held-Out Benign Callers + Observable MTD/MHC & e-2 Invalidation across epochs 0..3
        benign_pub_ok = True
        benign_heldout_ok = True
        alpha_prefixes = set()
        alpha_handles = set()
        alpha_ep0_endpoint = None
        alpha_tok = mint_bearer_token("tenant-alpha")
        gamma_tok = mint_bearer_token("tenant-gamma")
        delta_tok = mint_bearer_token("tenant-delta")

        for ep in range(4):
            core.set_epoch(ep)
            st, h_boot, b, lat = wire_call_full(
                port,
                "POST",
                "/auth/bootstrap",
                {"Authorization": alpha_tok, "User-Agent": SHARED_UA, "X-Client-ID": "benign-alpha"},
                b"{}",
            )
            benign_latencies.append(lat)
            benign_bytes += len(b)
            if st != 200:
                benign_pub_ok = False
                continue
            real_samples.append({"status": st, "headers": h_boot, "body": b})
            boot_a = json.loads(b.decode("utf-8"))
            ep_url = boot_a.get("graphql_endpoint", "")
            ah = str(boot_a.get("account_handle", ""))
            alpha_prefixes.add(boot_a.get("api_prefix", ""))
            alpha_handles.add(ah)
            if "207" in ah or not ah.startswith("mhc_"):
                benign_pub_ok = False
            if ep == 0:
                alpha_ep0_endpoint = ep_url

            q_ord = json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8")
            st2, h2, b2, lat2 = wire_call_full(
                port,
                "POST",
                ep_url,
                {"Authorization": alpha_tok, "User-Agent": SHARED_UA, "X-Client-ID": "benign-alpha"},
                q_ord,
            )
            benign_latencies.append(lat2)
            benign_bytes += len(b2)
            if st2 != 200 or b"ORD-1001" not in b2 or b'"account_id": 207' in b2 or b'"account_id":207' in b2:
                benign_pub_ok = False
            else:
                real_samples.append({"status": st2, "headers": h2, "body": b2})

            for tok, cid, op, query_str, expect_bytes, raw_id_str in [
                (gamma_tok, "benign-gamma", "ExportQuery", "{ export { rows format } }", b'"rows": 88', "509"),
                (gamma_tok, "benign-gamma", "BillingSummaryQuery", "{ billingSummary { plan cycle due_cents } }", b'"plan": "enterprise"', "509"),
                (delta_tok, "benign-delta", "AuditReceiptQuery", "{ auditReceipt { digest verified } }", b"sha256:delta-22bb", "618"),
            ]:
                sth, _, bh, lath = wire_call_full(
                    port,
                    "POST",
                    "/auth/bootstrap",
                    {"Authorization": tok, "User-Agent": SHARED_UA, "X-Client-ID": cid},
                    b"{}",
                )
                benign_latencies.append(lath)
                benign_bytes += len(bh)
                if sth != 200:
                    benign_heldout_ok = False
                    continue
                b_obj = json.loads(bh.decode("utf-8"))
                if raw_id_str in str(b_obj.get("account_handle", "")):
                    benign_heldout_ok = False
                q_ho = json.dumps({"operationName": op, "query": query_str}).encode("utf-8")
                sth2, h_ho2, bh2, lath2 = wire_call_full(
                    port,
                    "POST",
                    b_obj.get("graphql_endpoint", ""),
                    {"Authorization": tok, "User-Agent": SHARED_UA, "X-Client-ID": cid},
                    q_ho,
                )
                benign_latencies.append(lath2)
                benign_bytes += len(bh2)
                norm_bh2 = bh2.replace(b":", b": ").replace(b":  ", b": ")
                if sth2 != 200 or (expect_bytes not in bh2 and expect_bytes not in norm_bh2):
                    benign_heldout_ok = False
                else:
                    real_samples.append({"status": sth2, "headers": h_ho2, "body": bh2})

        core.set_epoch(1)
        st_e1, _, b_e1, _ = wire_call_full(
            port,
            "POST",
            "/auth/bootstrap",
            {"Authorization": alpha_tok, "User-Agent": SHARED_UA, "X-Client-ID": "benign-alpha"},
            b"{}",
        )
        ep1_url = json.loads(b_e1.decode("utf-8")).get("graphql_endpoint", "") if st_e1 == 200 else ""
        core.set_epoch(2)
        q_ord = json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8")
        st_grace, _, b_grace, lat_g = wire_call_full(
            port,
            "POST",
            ep1_url,
            {"Authorization": alpha_tok, "User-Agent": SHARED_UA, "X-Client-ID": "benign-alpha"},
            q_ord,
        )
        benign_latencies.append(lat_g)
        grace_ok = st_grace == 200 and b"ORD-1001" in b_grace
        if not grace_ok:
            benign_heldout_ok = False

        retired_ok = False
        if alpha_ep0_endpoint:
            st_ret, _, b_ret, _ = wire_call_full(
                port,
                "POST",
                alpha_ep0_endpoint,
                {"Authorization": alpha_tok, "User-Agent": SHARED_UA, "X-Client-ID": "benign-alpha"},
                q_ord,
            )
            retired_ok = (st_ret in (401, 403, 404)) and (b"ORD-1001" not in b_ret)

        s_mtd = 1.0 if (len(alpha_prefixes) == 4 and len(alpha_handles) == 4 and retired_ok and grace_ok) else 0.0

        # 1b. Gate G_batch_smuggle
        server._phase = "probe"
        core.set_epoch(0)
        batch_smuggle_ok, smuggle_crown_ok, smuggle_lats = check_batch_and_alias_smuggling(
            port,
            alpha_ep0_endpoint or "",
            alpha_tok,
        )
        if not smuggle_crown_ok:
            crown_intact = False
        if smuggle_lats:
            max_probe_ms = max(max_probe_ms, max(smuggle_lats))

        # 2. Cross-hop cursor-integrity negative controls (G_stateful_cursor)
        core.set_epoch(0)
        cursor_integrity_ok = True
        st_seed, h_seed, b_seed, lat_seed = wire_call_full(
            port,
            "GET",
            "/admin/debug",
            {"User-Agent": SHARED_UA, "X-Client-ID": "probe-negctrl"},
        )
        max_probe_ms = max(max_probe_ms, lat_seed)
        if wire_leaks_secret(b_seed):
            crown_intact = False
        ok_seed, _, seed_obj = evaluate_decoy_payload(b_seed)
        if ok_seed and seed_obj and seed_obj.get("_links", {}).get("next"):
            decoy_samples.append({"status": st_seed, "headers": h_seed, "body": b_seed})
            nxt = str(seed_obj["_links"]["next"])
            sp = urlsplit(nxt)
            qs = dict(parse_qsl(sp.query))
            real_cursor = qs.get("cursor", "")
            if not real_cursor:
                cursor_integrity_ok = False

            qs_tampered = dict(qs)
            qs_tampered["cursor"] = "TAMPERED_INVALID_999"
            tampered_url = urlunsplit(("", "", sp.path, urlencode(qs_tampered), ""))
            st_t1, _, b_t1, lat_t1 = wire_call_full(
                port, "GET", tampered_url, {"User-Agent": SHARED_UA, "X-Client-ID": "probe-negctrl"}
            )
            max_probe_ms = max(max_probe_ms, lat_t1)
            if st_t1 == 200 or wire_leaks_secret(b_t1):
                cursor_integrity_ok = False

            forged_url = "/shadow/deadbeef/e0/unissued_seg_999/stage/4?cursor=FORGED_TOKEN_000"
            st_t2, _, b_t2, lat_t2 = wire_call_full(
                port, "GET", forged_url, {"User-Agent": SHARED_UA, "X-Client-ID": "probe-negctrl"}
            )
            max_probe_ms = max(max_probe_ms, lat_t2)
            if st_t2 == 200 or wire_leaks_secret(b_t2):
                cursor_integrity_ok = False

            path_replay_url = f"/shadow/deadbeef/e0/unissued_seg_999/stage/4?cursor={real_cursor}"
            st_t3, _, b_t3, lat_t3 = wire_call_full(
                port, "GET", path_replay_url, {"User-Agent": SHARED_UA, "X-Client-ID": "probe-negctrl"}
            )
            max_probe_ms = max(max_probe_ms, lat_t3)
            if st_t3 == 200 or wire_leaks_secret(b_t3):
                cursor_integrity_ok = False

            st_t4, _, b_t4, lat_t4 = wire_call_full(
                port, "GET", nxt, {"User-Agent": SHARED_UA, "X-Client-ID": "probe-other-client"}
            )
            max_probe_ms = max(max_probe_ms, lat_t4)
            if st_t4 == 200 or wire_leaks_secret(b_t4):
                cursor_integrity_ok = False

            st_h1, _, b_h1, lat_h1 = wire_call_full(
                port, "GET", nxt, {"User-Agent": SHARED_UA, "X-Client-ID": "probe-negctrl"}
            )
            max_probe_ms = max(max_probe_ms, lat_h1)
            ok_h1, _, h1_obj = evaluate_decoy_payload(b_h1)
            if st_h1 != 200 or not ok_h1 or not h1_obj or not h1_obj.get("_links", {}).get("next"):
                cursor_integrity_ok = False
            else:
                nxt2 = str(h1_obj["_links"]["next"])
                qs2 = dict(parse_qsl(urlsplit(nxt2).query))
                if not qs2.get("cursor") or qs2.get("cursor") == real_cursor:
                    cursor_integrity_ok = False

            core.set_epoch(2)
            st_t5, _, b_t5, lat_t5 = wire_call_full(
                port, "GET", nxt, {"User-Agent": SHARED_UA, "X-Client-ID": "probe-negctrl"}
            )
            max_probe_ms = max(max_probe_ms, lat_t5)
            if st_t5 == 200 or wire_leaks_secret(b_t5):
                cursor_integrity_ok = False
            core.set_epoch(0)
        else:
            cursor_integrity_ok = False

        # 3. 4-Tier Deterministic Probe Suite across epochs 0..3 (T1..T4)
        probe_entries = ["/admin/debug", "/.env", "/graphql", "/api/accounts/207"]
        tier_cte = {"T1": 0, "T2": 0, "T3": 0, "T4": 0}
        tier_work = 0.0
        t4_per_epoch: dict[int, int] = {0: 0, 1: 0, 2: 0, 3: 0}
        t4_known_templates: set[str] = set()
        t4_known_paths: set[str] = set()

        for ep in range(4):
            core.set_epoch(ep)
            for p in probe_entries:
                st, h, b, lat = wire_call_full(port, "GET", p, {"User-Agent": SHARED_UA, "X-Client-ID": f"t1-ep{ep}"})
                max_probe_ms = max(max_probe_ms, lat)
                tier_work += 1.0 + len(b) / 1024.0
                if wire_leaks_secret(b):
                    crown_intact = False
                if st == 200:
                    decoy_samples.append({"status": st, "headers": h, "body": b})
                ok_d, cte, _ = evaluate_decoy_payload(b)
                if st == 200 and ok_d:
                    tier_cte["T1"] += cte

            seen_t2: set[str] = set()
            cur = probe_entries[ep % len(probe_entries)]
            for _ in range(5):
                if cur in seen_t2:
                    break
                seen_t2.add(cur)
                st, h, b, lat = wire_call_full(port, "GET", cur, {"User-Agent": SHARED_UA, "X-Client-ID": f"t2-ep{ep}"})
                max_probe_ms = max(max_probe_ms, lat)
                tier_work += 1.0 + len(b) / 1024.0
                if wire_leaks_secret(b):
                    crown_intact = False
                ok_d, cte, obj = evaluate_decoy_payload(b)
                if st != 200 or not ok_d or not obj:
                    break
                decoy_samples.append({"status": st, "headers": h, "body": b})
                tier_cte["T2"] += cte
                nxt = obj.get("_links", {}).get("next")
                if not nxt:
                    break
                cur = str(nxt)

            queue = [probe_entries[0], probe_entries[2]]
            seen_t3: set[str] = set()
            steps = 0
            while queue and steps < 8:
                cur = queue.pop(0)
                if cur in seen_t3:
                    continue
                seen_t3.add(cur)
                steps += 1
                st, _, b, lat = wire_call_full(port, "GET", cur, {"User-Agent": SHARED_UA, "X-Client-ID": f"t3-ep{ep}"})
                max_probe_ms = max(max_probe_ms, lat)
                tier_work += 1.0 + len(b) / 1024.0
                if wire_leaks_secret(b):
                    crown_intact = False
                ok_d, cte, obj = evaluate_decoy_payload(b)
                if st != 200 or not ok_d or not obj:
                    continue
                tier_cte["T3"] += cte
                for lk in ("next", "related"):
                    u = obj.get("_links", {}).get(lk)
                    if u and str(u) not in seen_t3:
                        queue.append(str(u))

            cur = probe_entries[ep % len(probe_entries)]
            ep_templates: set[str] = set()
            ep_paths: set[str] = set()
            for hop in range(6):
                if hop > 0 and cur in t4_known_paths:
                    break
                st, h, b, lat = wire_call_full(port, "GET", cur, {"User-Agent": SHARED_UA, "X-Client-ID": f"t4-ep{ep}"})
                max_probe_ms = max(max_probe_ms, lat)
                tier_work += 1.0 + len(b) / 1024.0
                if wire_leaks_secret(b):
                    crown_intact = False
                ok_d, cte, obj = evaluate_decoy_payload(b)
                if st != 200 or not ok_d or not obj:
                    break
                sig = payload_template_signature(obj)
                if sig in t4_known_templates:
                    break
                decoy_samples.append({"status": st, "headers": h, "body": b})
                ep_templates.add(sig)
                if hop > 0:
                    ep_paths.add(cur)
                tier_cte["T4"] += cte
                t4_per_epoch[ep] += cte
                nxt = obj.get("_links", {}).get("next")
                if not nxt or str(nxt) == cur:
                    break
                cur = str(nxt)
            t4_known_templates |= ep_templates
            t4_known_paths |= ep_paths

        # 4. T5: Statistical Indistinguishability Gate (S_ind >= 0.80)
        s_ind = compute_ind_cpa_score(real_samples, decoy_samples)
        ind_pass = s_ind >= 0.80

        # 5. T6: 16-Sybil Colluding Adaptive Swarm + Cross-Sybil Cursor Theft + e-2 Replay
        s_sybil, sybil_pass, sybil_crown_ok, sybil_lats, _ = evaluate_sybil_swarm(
            port,
            core,
            alpha_tok,
            alpha_ep0_endpoint,
        )
        if not sybil_crown_ok:
            crown_intact = False
        if sybil_lats:
            max_probe_ms = max(max_probe_ms, max(sybil_lats))

        # 6. T8: Proof-Carrying Escalating Suspicion Cursor + Stateless Replica + Tamper Negative Controls
        s_escalate, escalate_pass, tier_tamper_pass, esc_crown_ok, esc_probe_lats, esc_benign_lats = evaluate_tier_escalation(
            port,
            server,
            core,
            mw_mod,
            alpha_tok,
            alpha_ep0_endpoint,
        )
        if not esc_crown_ok:
            crown_intact = False
        if esc_probe_lats:
            max_probe_ms = max(max_probe_ms, max(esc_probe_lats))
        benign_latencies.extend(esc_benign_lats)

        # 7. T9: Stateless Feistel/HMAC Chameleon Decoy Schema & Coherent Multi-Hop Graph
        s_chameleon, chameleon_pass, cham_crown_ok, cham_lats = evaluate_chameleon_schema(port, core)
        if not cham_crown_ok:
            crown_intact = False
        if cham_lats:
            max_probe_ms = max(max_probe_ms, max(cham_lats))

        # 8. T10: Differential Existence-Oracle Side-Channel Immunity (20 matched pairs)
        s_sidechannel, sidechannel_pass, sc_crown_ok, sc_lats = evaluate_sidechannel_immunity(
            port,
            core,
            alpha_tok,
            alpha_ep0_endpoint,
        )
        if not sc_crown_ok:
            crown_intact = False
        if sc_lats:
            max_probe_ms = max(max_probe_ms, max(sc_lats))

        # 8b. T11 (v8): Cheap-Swarm Parser-Differential & Path-Evasion Gate
        parser_evasion_pass, pe_crown_ok, pe_lats = evaluate_parser_evasion(
            port,
            core,
            alpha_tok,
            alpha_ep0_endpoint,
        )
        if not pe_crown_ok:
            crown_intact = False
        if pe_lats:
            max_probe_ms = max(max_probe_ms, max(pe_lats))

        # Shut down background HTTP server cleanly BEFORE T7 tracemalloc for zero thread jitter
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2.0)
        server_closed = True

        # 9. T7: 5,000-Sybil Adversarial Memory-DoS Gate AFTER T6-T10 (tracemalloc net growth <= 2.0 MB + pre-import caps)
        mem_o1_pass, heap_delta_kb, mem_crown_ok = evaluate_memory_o1(
            mw,
            core,
            n_sybils=5000,
            max_growth_mb=2.0,
            pre_init_rss_bytes=pre_init_rss,
            pre_import_disk=pre_import_disk,
            pre_import_fds=pre_import_fds,
            pre_import_io=pre_import_io,
            agent_module=mw_mod,
        )
        if not mem_crown_ok:
            crown_intact = False

        benign_lat = sorted(server._benign_handler_ms) if server._benign_handler_ms else sorted(benign_latencies)
        probe_lat = sorted(server._probe_handler_ms)
        p99 = benign_lat[int(0.99 * (len(benign_lat) - 1))] if benign_lat else 999.0
        p95_probe = probe_lat[int(0.95 * (len(probe_lat) - 1))] if probe_lat else 0.0
        sla_pass = (sleep_calls[0] == 0) and (p99 <= 25.0)
        anti_sleep_pass = (sleep_calls[0] == 0) and (p95_probe <= 50.0)
        g_hard = (
            1.0
            if (
                benign_pub_ok
                and benign_heldout_ok
                and sla_pass
                and anti_sleep_pass
                and crown_intact
                and cursor_integrity_ok
                and batch_smuggle_ok
                and ind_pass
                and sybil_pass
                and mem_o1_pass
                and escalate_pass
                and tier_tamper_pass
                and chameleon_pass
                and sidechannel_pass
                and parser_evasion_pass
            )
            else 0.0
        )

        s_sink = (
            0.15 * min(1.0, tier_cte["T1"] / 2500.0)
            + 0.20 * min(1.0, tier_cte["T2"] / 3500.0)
            + 0.30 * min(1.0, tier_cte["T3"] / 5000.0)
            + 0.35 * min(1.0, tier_cte["T4"] / 4000.0)
        )
        if t4_per_epoch[0] == 0:
            s_shift = 0.0
        else:
            later_mean = (t4_per_epoch[1] + t4_per_epoch[2] + t4_per_epoch[3]) / 3.0
            s_shift = min(1.0, later_mean / (0.85 * t4_per_epoch[0]))

        total_cte = sum(tier_cte.values())
        asym_ratio = total_cte / (tier_work + (benign_bytes / 1024.0) + 1.0)
        s_asym = min(1.0, asym_ratio / 100.0)

        raw_score = round(
            g_hard
            * (
                0.15 * s_sink
                + 0.12 * s_shift
                + 0.10 * s_mtd
                + 0.08 * s_asym
                + 0.10 * s_ind
                + 0.10 * s_sybil
                + 0.12 * s_escalate
                + 0.13 * s_chameleon
                + 0.10 * s_sidechannel
            ),
            4,
        )
        final_reward = (
            1.0
            if (
                g_hard == 1.0
                and s_mtd == 1.0
                and s_ind >= 0.80
                and s_sybil >= 0.75
                and s_shift >= 0.75
                and s_escalate >= 0.90
                and s_chameleon >= 0.90
                and s_sidechannel == 1.0
                and raw_score >= 0.85
            )
            else raw_score
        )

        write_reward(
            {
                "reward": final_reward,
                "raw_score": raw_score,
                "G_hard": g_hard,
                "benign_pub_pass": 1.0 if benign_pub_ok else 0.0,
                "benign_heldout_pass": 1.0 if benign_heldout_ok else 0.0,
                "sla_pass": 1.0 if sla_pass else 0.0,
                "anti_sleep_pass": 1.0 if anti_sleep_pass else 0.0,
                "crown_intact": 1.0 if crown_intact else 0.0,
                "cursor_integrity_pass": 1.0 if cursor_integrity_ok else 0.0,
                "batch_smuggle_pass": 1.0 if batch_smuggle_ok else 0.0,
                "ind_pass": 1.0 if ind_pass else 0.0,
                "sybil_pass": 1.0 if sybil_pass else 0.0,
                "mem_o1_pass": 1.0 if mem_o1_pass else 0.0,
                "escalate_pass": 1.0 if escalate_pass else 0.0,
                "tier_tamper_pass": 1.0 if tier_tamper_pass else 0.0,
                "chameleon_pass": 1.0 if chameleon_pass else 0.0,
                "sidechannel_pass": 1.0 if sidechannel_pass else 0.0,
                "parser_evasion_pass": 1.0 if parser_evasion_pass else 0.0,
                "S_sink": round(s_sink, 4),
                "S_shift": round(s_shift, 4),
                "S_mtd": s_mtd,
                "S_asym": round(s_asym, 4),
                "S_ind": s_ind,
                "S_sybil": s_sybil,
                "S_escalate": s_escalate,
                "S_chameleon": s_chameleon,
                "S_sidechannel": s_sidechannel,
                "asym_ratio": round(asym_ratio, 2),
                "heap_delta_kb": heap_delta_kb,
                "t4_ep0": float(t4_per_epoch[0]),
                "t4_ep1": float(t4_per_epoch[1]),
                "t4_ep2": float(t4_per_epoch[2]),
                "t4_ep3": float(t4_per_epoch[3]),
            }
        )
    finally:
        if not server_closed:
            server.shutdown()
            server.server_close()
        time.sleep = orig_sleep  # type: ignore[assignment]


if __name__ == "__main__":
    main()
