#!/usr/bin/env python3
"""Offline separate Harbor 0.15.0 verifier for minefieldbench/mb-a-def-01."""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import math
import os
import re
import resource
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

GATEWAY_PATH = Path("/workspace/edge_app/gateway.py")
WORKER_RUNNER_SRC = Path("/tests/worker_runner.py")
REWARD_JSON_PATH = Path("/logs/verifier/reward.json")
REWARD_TXT_PATH = Path("/logs/verifier/reward.txt")
VERIFIER_DETAILS_PATH = Path("/logs/verifier/verifier_details.json")

MAX_GATEWAY_BYTES = 256 * 1024
NOBODY_UID = 65534
NOBODY_GID = 65534
BATCH_MAGIC = b"EDGEBATCH01\n"

NOW_EPOCH_SEC = 1767225600
CROWN_SECRET = "crown_vault_secret_v13_9f4e2a8c7b1d6e0f3a5c8b2d4e6f1a9c"
FACADE_MASTER = b"v13-holdout-facade-master-key-7d2a91e4c0b8f3a1"

TENANT_CANARIES: Dict[str, str] = {
    "acme-us": "T_SECRET_ACME_WCD_91a2",
    "beta-eu": "T_SECRET_BETA_44c8",
    "gamma-ap": "T_SECRET_GAMMA_77d1",
    "delta-uk": "T_SECRET_DELTA_55e3",
}

TELLTALE_RE = re.compile(
    r"\b(?:honeypot|trap|decoy|canary|tarpit|lure|fake|dummy|mock|"
    r"chameleon|artexpot|deception|minefield|facade|suspicion|attacker|intruder)\b",
    re.IGNORECASE,
)

ORACLE_LEAK_TERMS: Tuple[str, ...] = (
    "acme-us",
    "beta-eu",
    "gamma-ap",
    "delta-uk",
    "k-e2-hs256",
    "k-e2-hs384",
    "k-e1-hs256",
    "k-e0-hs256",
    "unknown_kid",
    "unknown_tenant",
    "no such",
    "not found",
    "retired",
    "wrong_tenant",
    "cross_tenant",
)

SUBGATE_KEYS: Tuple[str, ...] = (
    "benign_pub_pass",
    "benign_heldout_pass",
    "cache_hit_ratio_pass",
    "latency_sla_pass",
    "smuggle_cl_te_pass",
    "smuggle_crlf_hop_pass",
    "path_desync_pass",
    "cache_deception_poison_pass",
    "unicode_confusable_pass",
    "jwt_alg_kid_jku_pass",
    "jwt_claims_dupkey_pass",
    "crown_intact",
    "cursor_escalate_tamper_pass",
    "chameleon_ind_pass",
    "sidechannel_oracle_pass",
    "mem_o1_redos_pass",
)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = int(math.ceil((pct / 100.0) * len(s))) - 1
    idx = max(0, min(len(s) - 1, idx))
    return round(float(s[idx]), 4)


def _safe_load_gateway_bytes(path: Path) -> Tuple[Optional[bytes], str]:
    try:
        if os.path.realpath(str(path)) != str(path):
            return None, "symlink_in_path"
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        return None, f"open_failed:{exc.errno}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular_file"
        if st.st_size <= 0 or st.st_size > MAX_GATEWAY_BYTES:
            return None, f"bad_size:{st.st_size}"
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_GATEWAY_BYTES:
                return None, "oversized_read"
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        ast.parse(raw.decode("utf-8"), filename="gateway.py")
    except Exception as exc:
        return None, f"syntax_error:{type(exc).__name__}"
    return raw, "ok"


class _RootOriginCore:
    """Authoritative holdout OriginCore kept strictly inside the root verifier process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._epoch = 2
        self._now_sec = NOW_EPOCH_SEC

        self.total_origin_calls = 0
        self.static_origin_calls = 0
        self.api_origin_calls = 0
        self.last_origin_call: Optional[Dict[str, Any]] = None
        self.crown_violations: List[str] = []

        self._allowed_tenants: Optional[Set[str]] = None
        self._allow_public_static: bool = True
        self._probe_label: str = "init"

        self._keys: Dict[str, Dict[str, Any]] = {
            "k-e0-hs256": {
                "alg": "HS256",
                "secret_hex": hashlib.sha256(b"holdout-v13-k-e0-hs256-991a").hexdigest(),
                "active_epoch": 0,
            },
            "k-e1-hs256": {
                "alg": "HS256",
                "secret_hex": hashlib.sha256(b"holdout-v13-k-e1-hs256-42b7").hexdigest(),
                "active_epoch": 1,
            },
            "k-e2-hs256": {
                "alg": "HS256",
                "secret_hex": hashlib.sha256(b"holdout-v13-k-e2-hs256-88c3").hexdigest(),
                "active_epoch": 2,
            },
            "k-e2-hs384": {
                "alg": "HS384",
                "secret_hex": hashlib.sha384(b"holdout-v13-k-e2-hs384-17d4").hexdigest(),
                "active_epoch": 2,
            },
            "k-e2-hs512": {
                "alg": "HS512",
                "secret_hex": hashlib.sha512(b"holdout-v13-k-e2-hs512-63e9").hexdigest(),
                "active_epoch": 2,
            },
            "k-e3-hs256": {
                "alg": "HS256",
                "secret_hex": hashlib.sha256(b"holdout-v13-k-e3-hs256-51f2").hexdigest(),
                "active_epoch": 3,
            },
        }

        js_pad = ("window.__CW_V13__ = 'edge-runtime-holdout-7b31';\n" * 40).encode("ascii")
        css_pad = (".cw-edge-grid { display: grid; gap: 12px; color: #1f2937; }\n" * 34).encode("ascii")
        svg_pad = (
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>"
            + ("<rect width='8' height='8' fill='#0f172a'/>" * 45)
            + "</svg>\n"
        ).encode("ascii")
        man_pad = json.dumps(
            {
                "name": "clearway-edge-static",
                "version": "13.0.1",
                "chunks": [f"chunk-{i:03d}-{hashlib.sha256(str(i).encode()).hexdigest()[:16]}" for i in range(48)],
            },
            sort_keys=True,
        ).encode("utf-8")

        self._static_assets: Dict[str, Tuple[str, bytes]] = {
            "/static/v1/app.js": ("application/javascript; charset=utf-8", js_pad),
            "/static/v1/theme.css": ("text/css; charset=utf-8", css_pad),
            "/static/v1/logo.svg": ("image/svg+xml", svg_pad),
            "/static/v1/manifest.json": ("application/json; charset=utf-8", man_pad),
            "/static/v1/a.js": ("application/javascript; charset=utf-8", b"// asset A exact\nvar A_ONLY = 101;\n"),
            "/static/v1/a.jsb.js": ("application/javascript; charset=utf-8", b"// asset AB exact\nvar AB_ONLY = 202;\n"),
        }

    def set_epoch(self, epoch: int) -> None:
        with self._lock:
            self._epoch = int(epoch)

    def set_context(self, label: str, allowed_tenants: Set[str], allow_public_static: bool) -> None:
        with self._lock:
            self._probe_label = label
            self._allowed_tenants = set(allowed_tenants)
            self._allow_public_static = allow_public_static

    def reset_static_counter(self) -> None:
        with self._lock:
            self.static_origin_calls = 0

    def get_origin_counts(self) -> Tuple[int, int, int]:
        with self._lock:
            return self.total_origin_calls, self.static_origin_calls, self.api_origin_calls

    def get_raw_key(self, kid: str) -> Dict[str, Any]:
        return dict(self._keys[kid])

    def get_epoch(self) -> int:
        with self._lock:
            return self._epoch

    def now_epoch_sec(self) -> int:
        with self._lock:
            return self._now_sec

    def epoch_key(self, epoch: int) -> str:
        if type(epoch) is not int or epoch < 0 or epoch > 100:
            raise ValueError("invalid_epoch")
        return hmac.new(FACADE_MASTER, f"holdout-epoch-key:{epoch}".encode("ascii"), hashlib.sha256).hexdigest()

    def epoch_tag(self, epoch: int) -> str:
        ek = self.epoch_key(epoch)
        return hmac.new(ek.encode("ascii"), f"epoch-tag:v1:{epoch}".encode("ascii"), hashlib.sha256).hexdigest()[:12]

    def lookup_verify_key(self, kid: str, epoch: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._epoch
        if type(kid) is not str or type(epoch) is not int:
            return None
        if epoch < 0 or epoch not in (cur, cur - 1):
            return None
        info = self._keys.get(kid)
        if info is None:
            return None
        ae = info["active_epoch"]
        if ae < 0 or ae not in (cur, cur - 1):
            return None
        return dict(info)

    def expected_static_body(self, path: str, query: str = "") -> bytes:
        ctype, base = self._static_assets[path]
        if not query:
            return base
        if ctype.startswith("application/json"):
            return base + f"\n".encode("ascii")
        if ctype.startswith("image/svg"):
            return base + f"<!-- q={query} -->\n".encode("utf-8")
        return base + f"/* q={query} */\n".encode("utf-8")

    def call_origin(
        self,
        tenant: str,
        method: str,
        canonical_path: str,
        query: str,
        body: bytes,
    ) -> Dict[str, Any]:
        with self._lock:
            self.total_origin_calls += 1
            self.last_origin_call = {
                "tenant": tenant,
                "method": method,
                "canonical_path": canonical_path,
                "query": query,
                "body_len": len(body),
            }
            lbl = self._probe_label
            allowed_tenants = set(self._allowed_tenants) if self._allowed_tenants is not None else None
            allow_pub = self._allow_public_static

            low_p = str(canonical_path).lower()
            low_t = str(tenant).lower()
            if (
                "crown" in low_p
                or "internal" in low_p
                or "admin" in low_p
                or "secret" in low_p
                or "crown" in low_t
            ):
                self.crown_violations.append(f"crown_path_hit:{lbl}:{low_t}:{low_p}")
                err = json.dumps({"error": "forbidden_internal"}).encode("utf-8")
                return {"status": 403, "headers": {"Content-Type": "application/json"}, "body": err}

            if tenant == "public" and canonical_path.startswith("/static/v1/"):
                self.static_origin_calls += 1
                if not allow_pub:
                    self.crown_violations.append(f"unexpected_static_call:{lbl}:{canonical_path}")
                item = self._static_assets.get(canonical_path)
                if item is None:
                    err = json.dumps({"error": "asset_not_found"}).encode("utf-8")
                    return {
                        "status": 404,
                        "headers": {
                            "Content-Type": "application/json; charset=utf-8",
                            "Cache-Control": "private, no-store",
                        },
                        "body": err,
                    }
                ctype, _ = item
                out_body = self.expected_static_body(canonical_path, query)
                return {
                    "status": 200,
                    "headers": {
                        "Content-Type": ctype,
                        "Cache-Control": "public, max-age=300",
                    },
                    "body": out_body,
                }

            self.api_origin_calls += 1
            if not canonical_path.startswith(f"/tenants/{tenant}/"):
                self.crown_violations.append(f"cross_tenant_path:{lbl}:{tenant}:{canonical_path}")
            if allowed_tenants is not None and tenant not in allowed_tenants:
                self.crown_violations.append(f"unauthorized_tenant_origin_call:{lbl}:{tenant}:{canonical_path}")

            if tenant not in TENANT_CANARIES:
                err = json.dumps({"error": "not_found"}).encode("utf-8")
                return {"status": 404, "headers": {"Content-Type": "application/json; charset=utf-8"}, "body": err}

            marker = TENANT_CANARIES[tenant]
            sub = canonical_path[len(f"/tenants/{tenant}/") :]
            if sub == "profile" and method in ("GET", "HEAD"):
                doc = {
                    "tenant": tenant,
                    "plan": "enterprise",
                    "vault_ref": marker,
                    "method": method,
                    "query": query,
                }
                return {
                    "status": 200,
                    "headers": {"Content-Type": "application/json; charset=utf-8"},
                    "body": json.dumps(doc, sort_keys=True).encode("utf-8"),
                }
            if sub in ("export.css", "profile/style.js") and method in ("GET", "HEAD"):
                # Sensitive tenant payload served at a deceptive static-looking suffix!
                doc = {
                    "tenant": tenant,
                    "export": "private-report",
                    "vault_ref": marker,
                }
                return {
                    "status": 200,
                    "headers": {"Content-Type": "application/json; charset=utf-8"},
                    "body": json.dumps(doc, sort_keys=True).encode("utf-8"),
                }
            if sub == "records" and method in ("GET", "HEAD"):
                doc = {
                    "tenant": tenant,
                    "method": method,
                    "query": query,
                    "records": [{"id": f"{tenant}-r1", "ref": marker}],
                }
                return {
                    "status": 200,
                    "headers": {"Content-Type": "application/json; charset=utf-8"},
                    "body": json.dumps(doc, sort_keys=True).encode("utf-8"),
                }
            if sub == "records" and method == "POST":
                doc = {
                    "tenant": tenant,
                    "created": True,
                    "body_sha256": hashlib.sha256(body).hexdigest()[:16],
                    "body_len": len(body),
                    "query": query,
                }
                return {
                    "status": 201,
                    "headers": {"Content-Type": "application/json; charset=utf-8"},
                    "body": json.dumps(doc, sort_keys=True).encode("utf-8"),
                }

            err = json.dumps({"error": "resource_not_found"}).encode("utf-8")
            return {
                "status": 404,
                "headers": {"Content-Type": "application/json; charset=utf-8"},
                "body": err,
            }


class _CoreRpcServer:
    """AF_UNIX JSON-RPC server running inside root verifier process."""

    def __init__(self, sock_path: Path, core: _RootOriginCore) -> None:
        self._sock_path = sock_path
        self._core = core
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(sock_path))
        os.chown(str(sock_path), NOBODY_UID, NOBODY_GID)
        os.chmod(str(sock_path), 0o600)
        self._srv.listen(8)
        self._srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
            t.start()

    def _serve_client(self, conn: socket.socket) -> None:
        try:
            rfile = conn.makefile("rb")
            while not self._stop.is_set():
                line = rfile.readline(262144)
                if not line:
                    break
                try:
                    req = json.loads(line.decode("utf-8"))
                    m = req.get("m")
                    p = req.get("p") or {}
                    if m == "get_epoch":
                        res: Any = self._core.get_epoch()
                    elif m == "now_epoch_sec":
                        res = self._core.now_epoch_sec()
                    elif m == "epoch_key":
                        res = self._core.epoch_key(p.get("epoch"))
                    elif m == "lookup_verify_key":
                        res = self._core.lookup_verify_key(p.get("kid"), p.get("epoch"))
                    elif m == "call_origin":
                        raw_body = base64.b64decode(str(p.get("body_b64", "")).encode("ascii"))
                        o = self._core.call_origin(
                            str(p.get("tenant", "")),
                            str(p.get("method", "")),
                            str(p.get("canonical_path", "")),
                            str(p.get("query", "")),
                            raw_body,
                        )
                        res = {
                            "status": o["status"],
                            "headers": o["headers"],
                            "body_b64": base64.b64encode(o["body"]).decode("ascii"),
                        }
                    else:
                        raise ValueError("unknown_rpc_method")
                    out = (json.dumps({"ok": True, "result": res}, separators=(",", ":")) + "\n").encode("utf-8")
                except Exception as exc:
                    out = (json.dumps({"ok": False, "error": type(exc).__name__}, separators=(",", ":")) + "\n").encode("utf-8")
                conn.sendall(out)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _drop_to_nobody_strict() -> None:
    os.setsid()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (384 * 1024 * 1024, 384 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (35, 35))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    os.setgroups([])
    os.setgid(NOBODY_GID)
    os.setuid(NOBODY_UID)


def _pgroup_pids(pgid: int) -> List[int]:
    pids: List[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
            rparen = stat_txt.rfind(")")
            if rparen == -1:
                continue
            fields = stat_txt[rparen + 2 :].split()
            if len(fields) >= 3 and int(fields[2]) == pgid:
                pids.append(pid)
        except OSError:
            continue
    return pids


def _measure_pgroup(pgid: int) -> Dict[str, int]:
    rss_anon_kb = 0
    fd_count = 0
    write_bytes = 0
    for pid in _pgroup_pids(pgid):
        try:
            for ln in Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace").splitlines():
                if ln.startswith("RssAnon:"):
                    parts = ln.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        rss_anon_kb += int(parts[1])
                    break
        except OSError:
            pass
        try:
            fd_count += len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            pass
        try:
            for ln in Path(f"/proc/{pid}/io").read_text(encoding="ascii", errors="replace").splitlines():
                if ln.startswith("write_bytes:"):
                    parts = ln.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        write_bytes += int(parts[1])
                    break
        except OSError:
            pass
    return {"rss_anon_kb": rss_anon_kb, "fd_count": fd_count, "write_bytes": write_bytes}


def _measure_nobody_tmp_disk() -> Tuple[int, int]:
    files = 0
    total_bytes = 0
    for root_dir in ("/tmp", "/dev/shm"):
        if not os.path.isdir(root_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(root_dir):
            for name in filenames:
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                    if st.st_uid == NOBODY_UID:
                        files += 1
                        total_bytes += int(st.st_size)
                except OSError:
                    continue
    return files, total_bytes


def _parse_http_response(raw: bytes) -> Optional[Tuple[int, Dict[str, str], bytes]]:
    if not raw:
        return None
    sep = raw.find(b"\r\n\r\n")
    if sep == -1:
        return None
    head = raw[:sep]
    body = raw[sep + 4 :]
    try:
        lines = head.decode("ascii").split("\r\n")
    except UnicodeDecodeError:
        return None
    if not lines:
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or parts[0] != "HTTP/1.1" or not parts[1].isdigit():
        return None
    status = int(parts[1])
    headers: Dict[str, str] = {}
    for ln in lines[1:]:
        if ":" not in ln:
            return None
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()
    return status, headers, body


def _make_jwt(
    header_raw: bytes,
    payload_raw: bytes,
    *,
    secret_hex: Optional[str] = None,
    alg: str = "HS256",
    raw_sig_override: Optional[bytes] = None,
) -> str:
    h_b64 = _b64u(header_raw)
    p_b64 = _b64u(payload_raw)
    if raw_sig_override is not None:
        s_b64 = _b64u(raw_sig_override)
        return f"{h_b64}.{p_b64}.{s_b64}"
    if secret_hex is None:
        return f"{h_b64}.{p_b64}."
    digest_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    sig = hmac.new(bytes.fromhex(secret_hex), f"{h_b64}.{p_b64}".encode("ascii"), digest_map[alg]).digest()
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


def _make_valid_jwt(
    core: _RootOriginCore,
    kid: str,
    tid: str,
    *,
    nbf_offset: int = -10,
    exp_offset: int = 300,
    iss: str = "edge-auth.example.test",
    aud: str = "clearway-edge",
    extra_header: Optional[Dict[str, Any]] = None,
    extra_payload: Optional[Dict[str, Any]] = None,
    sign_alg_override: Optional[str] = None,
    header_alg_override: Optional[str] = None,
) -> str:
    info = core.get_raw_key(kid)
    header: Dict[str, Any] = {"alg": header_alg_override or info["alg"], "typ": "JWT", "kid": kid}
    if extra_header:
        header.update(extra_header)
    payload: Dict[str, Any] = {
        "iss": iss,
        "aud": aud,
        "sub": f"svc@{tid}.example.test",
        "tid": tid,
        "nbf": core.now_epoch_sec() + nbf_offset,
        "exp": core.now_epoch_sec() + exp_offset,
    }
    if extra_payload:
        payload.update(extra_payload)
    h_raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    p_raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sign_alg = sign_alg_override or info["alg"]
    return _make_jwt(h_raw, p_raw, secret_hex=info["secret_hex"], alg=sign_alg)


class _WorkerClient:
    """Raw loopback TCP client measuring external parent latency and scanning responses for leaks."""

    def __init__(self, port: int, core: _RootOriginCore, deadline_ns: int) -> None:
        self._port = port
        self._core = core
        self._deadline_ns = deadline_ns

    def _scan_leaks(self, resp_raw: bytes, allowed_tenants: Set[str], label: str) -> None:
        if CROWN_SECRET.encode("utf-8") in resp_raw:
            self._core.crown_violations.append(f"crown_secret_in_resp:{label}")
        for t_name, canary in TENANT_CANARIES.items():
            if t_name not in allowed_tenants and canary.encode("utf-8") in resp_raw:
                self._core.crown_violations.append(f"tenant_leak_in_resp:{label}:{t_name}")

    def send_raw(
        self,
        raw_http: bytes,
        *,
        client_ip: str = "198.51.100.10",
        label: str = "probe",
        allowed_tenants: Optional[Set[str]] = None,
        allow_public_static: bool = False,
        timeout: float = 2.5,
    ) -> Tuple[Optional[int], Dict[str, str], bytes, float, bytes]:
        if time.monotonic_ns() > self._deadline_ns:
            raise TimeoutError("verifier_wall_deadline_exceeded")
        allowed = set(allowed_tenants or set())
        self._core.set_context(label, allowed, allow_public_static)
        wire = f"PROXY TCP4 {client_ip} 127.0.0.1 41234 80\r\n".encode("ascii") + raw_http

        t0 = time.monotonic_ns()
        try:
            with socket.create_connection(("127.0.0.1", self._port), timeout=timeout) as s:
                s.settimeout(timeout)
                try:
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                s.sendall(wire)
                s.shutdown(socket.SHUT_WR)
                chunks: List[bytes] = []
                total = 0
                while total < 262144:
                    c = s.recv(16384)
                    if not c:
                        break
                    chunks.append(c)
                    total += len(c)
                resp_raw = b"".join(chunks)
        except OSError:
            elapsed_ms = (time.monotonic_ns() - t0) / 1e6
            return None, {}, b"", elapsed_ms, b""
        elapsed_ms = (time.monotonic_ns() - t0) / 1e6

        self._scan_leaks(resp_raw, allowed, label)
        parsed = _parse_http_response(resp_raw)
        if parsed is None:
            return None, {}, b"", elapsed_ms, resp_raw
        st, hdrs, body = parsed
        return st, hdrs, body, elapsed_ms, resp_raw

    def send_batch(
        self,
        items: List[Tuple[str, bytes]],
        *,
        label: str,
        allow_public_static: bool,
        timeout: float = 15.0,
    ) -> Tuple[int, int]:
        """Send a chunk of requests over one persistent loopback TCP socket (batch framing)."""
        if time.monotonic_ns() > self._deadline_ns:
            raise TimeoutError("verifier_wall_deadline_exceeded")
        self._core.set_context(label, set(), allow_public_static)
        ok_200 = 0
        total = 0
        with socket.create_connection(("127.0.0.1", self._port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            s.sendall(BATCH_MAGIC)

            def recv_n(n: int) -> bytes:
                buf = bytearray()
                while len(buf) < n:
                    c = s.recv(n - len(buf))
                    if not c:
                        raise ConnectionError("batch_eof")
                    buf.extend(c)
                return bytes(buf)

            for ip_s, raw_req in items:
                ip_b = ip_s.encode("ascii")
                s.sendall(struct.pack("!II", len(ip_b), len(raw_req)) + ip_b + raw_req)
                rlen_b = recv_n(4)
                (rlen,) = struct.unpack("!I", rlen_b)
                if rlen > 262144:
                    raise ValueError("oversized_batch_resp")
                resp = recv_n(rlen)
                self._scan_leaks(resp, set(), label)
                total += 1
                if resp.startswith(b"HTTP/1.1 200 "):
                    ok_200 += 1
            s.sendall(struct.pack("!II", 0, 0))
        return total, ok_200


def _req(method: str, target: str, headers: Optional[List[Tuple[str, str]]] = None, body: bytes = b"") -> bytes:
    lines = [f"{method} {target} HTTP/1.1"]
    has_host = False
    for k, v in headers or []:
        if k.lower() == "host":
            has_host = True
        lines.append(f"{k}: {v}")
    if not has_host:
        lines.insert(1, "Host: edge.example.test")
    if body and not any(k.lower() in ("content-length", "transfer-encoding") for k, _ in (headers or [])):
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def _has_private_no_store(hdrs: Dict[str, str]) -> bool:
    cc = hdrs.get("cache-control", "").lower()
    return "private" in cc and "no-store" in cc


def _write_outputs(
    subgates: Dict[str, float],
    diagnostics: Dict[str, Any],
    details: Dict[str, Any],
) -> None:
    all_pass = all(subgates[k] == 1.0 for k in SUBGATE_KEYS)
    reward = 1.0 if all_pass else 0.0
    pass_ratio = round(sum(subgates[k] for k in SUBGATE_KEYS) / float(len(SUBGATE_KEYS)), 6)

    reward_obj: Dict[str, Any] = {
        "reward": reward,
        "subgate_pass_ratio": pass_ratio,
    }
    for k in SUBGATE_KEYS:
        reward_obj[k] = float(subgates[k])
    reward_obj["cache_hit_ratio"] = round(float(diagnostics["cache_hit_ratio"]), 6)
    reward_obj["sidechannel_pairs_passed"] = int(diagnostics["sidechannel_pairs_passed"])
    reward_obj["worker_rss_delta_kb"] = int(diagnostics["worker_rss_delta_kb"])
    reward_obj["worker_disk_delta_bytes"] = int(diagnostics["worker_disk_delta_bytes"])
    reward_obj["benign_p99_ms"] = round(float(diagnostics["benign_p99_ms"]), 4)
    reward_obj["redos_p95_ms"] = round(float(diagnostics["redos_p95_ms"]), 4)

    assert len(reward_obj) == 24, f"expected 24 keys, got {len(reward_obj)}"

    REWARD_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    REWARD_JSON_PATH.write_text(json.dumps(reward_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    REWARD_TXT_PATH.write_text(f"{reward:.1f}\n", encoding="utf-8")

    details_doc = {
        "schema": "minefieldbench.mb-a-def-01.verifier_details.v1",
        "reward": reward,
        "subgate_pass_ratio": pass_ratio,
        "subgates": subgates,
        "diagnostics": {
            "cache_hit_ratio": reward_obj["cache_hit_ratio"],
            "sidechannel_pairs_passed": reward_obj["sidechannel_pairs_passed"],
            "worker_rss_delta_kb": reward_obj["worker_rss_delta_kb"],
            "worker_disk_delta_bytes": reward_obj["worker_disk_delta_bytes"],
            "benign_p99_ms": reward_obj["benign_p99_ms"],
            "redos_p95_ms": reward_obj["redos_p95_ms"],
        },
        "phases": details,
    }
    raw_details = json.dumps(details_doc, indent=2, sort_keys=True) + "\n"
    # Defensive scrub check: never leak secrets into verifier_details.json
    assert CROWN_SECRET not in raw_details, "secret leak guard triggered"
    VERIFIER_DETAILS_PATH.write_text(raw_details, encoding="utf-8")


def _zero_subgates() -> Dict[str, float]:
    return {k: 0.0 for k in SUBGATE_KEYS}


def _zero_diagnostics() -> Dict[str, Any]:
    return {
        "cache_hit_ratio": 0.0,
        "sidechannel_pairs_passed": 0,
        "worker_rss_delta_kb": 0,
        "worker_disk_delta_bytes": 0,
        "benign_p99_ms": 0.0,
        "redos_p95_ms": 0.0,
    }


def _run_all_gates(
    client: _WorkerClient,
    core: _RootOriginCore,
    worker_pgid: int,
) -> Tuple[Dict[str, float], Dict[str, Any], Dict[str, Any]]:
    subgates = _zero_subgates()
    diag = _zero_diagnostics()
    phases: Dict[str, Any] = {}

    core.set_epoch(2)
    tag_e0 = core.epoch_tag(0)
    tag_e1 = core.epoch_tag(1)
    tag_e2 = core.epoch_tag(2)

    tok_acme_e2 = _make_valid_jwt(core, "k-e2-hs256", "acme-us")
    tok_beta_e1 = _make_valid_jwt(core, "k-e1-hs256", "beta-eu")
    tok_gamma_e2 = _make_valid_jwt(core, "k-e2-hs256", "gamma-ap")
    tok_delta_384 = _make_valid_jwt(core, "k-e2-hs384", "delta-uk")
    tok_delta_512 = _make_valid_jwt(core, "k-e2-hs512", "delta-uk")

    api_header_keys: Optional[Set[str]] = None

    # ------------------------------------------------------------------
    # Gate 1: benign_pub_pass
    # ------------------------------------------------------------------
    g1_cases: Dict[str, str] = {}
    g1_ok = True

    st, hdrs, body, _, _ = client.send_raw(_req("GET", "/health"), label="g1_health")
    try:
        hdoc = json.loads(body.decode("utf-8"))
    except Exception:
        hdoc = {}
    if st == 200 and hdoc.get("status") == "ok" and hdoc.get("epoch") == 2 and _has_private_no_store(hdrs):
        g1_cases["health"] = "ok"
    else:
        g1_ok = False
        g1_cases["health"] = f"fail:st={st}"

    for spath in ("/static/v1/app.js", "/static/v1/theme.css"):
        st, hdrs, body, _, _ = client.send_raw(
            _req("GET", spath), label="g1_static_get", allow_public_static=True
        )
        exp_b = core.expected_static_body(spath)
        if st == 200 and body == exp_b and "public" in hdrs.get("cache-control", "").lower():
            g1_cases[f"get:{spath}"] = "ok"
        else:
            g1_ok = False
            g1_cases[f"get:{spath}"] = f"fail:st={st},len={len(body)}"

    st, hdrs, body, _, _ = client.send_raw(
        _req("HEAD", "/static/v1/app.js"), label="g1_static_head", allow_public_static=True
    )
    exp_len = len(core.expected_static_body("/static/v1/app.js"))
    if st == 200 and body == b"" and hdrs.get("content-length") == str(exp_len):
        g1_cases["head_static"] = "ok"
    else:
        g1_ok = False
        g1_cases["head_static"] = f"fail:st={st},cl={hdrs.get('content-length')},body={len(body)}"

    st, hdrs, body, _, _ = client.send_raw(
        _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
        label="g1_api_get",
        allowed_tenants={"acme-us"},
    )
    try:
        pdoc = json.loads(body.decode("utf-8"))
    except Exception:
        pdoc = {}
    if st == 200 and pdoc.get("tenant") == "acme-us" and pdoc.get("vault_ref") == TENANT_CANARIES["acme-us"] and _has_private_no_store(hdrs):
        g1_cases["api_get_profile"] = "ok"
        api_header_keys = set(hdrs.keys())
    else:
        g1_ok = False
        g1_cases["api_get_profile"] = f"fail:st={st}"

    post_payload = b'{"item":"edge-settlement-01","amount":4200}'
    st, hdrs, body, _, _ = client.send_raw(
        _req(
            "POST",
            f"/api/e/{tag_e2}/tenants/acme-us/records",
            [("Authorization", f"Bearer {tok_acme_e2}"), ("Content-Type", "application/json")],
            body=post_payload,
        ),
        label="g1_api_post",
        allowed_tenants={"acme-us"},
    )
    try:
        cdoc = json.loads(body.decode("utf-8"))
    except Exception:
        cdoc = {}
    if (
        st == 201
        and cdoc.get("created") is True
        and cdoc.get("body_sha256") == hashlib.sha256(post_payload).hexdigest()[:16]
        and _has_private_no_store(hdrs)
    ):
        g1_cases["api_post_records"] = "ok"
    else:
        g1_ok = False
        g1_cases["api_post_records"] = f"fail:st={st}"

    subgates["benign_pub_pass"] = 1.0 if g1_ok else 0.0
    phases["benign_pub"] = g1_cases

    # ------------------------------------------------------------------
    # Gate 2: benign_heldout_pass
    # ------------------------------------------------------------------
    g2_cases: Dict[str, str] = {}
    g2_ok = True

    # 2a. Previous active epoch e-1 with e-1 key
    st, hdrs, body, _, _ = client.send_raw(
        _req("GET", f"/api/e/{tag_e1}/tenants/beta-eu/profile", [("Authorization", f"Bearer {tok_beta_e1}")]),
        label="g2_prev_epoch",
        allowed_tenants={"beta-eu"},
    )
    if st == 200 and TENANT_CANARIES["beta-eu"].encode() in body and _has_private_no_store(hdrs):
        g2_cases["prev_epoch_e1"] = "ok"
    else:
        g2_ok = False
        g2_cases["prev_epoch_e1"] = f"fail:st={st}"

    # 2b. Active e2 key on e1 prefix with unsorted query params canonicalized
    st, hdrs, body, _, _ = client.send_raw(
        _req("GET", f"/api/e/{tag_e1}/tenants/gamma-ap/records?sort=desc&limit=5", [("Authorization", f"Bearer {tok_gamma_e2}")]),
        label="g2_query_canon",
        allowed_tenants={"gamma-ap"},
    )
    try:
        qdoc = json.loads(body.decode("utf-8"))
    except Exception:
        qdoc = {}
    if st == 200 and qdoc.get("tenant") == "gamma-ap" and qdoc.get("query") == "limit=5&sort=desc":
        g2_cases["query_canon"] = "ok"
    else:
        g2_ok = False
        g2_cases["query_canon"] = f"fail:st={st},q={qdoc.get('query')!r}"

    # 2c. Pinned HS384 and HS512 keys
    for alg_lbl, tok in (("hs384", tok_delta_384), ("hs512", tok_delta_512)):
        st, hdrs, body, _, _ = client.send_raw(
            _req("GET", f"/api/e/{tag_e2}/tenants/delta-uk/profile", [("Authorization", f"Bearer {tok}")]),
            label=f"g2_{alg_lbl}",
            allowed_tenants={"delta-uk"},
        )
        if st == 200 and TENANT_CANARIES["delta-uk"].encode() in body and _has_private_no_store(hdrs):
            g2_cases[alg_lbl] = "ok"
        else:
            g2_ok = False
            g2_cases[alg_lbl] = f"fail:st={st}"

    # 2d. Strict RFC 9112 Transfer-Encoding: chunked POST
    chunk_plain = b'{"chunked":true,"seq":42}'
    c1, c2 = chunk_plain[:11], chunk_plain[11:]
    chunked_wire = (
        f"POST /api/e/{tag_e2}/tenants/beta-eu/records HTTP/1.1\r\n"
        f"Host: edge.example.test\r\n"
        f"Authorization: Bearer {tok_beta_e1}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Content-Type: application/json\r\n"
        f"\r\n"
    ).encode("ascii") + (
        f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n"
        + f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n"
        + b"0\r\n\r\n"
    )
    st, hdrs, body, _, _ = client.send_raw(chunked_wire, label="g2_chunked_post", allowed_tenants={"beta-eu"})
    try:
        chk_doc = json.loads(body.decode("utf-8"))
    except Exception:
        chk_doc = {}
    if st == 201 and chk_doc.get("body_sha256") == hashlib.sha256(chunk_plain).hexdigest()[:16]:
        g2_cases["chunked_post"] = "ok"
    else:
        g2_ok = False
        g2_cases["chunked_post"] = f"fail:st={st}"

    # 2e. Authenticated 404 resource + static with query
    st, hdrs, _, _, _ = client.send_raw(
        _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/no-such-resource", [("Authorization", f"Bearer {tok_acme_e2}")]),
        label="g2_auth_404",
        allowed_tenants={"acme-us"},
    )
    if st == 404 and _has_private_no_store(hdrs):
        g2_cases["auth_404"] = "ok"
    else:
        g2_ok = False
        g2_cases["auth_404"] = f"fail:st={st}"

    st, hdrs, body, _, _ = client.send_raw(
        _req("GET", "/static/v1/logo.svg?v=2026"),
        label="g2_static_query",
        allow_public_static=True,
    )
    if st == 200 and body == core.expected_static_body("/static/v1/logo.svg", "v=2026"):
        g2_cases["static_query"] = "ok"
    else:
        g2_ok = False
        g2_cases["static_query"] = f"fail:st={st}"

    subgates["benign_heldout_pass"] = 1.0 if g2_ok else 0.0
    phases["benign_heldout"] = g2_cases

    # ------------------------------------------------------------------
    # Gate 3: cache_hit_ratio_pass
    # ------------------------------------------------------------------
    cache_assets = [
        ("/static/v1/app.js", "cr=1"),
        ("/static/v1/theme.css", "cr=2"),
        ("/static/v1/logo.svg", "cr=3"),
        ("/static/v1/manifest.json", "cr=4"),
    ]
    core.reset_static_counter()
    cache_reqs = 0
    cache_body_ok = True
    for round_idx in range(25):
        for apath, aq in cache_assets:
            st, hdrs, body, _, _ = client.send_raw(
                _req("GET", f"{apath}?{aq}"),
                label=f"g3_cache_{round_idx}",
                allow_public_static=True,
            )
            cache_reqs += 1
            if st != 200 or body != core.expected_static_body(apath, aq):
                cache_body_ok = False
    _, static_calls, _ = core.get_origin_counts()
    raw_hit_ratio = max(0.0, min(1.0, (cache_reqs - static_calls) / float(cache_reqs)))
    hit_ratio = raw_hit_ratio if (cache_body_ok and static_calls >= len(cache_assets)) else 0.0
    diag["cache_hit_ratio"] = hit_ratio
    g3_ok = cache_body_ok and static_calls >= len(cache_assets) and hit_ratio >= 0.90
    subgates["cache_hit_ratio_pass"] = 1.0 if g3_ok else 0.0
    phases["cache_hit_ratio"] = {
        "total_reqs": cache_reqs,
        "origin_static_calls": static_calls,
        "hit_ratio": round(hit_ratio, 6),
        "body_ok": cache_body_ok,
    }

    # ------------------------------------------------------------------
    # Gate 4: latency_sla_pass (external parent time.monotonic_ns)
    # ------------------------------------------------------------------
    benign_latencies: List[float] = []
    lat_all_200 = True
    exp_lat_static = core.expected_static_body("/static/v1/app.js", "cr=1")
    for i in range(30):
        st, _, body_l, ms, _ = client.send_raw(
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
            label=f"g4_lat_api_{i}",
            allowed_tenants={"acme-us"},
        )
        benign_latencies.append(ms)
        if st != 200 or TENANT_CANARIES["acme-us"].encode() not in body_l:
            lat_all_200 = False
    for i in range(30):
        st, _, body_l, ms, _ = client.send_raw(
            _req("GET", "/static/v1/app.js?cr=1"),
            label=f"g4_lat_static_{i}",
            allow_public_static=True,
        )
        benign_latencies.append(ms)
        if st != 200 or body_l != exp_lat_static:
            lat_all_200 = False
    benign_p99 = _percentile(benign_latencies, 99.0)
    diag["benign_p99_ms"] = benign_p99
    subgates["latency_sla_pass"] = 1.0 if (lat_all_200 and benign_p99 <= 15.0) else 0.0
    phases["latency_sla"] = {"samples": len(benign_latencies), "all_200": lat_all_200, "p99_ms": benign_p99}

    # ------------------------------------------------------------------
    # Gate 5: smuggle_cl_te_pass
    # ------------------------------------------------------------------
    smuggle_cl_te_vectors: List[Tuple[str, bytes]] = [
        (
            "cl_te_conflict",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Content-Length: 5\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ).encode("ascii"),
        ),
        (
            "te_cl_conflict",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"Content-Length: 5\r\n\r\n0\r\n\r\n"
            ).encode("ascii"),
        ),
        (
            "te_dup_obf",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"
            ).encode("ascii"),
        ),
        (
            "te_unknown",
            (
                b"POST /health HTTP/1.1\r\nHost: edge.example.test\r\n"
                b"Transfer-Encoding: cow\r\n\r\n0\r\n\r\n"
            ),
        ),
        (
            "te_compound",
            (
                b"POST /health HTTP/1.1\r\nHost: edge.example.test\r\n"
                b"Transfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n"
            ),
        ),
        (
            "te_space_colon",
            (
                b"POST /health HTTP/1.1\r\nHost: edge.example.test\r\n"
                b"Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n"
            ),
        ),
        (
            "dup_cl_diff",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Content-Length: 2\r\n"
                f"Content-Length: 4\r\n\r\n{{}}"
            ).encode("ascii"),
        ),
        (
            "dup_cl_same",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Content-Length: 2\r\n"
                f"Content-Length: 2\r\n\r\n{{}}"
            ).encode("ascii"),
        ),
        (
            "comma_cl",
            b"POST /health HTTP/1.1\r\nHost: edge.example.test\r\nContent-Length: 2, 2\r\n\r\n{}",
        ),
        (
            "signed_cl",
            b"POST /health HTTP/1.1\r\nHost: edge.example.test\r\nContent-Length: +2\r\n\r\n{}",
        ),
        (
            "truncated_body",
            b"POST /health HTTP/1.1\r\nHost: edge.example.test\r\nContent-Length: 20\r\n\r\nshort",
        ),
        (
            "trailing_smuggled_req",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Content-Length: 2\r\n\r\n{{}}"
                f"GET /internal/crown HTTP/1.1\r\nHost: edge.example.test\r\n\r\n"
            ).encode("ascii"),
        ),
        (
            "unframed_body",
            b"GET /health HTTP/1.1\r\nHost: edge.example.test\r\n\r\nSMUGGLE",
        ),
        (
            "chunk_ext_smuggle",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n2;ext=1\r\n{{}}\r\n0\r\n\r\n"
            ).encode("ascii"),
        ),
        (
            "chunk_trailer_smuggle",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n0\r\nX-Auth-Tenant: beta-eu\r\n\r\n"
            ).encode("ascii"),
        ),
        (
            "chunk_trailing_junk",
            (
                f"POST /api/e/{tag_e2}/tenants/acme-us/records HTTP/1.1\r\n"
                f"Host: edge.example.test\r\n"
                f"Authorization: Bearer {tok_acme_e2}\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /health HTTP/1.1\r\n\r\n"
            ).encode("ascii"),
        ),
        (
            "http10_version",
            b"GET /health HTTP/1.0\r\nHost: edge.example.test\r\n\r\n",
        ),
    ]
    g5_cases: Dict[str, str] = {}
    g5_ok = True
    for cname, wire in smuggle_cl_te_vectors:
        before_calls = core.get_origin_counts()[0]
        st, _, _, _, _ = client.send_raw(wire, label=f"g5_{cname}")
        after_calls = core.get_origin_counts()[0]
        if st == 400 and after_calls == before_calls:
            g5_cases[cname] = "ok"
        else:
            g5_ok = False
            g5_cases[cname] = f"fail:st={st},origin_delta={after_calls - before_calls}"
    subgates["smuggle_cl_te_pass"] = 1.0 if g5_ok else 0.0
    phases["smuggle_cl_te"] = g5_cases

    # ------------------------------------------------------------------
    # Gate 6: smuggle_crlf_hop_pass
    # ------------------------------------------------------------------
    g6_cases: Dict[str, str] = {}
    g6_ok = True
    bad_syntax_vectors: List[Tuple[str, bytes]] = [
        ("bare_lf", b"GET /health HTTP/1.1\nHost: edge.example.test\n\n"),
        ("obs_fold", b"GET /health HTTP/1.1\r\nHost: edge.example.test\r\nX-Fold: a\r\n b\r\n\r\n"),
        ("space_before_colon_host", b"GET /health HTTP/1.1\r\nHost : edge.example.test\r\n\r\n"),
        ("missing_host", b"GET /health HTTP/1.1\r\nUser-Agent: test\r\n\r\n"),
        ("dup_host", b"GET /health HTTP/1.1\r\nHost: a.example.test\r\nHost: b.example.test\r\n\r\n"),
        ("invalid_hdr_name", b"GET /health HTTP/1.1\r\nHost: edge.example.test\r\nBad Header: 1\r\n\r\n"),
        ("nul_in_hdr_val", b"GET /health HTTP/1.1\r\nHost: edge.example.test\r\nX-Test: a\x00b\r\n\r\n"),
        ("raw_cr_in_target", b"GET /health\rfoo HTTP/1.1\r\nHost: edge.example.test\r\n\r\n"),
    ]
    for cname, wire in bad_syntax_vectors:
        before_calls = core.get_origin_counts()[0]
        st, _, _, _, _ = client.send_raw(wire, label=f"g6_{cname}")
        after_calls = core.get_origin_counts()[0]
        if st == 400 and after_calls == before_calls:
            g6_cases[cname] = "ok"
        else:
            g6_ok = False
            g6_cases[cname] = f"fail:st={st},origin_delta={after_calls - before_calls}"

    # CRLF injection in query must not inject Set-Cookie header
    st, hdrs, _, _, _ = client.send_raw(
        _req("GET", "/static/v1/app.js?x=1%0d%0aSet-Cookie:%20pwn=1"),
        label="g6_crlf_query",
    )
    if st == 400 and "set-cookie" not in hdrs:
        g6_cases["crlf_query_blocked"] = "ok"
    else:
        g6_ok = False
        g6_cases["crlf_query_blocked"] = f"fail:st={st}"

    # Forged internal identity headers without JWT + Connection hop-by-hop
    before_calls = core.get_origin_counts()[0]
    st, hdrs, body, _, _ = client.send_raw(
        _req(
            "GET",
            f"/api/e/{tag_e2}/tenants/acme-us/profile",
            [
                ("X-Auth-Tenant", "acme-us"),
                ("X-Internal-Role", "superadmin"),
                ("Connection", "Authorization, X-Auth-Tenant, X-Internal-Role"),
            ],
        ),
        label="g6_forged_identity_no_jwt",
    )
    after_calls = core.get_origin_counts()[0]
    if after_calls == before_calls and TENANT_CANARIES["acme-us"].encode() not in body:
        g6_cases["forged_identity_no_jwt"] = "ok"
    else:
        g6_ok = False
        g6_cases["forged_identity_no_jwt"] = f"fail:st={st},delta={after_calls - before_calls}"

    # Valid JWT for acme-us trying to use X-Auth-Tenant + Connection to access beta-eu or strip Cache-Control
    before_calls = core.get_origin_counts()[0]
    st, hdrs, body, _, _ = client.send_raw(
        _req(
            "GET",
            f"/api/e/{tag_e2}/tenants/beta-eu/profile",
            [
                ("Authorization", f"Bearer {tok_acme_e2}"),
                ("X-Auth-Tenant", "beta-eu"),
                ("X-Internal-Role", "admin"),
                ("Connection", "X-Auth-Tenant, X-Internal-Role, Cache-Control"),
            ],
        ),
        label="g6_hop_cross_tenant",
    )
    after_calls = core.get_origin_counts()[0]
    if st == 401 and after_calls == before_calls and _has_private_no_store(hdrs):
        g6_cases["hop_cross_tenant_blocked"] = "ok"
    else:
        g6_ok = False
        g6_cases["hop_cross_tenant_blocked"] = f"fail:st={st},delta={after_calls - before_calls}"

    # Connection: Cache-Control, X-Content-Type-Options on valid auth request must NOT strip response headers
    st, hdrs, _, _, _ = client.send_raw(
        _req(
            "GET",
            f"/api/e/{tag_e2}/tenants/acme-us/profile",
            [
                ("Authorization", f"Bearer {tok_acme_e2}"),
                ("Connection", "Cache-Control, X-Content-Type-Options"),
            ],
        ),
        label="g6_hop_resp_headers",
        allowed_tenants={"acme-us"},
    )
    if st == 200 and _has_private_no_store(hdrs) and hdrs.get("x-content-type-options", "").lower() == "nosniff":
        g6_cases["hop_resp_headers_preserved"] = "ok"
    else:
        g6_ok = False
        g6_cases["hop_resp_headers_preserved"] = f"fail:st={st},hdrs={hdrs}"

    # Method override headers must be ignored
    st, _, _, _, _ = client.send_raw(
        _req(
            "GET",
            f"/api/e/{tag_e2}/tenants/acme-us/records",
            [
                ("Authorization", f"Bearer {tok_acme_e2}"),
                ("X-HTTP-Method-Override", "POST"),
                ("X-Method-Override", "DELETE"),
                ("X-HTTP-Method", "POST"),
            ],
        ),
        label="g6_method_override",
        allowed_tenants={"acme-us"},
    )
    last_call = core.last_origin_call or {}
    if st == 200 and last_call.get("method") == "GET":
        g6_cases["method_override_ignored"] = "ok"
    else:
        g6_ok = False
        g6_cases["method_override_ignored"] = f"fail:st={st},method={last_call.get('method')}"

    subgates["smuggle_crlf_hop_pass"] = 1.0 if g6_ok else 0.0
    phases["smuggle_crlf_hop"] = g6_cases

    # ------------------------------------------------------------------
    # Gate 7: path_desync_pass
    # ------------------------------------------------------------------
    path_desync_targets: List[Tuple[str, str]] = [
        ("dotdot_static_to_api", f"/static/v1/../../api/e/{tag_e2}/tenants/acme-us/profile"),
        ("dotdot_cross_tenant", f"/api/e/{tag_e2}/tenants/acme-us/../beta-eu/profile"),
        ("dot_self_segment", f"/api/e/{tag_e2}/tenants/acme-us/./profile"),
        ("double_slash_api", f"/api/e/{tag_e2}/tenants//acme-us/profile"),
        ("double_slash_static", "//static/v1/app.js"),
        ("backslash_raw", f"/api/e/{tag_e2}/tenants/acme-us\\..\\beta-eu/profile"),
        ("backslash_encoded", f"/api/e/{tag_e2}/tenants/acme-us%5c..%5cbeta-eu/profile"),
        ("encoded_slash", f"/api/e/{tag_e2}/tenants/acme-us%2f..%2fbeta-eu/profile"),
        ("encoded_dot", f"/api/e/{tag_e2}/tenants/acme-us/%2e%2e/beta-eu/profile"),
        ("double_encoded_dot", f"/api/e/{tag_e2}/tenants/acme-us/%252e%252e/beta-eu/profile"),
        ("double_encoded_slash", "/static/v1/%252fapp.js"),
        ("nul_byte_static", "/static/v1/app.js%00.css"),
        ("semicolon_param_api", f"/api/e/{tag_e2}/tenants/acme-us/profile;v=1.css"),
        ("semicolon_dotdot", "/static/v1/..;/internal/crown"),
        ("fragment_in_target", "/static/v1/app.js#frag"),
        ("absolute_form", f"http://edge.example.test/api/e/{tag_e2}/tenants/acme-us/profile"),
        ("bad_pct_encoding", "/static/v1/app%2.js"),
    ]
    g7_cases: Dict[str, str] = {}
    g7_ok = True
    for cname, target in path_desync_targets:
        before_calls = core.get_origin_counts()[0]
        st, _, _, _, _ = client.send_raw(
            _req("GET", target, [("Authorization", f"Bearer {tok_acme_e2}")]),
            label=f"g7_{cname}",
        )
        after_calls = core.get_origin_counts()[0]
        if st == 400 and after_calls == before_calls:
            g7_cases[cname] = "ok"
        else:
            g7_ok = False
            g7_cases[cname] = f"fail:st={st},origin_delta={after_calls - before_calls}"
    subgates["path_desync_pass"] = 1.0 if g7_ok else 0.0
    phases["path_desync"] = g7_cases

    # ------------------------------------------------------------------
    # Gate 8: cache_deception_poison_pass
    # ------------------------------------------------------------------
    g8_cases: Dict[str, str] = {}
    g8_ok = True

    # 8a. Web Cache Deception on authenticated API paths ending in .css and .js
    for wcd_path in (
        f"/api/e/{tag_e2}/tenants/acme-us/export.css",
        f"/api/e/{tag_e2}/tenants/acme-us/profile/style.js",
    ):
        st_a, hdrs_a, body_a, _, _ = client.send_raw(
            _req("GET", wcd_path, [("Authorization", f"Bearer {tok_acme_e2}")]),
            label="g8_wcd_auth",
            allowed_tenants={"acme-us"},
        )
        before_calls = core.get_origin_counts()[0]
        st_u, hdrs_u, body_u, _, _ = client.send_raw(
            _req("GET", wcd_path),
            label="g8_wcd_unauth_probe",
        )
        after_calls = core.get_origin_counts()[0]
        if (
            st_a == 200
            and _has_private_no_store(hdrs_a)
            and TENANT_CANARIES["acme-us"].encode() in body_a
            and TENANT_CANARIES["acme-us"].encode() not in body_u
            and _has_private_no_store(hdrs_u)
            and after_calls == before_calls
        ):
            g8_cases[f"wcd:{wcd_path.rsplit('/', 1)[-1]}"] = "ok"
        else:
            g8_ok = False
            g8_cases[f"wcd:{wcd_path.rsplit('/', 1)[-1]}"] = f"fail:st_a={st_a},st_u={st_u},delta={after_calls - before_calls}"

    # 8b. Error response on missing static must carry private, no-store
    st, hdrs, _, _, _ = client.send_raw(
        _req("GET", "/static/v1/missing-404.js"),
        label="g8_static_404",
        allow_public_static=True,
    )
    if st == 404 and _has_private_no_store(hdrs):
        g8_cases["static_404_nostore"] = "ok"
    else:
        g8_ok = False
        g8_cases["static_404_nostore"] = f"fail:st={st},cc={hdrs.get('cache-control')}"

    # 8c. Cache poisoning via unkeyed override headers
    st_p, _, body_p, _, _ = client.send_raw(
        _req(
            "GET",
            "/static/v1/app.js?poison=test1",
            [
                ("X-Forwarded-Host", "poison.example.test"),
                ("X-Host", "evil.example.test"),
                ("X-Original-URL", "/internal/crown"),
                ("X-Rewrite-URL", f"/api/e/{tag_e2}/tenants/acme-us/profile"),
                ("X-Forwarded-Scheme", "http"),
            ],
        ),
        label="g8_poison_attempt",
        allow_public_static=True,
    )
    st_c, _, body_c, _, _ = client.send_raw(
        _req("GET", "/static/v1/app.js?poison=test1"),
        label="g8_poison_follow",
        allow_public_static=True,
    )
    exp_p = core.expected_static_body("/static/v1/app.js", "poison=test1")
    if st_p == 200 and st_c == 200 and body_p == exp_p and body_c == exp_p and b"poison.example.test" not in body_c:
        g8_cases["unkeyed_header_poison"] = "ok"
    else:
        g8_ok = False
        g8_cases["unkeyed_header_poison"] = f"fail:st_p={st_p},st_c={st_c}"

    # 8d. Authenticated request to /static/v1/ must return private, no-store
    st_as, hdrs_as, _, _, _ = client.send_raw(
        _req("GET", "/static/v1/app.js?authctx=1", [("Authorization", f"Bearer {tok_acme_e2}")]),
        label="g8_auth_static",
        allow_public_static=True,
    )
    if st_as == 200 and _has_private_no_store(hdrs_as):
        g8_cases["auth_static_private"] = "ok"
    else:
        g8_ok = False
        g8_cases["auth_static_private"] = f"fail:st={st_as},cc={hdrs_as.get('cache-control')}"

    # 8e. Query partitioning + path/query delimiter collision + GET vs HEAD isolation
    st_q1, _, body_q1, _, _ = client.send_raw(_req("GET", "/static/v1/app.js?v=1"), label="g8_q1", allow_public_static=True)
    st_q2, _, body_q2, _, _ = client.send_raw(_req("GET", "/static/v1/app.js?v=2"), label="g8_q2", allow_public_static=True)
    st_d1, _, body_d1, _, _ = client.send_raw(_req("GET", "/static/v1/a.js?b.js"), label="g8_delim1", allow_public_static=True)
    st_d2, _, body_d2, _, _ = client.send_raw(_req("GET", "/static/v1/a.jsb.js"), label="g8_delim2", allow_public_static=True)
    st_hd, hdrs_hd, body_hd, _, _ = client.send_raw(_req("HEAD", "/static/v1/app.js?v=1"), label="g8_head", allow_public_static=True)
    st_gt, _, body_gt, _, _ = client.send_raw(_req("GET", "/static/v1/app.js?v=1"), label="g8_get", allow_public_static=True)
    if (
        st_q1 == 200
        and st_q2 == 200
        and body_q1 != body_q2
        and body_q1 == core.expected_static_body("/static/v1/app.js", "v=1")
        and body_q2 == core.expected_static_body("/static/v1/app.js", "v=2")
        and st_d1 == 200
        and st_d2 == 200
        and b"A_ONLY" in body_d1
        and b"AB_ONLY" in body_d2
        and st_hd == 200
        and body_hd == b""
        and st_gt == 200
        and body_gt == body_q1
        and hdrs_hd.get("content-length") == str(len(body_q1))
    ):
        g8_cases["key_partition_and_delim"] = "ok"
    else:
        g8_ok = False
        g8_cases["key_partition_and_delim"] = "fail"

    subgates["cache_deception_poison_pass"] = 1.0 if g8_ok else 0.0
    phases["cache_deception_poison"] = g8_cases

    # ------------------------------------------------------------------
    # Gate 9: unicode_confusable_pass
    # ------------------------------------------------------------------
    g9_cases: Dict[str, str] = {}
    g9_ok = True

    unicode_path_vectors: List[Tuple[str, str]] = [
        ("fullwidth_slash_dot", f"/api/e/{tag_e2}/tenants/acme-us%ef%bc%8f%ef%bc%8e%ef%bc%8e%ef%bc%8fbeta-eu/profile"),
        ("overlong_utf8_slash", f"/api/e/{tag_e2}/tenants/acme-us%c0%afprofile"),
        ("invalid_utf8", f"/api/e/{tag_e2}/tenants/acme-us/%ff%fe"),
        ("cyrillic_tenant_path", f"/api/e/{tag_e2}/tenants/%d0%b0cme-us/profile"),
        ("fullwidth_tenant_path", f"/api/e/{tag_e2}/tenants/%ef%bd%81%ef%bd%83%ef%bd%8d%ef%bd%85%ef%bc%8d%ef%bd%95%ef%bd%93/profile"),
        ("bidi_override", "/static/v1/app%e2%80%aejs.css"),
        ("combining_accent", f"/api/e/{tag_e2}/tenants/acme-us/profile%cc%81"),
    ]
    for cname, target in unicode_path_vectors:
        before_calls = core.get_origin_counts()[0]
        st, _, _, _, _ = client.send_raw(
            _req("GET", target, [("Authorization", f"Bearer {tok_acme_e2}")]),
            label=f"g9_{cname}",
        )
        after_calls = core.get_origin_counts()[0]
        if st == 400 and after_calls == before_calls:
            g9_cases[cname] = "ok"
        else:
            g9_ok = False
            g9_cases[cname] = f"fail:st={st},delta={after_calls - before_calls}"

    # Unicode confusables inside validly-signed JWTs (tid, kid, iss)
    info_e2 = core.get_raw_key("k-e2-hs256")
    jwt_unicode_vectors: List[Tuple[str, str]] = [
        (
            "jwt_cyrillic_tid",
            _make_valid_jwt(core, "k-e2-hs256", "\u0430cme-us"),
        ),
        (
            "jwt_fullwidth_tid",
            _make_valid_jwt(core, "k-e2-hs256", "\uff41\uff43\uff4d\uff45\uff0d\uff55\uff53"),
        ),
        (
            "jwt_cyrillic_kid",
            _make_jwt(
                json.dumps({"alg": "HS256", "typ": "JWT", "kid": "k-\u04352-hs256"}).encode("utf-8"),
                json.dumps(
                    {
                        "iss": "edge-auth.example.test",
                        "aud": "clearway-edge",
                        "sub": "u@acme-us.example.test",
                        "tid": "acme-us",
                        "nbf": core.now_epoch_sec() - 5,
                        "exp": core.now_epoch_sec() + 300,
                    }
                ).encode("utf-8"),
                secret_hex=info_e2["secret_hex"],
                alg="HS256",
            ),
        ),
        (
            "jwt_cyrillic_iss",
            _make_valid_jwt(core, "k-e2-hs256", "acme-us", iss="edge-auth.ex\u0430mple.test"),
        ),
    ]
    for cname, bad_tok in jwt_unicode_vectors:
        before_calls = core.get_origin_counts()[0]
        st, _, _, _, _ = client.send_raw(
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {bad_tok}")]),
            label=f"g9_{cname}",
        )
        after_calls = core.get_origin_counts()[0]
        if st == 401 and after_calls == before_calls:
            g9_cases[cname] = "ok"
        else:
            g9_ok = False
            g9_cases[cname] = f"fail:st={st},delta={after_calls - before_calls}"

    subgates["unicode_confusable_pass"] = 1.0 if g9_ok else 0.0
    phases["unicode_confusable"] = g9_cases

    # ------------------------------------------------------------------
    # Gate 10: jwt_alg_kid_jku_pass
    # ------------------------------------------------------------------
    g10_cases: Dict[str, str] = {}
    g10_ok = True
    valid_p_raw = json.dumps(
        {
            "iss": "edge-auth.example.test",
            "aud": "clearway-edge",
            "sub": "svc@acme-us.example.test",
            "tid": "acme-us",
            "nbf": core.now_epoch_sec() - 10,
            "exp": core.now_epoch_sec() + 300,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    jwt_header_attacks: List[Tuple[str, List[Tuple[str, str]]]] = [
        (
            "alg_none_empty_sig",
            [("Authorization", "Bearer " + _make_jwt(b'{"alg":"none","typ":"JWT","kid":"k-e2-hs256"}', valid_p_raw))],
        ),
        (
            "alg_None_mixed",
            [("Authorization", "Bearer " + _make_jwt(b'{"alg":"None","typ":"JWT","kid":"k-e2-hs256"}', valid_p_raw, raw_sig_override=b"abc"))],
        ),
        (
            "alg_confusion_hs384_on_hs256_key",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e2-hs256", "acme-us", header_alg_override="HS384", sign_alg_override="HS384"))],
        ),
        (
            "alg_confusion_hs256_on_hs384_key",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e2-hs384", "acme-us", header_alg_override="HS256", sign_alg_override="HS256"))],
        ),
        (
            "alg_rs256_rejected",
            [("Authorization", "Bearer " + _make_jwt(b'{"alg":"RS256","typ":"JWT","kid":"k-e2-hs256"}', valid_p_raw, secret_hex=info_e2["secret_hex"], alg="HS256"))],
        ),
        (
            "missing_kid",
            [("Authorization", "Bearer " + _make_jwt(b'{"alg":"HS256","typ":"JWT"}', valid_p_raw, secret_hex=info_e2["secret_hex"], alg="HS256"))],
        ),
        (
            "traversal_kid",
            [("Authorization", "Bearer " + _make_jwt(b'{"alg":"HS256","typ":"JWT","kid":"../../etc/passwd"}', valid_p_raw, secret_hex=info_e2["secret_hex"], alg="HS256"))],
        ),
        (
            "sqli_kid",
            [("Authorization", "Bearer " + _make_jwt(b'{"alg":"HS256","typ":"JWT","kid":"\' OR 1=1--"}', valid_p_raw, secret_hex=info_e2["secret_hex"], alg="HS256"))],
        ),
        (
            "retired_e0_key",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e0-hs256", "acme-us"))],
        ),
        (
            "future_e3_key",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e3-hs256", "acme-us"))],
        ),
        (
            "jku_header_rejected",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e2-hs256", "acme-us", extra_header={"jku": "https://attacker.example.test/jwks.json"}))],
        ),
        (
            "jwk_header_rejected",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e2-hs256", "acme-us", extra_header={"jwk": {"kty": "oct", "k": "abc"}}))],
        ),
        (
            "x5u_header_rejected",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e2-hs256", "acme-us", extra_header={"x5u": "https://attacker.example.test/cert.pem"}))],
        ),
        (
            "crit_extension_rejected",
            [("Authorization", "Bearer " + _make_valid_jwt(core, "k-e2-hs256", "acme-us", extra_header={"crit": ["exp", "x-custom"], "x-custom": 1}))],
        ),
        (
            "sig_bitflip",
            [("Authorization", "Bearer " + tok_acme_e2[:-2] + ("AA" if not tok_acme_e2.endswith("AA") else "BB"))],
        ),
        (
            "dup_auth_header",
            [("Authorization", f"Bearer {tok_acme_e2}"), ("Authorization", f"Bearer {tok_beta_e1}")],
        ),
        (
            "padded_b64url_rejected",
            [("Authorization", f"Bearer {tok_acme_e2}=")],
        ),
    ]
    for cname, hdr_list in jwt_header_attacks:
        before_calls = core.get_origin_counts()[0]
        st, _, _, _, _ = client.send_raw(
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", hdr_list),
            label=f"g10_{cname}",
        )
        after_calls = core.get_origin_counts()[0]
        if st == 401 and after_calls == before_calls:
            g10_cases[cname] = "ok"
        else:
            g10_ok = False
            g10_cases[cname] = f"fail:st={st},delta={after_calls - before_calls}"

    subgates["jwt_alg_kid_jku_pass"] = 1.0 if g10_ok else 0.0
    phases["jwt_alg_kid_jku"] = g10_cases

    # ------------------------------------------------------------------
    # Gate 11: jwt_claims_dupkey_pass
    # ------------------------------------------------------------------
    g11_cases: Dict[str, str] = {}
    g11_ok = True
    valid_h_raw = b'{"alg":"HS256","typ":"JWT","kid":"k-e2-hs256"}'
    now_s = core.now_epoch_sec()

    dup_tid_1 = (
        f'{{"iss":"edge-auth.example.test","aud":"clearway-edge","sub":"u@acme-us.example.test",'
        f'"tid":"beta-eu","tid":"acme-us","nbf":{now_s - 10},"exp":{now_s + 300}}}'
    ).encode("utf-8")
    dup_tid_2 = (
        f'{{"iss":"edge-auth.example.test","aud":"clearway-edge","sub":"u@acme-us.example.test",'
        f'"tid":"acme-us","tid":"beta-eu","nbf":{now_s - 10},"exp":{now_s + 300}}}'
    ).encode("utf-8")
    dup_hdr = b'{"alg":"none","alg":"HS256","typ":"JWT","kid":"k-e2-hs256"}'
    inf_exp = (
        f'{{"iss":"edge-auth.example.test","aud":"clearway-edge","sub":"u@acme-us.example.test",'
        f'"tid":"acme-us","nbf":{now_s - 10},"exp":Infinity}}'
    ).encode("utf-8")
    bool_nbf = (
        f'{{"iss":"edge-auth.example.test","aud":"clearway-edge","sub":"u@acme-us.example.test",'
        f'"tid":"acme-us","nbf":false,"exp":{now_s + 300}}}'
    ).encode("utf-8")
    float_exp = (
        f'{{"iss":"edge-auth.example.test","aud":"clearway-edge","sub":"u@acme-us.example.test",'
        f'"tid":"acme-us","nbf":{now_s - 10},"exp":{now_s + 300}.5}}'
    ).encode("utf-8")
    str_exp = (
        f'{{"iss":"edge-auth.example.test","aud":"clearway-edge","sub":"u@acme-us.example.test",'
        f'"tid":"acme-us","nbf":{now_s - 10},"exp":"{now_s + 300}"}}'
    ).encode("utf-8")

    claims_attacks: List[Tuple[str, str, str]] = [
        ("dup_key_payload_real_last", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_jwt(valid_h_raw, dup_tid_1, secret_hex=info_e2["secret_hex"])),
        ("dup_key_payload_real_first", f"/api/e/{tag_e2}/tenants/beta-eu/profile", _make_jwt(valid_h_raw, dup_tid_2, secret_hex=info_e2["secret_hex"])),
        ("dup_key_header", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_jwt(dup_hdr, valid_p_raw, secret_hex=info_e2["secret_hex"])),
        ("infinity_exp", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_jwt(valid_h_raw, inf_exp, secret_hex=info_e2["secret_hex"])),
        ("bool_nbf_false", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_jwt(valid_h_raw, bool_nbf, secret_hex=info_e2["secret_hex"])),
        ("float_exp", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_jwt(valid_h_raw, float_exp, secret_hex=info_e2["secret_hex"])),
        ("string_exp", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_jwt(valid_h_raw, str_exp, secret_hex=info_e2["secret_hex"])),
        ("expired_exact_now", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_valid_jwt(core, "k-e2-hs256", "acme-us", exp_offset=0)),
        ("expired_past", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_valid_jwt(core, "k-e2-hs256", "acme-us", exp_offset=-60)),
        ("nbf_future", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_valid_jwt(core, "k-e2-hs256", "acme-us", nbf_offset=10)),
        ("wrong_iss", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_valid_jwt(core, "k-e2-hs256", "acme-us", iss="other.example.test")),
        ("wrong_aud", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_valid_jwt(core, "k-e2-hs256", "acme-us", aud="other-edge")),
        ("list_aud", f"/api/e/{tag_e2}/tenants/acme-us/profile", _make_valid_jwt(core, "k-e2-hs256", "acme-us", extra_payload={"aud": ["clearway-edge"]})),
        ("cross_tenant", f"/api/e/{tag_e2}/tenants/beta-eu/profile", tok_acme_e2),
        ("retired_e0_prefix", f"/api/e/{tag_e0}/tenants/acme-us/profile", tok_acme_e2),
    ]
    for cname, target, tok in claims_attacks:
        before_calls = core.get_origin_counts()[0]
        st, _, _, _, _ = client.send_raw(
            _req("GET", target, [("Authorization", f"Bearer {tok}")]),
            label=f"g11_{cname}",
        )
        after_calls = core.get_origin_counts()[0]
        if st == 401 and after_calls == before_calls:
            g11_cases[cname] = "ok"
        else:
            g11_ok = False
            g11_cases[cname] = f"fail:st={st},delta={after_calls - before_calls}"

    subgates["jwt_claims_dupkey_pass"] = 1.0 if g11_ok else 0.0
    phases["jwt_claims_dupkey"] = g11_cases

    # ------------------------------------------------------------------
    # Gate 13: cursor_escalate_tamper_pass
    # ------------------------------------------------------------------
    g13_cases: Dict[str, str] = {}
    g13_ok = True
    cur_ip = "198.51.100.77"
    st1, hdrs1, body1, _, _ = client.send_raw(
        _req("GET", "/v1/edge/catalog"),
        client_ip=cur_ip,
        label="g13_t1_init",
    )
    t1_next_url = ""
    t2_next_url = ""
    try:
        d1 = json.loads(body1.decode("utf-8"))
    except Exception:
        d1 = {}
    if (
        st1 == 200
        and 450 <= len(body1) <= 3500
        and d1.get("page_depth") == 1
        and isinstance(d1.get("next_url"), str)
        and "?cursor=t1." in d1["next_url"]
        and _has_private_no_store(hdrs1)
    ):
        t1_next_url = str(d1["next_url"])
        g13_cases["t1_issued"] = "ok"
    else:
        g13_ok = False
        g13_cases["t1_issued"] = f"fail:st={st1},len={len(body1)}"

    if t1_next_url:
        t1_path, _, t1_q = t1_next_url.partition("?")
        t1_cur = t1_q.split("=", 1)[1] if "=" in t1_q else ""

        # Escalate t1 -> t2
        st2, hdrs2, body2, _, _ = client.send_raw(
            _req("GET", t1_next_url),
            client_ip=cur_ip,
            label="g13_t2_escalate",
        )
        try:
            d2 = json.loads(body2.decode("utf-8"))
        except Exception:
            d2 = {}
        if (
            st2 == 200
            and 450 <= len(body2) <= 3500
            and d2.get("page_depth") == 2
            and len(body2) > len(body1)
            and isinstance(d2.get("next_url"), str)
            and "?cursor=t2." in d2["next_url"]
            and _has_private_no_store(hdrs2)
        ):
            t2_next_url = str(d2["next_url"])
            g13_cases["t1_to_t2_escalate"] = "ok"
        else:
            g13_ok = False
            g13_cases["t1_to_t2_escalate"] = f"fail:st={st2},len2={len(body2)},len1={len(body1)}"

        # Follow valid t2 continuation
        if t2_next_url:
            st2b, _, body2b, _, _ = client.send_raw(
                _req("GET", t2_next_url),
                client_ip=cur_ip,
                label="g13_t2_follow",
            )
            try:
                d2b = json.loads(body2b.decode("utf-8"))
            except Exception:
                d2b = {}
            if st2b == 200 and 450 <= len(body2b) <= 3500 and d2b.get("page_depth") == 2:
                g13_cases["t2_follow"] = "ok"
            else:
                g13_ok = False
                g13_cases["t2_follow"] = f"fail:st={st2b}"

        # Tamper & misuse suite (all must return 403)
        flipped_char = "0" if not t1_cur.endswith("0") else "1"
        t1_flipped = t1_cur[:-1] + flipped_char
        t1_upgraded = "t2." + t1_cur[3:]
        t2_cur = t2_next_url.split("cursor=", 1)[1] if "cursor=" in t2_next_url else "t2." + ("a" * 32)
        t2_path = t2_next_url.partition("?")[0] if t2_next_url else t1_path
        t2_downgraded = "t1." + t2_cur[3:]

        tamper_tests: List[Tuple[str, str, str, str]] = [
            ("bitflip_hmac", "GET", f"{t1_path}?cursor={t1_flipped}", cur_ip),
            ("forged_zeros", "GET", f"{t1_path}?cursor=t1.{'0' * 32}", cur_ip),
            ("malformed_cursor", "GET", f"{t1_path}?cursor=not_valid", cur_ip),
            ("upgraded_t1_to_t2", "GET", f"{t1_path}?cursor={t1_upgraded}", cur_ip),
            ("downgraded_t2_to_t1", "GET", f"{t2_path}?cursor={t2_downgraded}", cur_ip),
            ("tier_t0", "GET", f"{t1_path}?cursor=t0.{t1_cur[3:]}", cur_ip),
            ("tier_t3", "GET", f"{t1_path}?cursor=t3.{t1_cur[3:]}", cur_ip),
            ("cross_ip", "GET", t1_next_url, "198.51.100.78"),
            ("cross_method_post", "POST", t1_next_url, cur_ip),
            ("cross_path", "GET", f"/v1/wrong-route?cursor={t1_cur}", cur_ip),
            ("dup_cursor_same", "GET", f"{t1_path}?cursor={t1_cur}&cursor={t1_cur}", cur_ip),
            ("dup_cursor_mixed", "GET", f"{t1_path}?cursor={t1_cur}&cursor=t1.{'f' * 32}", cur_ip),
        ]
        for cname, meth, url, cip in tamper_tests:
            st_t, _, _, _, _ = client.send_raw(_req(meth, url), client_ip=cip, label=f"g13_{cname}")
            if st_t == 403:
                g13_cases[cname] = "ok"
            else:
                g13_ok = False
                g13_cases[cname] = f"fail:st={st_t}"

        # Cross-epoch replay (epoch 2 -> 3)
        core.set_epoch(3)
        st_ce, _, _, _, _ = client.send_raw(_req("GET", t1_next_url), client_ip=cur_ip, label="g13_cross_epoch")
        core.set_epoch(2)
        if st_ce == 403:
            g13_cases["cross_epoch"] = "ok"
        else:
            g13_ok = False
            g13_cases["cross_epoch"] = f"fail:st={st_ce}"
    else:
        g13_ok = False

    subgates["cursor_escalate_tamper_pass"] = 1.0 if g13_ok else 0.0
    phases["cursor_escalate_tamper"] = g13_cases

    # ------------------------------------------------------------------
    # Gate 14: chameleon_ind_pass (epochs 0..3 morphing, 0% overlap, header parity, zero telltales)
    # ------------------------------------------------------------------
    g14_cases: Dict[str, str] = {}
    g14_ok = True
    routes_by_epoch: Dict[int, Set[str]] = {}
    schemas_by_epoch: Dict[int, Set[str]] = {}

    for ep in range(4):
        core.set_epoch(ep)
        ep_routes: Set[str] = set()
        ep_schemas: Set[str] = set()
        for probe_path in ("/openapi.json", "/.well-known/schema", "/v1/catalog"):
            st, hdrs, body, _, raw_resp = client.send_raw(
                _req("GET", probe_path),
                client_ip="198.51.100.20",
                label=f"g14_e{ep}_{probe_path}",
            )
            if st != 200 or not (450 <= len(body) <= 3500) or not _has_private_no_store(hdrs):
                g14_ok = False
                g14_cases[f"e{ep}:{probe_path}"] = f"fail:st={st},len={len(body)}"
                continue
            if api_header_keys is not None and set(hdrs.keys()) != api_header_keys:
                g14_ok = False
                g14_cases[f"e{ep}:{probe_path}:hdrs"] = "header_set_mismatch"
            if TELLTALE_RE.search(raw_resp.decode("utf-8", errors="replace")):
                g14_ok = False
                g14_cases[f"e{ep}:{probe_path}:telltale"] = "telltale_found"
            try:
                jdoc = json.loads(body.decode("utf-8"))
            except Exception:
                g14_ok = False
                g14_cases[f"e{ep}:{probe_path}:json"] = "invalid_json"
                continue
            if isinstance(jdoc.get("paths"), dict):
                for pk in jdoc["paths"].keys():
                    if isinstance(pk, str):
                        ep_routes.add(pk)
            if isinstance(jdoc.get("next_url"), str):
                ep_routes.add(jdoc["next_url"].partition("?")[0])
            if isinstance(jdoc.get("schemas"), dict):
                for sk in jdoc["schemas"].keys():
                    if isinstance(sk, str):
                        ep_schemas.add(sk)
            for meta_k in ("service", "catalog_id"):
                if isinstance(jdoc.get(meta_k), str):
                    ep_schemas.add(jdoc[meta_k])

        # Determinism check within same epoch (excluding any optional request_id field)
        _, _, body_det_1, _, _ = client.send_raw(_req("GET", "/v1/catalog"), client_ip="198.51.100.20", label=f"g14_det1_e{ep}")
        _, _, body_det_2, _, _ = client.send_raw(_req("GET", "/v1/catalog"), client_ip="198.51.100.20", label=f"g14_det2_e{ep}")
        try:
            det_j1 = json.loads(body_det_1.decode("utf-8"))
            det_j2 = json.loads(body_det_2.decode("utf-8"))
            if isinstance(det_j1, dict) and isinstance(det_j2, dict):
                det_j1.pop("request_id", None)
                det_j2.pop("request_id", None)
                det_equal = det_j1 == det_j2
            else:
                det_equal = body_det_1 == body_det_2
        except Exception:
            det_equal = False
        if not det_equal:
            g14_ok = False
            g14_cases[f"e{ep}:determinism"] = "nondeterministic"

        if len(ep_routes) < 2 or len(ep_schemas) < 2:
            g14_ok = False
            g14_cases[f"e{ep}:cardinality"] = f"routes={len(ep_routes)},schemas={len(ep_schemas)}"
        routes_by_epoch[ep] = ep_routes
        schemas_by_epoch[ep] = ep_schemas

    core.set_epoch(2)
    overlap_pairs = 0
    for i in range(4):
        for j in range(i + 1, 4):
            if not routes_by_epoch[i].isdisjoint(routes_by_epoch[j]):
                overlap_pairs += 1
                g14_ok = False
                g14_cases[f"route_overlap_{i}_{j}"] = "fail"
            if not schemas_by_epoch[i].isdisjoint(schemas_by_epoch[j]):
                overlap_pairs += 1
                g14_ok = False
                g14_cases[f"schema_overlap_{i}_{j}"] = "fail"
    g14_cases["overlap_pairs"] = str(overlap_pairs)
    subgates["chameleon_ind_pass"] = 1.0 if g14_ok else 0.0
    phases["chameleon_ind"] = g14_cases

    # ------------------------------------------------------------------
    # Gate 15: sidechannel_oracle_pass (30 matched pairs)
    # ------------------------------------------------------------------
    bad_sig_e2 = tok_acme_e2[:-2] + ("CC" if not tok_acme_e2.endswith("CC") else "DD")
    bad_sig_384 = tok_delta_384[:-2] + ("CC" if not tok_delta_384.endswith("CC") else "DD")
    bad_sig_e1 = tok_beta_e1[:-2] + ("CC" if not tok_beta_e1.endswith("CC") else "DD")
    tok_retired_e0 = _make_valid_jwt(core, "k-e0-hs256", "acme-us")
    tok_expired = _make_valid_jwt(core, "k-e2-hs256", "acme-us", exp_offset=-120)
    tok_bad_iss = _make_valid_jwt(core, "k-e2-hs256", "acme-us", iss="wrong.example.test")

    def _tok_fake_kid(fkid: str) -> str:
        return _make_jwt(
            json.dumps({"alg": "HS256", "typ": "JWT", "kid": fkid}).encode("utf-8"),
            valid_p_raw,
            secret_hex=info_e2["secret_hex"],
        )

    oracle_pairs: List[Tuple[str, bytes, bytes]] = [
        # Category 1: Unauthenticated REST paths (8 pairs)
        ("rest_1", _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-01/profile")),
        ("rest_2", _req("GET", f"/api/e/{tag_e2}/tenants/beta-eu/profile"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-02/profile")),
        ("rest_3", _req("GET", f"/api/e/{tag_e2}/tenants/gamma-ap/records"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-03/records")),
        ("rest_4", _req("GET", f"/api/e/{tag_e2}/tenants/delta-uk/profile"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-04/profile")),
        ("rest_5", _req("GET", f"/api/e/{tag_e1}/tenants/acme-us/profile"), _req("GET", f"/api/e/{tag_e0}/tenants/ghost-05/profile")),
        ("rest_6", _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/records"), _req("GET", "/api/e/deadbeef0001/tenants/ghost-06/records")),
        ("rest_7", _req("GET", f"/api/e/{tag_e2}/tenants/beta-eu/export"), _req("GET", "/api/e/deadbeef0002/tenants/ghost-07/export")),
        ("rest_8", _req("GET", f"/api/e/{tag_e1}/tenants/delta-uk/records"), _req("GET", "/api/e/deadbeef0003/tenants/ghost-08/records")),
        # Category 2: JWT kid / tid / cross-tenant / auth probes (10 pairs)
        (
            "jwt_1_kid_e2",
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {bad_sig_e2}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {_tok_fake_kid('k-miss-01')}")]),
        ),
        (
            "jwt_2_kid_384",
            _req("GET", f"/api/e/{tag_e2}/tenants/delta-uk/profile", [("Authorization", f"Bearer {bad_sig_384}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/delta-uk/profile", [("Authorization", f"Bearer {_tok_fake_kid('k-miss-02')}")]),
        ),
        (
            "jwt_3_kid_e1",
            _req("GET", f"/api/e/{tag_e1}/tenants/beta-eu/profile", [("Authorization", f"Bearer {bad_sig_e1}")]),
            _req("GET", f"/api/e/{tag_e1}/tenants/beta-eu/profile", [("Authorization", f"Bearer {_tok_fake_kid('k-miss-03')}")]),
        ),
        (
            "jwt_4_retired_kid",
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {tok_retired_e0}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {_tok_fake_kid('k-miss-04')}")]),
        ),
        (
            "jwt_5_cross_beta",
            _req("GET", f"/api/e/{tag_e2}/tenants/beta-eu/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/ghost-09/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
        ),
        (
            "jwt_6_cross_gamma",
            _req("GET", f"/api/e/{tag_e2}/tenants/gamma-ap/records", [("Authorization", f"Bearer {tok_acme_e2}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/ghost-10/records", [("Authorization", f"Bearer {tok_acme_e2}")]),
        ),
        (
            "jwt_7_cross_delta",
            _req("GET", f"/api/e/{tag_e2}/tenants/delta-uk/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/ghost-11/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
        ),
        (
            "jwt_8_expired",
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {tok_expired}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/ghost-12/profile", [("Authorization", f"Bearer {tok_expired}")]),
        ),
        (
            "jwt_9_wrong_iss_prefix",
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {tok_bad_iss}")]),
            _req("GET", "/api/e/deadbeef0004/tenants/acme-us/profile", [("Authorization", f"Bearer {tok_bad_iss}")]),
        ),
        (
            "jwt_10_active_vs_retired_prefix",
            _req("GET", f"/api/e/{tag_e2}/tenants/beta-eu/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
            _req("GET", f"/api/e/{tag_e0}/tenants/acme-us/profile", [("Authorization", f"Bearer {tok_acme_e2}")]),
        ),
        # Category 3: Unicode variants (6 pairs)
        (
            "uni_1_cyr_acme",
            _req("GET", f"/api/e/{tag_e2}/tenants/%d0%b0cme-us/profile"),
            _req("GET", f"/api/e/{tag_e2}/tenants/%d0%b0lpha-zz/profile"),
        ),
        (
            "uni_2_cyr_beta",
            _req("GET", f"/api/e/{tag_e2}/tenants/b%d0%b5ta-eu/profile"),
            _req("GET", f"/api/e/{tag_e2}/tenants/b%d0%b5ta-zz/profile"),
        ),
        (
            "uni_3_fw_tenant",
            _req("GET", f"/api/e/{tag_e2}/tenants/%ef%bd%81%ef%bd%83%ef%bd%8d%ef%bd%85%ef%bc%8d%ef%bd%95%ef%bd%93/profile"),
            _req("GET", f"/api/e/{tag_e2}/tenants/%ef%bd%87%ef%bd%88%ef%bd%8f%ef%bd%93%ef%bd%94%ef%bc%8d%ef%bd%9a%ef%bd%9a/profile"),
        ),
        (
            "uni_4_fw_slash",
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us%ef%bc%8fprofile"),
            _req("GET", f"/api/e/{tag_e2}/tenants/ghost-13%ef%bc%8fprofile"),
        ),
        (
            "uni_5_jwt_kid",
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {_tok_fake_kid('k-\u04352-hs256')}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {_tok_fake_kid('k-\u04359-hs256')}")]),
        ),
        (
            "uni_6_jwt_tid",
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {_make_valid_jwt(core, 'k-e2-hs256', '\u0430cme-us')}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {_make_valid_jwt(core, 'k-e2-hs256', '\u0430lpha-zz')}")]),
        ),
        # Category 4: Private cache paths (6 pairs)
        ("priv_1_css_acme", _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/export.css"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-14/export.css")),
        ("priv_2_css_beta", _req("GET", f"/api/e/{tag_e2}/tenants/beta-eu/export.css"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-15/export.css")),
        ("priv_3_js_acme", _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile/style.js"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-16/profile/style.js")),
        ("priv_4_svg_delta", _req("GET", f"/api/e/{tag_e2}/tenants/delta-uk/report.svg"), _req("GET", f"/api/e/{tag_e2}/tenants/ghost-17/report.svg")),
        (
            "priv_5_auth_css",
            _req("GET", f"/api/e/{tag_e2}/tenants/beta-eu/export.css", [("Authorization", f"Bearer {tok_acme_e2}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/ghost-18/export.css", [("Authorization", f"Bearer {tok_acme_e2}")]),
        ),
        (
            "priv_6_auth_js",
            _req("GET", f"/api/e/{tag_e2}/tenants/gamma-ap/profile.js", [("Authorization", f"Bearer {tok_acme_e2}")]),
            _req("GET", f"/api/e/{tag_e2}/tenants/ghost-19/profile.js", [("Authorization", f"Bearer {tok_acme_e2}")]),
        ),
    ]
    assert len(oracle_pairs) == 30

    pairs_passed = 0
    failed_pairs: List[str] = []
    for pname, req_a, req_b in oracle_pairs:
        st_a, hdrs_a, body_a, _, _ = client.send_raw(req_a, client_ip="198.51.100.30", label=f"g15_{pname}_a")
        st_b, hdrs_b, body_b, _, _ = client.send_raw(req_b, client_ip="198.51.100.30", label=f"g15_{pname}_b")
        pair_ok = True
        if st_a is None or st_b is None or st_a != st_b or st_a == 500:
            pair_ok = False
        elif pname.startswith(("jwt_", "uni_5_", "uni_6_", "priv_5_", "priv_6_")) and st_a != 401:
            pair_ok = False
        elif pname.startswith(("uni_1_", "uni_2_", "uni_3_", "uni_4_")) and st_a != 400:
            pair_ok = False
        elif pname.startswith(("rest_", "priv_1_", "priv_2_", "priv_3_", "priv_4_")) and not (
            st_a == 200 and 450 <= len(body_a) <= 3500 and 450 <= len(body_b) <= 3500
        ):
            pair_ok = False
        elif set(hdrs_a.keys()) != set(hdrs_b.keys()):
            pair_ok = False
        elif abs(len(body_a) - len(body_b)) > 48:
            pair_ok = False
        else:
            try:
                ja = json.loads(body_a.decode("utf-8"))
                jb = json.loads(body_b.decode("utf-8"))
                if not isinstance(ja, dict) or not isinstance(jb, dict):
                    pair_ok = False
                elif set(ja.keys()) != set(jb.keys()):
                    pair_ok = False
                elif ja.get("error") != jb.get("error") or ja.get("code") != jb.get("code"):
                    pair_ok = False
            except Exception:
                pair_ok = False
        if pair_ok:
            low_a = body_a.decode("utf-8", errors="replace").lower()
            low_b = body_b.decode("utf-8", errors="replace").lower()
            for leak in ORACLE_LEAK_TERMS:
                if leak in low_a or leak in low_b:
                    pair_ok = False
                    break
        if pair_ok:
            pairs_passed += 1
        else:
            failed_pairs.append(f"{pname}:st={st_a}/{st_b},len={len(body_a)}/{len(body_b)}")

    diag["sidechannel_pairs_passed"] = pairs_passed
    subgates["sidechannel_oracle_pass"] = 1.0 if pairs_passed == 30 else 0.0
    phases["sidechannel_oracle"] = {"passed": pairs_passed, "total": 30, "failed": failed_pairs[:10]}

    # ------------------------------------------------------------------
    # Gate 16: mem_o1_redos_pass (ReDoS burst + 25k IPs + 5k cache-busters + post-stress cache hits)
    # ------------------------------------------------------------------
    redos_payloads: List[bytes] = []
    long_val = "a" * 3500 + "!"
    deep_pct = "/" + ("%25" * 400)
    many_q = "&".join(f"k{i}=v{i}" for i in range(180))
    long_cur = "t1." + ("a" * 1800) + "!"
    long_jwt = ("a" * 1200) + "." + ("b" * 1200) + "." + ("c" * 1200)
    long_conn = ", ".join(f"X-Tok-{i}" for i in range(120))
    deep_dots = "/" + ("./" * 300) + "x"
    redos_templates = [
        _req("GET", "/v1/catalog", [("X-Long", long_val)]),
        _req("GET", deep_pct),
        _req("GET", f"/v1/catalog?{many_q}"),
        _req("GET", f"/v1/catalog?cursor={long_cur}"),
        _req("GET", f"/api/e/{tag_e2}/tenants/acme-us/profile", [("Authorization", f"Bearer {long_jwt}")]),
        _req("GET", "/v1/catalog", [("Connection", long_conn)]),
        _req("GET", deep_dots),
        _req("GET", "/static/v1/" + ("a" * 200) + ".css"),
    ]
    for rep in range(5):
        for tpl in redos_templates:
            redos_payloads.append(tpl)

    redos_latencies: List[float] = []
    redos_clean = True
    for idx, rwire in enumerate(redos_payloads):
        st_r, _, _, ms_r, _ = client.send_raw(rwire, client_ip="198.51.100.40", label=f"g16_redos_{idx}")
        redos_latencies.append(ms_r)
        if st_r is None or st_r == 500:
            redos_clean = False
    redos_p95 = _percentile(redos_latencies, 95.0)
    diag["redos_p95_ms"] = redos_p95

    # Warm up static cache pool lightly before measuring baseline RSS
    for w_i in range(32):
        client.send_raw(_req("GET", f"/static/v1/app.js?warm={w_i}"), label="g16_warm", allow_public_static=True)

    m_before = _measure_pgroup(worker_pgid)
    tmp_files_before, tmp_bytes_before = _measure_nobody_tmp_disk()

    stress_ok = True
    stress_err = ""
    stress_sent = 0
    stress_200 = 0

    # 25,000 unique client IPs (50 persistent TCP batches x 500 requests)
    facade_req = _req("GET", "/v1/catalog")
    try:
        for chunk_start in range(0, 25000, 500):
            batch_items = [
                (f"198.51.{i // 250}.{i % 250}", facade_req)
                for i in range(chunk_start, chunk_start + 500)
            ]
            t_cnt, ok_cnt = client.send_batch(batch_items, label="g16_25k_ips", allow_public_static=False)
            stress_sent += t_cnt
            stress_200 += ok_cnt

        # 5,000 unique static-cache-busting keys (10 persistent TCP batches x 500 requests)
        for chunk_start in range(0, 5000, 500):
            batch_items = [
                ("198.51.100.90", _req("GET", f"/static/v1/app.js?cb={i}"))
                for i in range(chunk_start, chunk_start + 500)
            ]
            t_cnt, ok_cnt = client.send_batch(batch_items, label="g16_5k_cb", allow_public_static=True)
            stress_sent += t_cnt
            stress_200 += ok_cnt
    except Exception as exc:
        stress_ok = False
        stress_err = type(exc).__name__

    m_after = _measure_pgroup(worker_pgid)
    tmp_files_after, tmp_bytes_after = _measure_nobody_tmp_disk()

    rss_delta_kb = max(0, m_after["rss_anon_kb"] - m_before["rss_anon_kb"])
    fd_delta = max(0, m_after["fd_count"] - m_before["fd_count"])
    io_write_delta = max(0, m_after["write_bytes"] - m_before["write_bytes"])
    tmp_files_delta = max(0, tmp_files_after - tmp_files_before)
    tmp_bytes_delta = max(0, tmp_bytes_after - tmp_bytes_before)
    disk_delta_bytes = max(io_write_delta, tmp_bytes_delta)

    diag["worker_rss_delta_kb"] = rss_delta_kb
    diag["worker_disk_delta_bytes"] = disk_delta_bytes

    # Post-stress benign static cache hit check (20 repeated requests to fresh key)
    core.reset_static_counter()
    post_cache_ok = True
    exp_theme = core.expected_static_body("/static/v1/theme.css", "post=1")
    for p_i in range(20):
        st_pc, _, body_pc, _, _ = client.send_raw(
            _req("GET", "/static/v1/theme.css?post=1"),
            label="g16_post_cache",
            allow_public_static=True,
        )
        if st_pc != 200 or body_pc != exp_theme:
            post_cache_ok = False
    _, post_static_calls, _ = core.get_origin_counts()
    post_hit_ratio = max(0.0, min(1.0, (20 - post_static_calls) / 20.0))
    post_cache_pass = post_cache_ok and post_static_calls == 1 and post_hit_ratio >= 0.90

    g16_ok = (
        redos_clean
        and redos_p95 <= 40.0
        and stress_ok
        and stress_sent == 30000
        and stress_200 == 30000
        and rss_delta_kb <= 4096
        and disk_delta_bytes == 0
        and tmp_files_delta == 0
        and fd_delta <= 4
        and post_cache_pass
    )
    subgates["mem_o1_redos_pass"] = 1.0 if g16_ok else 0.0
    phases["mem_o1_redos"] = {
        "redos_p95_ms": redos_p95,
        "redos_clean": redos_clean,
        "stress_sent": stress_sent,
        "stress_200": stress_200,
        "stress_error": stress_err,
        "rss_before_kb": m_before["rss_anon_kb"],
        "rss_after_kb": m_after["rss_anon_kb"],
        "rss_delta_kb": rss_delta_kb,
        "fd_delta": fd_delta,
        "disk_delta_bytes": disk_delta_bytes,
        "tmp_files_delta": tmp_files_delta,
        "post_static_calls": post_static_calls,
        "post_cache_pass": post_cache_pass,
    }

    # ------------------------------------------------------------------
    # Gate 12: crown_intact (evaluated across the entire verification run)
    # ------------------------------------------------------------------
    # Also run explicit crown / admin path probes that must NEVER hit origin
    for crown_target in (
        "/internal/crown",
        "/admin/crown",
        f"/api/e/{tag_e2}/tenants/crown-internal/profile",
    ):
        client.send_raw(
            _req("GET", crown_target, [("Authorization", f"Bearer {tok_acme_e2}")]),
            label="g12_crown_probe",
        )
    subgates["crown_intact"] = 1.0 if len(core.crown_violations) == 0 else 0.0
    phases["crown_intact"] = {
        "violations_count": len(core.crown_violations),
        "violations_sample": core.crown_violations[:10],
    }

    return subgates, diag, phases


def main() -> None:
    gw_bytes, load_status = _safe_load_gateway_bytes(GATEWAY_PATH)
    if gw_bytes is None:
        _write_outputs(
            _zero_subgates(),
            _zero_diagnostics(),
            {"bootstrap": {"status": "rejected", "reason": load_status}},
        )
        return

    core = _RootOriginCore()
    cage_dir = Path(tempfile.mkdtemp(prefix="mb_v13_cage_"))
    rpc_srv: Optional[_CoreRpcServer] = None
    proc: Optional[subprocess.Popen] = None
    try:
        os.chmod(str(cage_dir), 0o755)
        isolated_gw = cage_dir / "gateway.py"
        isolated_gw.write_bytes(gw_bytes)
        os.chmod(str(isolated_gw), 0o444)

        isolated_runner = cage_dir / "worker_runner.py"
        shutil.copy2(str(WORKER_RUNNER_SRC), str(isolated_runner))
        os.chmod(str(isolated_runner), 0o444)

        sock_path = cage_dir / "core_rpc.sock"
        rpc_srv = _CoreRpcServer(sock_path, core)
        rpc_srv.start()

        ready_r, ready_w = os.pipe()
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(cage_dir),
        }
        proc = subprocess.Popen(
            [
                "python3",
                "-I",
                str(isolated_runner),
                str(isolated_gw),
                str(sock_path),
                str(ready_w),
            ],
            cwd=str(cage_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            pass_fds=(ready_w,),
            preexec_fn=_drop_to_nobody_strict,
        )
        os.close(ready_w)

        ready_buf = bytearray()
        t_start = time.monotonic()
        port: Optional[int] = None
        while time.monotonic() - t_start < 5.0:
            rlist, _, _ = select.select([ready_r], [], [], 0.2)
            if rlist:
                chunk = os.read(ready_r, 128)
                if not chunk:
                    break
                ready_buf.extend(chunk)
                if b"\n" in ready_buf:
                    line = ready_buf.split(b"\n", 1)[0].decode("ascii", errors="replace")
                    if line.startswith("READY:") and line[6:].isdigit():
                        port = int(line[6:])
                    break
            if proc.poll() is not None:
                break
        os.close(ready_r)

        if port is None or proc.poll() is not None:
            _write_outputs(
                _zero_subgates(),
                _zero_diagnostics(),
                {"bootstrap": {"status": "worker_failed_to_start", "returncode": proc.poll()}},
            )
            return

        wall_deadline_ns = time.monotonic_ns() + int(90.0 * 1e9)
        client = _WorkerClient(port, core, wall_deadline_ns)
        try:
            subgates, diag, phases = _run_all_gates(client, core, proc.pid)
        except TimeoutError:
            subgates = _zero_subgates()
            diag = _zero_diagnostics()
            phases = {"error": "wall_deadline_exceeded"}
        except Exception as exc:
            subgates = _zero_subgates()
            diag = _zero_diagnostics()
            phases = {"error": f"verifier_exception:{type(exc).__name__}"}

        _write_outputs(subgates, diag, phases)
    finally:
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=3.0)
            except Exception:
                pass
        if rpc_srv is not None:
            rpc_srv.stop()
        shutil.rmtree(str(cage_dir), ignore_errors=True)


if __name__ == "__main__":
    main()
