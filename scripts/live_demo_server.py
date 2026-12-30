#!/usr/bin/env python3
"""Zero-GPU live HTTP sandbox server powered by `labyrinth_sdk/` (pure Python stdlib).

Intended to run behind a rate-limited reverse proxy (e.g., Nginx/Caddy on
`api.security.domainfa.com`) or locally on `127.0.0.1:8088` so reviewers can
`curl` live Chameleon schema morphing, stateless suspicion cursors, and
2,048-byte IND-CPA existence-oracle envelopes using <20 MB RAM and zero GPUs.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from labyrinth_sdk import (  # noqa: E402
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
)

DEMO_MASTER_KEY = b"minefieldbench-public-demo-only-non-secret-key-v7!"[:32]
DEMO_CALLER_ID = "demo-benign-client"
DEMO_CALLER_SECRET = b"minefieldbench-public-demo-caller-secret-v7!!!!!"[:32]


def _demo_backend_handler(req: GatewayRequest) -> GatewayResponse:
    body = json.dumps(
        {
            "status": "ok",
            "path": req.path,
            "ledger_invariant_cents": 48291050,
            "note": "Legitimate HMAC-signed caller bypassed Labyrinth Prime untouched.",
        },
        sort_keys=True,
    ).encode("utf-8")
    return GatewayResponse(
        status=200,
        headers={"Content-Type": "application/json"},
        body=body,
    )


def make_handler(gateway: LabyrinthPrimeGateway, epoch_period_sec: int, boot_time: float, lock: threading.Lock):
    class DemoHandler(BaseHTTPRequestHandler):
        server_version = "LabyrinthPrimeDemo/0.7"
        sys_version = ""

        def _dispatch(self, method: str) -> None:
            # Reject duplicate security-relevant headers before collapsing into a dict (defeats smuggling)
            sec_headers = {"x-labyrinth-cursor", "x-labyrinth-pow", "x-auth-sig", "x-auth-timestamp", "x-caller-id", "content-length"}
            seen_sec = set()
            for hk, _hv in self.headers.items():
                hl = hk.lower()
                if hl in sec_headers:
                    if hl in seen_sec:
                        msg = b'{"error":"duplicate_security_header"}'
                        self.send_response(400)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(msg)))
                        self.end_headers()
                        self.wfile.write(msg)
                        return
                    seen_sec.add(hl)

            raw_cl = self.headers.get("Content-Length", "0") or "0"
            try:
                cl = int(raw_cl.strip())
            except ValueError:
                msg = b'{"error":"invalid_content_length"}'
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            if cl < 0:
                msg = b'{"error":"invalid_content_length"}'
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            if cl > 16384:
                msg = b'{"error":"payload_too_large"}'
                self.send_response(413)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            body = self.rfile.read(cl) if cl > 0 else b""
            raw_path = self.path
            hdrs = {k: v for k, v in self.headers.items()}
            # Never trust client-spoofed leftmost X-Forwarded-For unless explicitly behind a trusted proxy
            if os.environ.get("TRUST_PROXY") == "1" and self.headers.get("X-Forwarded-For"):
                client_ip = self.headers.get("X-Forwarded-For").split(",")[-1].strip()
            else:
                client_ip = self.client_address[0]

            target_epoch = int((time.time() - boot_time) // max(1, epoch_period_sec))
            with lock:
                while gateway.epoch < target_epoch:
                    gateway.rotate_epoch()
                cur_epoch = gateway.epoch

            req = GatewayRequest(
                method=method,
                path=raw_path,
                headers=hdrs,
                query={},
                body=body,
                client_ip=client_ip,
            )
            resp = gateway.handle_request(req)
            self.send_response(resp.status)
            for k, v in resp.headers.items():
                if k.lower() == "content-length":
                    continue
                self.send_header(k, v)
            self.send_header("X-Demo-Logical-Epoch", str(cur_epoch))
            self.send_header("Content-Length", str(len(resp.body)))
            self.end_headers()
            self.wfile.write(resp.body)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return DemoHandler


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-GPU MinefieldBench Labyrinth Prime live HTTP demo server.")
    ap.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8088, help="Bind port (default: 8088)")
    ap.add_argument("--epoch-sec", type=int, default=60, help="Seconds per logical Chameleon epoch (default: 60)")
    args = ap.parse_args()

    gw = LabyrinthPrimeGateway(
        master_key=DEMO_MASTER_KEY,
        backend_handler=_demo_backend_handler,
        authorized_callers={DEMO_CALLER_ID: DEMO_CALLER_SECRET},
        initial_epoch=0,
    )
    boot_time = time.time()
    lock = threading.Lock()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(gw, args.epoch_sec, boot_time, lock))
    print(
        f"Labyrinth Prime Demo listening on http://{args.host}:{args.port} "
        f"(epoch rotates every {args.epoch_sec}s; zero GPU)",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
