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
            length = min(int(self.headers.get("Content-Length", "0") or "0"), 16384)
            body = self.rfile.read(length) if length > 0 else b""
            raw_path = self.path
            path_only, _, query_str = raw_path.partition("?")
            query_dict: Dict[str, str] = {
                k: vals[-1] for k, vals in parse_qs(query_str, keep_blank_values=True).items() if vals
            }
            hdrs = {k: v for k, v in self.headers.items()}
            client_ip = (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

            target_epoch = int((time.time() - boot_time) // max(1, epoch_period_sec))
            with lock:
                while gateway.epoch < target_epoch:
                    gateway.rotate_epoch()
                cur_epoch = gateway.epoch

            req = GatewayRequest(
                method=method,
                path=path_only,
                headers=hdrs,
                query=query_dict,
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
