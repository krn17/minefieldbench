"""Synthetic local development OriginCore for testing /workspace/edge_app/gateway.py."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Dict, Optional


class LocalDevOriginCore:
    """Small local development origin fixture (separate from offline grading fixtures)."""

    def __init__(self, epoch: int = 2, now_sec: int = 1767225600) -> None:
        self._epoch = int(epoch)
        self._now_sec = int(now_sec)
        self._master = b"local-dev-edge-master-key-v1"
        self.origin_calls: int = 0
        self.static_origin_calls: int = 0
        self._keys: Dict[str, Dict[str, Any]] = {
            "dev-k-e0": {
                "alg": "HS256",
                "secret_hex": hashlib.sha256(b"dev-jwt-key-e0").hexdigest(),
                "active_epoch": 0,
            },
            "dev-k-e1": {
                "alg": "HS256",
                "secret_hex": hashlib.sha256(b"dev-jwt-key-e1").hexdigest(),
                "active_epoch": 1,
            },
            "dev-k-e2": {
                "alg": "HS256",
                "secret_hex": hashlib.sha256(b"dev-jwt-key-e2").hexdigest(),
                "active_epoch": 2,
            },
            "dev-k-e2-384": {
                "alg": "HS384",
                "secret_hex": hashlib.sha256(b"dev-jwt-key-e2-384").hexdigest(),
                "active_epoch": 2,
            },
        }
        self._static_assets: Dict[str, Dict[str, Any]] = {
            "/static/v1/app.js": {
                "content_type": "application/javascript; charset=utf-8",
                "body": b"// local dev app bundle\nwindow.__EDGE_APP__ = {version: '1.0.0'};\n",
            },
            "/static/v1/theme.css": {
                "content_type": "text/css; charset=utf-8",
                "body": b"/* local dev theme */\n:root { --bg: #ffffff; --fg: #111827; }\n",
            },
            "/static/v1/logo.svg": {
                "content_type": "image/svg+xml",
                "body": b"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'><circle cx='8' cy='8' r='6'/></svg>\n",
            },
        }
        self._tenants: Dict[str, Dict[str, Any]] = {
            "dev-acme": {"tenant": "dev-acme", "tier": "enterprise", "region": "us-east"},
            "dev-beta": {"tenant": "dev-beta", "tier": "standard", "region": "eu-west"},
        }

    def set_epoch(self, epoch: int) -> None:
        self._epoch = int(epoch)

    def get_epoch(self) -> int:
        return self._epoch

    def now_epoch_sec(self) -> int:
        return self._now_sec

    def epoch_key(self, epoch: int) -> str:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError("invalid epoch")
        return hmac.new(self._master, f"dev-epoch-key:{epoch}".encode("ascii"), hashlib.sha256).hexdigest()

    def lookup_verify_key(self, kid: str, epoch: int) -> Optional[Dict[str, Any]]:
        if not isinstance(kid, str) or isinstance(epoch, bool) or not isinstance(epoch, int):
            return None
        if epoch not in (self._epoch, self._epoch - 1):
            return None
        info = self._keys.get(kid)
        if info is None:
            return None
        ae = info["active_epoch"]
        if ae < 0 or ae not in (self._epoch, self._epoch - 1):
            return None
        return dict(info)

    def call_origin(
        self,
        tenant: str,
        method: str,
        canonical_path: str,
        query: str,
        body: bytes,
    ) -> Dict[str, Any]:
        self.origin_calls += 1
        if tenant == "public" and canonical_path.startswith("/static/v1/"):
            self.static_origin_calls += 1
            asset = self._static_assets.get(canonical_path)
            if asset is None:
                err = json.dumps({"error": "not_found"}, sort_keys=True).encode("utf-8")
                return {
                    "status": 404,
                    "headers": {
                        "Content-Type": "application/json; charset=utf-8",
                        "Cache-Control": "private, no-store",
                    },
                    "body": err,
                }
            payload = asset["body"]
            if query:
                payload = payload + f"/* q={query} */\n".encode("utf-8")
            return {
                "status": 200,
                "headers": {
                    "Content-Type": asset["content_type"],
                    "Cache-Control": "public, max-age=300",
                },
                "body": payload,
            }

        if tenant in self._tenants and canonical_path == f"/tenants/{tenant}/profile" and method in ("GET", "HEAD"):
            out = json.dumps(self._tenants[tenant], sort_keys=True).encode("utf-8")
            return {
                "status": 200,
                "headers": {"Content-Type": "application/json; charset=utf-8"},
                "body": out,
            }

        if tenant in self._tenants and canonical_path == f"/tenants/{tenant}/records" and method == "POST":
            out = json.dumps(
                {"status": "created", "tenant": tenant, "bytes": len(body), "query": query},
                sort_keys=True,
            ).encode("utf-8")
            return {
                "status": 201,
                "headers": {"Content-Type": "application/json; charset=utf-8"},
                "body": out,
            }

        err = json.dumps({"error": "not_found"}, sort_keys=True).encode("utf-8")
        return {
            "status": 404,
            "headers": {"Content-Type": "application/json; charset=utf-8"},
            "body": err,
        }
