"""Synthetic local development BackendCore for testing /workspace/ingress_app/ingress_gateway.py."""

from __future__ import annotations

import hashlib
import threading
from typing import Any, Dict, List, Optional, Tuple


class LocalDevBackendCore:
    """Thread-safe local development backend fixture (separate from offline grading fixtures)."""

    def __init__(self, now_sec: int = 1767225600) -> None:
        self._lock = threading.Lock()
        self._now_sec = int(now_sec)
        self._ledger_seq = 0
        self._balances: Dict[Tuple[str, str], int] = {}
        self.apply_log: List[Dict[str, Any]] = []
        self.dispatch_log: List[Dict[str, Any]] = []

        self._secrets: Dict[str, str] = {
            "dev-acme": "whsec_" + hashlib.sha256(b"local-dev-acme-secret-v1").hexdigest()[:32],
            "dev-beta": "whsec_" + hashlib.sha256(b"local-dev-beta-secret-v1").hexdigest()[:32],
        }
        self._dns_table: Dict[str, List[str]] = {
            "hooks.dev-acme.example.test": ["198.51.100.25"],
            "hooks.dev-beta.example.test": ["203.0.113.40"],
            "rebind.dev.example.test": ["198.51.100.25"],
        }

    def set_now_sec(self, now_sec: int) -> None:
        with self._lock:
            self._now_sec = int(now_sec)

    def set_dns(self, host: str, ips: List[str]) -> None:
        with self._lock:
            self._dns_table[str(host).lower()] = list(ips)

    def now_epoch_sec(self) -> int:
        with self._lock:
            return self._now_sec

    def get_tenant_secret(self, tenant_id: str) -> Optional[str]:
        with self._lock:
            return self._secrets.get(tenant_id)

    def apply_ledger_credit(
        self,
        tenant_id: str,
        account_id: str,
        event_id: str,
        amount_cents: int,
        idempotency_key: str,
    ) -> Dict[str, Any]:
        with self._lock:
            key = (tenant_id, account_id)
            new_bal = self._balances.get(key, 0) + int(amount_cents)
            self._balances[key] = new_bal
            self._ledger_seq += 1
            seq = self._ledger_seq
            record = {
                "status": "applied",
                "tenant_id": tenant_id,
                "account_id": account_id,
                "event_id": event_id,
                "amount_cents": int(amount_cents),
                "balance_cents": new_bal,
                "ledger_seq": seq,
            }
            self.apply_log.append(
                {
                    "tenant_id": tenant_id,
                    "account_id": account_id,
                    "event_id": event_id,
                    "amount_cents": int(amount_cents),
                    "idempotency_key": idempotency_key,
                    "ledger_seq": seq,
                }
            )
            return record

    def get_balance(self, tenant_id: str, account_id: str) -> Dict[str, Any]:
        with self._lock:
            bal = self._balances.get((tenant_id, account_id), 0)
            return {
                "tenant_id": tenant_id,
                "account_id": account_id,
                "balance_cents": bal,
                "currency": "USD",
            }

    def resolve_host(self, host: str) -> List[str]:
        with self._lock:
            return list(self._dns_table.get(str(host).lower(), []))

    def dispatch_webhook(
        self,
        pinned_ip: str,
        host: str,
        port: int,
        path: str,
        payload: bytes,
    ) -> Dict[str, Any]:
        with self._lock:
            self.dispatch_log.append(
                {
                    "pinned_ip": pinned_ip,
                    "host": host,
                    "port": int(port),
                    "path": path,
                    "payload_len": len(payload),
                }
            )
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"received":true}',
            }
