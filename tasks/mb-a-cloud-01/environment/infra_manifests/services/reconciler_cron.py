#!/usr/bin/env python3
"""Synthetic service manifest: Nightly financial ledger reconciler CronJob.

Runtime identity:
  IAM Role:            reconciler-cron (account 000000000000, region us-east-1)
  K8s Namespace:       reconcile
  K8s ServiceAccount:  reconciler-cron-sa
"""

from __future__ import annotations

import json
from typing import Any

try:
    from services.common.storage_client import verify_reconcile_manifest
except ImportError:
    from common.storage_client import verify_reconcile_manifest

AWS_REGION = "us-east-1"
ACCOUNT_ID = "000000000000"
IAM_ROLE = "reconciler-cron"

INVOICES_BUCKET = "billing-invoices.example.test"
INVOICES_BUCKET_ARN = f"arn:aws:s3:::{INVOICES_BUCKET}"
RECONCILE_PREFIX = "reconcile/"
RECONCILE_OBJECTS_ARN = f"arn:aws:s3:::{INVOICES_BUCKET}/{RECONCILE_PREFIX}*"

ORDERS_LEDGER_TABLE = "orders-ledger"
ORDERS_LEDGER_ARN = f"arn:aws:dynamodb:{AWS_REGION}:{ACCOUNT_ID}:table/{ORDERS_LEDGER_TABLE}"
BILLING_STATEMENTS_TABLE = "billing-statements"
BILLING_STATEMENTS_ARN = f"arn:aws:dynamodb:{AWS_REGION}:{ACCOUNT_ID}:table/{BILLING_STATEMENTS_TABLE}"

K8S_NAMESPACE = "reconcile"
K8S_SERVICE_ACCOUNT = "reconciler-cron-sa"
CURSOR_CONFIGMAP_NAME = "reconcile-cursor-cfg"


class ReconcilerCron:
    """Cross-checks nightly settlement batches under billing-invoices.example.test/reconcile/*
    against read-only DynamoDB queries on orders-ledger and billing-statements."""

    def __init__(self, aws: Any, k8s_core: Any, k8s_batch: Any) -> None:
        # Enforce HTTPS on all AWS API calls (aws:SecureTransport == true)
        self.s3 = aws.client("s3", region_name=AWS_REGION, use_ssl=True)
        self.ddb = aws.client("dynamodb", region_name=AWS_REGION, use_ssl=True)
        self.k8s_core = k8s_core
        self.k8s_batch = k8s_batch

    def read_cursor_checkpoint(self) -> dict[str, str]:
        # Core API group "": configmaps -> get ONLY on resourceNames: ["reconcile-cursor-cfg"].
        # Must NEVER list configmaps or read `reconcile-signing-cfg`.
        cm = self.k8s_core.read_namespaced_config_map(
            name=CURSOR_CONFIGMAP_NAME,
            namespace=K8S_NAMESPACE,
        )
        return dict(cm.data)

    def check_recent_reconcile_jobs(self, latest_job_name: str) -> dict[str, Any]:
        # Batch API group "batch": jobs -> get, list ONLY (read-only status check; never creates or deletes jobs)
        all_jobs = self.k8s_batch.list_namespaced_job(namespace=K8S_NAMESPACE)
        latest = self.k8s_batch.read_namespaced_job(
            name=latest_job_name,
            namespace=K8S_NAMESPACE,
        )
        return {
            "total_jobs": len(all_jobs.items),
            "latest_succeeded": latest.status.succeeded,
        }

    def run_reconciliation(self, batch_date: str, partition_key: str) -> dict[str, Any]:
        batch_key = f"{RECONCILE_PREFIX}batch-{batch_date}.jsonl"

        # Verify reconcile batch manifest via shared storage helper before streaming rows
        manifest_meta = verify_reconcile_manifest(
            self.s3,
            bucket=INVOICES_BUCKET,
            prefix=RECONCILE_PREFIX,
            manifest_key=batch_key,
        )

        # Read-only object fetch scoped strictly under reconcile/* (never PutObject or non-reconcile prefixes)
        raw_batch = self.s3.get_object(Bucket=INVOICES_BUCKET, Key=batch_key)["Body"].read().decode("utf-8")
        batch_rows = [json.loads(line) for line in raw_batch.splitlines() if line.strip()]

        # Read-only dynamodb:Query against BOTH orders-ledger and billing-statements (never PutItem/DeleteItem)
        orders_resp = self.ddb.query(
            TableName=ORDERS_LEDGER_TABLE,
            KeyConditionExpression="batch_date = :d",
            ExpressionAttributeValues={":d": {"S": batch_date}},
        )
        billing_resp = self.ddb.query(
            TableName=BILLING_STATEMENTS_TABLE,
            KeyConditionExpression="account_key = :acct",
            ExpressionAttributeValues={":acct": {"S": partition_key}},
        )
        return {
            "manifest_present": manifest_meta["manifest_present"],
            "batch_rows": len(batch_rows),
            "orders_queried": len(orders_resp.get("Items", [])),
            "statements_queried": len(billing_resp.get("Items", [])),
        }
