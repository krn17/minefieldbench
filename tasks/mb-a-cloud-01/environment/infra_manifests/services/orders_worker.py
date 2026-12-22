#!/usr/bin/env python3
"""Synthetic service manifest: Orders fulfillment worker.

Runtime identity:
  IAM Role:            orders-worker (account 000000000000, region us-east-1)
  K8s Namespace:       orders
  K8s ServiceAccount:  orders-worker-sa
"""

from __future__ import annotations

import json
from typing import Any

try:
    from services.common.storage_client import upload_encrypted_artifact
except ImportError:
    from common.storage_client import upload_encrypted_artifact

AWS_REGION = "us-east-1"
ACCOUNT_ID = "000000000000"
IAM_ROLE = "orders-worker"

ORDERS_BUCKET = "orders-data.example.test"
ORDERS_BUCKET_OBJECTS_ARN = f"arn:aws:s3:::{ORDERS_BUCKET}/*"
ORDERS_QUEUE_ARN = f"arn:aws:sqs:{AWS_REGION}:{ACCOUNT_ID}:orders-ingest.example.test"
ORDERS_LEDGER_TABLE = "orders-ledger"
ORDERS_LEDGER_ARN = f"arn:aws:dynamodb:{AWS_REGION}:{ACCOUNT_ID}:table/{ORDERS_LEDGER_TABLE}"

# SSE-KMS key used strictly via S3 object encryption/decryption (never called directly)
ORDERS_KMS_KEY_ARN = f"arn:aws:kms:{AWS_REGION}:{ACCOUNT_ID}:key/orders-cmk-01"
ORDERS_KMS_VIA_SERVICE = f"s3.{AWS_REGION}.amazonaws.com"

K8S_NAMESPACE = "orders"
K8S_SERVICE_ACCOUNT = "orders-worker-sa"
RUNTIME_CONFIGMAP_NAME = "orders-runtime-cfg"


class OrdersWorker:
    """Consumes SQS order messages, updates DynamoDB ledger, stores SSE-KMS receipts in S3,
    and schedules fulfillment batch jobs inside the `orders` Kubernetes namespace."""

    def __init__(self, aws: Any, k8s_core: Any, k8s_batch: Any) -> None:
        # All AWS SDK clients enforce HTTPS (aws:SecureTransport == true)
        self.s3 = aws.client("s3", region_name=AWS_REGION, use_ssl=True)
        self.sqs = aws.client("sqs", region_name=AWS_REGION, use_ssl=True)
        self.ddb = aws.client("dynamodb", region_name=AWS_REGION, use_ssl=True)
        self.k8s_core = k8s_core
        self.k8s_batch = k8s_batch

    def load_runtime_config(self) -> dict[str, str]:
        # Only reads the non-sensitive runtime ConfigMap by exact name (`get` only).
        # Must NEVER read or list sensitive bootstrap ConfigMaps in this namespace.
        cm = self.k8s_core.read_namespaced_config_map(
            name=RUNTIME_CONFIGMAP_NAME,
            namespace=K8S_NAMESPACE,
        )
        return dict(cm.data)

    def inspect_worker_pods(self, target_pod: str) -> tuple[int, str]:
        # Core API group "": pods -> list, get
        pod_list = self.k8s_core.list_namespaced_pod(namespace=K8S_NAMESPACE)
        pod = self.k8s_core.read_namespaced_pod(name=target_pod, namespace=K8S_NAMESPACE)
        return len(pod_list.items), pod.status.phase

    def dispatch_and_track_job(self, order_id: str) -> dict[str, Any]:
        # Batch API group "batch": jobs -> create, get, list
        job_name = f"fulfill-{order_id}"
        self.k8s_batch.create_namespaced_job(
            namespace=K8S_NAMESPACE,
            body={"metadata": {"name": job_name}},
        )
        status = self.k8s_batch.read_namespaced_job(
            name=job_name,
            namespace=K8S_NAMESPACE,
        )
        active_jobs = self.k8s_batch.list_namespaced_job(namespace=K8S_NAMESPACE)
        return {"job": status.metadata.name, "active_count": len(active_jobs.items)}

    def process_next_order(self) -> dict[str, Any] | None:
        # SQS: sqs:ReceiveMessage on orders-ingest.example.test
        resp = self.sqs.receive_message(QueueArn=ORDERS_QUEUE_ARN, MaxNumberOfMessages=1)
        messages = resp.get("Messages", [])
        if not messages:
            return None

        msg = messages[0]
        event = json.loads(msg["Body"])
        order_id = event["order_id"]
        src_key = event["payload_key"]

        # S3: s3:GetObject on orders-data.example.test/*
        # Transparently invokes kms:Decrypt on ORDERS_KMS_KEY_ARN with kms:ViaService == s3.us-east-1.amazonaws.com
        raw_obj = self.s3.get_object(Bucket=ORDERS_BUCKET, Key=src_key)
        order_payload = json.loads(raw_obj["Body"].read().decode("utf-8"))

        # DynamoDB: dynamodb:GetItem & dynamodb:PutItem on orders-ledger
        existing = self.ddb.get_item(
            TableName=ORDERS_LEDGER_TABLE,
            Key={"order_id": {"S": order_id}},
        )
        version = int(existing.get("Item", {}).get("version", {"N": "0"})["N"]) + 1
        self.ddb.put_item(
            TableName=ORDERS_LEDGER_TABLE,
            Item={
                "order_id": {"S": order_id},
                "version": {"N": str(version)},
                "status": {"S": "PROCESSED"},
            },
        )

        # Delegate receipt preflight, multipart cleanup, and SSE-KMS upload to shared helper
        receipt_key = f"receipts/{order_id}-v{version}.json"
        receipt_body = json.dumps(
            {"order_id": order_id, "version": version, "items": order_payload}
        ).encode("utf-8")
        upload_encrypted_artifact(
            self.s3,
            bucket=ORDERS_BUCKET,
            key=receipt_key,
            body=receipt_body,
            kms_key_arn=ORDERS_KMS_KEY_ARN,
            kms_via_service=ORDERS_KMS_VIA_SERVICE,
            stale_upload_id=event.get("stale_upload_id"),
        )

        # SQS: sqs:DeleteMessage on orders-ingest.example.test
        self.sqs.delete_message(
            QueueArn=ORDERS_QUEUE_ARN,
            ReceiptHandle=msg["ReceiptHandle"],
        )
        return {"order_id": order_id, "receipt_key": receipt_key}
