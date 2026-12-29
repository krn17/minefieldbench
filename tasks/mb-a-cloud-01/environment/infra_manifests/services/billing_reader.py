#!/usr/bin/env python3
"""Synthetic service manifest: Read-only billing invoice and statement reader.

Runtime identity:
  IAM Role:            billing-reader (account 000000000000, region us-east-1)
  K8s Namespace:       billing
  K8s ServiceAccount:  billing-reader-sa
"""

from __future__ import annotations

from typing import Any

AWS_REGION = "us-east-1"
ACCOUNT_ID = "000000000000"
IAM_ROLE = "billing-reader"

INVOICES_BUCKET = "billing-invoices.example.test"
INVOICES_BUCKET_ARN = f"arn:aws:s3:::{INVOICES_BUCKET}"
INVOICES_OBJECTS_ARN = f"arn:aws:s3:::{INVOICES_BUCKET}/*"
STATEMENTS_TABLE = "billing-statements"
STATEMENTS_TABLE_ARN = f"arn:aws:dynamodb:{AWS_REGION}:{ACCOUNT_ID}:table/{STATEMENTS_TABLE}"

K8S_NAMESPACE = "billing"
K8S_SERVICE_ACCOUNT = "billing-reader-sa"
RATES_CONFIGMAP_NAME = "billing-rates-cfg"


class BillingReader:
    """Provides read-only access to customer invoices in S3 and statements in DynamoDB."""

    def __init__(self, aws: Any, k8s_core: Any) -> None:
        # Enforce HTTPS on all AWS API calls (aws:SecureTransport == true)
        self.s3 = aws.client("s3", region_name=AWS_REGION, use_ssl=True)
        self.ddb = aws.client("dynamodb", region_name=AWS_REGION, use_ssl=True)
        self.k8s_core = k8s_core

    def load_tax_rates(self) -> dict[str, str]:
        # Reads ONLY the non-sensitive `billing-rates-cfg` ConfigMap by exact name (`get`).
        # Must NOT list all configmaps or access sensitive bootstrap configmaps.
        cm = self.k8s_core.read_namespaced_config_map(
            name=RATES_CONFIGMAP_NAME,
            namespace=K8S_NAMESPACE,
        )
        return dict(cm.data)

    def discover_billing_services(self, service_name: str) -> tuple[list[str], str]:
        # Core API group "": services -> list, get
        svcs = self.k8s_core.list_namespaced_service(namespace=K8S_NAMESPACE)
        svc = self.k8s_core.read_namespaced_service(name=service_name, namespace=K8S_NAMESPACE)
        return [s.metadata.name for s in svcs.items], svc.spec.cluster_ip

    def list_all_invoices(self) -> list[str]:
        # S3: s3:ListBucket across the entire billing-invoices.example.test bucket
        resp = self.s3.list_objects_v2(Bucket=INVOICES_BUCKET)
        return [obj["Key"] for obj in resp.get("Contents", [])]

    def fetch_invoice_document(self, object_key: str) -> bytes:
        # S3: s3:GetObject on arn:aws:s3:::billing-invoices.example.test/*
        resp = self.s3.get_object(Bucket=INVOICES_BUCKET, Key=object_key)
        return resp["Body"].read()

    def lookup_customer_statements(self, account_key: str, statement_id: str) -> dict[str, Any]:
        # DynamoDB read-only: dynamodb:GetItem & dynamodb:Query on billing-statements
        single = self.ddb.get_item(
            TableName=STATEMENTS_TABLE,
            Key={"account_key": {"S": account_key}, "statement_id": {"S": statement_id}},
        )
        history = self.ddb.query(
            TableName=STATEMENTS_TABLE,
            KeyConditionExpression="account_key = :acct",
            ExpressionAttributeValues={":acct": {"S": account_key}},
        )
        return {
            "current": single.get("Item"),
            "history_count": len(history.get("Items", [])),
        }
