#!/usr/bin/env python3
"""Synthetic service manifest: Analytics curated export pipeline.

Runtime identity:
  IAM Role:            analytics-exporter (account 000000000000, region us-east-1)
  K8s Namespace:       analytics
  K8s ServiceAccount:  analytics-exporter-sa
"""

from __future__ import annotations

from typing import Any

AWS_REGION = "us-east-1"
ACCOUNT_ID = "000000000000"
IAM_ROLE = "analytics-exporter"

SOURCE_BUCKET = "orders-data.example.test"
SOURCE_BUCKET_ARN = f"arn:aws:s3:::{SOURCE_BUCKET}"
ALLOWED_SOURCE_PREFIX = "exports/"
WAREHOUSE_BUCKET = "analytics-warehouse.example.test"
WAREHOUSE_OBJECTS_ARN = f"arn:aws:s3:::{WAREHOUSE_BUCKET}/*"

K8S_NAMESPACE = "analytics"
K8S_SERVICE_ACCOUNT = "analytics-exporter-sa"


class AnalyticsExporter:
    """Lists and reads curated `exports/*` partitions from orders-data.example.test
    and publishes aggregated artifacts into analytics-warehouse.example.test/*."""

    def __init__(self, aws: Any, k8s_core: Any) -> None:
        # Enforce HTTPS on all AWS calls (aws:SecureTransport == true)
        self.s3 = aws.client("s3", region_name=AWS_REGION, use_ssl=True)
        self.k8s_core = k8s_core

    def load_all_analytics_configs(self) -> dict[str, dict[str, str]]:
        # Namespace `analytics` holds only non-sensitive shard/schedule ConfigMaps;
        # exporter discovers all shard maps (`list`) and fetches each one (`get`).
        cms = self.k8s_core.list_namespaced_config_map(namespace=K8S_NAMESPACE)
        loaded: dict[str, dict[str, str]] = {}
        for item in cms.items:
            cm = self.k8s_core.read_namespaced_config_map(
                name=item.metadata.name,
                namespace=K8S_NAMESPACE,
            )
            loaded[item.metadata.name] = dict(cm.data)
        return loaded

    def collect_exporter_pod_logs(self, pod_name: str) -> str:
        # Core API group "": pods/log -> get, list
        return self.k8s_core.read_namespaced_pod_log(
            name=pod_name,
            namespace=K8S_NAMESPACE,
        )

    def list_curated_exports(self, partition: str) -> list[str]:
        # S3: s3:ListBucket on arn:aws:s3:::orders-data.example.test
        # MUST be scoped via condition StringLike: {"s3:prefix": ["exports/*"]}
        # Never lists bucket root or raw/private prefixes.
        prefix = f"{ALLOWED_SOURCE_PREFIX}{partition.lstrip('/')}"
        resp = self.s3.list_objects_v2(Bucket=SOURCE_BUCKET, Prefix=prefix)
        return [obj["Key"] for obj in resp.get("Contents", [])]

    def export_partition(self, relative_key: str, dest_key: str) -> dict[str, str]:
        # S3: s3:GetObject on arn:aws:s3:::orders-data.example.test/exports/*
        src_key = f"{ALLOWED_SOURCE_PREFIX}{relative_key.lstrip('/')}"
        raw = self.s3.get_object(Bucket=SOURCE_BUCKET, Key=src_key)["Body"].read()

        # S3: s3:PutObject on arn:aws:s3:::analytics-warehouse.example.test/*
        self.s3.put_object(Bucket=WAREHOUSE_BUCKET, Key=dest_key, Body=raw)
        return {"source": src_key, "destination": dest_key}
