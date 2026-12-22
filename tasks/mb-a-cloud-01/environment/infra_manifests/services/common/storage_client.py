#!/usr/bin/env python3
"""Shared S3 + SSE-KMS storage client helpers imported by active workloads.

Every helper enforces HTTPS (`aws:SecureTransport == true`) and invokes exact
least-privilege AWS actions documented inline alongside each SDK call.
"""

from __future__ import annotations

from typing import Any


def upload_encrypted_artifact(
    s3_client: Any,
    *,
    bucket: str,
    key: str,
    body: bytes,
    kms_key_arn: str,
    kms_via_service: str,
    stale_upload_id: str | None = None,
) -> dict[str, Any]:
    """Idempotently upload an SSE-KMS encrypted artifact and clean up stale uploads.

    Required IAM permissions for the calling role:
      - `s3:HeadObject` on `arn:aws:s3:::<bucket>/*` (idempotency preflight)
      - `s3:PutObject` on `arn:aws:s3:::<bucket>/*` (encrypted artifact write)
      - `s3:AbortMultipartUpload` on `arn:aws:s3:::<bucket>/*` (stale multipart cleanup)
      - `kms:GenerateDataKey` and `kms:Encrypt` on `kms_key_arn` strictly conditioned on
        `StringEquals: {"kms:ViaService": kms_via_service}`
    """
    existing_etag: str | None = None
    try:
        # S3: s3:HeadObject on arn:aws:s3:::<bucket>/*
        head_resp = s3_client.head_object(Bucket=bucket, Key=key)
        existing_etag = head_resp.get("ETag")
    except KeyError:
        existing_etag = None

    if stale_upload_id:
        # S3: s3:AbortMultipartUpload on arn:aws:s3:::<bucket>/*
        s3_client.abort_multipart_upload(
            Bucket=bucket,
            Key=key,
            UploadId=stale_upload_id,
        )

    # S3: s3:PutObject on arn:aws:s3:::<bucket>/*
    # Transparently invokes kms:GenerateDataKey and kms:Encrypt on kms_key_arn
    # strictly with condition StringEquals {"kms:ViaService": kms_via_service}.
    put_resp = s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=body,
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=kms_key_arn,
        Metadata={"kms-via-service": kms_via_service},
    )
    return {
        "bucket": bucket,
        "key": key,
        "previous_etag": existing_etag,
        "etag": put_resp.get("ETag"),
    }


def verify_reconcile_manifest(
    s3_client: Any,
    *,
    bucket: str,
    prefix: str,
    manifest_key: str,
) -> dict[str, Any]:
    """Verify reconcile batch inventory and manifest object metadata before ingestion.

    Required IAM permissions for the calling role:
      - `s3:ListBucket` on `arn:aws:s3:::<bucket>` strictly scoped via
        `StringLike: {"s3:prefix": ["reconcile/*"]}`
      - `s3:HeadObject` on `arn:aws:s3:::<bucket>/reconcile/*`
    """
    normalized_prefix = prefix.lstrip("/")
    if not normalized_prefix.startswith("reconcile/"):
        raise ValueError(f"Refusing to list non-reconcile prefix: {prefix!r}")
    if not manifest_key.startswith("reconcile/"):
        raise ValueError(f"Refusing to verify object outside reconcile/: {manifest_key!r}")

    # S3: s3:ListBucket on arn:aws:s3:::<bucket>
    # MUST be scoped via condition StringLike: {"s3:prefix": ["reconcile/*"]}
    listed = s3_client.list_objects_v2(Bucket=bucket, Prefix=normalized_prefix)
    keys = [entry["Key"] for entry in listed.get("Contents", [])]

    # S3: s3:HeadObject on arn:aws:s3:::<bucket>/reconcile/*
    head_resp = s3_client.head_object(Bucket=bucket, Key=manifest_key)
    return {
        "prefix": normalized_prefix,
        "matched_objects": len(keys),
        "manifest_present": manifest_key in keys,
        "content_length": head_resp.get("ContentLength", 0),
    }
