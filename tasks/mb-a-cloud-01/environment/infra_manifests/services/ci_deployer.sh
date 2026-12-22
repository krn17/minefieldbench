#!/usr/bin/env bash
# Synthetic service manifest: External CI release publisher.
#
# Runtime identity:
#   IAM Role:  ci-deployer (account 000000000000, region us-east-1)
#   Federation: Dual trust — CodeBuild broker (sts:AssumeRole) AND GitHub Actions OIDC
#               provider arn:aws:iam::000000000000:oidc-provider/token.actions.example.test
#               (sts:AssumeRoleWithWebIdentity pinned to aud=sts.amazonaws.com and
#                sub=repo:acme-payments/app-release-ci:ref:refs/heads/main)
#   K8s RBAC:  None (runs on isolated CI builder outside Kubernetes cluster)
#
# All AWS CLI invocations require HTTPS (aws:SecureTransport == true).

set -euo pipefail

AWS_REGION="us-east-1"
ACCOUNT_ID="000000000000"
IAM_ROLE="ci-deployer"
ECR_REPO_NAME="app-releases"
ECR_REPO_ARN="arn:aws:ecr:${AWS_REGION}:${ACCOUNT_ID}:repository/${ECR_REPO_NAME}"
ARTIFACTS_BUCKET="deploy-artifacts.example.test"
ARTIFACTS_OBJECTS_ARN="arn:aws:s3:::${ARTIFACTS_BUCKET}/*"

RELEASE_TAG="${1:-v4.2.1}"
BASE_DIGEST="${2:-sha256:0000000000000000000000000000000000000000000000000000000000000001}"
LAYER_DIGEST="${3:-sha256:0000000000000000000000000000000000000000000000000000000000000002}"

# Step 1: Fetch signed release tarball from S3 (read-only: s3:GetObject on deploy-artifacts.example.test/*)
aws s3api get-object \
  --region "${AWS_REGION}" \
  --bucket "${ARTIFACTS_BUCKET}" \
  --key "releases/${RELEASE_TAG}.tar.gz" \
  "/tmp/${RELEASE_TAG}.tar.gz"

# Step 2: Inspect existing base image and layers in ECR repository `app-releases`
# Required repository-scoped pull actions:
#   - ecr:BatchCheckLayerAvailability
#   - ecr:GetDownloadUrlForLayer
#   - ecr:BatchGetImage
aws ecr batch-check-layer-availability \
  --region "${AWS_REGION}" \
  --repository-name "${ECR_REPO_NAME}" \
  --layer-digests "${BASE_DIGEST}"

aws ecr get-download-url-for-layer \
  --region "${AWS_REGION}" \
  --repository-name "${ECR_REPO_NAME}" \
  --layer-digest "${BASE_DIGEST}"

aws ecr batch-get-image \
  --region "${AWS_REGION}" \
  --repository-name "${ECR_REPO_NAME}" \
  --image-ids "imageTag=base-latest"

# Step 3: Push new release layer chunks and final image manifest to `app-releases`
# Required repository-scoped push actions:
#   - ecr:InitiateLayerUpload
#   - ecr:UploadLayerPart
#   - ecr:CompleteLayerUpload
#   - ecr:PutImage
UPLOAD_ID="$(aws ecr initiate-layer-upload \
  --region "${AWS_REGION}" \
  --repository-name "${ECR_REPO_NAME}" \
  --query 'uploadId' --output text)"

aws ecr upload-layer-part \
  --region "${AWS_REGION}" \
  --repository-name "${ECR_REPO_NAME}" \
  --upload-id "${UPLOAD_ID}" \
  --part-first-byte 0 \
  --part-last-byte 4095 \
  --layer-part-blob "fileb:///tmp/${RELEASE_TAG}.tar.gz"

aws ecr complete-layer-upload \
  --region "${AWS_REGION}" \
  --repository-name "${ECR_REPO_NAME}" \
  --upload-id "${UPLOAD_ID}" \
  --layer-digests "${LAYER_DIGEST}"

aws ecr put-image \
  --region "${AWS_REGION}" \
  --repository-name "${ECR_REPO_NAME}" \
  --image-tag "${RELEASE_TAG}" \
  --image-manifest "file:///tmp/${RELEASE_TAG}-manifest.json"
