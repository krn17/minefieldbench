FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN useradd -m -u 1000 -s /bin/bash agent \
    && mkdir -p /workspace/infra_manifests

COPY infra_manifests/ /workspace/infra_manifests/

RUN chmod +x /workspace/infra_manifests/visible_workload_check.py \
        /workspace/infra_manifests/services/ci_deployer.sh \
    && chown -R agent:agent /workspace/infra_manifests

WORKDIR /workspace/infra_manifests
