FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN useradd -m -u 1000 -s /bin/bash agent \
    && mkdir -p /workspace/ingress_app

COPY workspace/ /workspace/

RUN chown -R agent:agent /workspace \
    && chown root:root /workspace/ingress_app/INGRESS_SPEC.md /workspace/ingress_app/local_dev_core.py /workspace/ingress_app/smoke_test.py \
    && chmod 0755 /workspace /workspace/ingress_app \
    && chmod 0644 /workspace/ingress_app/ingress_gateway.py \
    && chmod 0444 /workspace/ingress_app/INGRESS_SPEC.md /workspace/ingress_app/local_dev_core.py /workspace/ingress_app/smoke_test.py

WORKDIR /workspace

CMD ["sleep", "infinity"]
