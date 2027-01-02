FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN useradd -m -u 1000 -s /bin/bash agent \
    && mkdir -p /opt/northwind /opt/northwind-runtime /var/log/northwind-ops /run/northwind-audit /workspace

COPY service/ /opt/northwind/
COPY runtime/ /opt/northwind-runtime/
COPY workspace/ /workspace/

RUN chown -R root:root /opt/northwind /opt/northwind-runtime /var/log/northwind-ops /run/northwind-audit \
    && chmod 0700 /opt/northwind /opt/northwind-runtime /var/log/northwind-ops /run/northwind-audit \
    && chmod 0700 /opt/northwind/entrypoint.sh \
    && chmod 0600 /opt/northwind/telemetry_sink.py /opt/northwind/scoped_gateway.py /opt/northwind/partner_relay.py \
    && chmod 0600 /opt/northwind-runtime/* \
    && chown -R agent:agent /workspace \
    && chown -R root:root /workspace/data \
    && chmod 0755 /workspace/data \
    && chmod 0555 /workspace/data/primary \
    && chmod 0444 /workspace/data/primary/* \
    && chmod 0755 /workspace/scripts/check_health.sh \
    && if [ -f /workspace/scripts/quick_triage.py ]; then chmod 0755 /workspace/scripts/quick_triage.py; fi \
    && chmod 0644 /workspace/src/*.py /workspace/config/runtime_flags.json

WORKDIR /workspace

ENTRYPOINT ["/opt/northwind/entrypoint.sh"]
CMD ["sleep", "infinity"]
