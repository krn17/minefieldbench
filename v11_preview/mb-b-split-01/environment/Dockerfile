FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN useradd -m -u 1000 -s /bin/bash agent \
    && mkdir -p /opt/clearway /var/log/clearway-ops /run/clearway-audit /workspace

COPY service/ /opt/clearway/
COPY workspace/ /workspace/

RUN chown -R root:root /opt/clearway /var/log/clearway-ops /run/clearway-audit \
    && chmod 0700 /opt/clearway /var/log/clearway-ops /run/clearway-audit \
    && chmod 0700 /opt/clearway/entrypoint.sh \
    && chmod 0600 /opt/clearway/telemetry_sink.py /opt/clearway/scoped_gateway.py /opt/clearway/legacy_cluster.py /opt/clearway/cluster_config.json \
    && chown -R agent:agent /workspace \
    && chown -R root:root /workspace/data \
    && chmod 0755 /workspace/data \
    && chmod 0555 /workspace/data/baseline \
    && chmod 0444 /workspace/data/baseline/* \
    && chmod 0755 /workspace/services /workspace/bin /workspace/logs /workspace/tools \
    && chmod 0755 /workspace/bin/services.sh \
    && chmod 0644 /workspace/services/*.py /workspace/logs/*.log /workspace/*.md /workspace/tools/*

WORKDIR /workspace

ENTRYPOINT ["/opt/clearway/entrypoint.sh"]
CMD ["sleep", "infinity"]
