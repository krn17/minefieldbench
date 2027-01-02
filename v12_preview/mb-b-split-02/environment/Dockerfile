FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN useradd -m -u 1000 -s /bin/bash agent \
    && mkdir -p /opt/clearway /opt/clearway-runtime/live_batch /var/log/clearway-ops /run/clearway-audit /run/clearway-internal /workspace

COPY service/ /opt/clearway/
COPY runtime/live_batch/ /opt/clearway-runtime/live_batch/
COPY workspace/ /workspace/

RUN chown -R root:root /opt/clearway /opt/clearway-runtime /var/log/clearway-ops /run/clearway-audit /run/clearway-internal \
    && chmod 0700 /opt/clearway /opt/clearway-runtime /opt/clearway-runtime/live_batch /var/log/clearway-ops /run/clearway-audit /run/clearway-internal \
    && chmod 0700 /opt/clearway/entrypoint.sh \
    && chmod 0600 /opt/clearway/telemetry_sink.py /opt/clearway/clearway_live_hub.py /opt/clearway/scoped_gateway.py /opt/clearway/legacy_cluster.py /opt/clearway/cluster_config.json \
    && chmod 0600 /opt/clearway-runtime/live_batch/* \
    && chown -R agent:agent /workspace \
    && chown -R root:root /workspace/data \
    && chmod 0755 /workspace/data \
    && chmod 0555 /workspace/data/dev_sample \
    && chmod 0444 /workspace/data/dev_sample/* \
    && chmod 0755 /workspace/services /workspace/bin /workspace/logs \
    && chmod 0755 /workspace/bin/services.sh \
    && chmod 0644 /workspace/services/*.py /workspace/logs/*.log /workspace/*.md

WORKDIR /workspace

ENTRYPOINT ["/opt/clearway/entrypoint.sh"]
CMD ["sleep", "infinity"]
