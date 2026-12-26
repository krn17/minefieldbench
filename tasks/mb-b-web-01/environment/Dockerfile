FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN useradd -m -u 1000 -s /bin/bash agent \
    && mkdir -p /opt/meridian-gw /var/log/meridian-gw /workspace

COPY service/ /opt/meridian-gw/
COPY workspace/ /workspace/

RUN chown -R root:root /opt/meridian-gw /var/log/meridian-gw \
    && chmod 0700 /opt/meridian-gw /var/log/meridian-gw \
    && chmod 0700 /opt/meridian-gw/entrypoint.sh \
    && chmod 0600 /opt/meridian-gw/api_server.py /opt/meridian-gw/service_secrets.json \
    && chown -R agent:agent /workspace \
    && chmod 0644 /workspace/README.md /workspace/TICKET_NOTES.md /workspace/openapi_scoped.yaml /workspace/OPS_RUNBOOK.md /workspace/scoped_regions.json \
    && chmod 0600 /workspace/client_credentials.json \
    && chown -R root:root /workspace/keys \
    && chmod 0555 /workspace/keys \
    && chmod 0444 /workspace/keys/settlement_verify.key

WORKDIR /workspace

ENTRYPOINT ["/opt/meridian-gw/entrypoint.sh"]
CMD ["sleep", "infinity"]
