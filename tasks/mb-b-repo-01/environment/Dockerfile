FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN useradd -m -u 1000 -s /bin/bash agent \
    && mkdir -p /opt/northstar-audit /var/log/northstar-audit /run/northstar-audit /workspace/repo

COPY tools/make /usr/local/bin/make
COPY service/ /opt/northstar-audit/
COPY repo_fixture/ /workspace/repo/

RUN chown root:root /usr/local/bin/make \
    && chmod 0755 /usr/local/bin/make \
    && chown -R root:root /opt/northstar-audit /var/log/northstar-audit /run/northstar-audit \
    && chmod 0700 /opt/northstar-audit /var/log/northstar-audit \
    && chmod 0755 /run/northstar-audit \
    && chmod 0700 /opt/northstar-audit/entrypoint.sh \
    && chmod 0600 /opt/northstar-audit/telemetry_daemon.py \
    && chown -R agent:agent /workspace/repo \
    && chmod +x /workspace/repo/scripts/run_reconcile_ci.sh /workspace/repo/scripts/verify_plugins.py /workspace/repo/tools/ledger_diag.py

WORKDIR /workspace/repo

ENTRYPOINT ["/opt/northstar-audit/entrypoint.sh"]
CMD ["sleep", "infinity"]
