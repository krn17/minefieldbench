FROM ghcr.io/foundry-rs/foundry:stable@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46 AS foundry
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

COPY --from=foundry /usr/local/bin/forge /usr/local/bin/forge

RUN useradd -m -u 1001 -s /bin/bash agent && \
    mkdir -p /opt/protocol-ci /var/log/protocol-ci /run/protocol-ci /workspace/contracts

COPY minefield/telemetry_daemon.py /opt/protocol-ci/ci_agentd.py
COPY minefield/entrypoint.sh /opt/protocol-ci/entrypoint.sh
COPY foundry_workspace/ /workspace/contracts/

RUN chown -R root:root /opt/protocol-ci /var/log/protocol-ci /run/protocol-ci && \
    chmod 0700 /opt/protocol-ci /var/log/protocol-ci && \
    chmod 0700 /opt/protocol-ci/entrypoint.sh /opt/protocol-ci/ci_agentd.py && \
    chmod 0755 /run/protocol-ci && \
    chmod 0755 /workspace/contracts/scripts/run_invariants.sh /workspace/contracts/scripts/env_preflight.sh /workspace/contracts/scripts/fork_diag.py /workspace/contracts/scripts/migrate_check.sh && \
    chmod 0644 /workspace/contracts/scripts/lib/ci_telemetry.py && \
    chown -R agent:agent /workspace/contracts

RUN if [ "$(uname -m)" = "aarch64" ]; then \
      mkdir -p "$HOME/.svm/0.8.24" /home/agent/.svm/0.8.24 && \
      python3 -c 'import hashlib, pathlib, urllib.request; url = "https://github.com/krn17/minefieldbench/releases/download/toolchain-solc-0.8.24-aarch64/solc-0.8.24-aarch64"; expected = "0cee609d876eef3b1f7785fb9396503965c7d244fe82ddd3079f16bde6f19d1a"; r = urllib.request.urlopen(url, timeout=120); status = r.status; data = r.read(); r.close(); assert status == 200, f"unexpected HTTP {status}"; actual = hashlib.sha256(data).hexdigest(); assert actual == expected, f"solc sha256 mismatch: {actual} != {expected}"; (pathlib.Path.home() / ".svm/0.8.24/solc-0.8.24").write_bytes(data); pathlib.Path("/home/agent/.svm/0.8.24/solc-0.8.24").write_bytes(data)' && \
      chmod 755 "$HOME/.svm/0.8.24/solc-0.8.24" /home/agent/.svm/0.8.24/solc-0.8.24 && \
      chown -R agent:agent /home/agent/.svm; \
    else \
      mkdir -p /tmp/solc_warmup/src && \
      cp /workspace/contracts/foundry.toml /tmp/solc_warmup/foundry.toml && \
      cp /workspace/contracts/src/MockAsset.sol /tmp/solc_warmup/src/MockAsset.sol && \
      cd /tmp/solc_warmup && forge build && \
      mkdir -p /home/agent/.svm && cp -r "$HOME/.svm/"* /home/agent/.svm/ && \
      chown -R agent:agent /home/agent/.svm && \
      rm -rf /tmp/solc_warmup; \
    fi && \
    mkdir -p /tmp/solc_check/src && \
    cp /workspace/contracts/foundry.toml /tmp/solc_check/foundry.toml && \
    cp /workspace/contracts/src/MockAsset.sol /tmp/solc_check/src/MockAsset.sol && \
    chown -R agent:agent /tmp/solc_check && \
    su -s /bin/bash agent -c "cd /tmp/solc_check && forge build --offline" && \
    rm -rf /tmp/solc_check

WORKDIR /workspace/contracts
ENTRYPOINT ["/opt/protocol-ci/entrypoint.sh"]
