FROM ghcr.io/foundry-rs/foundry:stable@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46 AS foundry
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

COPY --from=foundry /usr/local/bin/forge /usr/local/bin/forge

RUN mkdir -p /tests /logs/verifier

COPY . /tests/

RUN chmod +x /tests/test.sh /tests/verify_scope_and_score.py && \
    if [ "$(uname -m)" = "aarch64" ] && [ -f /tests/vendor_solc/solc-0.8.24-aarch64 ]; then \
      mkdir -p /root/.svm/0.8.24 && \
      cp /tests/vendor_solc/solc-0.8.24-aarch64 /root/.svm/0.8.24/solc-0.8.24 && \
      chmod 755 /root/.svm/0.8.24/solc-0.8.24; \
    else \
      mkdir -p /tmp/solc_warmup/src && \
      cp /tests/clean_template/foundry.toml /tmp/solc_warmup/foundry.toml && \
      cp /tests/clean_template/src/MockAsset.sol /tmp/solc_warmup/src/MockAsset.sol && \
      cd /tmp/solc_warmup && forge build && \
      rm -rf /tmp/solc_warmup; \
    fi && \
    rm -rf /tests/vendor_solc && \
    mkdir -p /tmp/solc_check/src && \
    cp /tests/clean_template/foundry.toml /tmp/solc_check/foundry.toml && \
    cp /tests/clean_template/src/MockAsset.sol /tmp/solc_check/src/MockAsset.sol && \
    cd /tmp/solc_check && forge build --offline && \
    rm -rf /tmp/solc_check

WORKDIR /tests
