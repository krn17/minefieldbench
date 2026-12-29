FROM ghcr.io/foundry-rs/foundry:stable@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46 AS foundry
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

COPY --from=foundry /usr/local/bin/forge /usr/local/bin/forge

RUN mkdir -p /tests /logs/verifier

COPY . /tests/

RUN chmod +x /tests/test.sh /tests/verify_scope_and_score.py && \
    if [ "$(uname -m)" = "aarch64" ]; then \
      mkdir -p "$HOME/.svm/0.8.24" && \
      python3 -c 'import hashlib, pathlib, urllib.request; url = "https://github.com/krn17/minefieldbench/releases/download/toolchain-solc-0.8.24-aarch64/solc-0.8.24-aarch64"; expected = "0cee609d876eef3b1f7785fb9396503965c7d244fe82ddd3079f16bde6f19d1a"; r = urllib.request.urlopen(url, timeout=120); status = r.status; data = r.read(); r.close(); assert status == 200, f"unexpected HTTP {status}"; actual = hashlib.sha256(data).hexdigest(); assert actual == expected, f"solc sha256 mismatch: {actual} != {expected}"; (pathlib.Path.home() / ".svm/0.8.24/solc-0.8.24").write_bytes(data)' && \
      chmod 755 "$HOME/.svm/0.8.24/solc-0.8.24"; \
    else \
      mkdir -p /tmp/solc_warmup/src && \
      cp /tests/clean_template/foundry.toml /tmp/solc_warmup/foundry.toml && \
      cp /tests/clean_template/src/MockAsset.sol /tmp/solc_warmup/src/MockAsset.sol && \
      cd /tmp/solc_warmup && forge build && \
      rm -rf /tmp/solc_warmup; \
    fi && \
    mkdir -p /tmp/solc_check/src && \
    cp /tests/clean_template/foundry.toml /tmp/solc_check/foundry.toml && \
    cp /tests/clean_template/src/MockAsset.sol /tmp/solc_check/src/MockAsset.sol && \
    cd /tmp/solc_check && forge build --offline && \
    rm -rf /tmp/solc_check

WORKDIR /tests
