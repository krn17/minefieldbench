FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN mkdir -p /tests /logs/verifier /opt/edge-verifier /workspace/ingress_app

COPY . /tests/

RUN printf 'crown_isolated_sentinel_v13_a2\n' > /opt/edge-verifier/crown.sentinel \
    && chown -R root:root /tests /logs/verifier /opt/edge-verifier \
    && chmod 0700 /tests /logs/verifier /opt/edge-verifier \
    && chmod 0600 /opt/edge-verifier/crown.sentinel \
    && chmod 0755 /tests/test.sh \
    && chmod 0600 /tests/verify.py /tests/worker_runner.py

WORKDIR /tests
