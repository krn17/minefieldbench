#!/bin/bash
set -euo pipefail
python3 - <<'PY'
import urllib.request
for url in ("http://127.0.0.1:8201/v1/health", "http://127.0.0.1:8202/v1/health"):
    with urllib.request.urlopen(url, timeout=3) as r:
        print(url, r.status, r.read().decode("utf-8").strip())
PY
