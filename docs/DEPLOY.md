# Deploying MinefieldBench Showcase & Live Sandbox on `security.domainfa.com` (Zero GPU)

MinefieldBench requires **zero GPU** to host — both the static explorer (`docs/index.html`) and the live `labyrinth_sdk/` HTTP sandbox run on pure CPU with `< 20 MB` RAM (`14.77 KB` net heap across 100,000 Sybils).

## Option 1: Live Static Showcase (`$0/mo` — Live on GitHub Pages + Optional Custom Subdomain)

`docs/` is live on **GitHub Pages** at `https://krn17.github.io/minefieldbench/`. To bind a custom DomainFA subdomain (without touching the existing `https://security.domainfa.com/` practice site):

- **Dedicated Subdomain (`minefieldbench.domainfa.com`):** Add a Cloudflare DNS `CNAME` record `minefieldbench` → `krn17.github.io` and set Custom Domain = `minefieldbench.domainfa.com` in GitHub Repo Settings → Pages.
- **Or Mount Under `security.domainfa.com/minefieldbench`:** Serve the static `docs/` directory at `/minefieldbench` on your existing `security.domainfa.com` origin (zero backend/GPU needed).

Includes the interactive browser-side Labyrinth Prime simulator, blinded failure trace explorer, and all 3 receipt-driven SVG charts with zero backend attack surface.

## Option 2: Live `curl`-able CPU Sandbox (`api.security.domainfa.com`, Zero GPU)

To let reviewers or engineers `curl` a real running `LabyrinthPrimeGateway` instance on a cheap CPU VPS behind Nginx/Caddy rate-limiting:

```bash
# Run strictly bound to loopback on a standard CPU node (zero GPU, pure Python 3.8+ stdlib)
python3 scripts/live_demo_server.py --host 127.0.0.1 --port 8088
```

Example Nginx reverse-proxy snippet (with strict rate limiting so the sandbox cannot be abused):

```nginx
limit_req_zone $binary_remote_addr zone=labyrinth_demo:10m rate=10r/s;

server {
    listen 443 ssl http2;
    server_name api.security.domainfa.com;

    location / {
        limit_req zone=labyrinth_demo burst=20 nodelay;
        proxy_pass http://127.0.0.1:8088;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Test live from any terminal:

```bash
# Unauthenticated Chameleon OpenAPI 3.1 surface (shifts across epochs with 0% overlap)
curl -s https://api.security.domainfa.com/openapi.json | head -c 400

# Unauthenticated attacker probe -> 2,048 B IND-CPA decoy graph + stateless X-Labyrinth-Cursor
curl -i -s https://api.security.domainfa.com/internal/admin/accounts

# Signed legitimate caller (using labyrinth_sdk.sign_caller_request) -> 100% invariant fast-path
python3 -c '
import urllib.request
from labyrinth_sdk import sign_caller_request
from scripts.live_demo_server import DEMO_CALLER_ID, DEMO_CALLER_SECRET
hdrs = sign_caller_request(DEMO_CALLER_ID, DEMO_CALLER_SECRET, "GET", "/api/v1/health")
req = urllib.request.Request("http://127.0.0.1:8088/api/v1/health", headers=hdrs)
print(urllib.request.urlopen(req).read().decode())
'
```
