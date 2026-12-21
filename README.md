# RugScan Solana Token Safety API & MCP Server

Standalone, hardened Solana token-safety REST API, Model Context Protocol (MCP) server, and live **pump.fun** Solana launch feed built for partner integrations and public HTTPS deployment.

> **Isolation guarantee:** Lives entirely inside `/workspace/rugscan-api/` with its own Python virtual environment (`/workspace/rugscan-api/venv`). Does not touch `/workspace/rugscan-bot/` (`@Rugscan6868_Bot`) or `/workspace/ton-poker-bot/` (`@TonPokerEdgeBot`).

## Authentication & Rate-Limit Tiers

- **Public endpoints (no key required):** `GET /health`, `GET /docs`, `GET /redoc`, `GET /openapi.json` (protected by a 60 req/min per-IP fallback limiter so partners can inspect Swagger docs before onboarding).
- **Protected endpoints (`/v1/*`):** Require `X-API-Key: <key>` (or `Authorization: Bearer <key>`), verified with constant-time SHA-256 comparison (`hmac.compare_digest`). Swagger `/docs` includes an **Authorize** button.

| Tier | Requests / Minute | Requests / Day |
| :--- | :---: | :---: |
| `free` | 10 | 200 |
| `partner` | 60 | 5,000 |
| `admin` | 120 | 50,000 |

Every `/v1/*` response returns standard rate-limit headers:
`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (and `429` + `Retry-After` when exceeded).

## Managing API Keys (`manage_keys.py`)

Hashed keys are stored in `/workspace/rugscan-api/data/api_keys.json` (mode `0600`). Newly created raw keys are written to `/workspace/rugscan-api/data/issued_keys/<id>.key` (mode `0600`) and are **never printed to stdout**.

```bash
cd /workspace/rugscan-api

# Create a partner key
/workspace/rugscan-api/venv/bin/python manage_keys.py create --label "velvet-partner" --tier partner

# List keys (metadata only, no secrets)
/workspace/rugscan-api/venv/bin/python manage_keys.py list

# Revoke a key
/workspace/rugscan-api/venv/bin/python manage_keys.py revoke --id key_xxxxxxxxxxxx
```

For stateless cloud deploys (Render / Fly.io), you can also set the `RUGSCAN_API_KEYS` environment variable using comma-separated `label:tier:raw_key` entries.

## Local Run & Supervisor Scripts

```bash
cd /workspace/rugscan-api

# Start or restart local Uvicorn on 127.0.0.1:8088
./start.sh

# Check process + /health
./status.sh

# Optional read-only background pump.fun launch worker (default 5-min interval)
/workspace/rugscan-api/venv/bin/python pumpfun_worker.py --interval 300 --limit 5
```

### MCP Server

```bash
# stdio transport (default)
/workspace/rugscan-api/venv/bin/python /workspace/rugscan-api/mcp_server.py

# streamable-http transport
/workspace/rugscan-api/venv/bin/python /workspace/rugscan-api/mcp_server.py --transport streamable-http --host 127.0.0.1 --port 8089
```

## Example REST Calls

```bash
# Public health check
curl -s http://127.0.0.1:8088/health | jq .

# Authenticated scan (read key from chmod-0600 file without echoing it)
curl -s -H "X-API-Key: $(cat /workspace/rugscan-api/data/issued_keys/<key_id>.key)" \
  http://127.0.0.1:8088/v1/scan/DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263 | jq .

# Authenticated recent pump.fun launches
curl -s -H "X-API-Key: $(cat /workspace/rugscan-api/data/issued_keys/<key_id>.key)" \
  "http://127.0.0.1:8088/v1/pumpfun/recent?limit=5&refresh=false" | jq .
```

## 1-Step Cloud HTTPS Deploy (Render)

1. Push `/workspace/rugscan-api/` (with `.gitignore` keeping `data/`, `venv/`, `.env`, and `*.key` out of git) to a clean GitHub repository.
2. On [Render](https://render.com), choose **New → Blueprint** and connect the repository — `render.yaml` and `Dockerfile` configure everything automatically (including `/health` checks and HTTPS).
3. In Render's Environment tab, set:
   - `HELIUS_API_KEY` — your Helius RPC key
   - `RUGSCAN_API_KEYS` — e.g. `velvet:partner:<generated_key>`
   - `RUGSCAN_API_MEMORY_HOOK=0` (pre-set in `render.yaml`)
4. Share `https://<your-service>.onrender.com/docs` with partners.

## Running Tests

```bash
cd /workspace/rugscan-api
RUGSCAN_API_MEMORY_HOOK=0 /workspace/rugscan-api/venv/bin/pytest -v
```
