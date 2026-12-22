# Deploying the TCB Odoo MCP Gateway (hosted, multi-tenant)

This is the hosted front door so real users can use the connector from their own
AI client (e.g. claude.ai). The plain stdio connector (`tcb-odoo-mcp`) is
unchanged and still works on its own for developers.

## What a tenant does

1. Opens `https://mcp.your-domain.com`, signs up, logs in.
2. On the dashboard, enters their Odoo URL + database + API key and clicks
   **Test & connect** (the gateway verifies the credentials before storing them,
   encrypted).
3. In their AI client, adds a custom MCP connector pointing at
   `https://mcp.your-domain.com/mcp`.
4. The AI client runs OAuth (login once), then the user can ask it about *their*
   Odoo. One tenant can never reach another tenant's Odoo.

## Prerequisites

- A Linux VPS, a domain (e.g. `mcp.your-domain.com`) pointed at it, Postgres 16.
- The two secrets, generated once and kept out of git:
  ```
  python -m tcb_mcp_gateway.manage gen-fernet-key   # -> TCB_GW_FERNET_KEY
  python -m tcb_mcp_gateway.manage gen-secret        # -> TCB_GW_SESSION_SECRET
  ```
  Losing `TCB_GW_FERNET_KEY` makes every stored Odoo API key undecryptable, so
  back it up in the secret manager, not in the repo.

## Option A - Docker (recommended)

```bash
cp .env.example .env            # fill TCB_GW_* (issuer, fernet key, session secret)
export POSTGRES_PASSWORD=...    # same password you put in TCB_GW_DATABASE_URL
docker compose -f deploy/docker-compose.yml up -d --build
```
Then put nginx (host) in front for TLS - see `nginx.conf.example` - and set
`TCB_GW_ISSUER=https://mcp.your-domain.com`, `TCB_GW_DEV_INSECURE=false`.

## Option B - venv + systemd (no Docker)

```bash
sudo mkdir -p /opt/tcb-mcp-gateway && cd /opt/tcb-mcp-gateway
python3.12 -m venv .venv
.venv/bin/pip install ".[gateway]"     # from a checkout of this repo
cp /path/to/repo/.env.example .env     # fill it in; chmod 600 .env
sudo cp deploy/tcb-mcp-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now tcb-mcp-gateway
```
Put nginx + certbot in front (see `nginx.conf.example`).

## Tables

On first start the gateway creates its tables. A schema change after go-live
needs a real migration (Alembic) - do not rely on auto-create for that.

## Operating notes

- **Per-tenant off-switch**: set `odoo_connection.is_enabled = false` for a
  tenant to immediately stop their MCP calls (returns 403).
- **Audit**: every login, OAuth grant and MCP request is in `audit_event`
  (no secrets or full PII stored).
- **Run one worker** per instance: the rate limiter and the MCP session manager
  keep per-process state. To scale out, move the rate limiter to Redis first.
- **Residual risk (documented)**: OAuth access/refresh tokens are stored in the
  database in the clear (Authlib's token model); they are short-lived and
  revocable and the DB is access-controlled. Hashing them at rest is a planned
  hardening step. Odoo API keys are already encrypted at rest.
