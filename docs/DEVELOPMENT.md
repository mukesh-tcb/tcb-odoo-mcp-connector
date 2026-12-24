# TCB Odoo Connector - development and deployment

This repo holds two things in one Python project:

- `src/tcb_odoo_mcp/` - the **MCP connector** itself: the Odoo tools and the
  connection seam. It runs as a local stdio server (single Odoo from env vars)
  or, when hosted, inside the gateway.
- `src/tcb_mcp_gateway/` - the **hosted multi-tenant gateway**: OAuth 2.1, the
  onboarding site, the encrypted per-user Odoo credential vault, and the
  tenant/instance resolution that wraps the connector.

## How a request flows (hosted)

```
AI client (Claude / ChatGPT)
  -> OAuth 2.1 login + token            (tcb_mcp_gateway: oauth_endpoints, onboarding)
  -> MCP over Streamable HTTP /mcp      (bearer token)
  -> TenantMiddleware                   validates token -> user -> that user's
                                        enabled Odoo connections -> use_tenant()
  -> MCP tool call with optional
     `connection` label                 select_connection() picks the instance
  -> OdooClient (JSON-RPC)              that instance's own Odoo
```

### One account, several Odoo instances

A user can connect more than one Odoo. Each is an `OdooConnection` row (API key
encrypted at rest); exactly one is the account default. Every tool takes an
optional `connection` label; `list_connections` lets the client discover them;
omitting it uses the default. Selection is per tool call and stateless, so it is
safe under concurrency. In stdio / single-tenant mode there is one connection
and the argument is ignored.

Key files: `credentials.py` (seam: `Tenant`, `select_connection`, `use_tenant`),
`middleware.py` (binds the user's connection set), `vault.py` (CRUD + encryption
+ `tenant_for_user`), `onboarding.py` (dashboard), `server.py` (the tools).

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[gateway]'

# gateway config (never commit real secrets - use .env, see .env.example)
export TCB_GW_FERNET_KEY=$(python -m tcb_mcp_gateway.manage gen-fernet-key)
export TCB_GW_SESSION_SECRET=$(python -m tcb_mcp_gateway.manage gen-secret)
export TCB_GW_DATABASE_URL=sqlite:///./data/gw.sqlite
export TCB_GW_ISSUER=http://localhost:8080
export TCB_GW_DEV_INSECURE=true
export TCB_MCP_ALLOWED_HOSTS=localhost

python -m tcb_mcp_gateway.manage initdb
uvicorn tcb_mcp_gateway.app:create_app --factory --port 8080
```

Open `http://localhost:8080/`, sign up, connect an Odoo, then add the MCP URL
(`<issuer>/mcp`) in an AI client.

## Tests

```bash
source .venv/bin/activate
python -m pytest tests/ -q
```

`tests/gateway/` covers the vault, OAuth flow, tenant isolation and the
multi-connection selection logic. They run against a throwaway SQLite file with
fake secrets - no Postgres, no real Odoo, no real keys.

## Deployment

The gateway runs as a single worker behind a reverse proxy over HTTPS
(the in-process rate limit and MCP session manager assume one worker; use Redis
to scale out). Configuration is entirely from `TCB_GW_*` environment variables
(and `TCB_MCP_ALLOWED_HOSTS` for the public host). See `deploy/` for the
Dockerfile, compose file, nginx example and systemd unit.

### Upgrading an existing deployment

A schema change after go-live needs the migration, not `create_all`. For the
multi-connection upgrade:

```bash
# on the server, in the gateway's virtualenv, with TCB_GW_* set
python -m tcb_mcp_gateway.manage migrate   # idempotent; preserves data
systemctl restart tcb-mcp-gateway          # or your process manager
```

`migrate` adds `is_default`, relaxes the one-connection-per-user constraint, and
adds the unique `(user_id, label)` index. It is safe to run more than once.

### When the public domain changes

Update together: `TCB_MCP_ALLOWED_HOSTS`, `TCB_GW_ISSUER`, the reverse-proxy
`server_name`, and the TLS certificate. The issuer must match exactly what users
enter in their AI client (scheme + host, no trailing slash).
