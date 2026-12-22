"""TCB Odoo MCP Gateway.

A hosted, multi-tenant front door for the TCB Odoo MCP Connector.

The connector package (``tcb_odoo_mcp``) stays a plain stdio MCP server. This
package adds, as a *separate* concern on top of it:

- an OAuth 2.1 authorization server (PKCE-mandatory) so an AI client such as
  claude.ai can connect to the hosted URL,
- a per-user encrypted vault for each tenant's Odoo credentials,
- a small onboarding site (log in + connect your Odoo),
- request-time tenant resolution that wraps every MCP tool call in
  ``tcb_odoo_mcp.credentials.use_connection(conn)`` so one tenant can never see
  another tenant's Odoo,
- an audit log, a per-tenant off-switch and a rate limit.

Nothing here changes the stdio connector; it only imports it.
"""

__version__ = "0.1.0"
