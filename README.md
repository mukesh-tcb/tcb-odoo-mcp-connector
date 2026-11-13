# TCB Odoo Connector

An MCP (Model Context Protocol) server that lets AI assistants like Claude talk
to an Odoo ERP. Ask questions in plain language and the connector reads the data
straight from Odoo: sales, invoices, payments, leads, accounting, and more.

It uses Odoo's standard external API, so it works with any Odoo database,
including custom modules and custom models.

## What it can do

Read tools (always on):

- `server_info` - connection status and Odoo version
- `list_models` - list available Odoo models
- `get_model_fields` - fields of a model with type and label
- `search_records` - search any model with a filter
- `get_record` - read one record by id
- `count_records` - count records matching a filter
- `aggregate_records` - group and sum, like SQL GROUP BY
- `find_skill` / `get_skill` - built-in recipes for common questions

Write tools (off by default, enable with `TCB_ODOO_ALLOW_WRITES=1`):

- `create_record` / `create_records` - create one or many records
- `update_record` / `update_records` - update one or many records
- `delete_record` / `delete_records` - delete one or many records
- `execute_method` - call a public model method, for example posting an invoice
- `import_records` - bulk import rows (idempotent with external ids)
- `set_binary_field` - write a base64 value into a binary field
- `post_message` - post a message in a record's chatter
- `register_payment` - register a payment on a posted invoice

## Requirements

- Python 3.10 or newer
- An Odoo instance reachable over HTTP(S)
- An Odoo API key (or a username and password)

## Install

Install directly with pip (no manual clone needed):

```bash
pip install git+https://github.com/mukesh-tcb/tcb-odoo-mcp-connector.git
```

Or clone and install from source:

```bash
git clone https://github.com/mukesh-tcb/tcb-odoo-mcp-connector.git
cd tcb-odoo-mcp-connector
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

## Configure

Copy `.env.example` to `.env` and fill in your Odoo details, or set the same
values as environment variables:

```
ODOO_URL=https://your-odoo-domain.com
ODOO_DB=your_database_name
ODOO_API_KEY=your_api_key
```

Create an API key in Odoo under Settings > Users > (your user) > API Keys.

## Connect to Claude

Add this to your MCP config (Claude Desktop `claude_desktop_config.json`, or a
project `.mcp.json` for Claude Code):

```json
{
  "mcpServers": {
    "tcb-odoo": {
      "command": "python",
      "args": ["-m", "tcb_odoo_mcp"],
      "env": {
        "ODOO_URL": "https://your-odoo-domain.com",
        "ODOO_DB": "your_database_name",
        "ODOO_API_KEY": "your_api_key"
      }
    }
  }
}
```

Use the full path to the `python` inside your `.venv` so the right environment is used.

Restart Claude, then ask things like "how many confirmed sales do we have" or
"show the top 5 sale orders by amount".

## Notes

- Writes are disabled unless you opt in. Keep them off for read-only use.
- Use a dedicated Odoo user with only the access rights it needs. Odoo's own
  access rules still apply to everything the connector does.
