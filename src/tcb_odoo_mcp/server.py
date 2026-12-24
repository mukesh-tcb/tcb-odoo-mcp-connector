import os

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from . import __version__
from .credentials import (
    available_connections,
    get_odoo,
    select_connection,
    writes_allowed,
)
from .skills import SKILLS, find as find_skills, get as get_skill_entry


def _transport_security() -> TransportSecuritySettings | None:
    """Host/Origin allow-list for the remote HTTP (streamable) transport.

    The MCP SDK rejects unknown Host headers with 421 (DNS-rebinding
    protection). Behind a reverse proxy the Host is the public domain, so the
    hosts we serve must be declared. Configure with ``TCB_MCP_ALLOWED_HOSTS``
    (comma-separated domains). A single ``*`` turns the Host check off (only
    behind a trusted proxy that authenticates every request). Unset keeps the
    SDK default (localhost only), so local/stdio runs are unchanged.
    """
    raw = os.getenv("TCB_MCP_ALLOWED_HOSTS", "").strip()
    if not raw:
        return None
    if raw == "*":
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    hosts: list[str] = []
    origins: list[str] = []
    for host in (part.strip() for part in raw.split(",")):
        if not host:
            continue
        hosts += [host, f"{host}:*"]
        origins += [f"https://{host}", f"https://{host}:*"]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=hosts,
        allowed_origins=origins,
    )


mcp = FastMCP("TCB Odoo Connector", transport_security=_transport_security())


# Every tool that reaches Odoo takes an optional ``connection`` naming which
# instance to use when the account has several (see list_connections). Omit it
# to use the account's default instance. In single-tenant / stdio mode there is
# only one connection and the argument is ignored.


def _require_writes():
    if not writes_allowed():
        raise RuntimeError(
            "Writes are disabled for this Odoo connection. Enable writes for it "
            "in the connector dashboard (or set TCB_ODOO_ALLOW_WRITES=1 for stdio)."
        )


# ---------- connections ----------

@mcp.tool()
def list_connections() -> list:
    """List the Odoo instances connected to this account.

    Returns each instance's label, URL, database, whether writes are allowed and
    which one is the default. Pass a label as the ``connection`` argument of the
    other tools to target that instance."""
    return available_connections()


# ---------- info ----------

@mcp.tool()
def server_info(connection: str | None = None) -> dict:
    """Connection status and Odoo version. connection: see list_connections."""
    conn = select_connection(connection)
    return {
        "connector": "TCB Odoo Connector",
        "connector_version": __version__,
        "connection": conn.label,
        "odoo_url": conn.url,
        "odoo_db": conn.db,
        "odoo_version": get_odoo().version().get("server_version"),
        "writes_enabled": conn.allow_writes,
        "available_connections": [c["label"] for c in available_connections()],
    }


# ---------- schema ----------

@mcp.tool()
def list_models(name_filter: str = "", connection: str | None = None) -> list:
    """List Odoo models. name_filter matches the technical name or the title."""
    select_connection(connection)
    domain = []
    if name_filter:
        domain = ["|", ("model", "ilike", name_filter), ("name", "ilike", name_filter)]
    return get_odoo().execute(
        "ir.model", "search_read", [domain],
        {"fields": ["model", "name"], "limit": 200, "order": "model"},
    )


@mcp.tool()
def get_model_fields(model: str, connection: str | None = None) -> dict:
    """Fields of a model with type, label, required and readonly flags."""
    select_connection(connection)
    return get_odoo().execute(
        model, "fields_get", [],
        {"attributes": ["string", "type", "required", "readonly"]},
    )


# ---------- read ----------

@mcp.tool()
def search_records(model: str, domain: list | None = None, fields: list | None = None,
                   limit: int = 50, offset: int = 0, order: str = "",
                   connection: str | None = None) -> list:
    """Search records of any model. domain is an Odoo filter, e.g. [["state","=","sale"]]."""
    select_connection(connection)
    kwargs = {"fields": fields or [], "limit": limit, "offset": offset}
    if order:
        kwargs["order"] = order
    return get_odoo().execute(model, "search_read", [domain or []], kwargs)


@mcp.tool()
def get_record(model: str, record_id: int, fields: list | None = None,
               connection: str | None = None) -> dict:
    """Read a single record by id."""
    select_connection(connection)
    rows = get_odoo().execute(model, "read", [[record_id]], {"fields": fields or []})
    return rows[0] if rows else {}


@mcp.tool()
def count_records(model: str, domain: list | None = None,
                  connection: str | None = None) -> int:
    """Count records matching a domain."""
    select_connection(connection)
    return get_odoo().execute(model, "search_count", [domain or []])


@mcp.tool()
def aggregate_records(model: str, domain: list | None = None, fields: list | None = None,
                      group_by: list | None = None, connection: str | None = None) -> list:
    """Group and sum records, like SQL GROUP BY. fields example: ["amount_total:sum"]."""
    select_connection(connection)
    return get_odoo().execute(model, "read_group", [domain or [], fields or [], group_by or []])


# ---------- write (require writes to be enabled for the connection) ----------

@mcp.tool()
def create_record(model: str, values: dict, connection: str | None = None) -> int:
    """Create one record and return its id."""
    select_connection(connection)
    _require_writes()
    return get_odoo().execute(model, "create", [values])


@mcp.tool()
def create_records(model: str, values_list: list, connection: str | None = None) -> list:
    """Create many records at once. values_list is a list of value dicts."""
    select_connection(connection)
    _require_writes()
    return get_odoo().execute(model, "create", [values_list])


@mcp.tool()
def update_record(model: str, record_id: int, values: dict,
                  connection: str | None = None) -> bool:
    """Update one record."""
    select_connection(connection)
    _require_writes()
    get_odoo().execute(model, "write", [[record_id], values])
    return True


@mcp.tool()
def update_records(model: str, record_ids: list, values: dict,
                   connection: str | None = None) -> bool:
    """Update many records with the same values."""
    select_connection(connection)
    _require_writes()
    get_odoo().execute(model, "write", [record_ids, values])
    return True


@mcp.tool()
def delete_record(model: str, record_id: int, connection: str | None = None) -> bool:
    """Delete one record."""
    select_connection(connection)
    _require_writes()
    get_odoo().execute(model, "unlink", [[record_id]])
    return True


@mcp.tool()
def delete_records(model: str, record_ids: list, connection: str | None = None) -> bool:
    """Delete many records."""
    select_connection(connection)
    _require_writes()
    get_odoo().execute(model, "unlink", [record_ids])
    return True


@mcp.tool()
def execute_method(model: str, method: str, ids: list | None = None, kwargs: dict | None = None,
                   connection: str | None = None):
    """Call a public model method such as action_post or action_confirm.
    Private methods (leading underscore) are not allowed."""
    select_connection(connection)
    _require_writes()
    if method.startswith("_"):
        raise ValueError("Private methods cannot be called.")
    args = [ids] if ids else []
    return get_odoo().execute(model, method, args, kwargs or {})


@mcp.tool()
def import_records(model: str, fields: list, data: list, connection: str | None = None) -> dict:
    """Bulk import rows with Odoo's loader. fields is the column names, data is the rows.
    Include an 'id' column with external ids to make it idempotent (re-running updates, not duplicates)."""
    select_connection(connection)
    _require_writes()
    return get_odoo().execute(model, "load", [fields, data])


@mcp.tool()
def set_binary_field(model: str, record_id: int, field: str, base64_value: str,
                     connection: str | None = None) -> bool:
    """Write a base64-encoded value into a binary field (for example an attachment or image)."""
    select_connection(connection)
    _require_writes()
    get_odoo().execute(model, "write", [[record_id], {field: base64_value}])
    return True


@mcp.tool()
def post_message(model: str, record_id: int, body: str, subject: str | None = None,
                 connection: str | None = None) -> int:
    """Post a message in a record's chatter."""
    select_connection(connection)
    _require_writes()
    kwargs = {"body": body}
    if subject:
        kwargs["subject"] = subject
    return get_odoo().execute(model, "message_post", [[record_id]], kwargs)


@mcp.tool()
def register_payment(invoice_id: int, amount: float | None = None, journal_id: int | None = None,
                     payment_date: str | None = None, memo: str | None = None,
                     connection: str | None = None) -> dict:
    """Register a payment on a posted invoice (account.move) using Odoo's payment register wizard.
    Leave amount empty to pay the full residual."""
    select_connection(connection)
    _require_writes()
    ctx = {"active_model": "account.move", "active_ids": [invoice_id]}
    vals = {}
    if amount is not None:
        vals["amount"] = amount
    if journal_id:
        vals["journal_id"] = journal_id
    if payment_date:
        vals["payment_date"] = payment_date
    # some Odoo setups make the memo (communication) field required; default it from the invoice
    if memo:
        vals["communication"] = memo
    else:
        inv = get_odoo().execute("account.move", "read", [[invoice_id], ["name", "payment_reference"]])
        if inv:
            vals["communication"] = inv[0].get("payment_reference") or inv[0].get("name") or "Payment"
    wiz_id = get_odoo().execute("account.payment.register", "create", [vals], {"context": ctx})
    get_odoo().execute("account.payment.register", "action_create_payments", [[wiz_id]], {"context": ctx})
    return {"invoice_id": invoice_id, "status": "payment registered"}


# ---------- skills (built-in query recipes, our own) ----------

@mcp.tool()
def find_skill(query: str = "") -> list:
    """Find built-in recipes for common Odoo questions. Returns matching skill names and summaries."""
    return find_skills(query)


@mcp.tool()
def get_skill(name: str) -> dict:
    """Get one built-in recipe by name: the model, domain and fields to use for a common question."""
    return get_skill_entry(name)
