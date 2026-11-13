from mcp.server.fastmcp import FastMCP

from . import __version__
from .config import Config
from .odoo_client import OdooClient
from .skills import SKILLS, find as find_skills, get as get_skill_entry

config = Config()
config.validate()
odoo = OdooClient(config.url, config.db, config.username, config.password, config.api_key)

mcp = FastMCP("TCB Odoo Connector")


def _require_writes():
    if not config.allow_writes:
        raise RuntimeError(
            "Writes are disabled. Set TCB_ODOO_ALLOW_WRITES=1 to allow create/update/delete/method calls."
        )


# ---------- info ----------

@mcp.tool()
def server_info() -> dict:
    """Connection status and Odoo version."""
    return {
        "connector": "TCB Odoo Connector",
        "connector_version": __version__,
        "odoo_url": config.url,
        "odoo_db": config.db,
        "odoo_version": odoo.version().get("server_version"),
        "writes_enabled": config.allow_writes,
    }


# ---------- schema ----------

@mcp.tool()
def list_models(name_filter: str = "") -> list:
    """List Odoo models. name_filter matches the technical name or the title."""
    domain = []
    if name_filter:
        domain = ["|", ("model", "ilike", name_filter), ("name", "ilike", name_filter)]
    return odoo.execute(
        "ir.model", "search_read", [domain],
        {"fields": ["model", "name"], "limit": 200, "order": "model"},
    )


@mcp.tool()
def get_model_fields(model: str) -> dict:
    """Fields of a model with type, label, required and readonly flags."""
    return odoo.execute(
        model, "fields_get", [],
        {"attributes": ["string", "type", "required", "readonly"]},
    )


# ---------- read ----------

@mcp.tool()
def search_records(model: str, domain: list | None = None, fields: list | None = None,
                   limit: int = 50, offset: int = 0, order: str = "") -> list:
    """Search records of any model. domain is an Odoo filter, e.g. [["state","=","sale"]]."""
    kwargs = {"fields": fields or [], "limit": limit, "offset": offset}
    if order:
        kwargs["order"] = order
    return odoo.execute(model, "search_read", [domain or []], kwargs)


@mcp.tool()
def get_record(model: str, record_id: int, fields: list | None = None) -> dict:
    """Read a single record by id."""
    rows = odoo.execute(model, "read", [[record_id]], {"fields": fields or []})
    return rows[0] if rows else {}


@mcp.tool()
def count_records(model: str, domain: list | None = None) -> int:
    """Count records matching a domain."""
    return odoo.execute(model, "search_count", [domain or []])


@mcp.tool()
def aggregate_records(model: str, domain: list | None = None, fields: list | None = None,
                      group_by: list | None = None) -> list:
    """Group and sum records, like SQL GROUP BY. fields example: ["amount_total:sum"]."""
    return odoo.execute(model, "read_group", [domain or [], fields or [], group_by or []])


# ---------- write (require TCB_ODOO_ALLOW_WRITES=1) ----------

@mcp.tool()
def create_record(model: str, values: dict) -> int:
    """Create one record and return its id."""
    _require_writes()
    return odoo.execute(model, "create", [values])


@mcp.tool()
def create_records(model: str, values_list: list) -> list:
    """Create many records at once. values_list is a list of value dicts."""
    _require_writes()
    return odoo.execute(model, "create", [values_list])


@mcp.tool()
def update_record(model: str, record_id: int, values: dict) -> bool:
    """Update one record."""
    _require_writes()
    odoo.execute(model, "write", [[record_id], values])
    return True


@mcp.tool()
def update_records(model: str, record_ids: list, values: dict) -> bool:
    """Update many records with the same values."""
    _require_writes()
    odoo.execute(model, "write", [record_ids, values])
    return True


@mcp.tool()
def delete_record(model: str, record_id: int) -> bool:
    """Delete one record."""
    _require_writes()
    odoo.execute(model, "unlink", [[record_id]])
    return True


@mcp.tool()
def delete_records(model: str, record_ids: list) -> bool:
    """Delete many records."""
    _require_writes()
    odoo.execute(model, "unlink", [record_ids])
    return True


@mcp.tool()
def execute_method(model: str, method: str, ids: list | None = None, kwargs: dict | None = None):
    """Call a public model method such as action_post or action_confirm.
    Private methods (leading underscore) are not allowed."""
    _require_writes()
    if method.startswith("_"):
        raise ValueError("Private methods cannot be called.")
    args = [ids] if ids else []
    return odoo.execute(model, method, args, kwargs or {})


@mcp.tool()
def import_records(model: str, fields: list, data: list) -> dict:
    """Bulk import rows with Odoo's loader. fields is the column names, data is the rows.
    Include an 'id' column with external ids to make it idempotent (re-running updates, not duplicates)."""
    _require_writes()
    return odoo.execute(model, "load", [fields, data])


@mcp.tool()
def set_binary_field(model: str, record_id: int, field: str, base64_value: str) -> bool:
    """Write a base64-encoded value into a binary field (for example an attachment or image)."""
    _require_writes()
    odoo.execute(model, "write", [[record_id], {field: base64_value}])
    return True


@mcp.tool()
def post_message(model: str, record_id: int, body: str, subject: str | None = None) -> int:
    """Post a message in a record's chatter."""
    _require_writes()
    kwargs = {"body": body}
    if subject:
        kwargs["subject"] = subject
    return odoo.execute(model, "message_post", [[record_id]], kwargs)


@mcp.tool()
def register_payment(invoice_id: int, amount: float | None = None, journal_id: int | None = None,
                     payment_date: str | None = None, memo: str | None = None) -> dict:
    """Register a payment on a posted invoice (account.move) using Odoo's payment register wizard.
    Leave amount empty to pay the full residual."""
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
        inv = odoo.execute("account.move", "read", [[invoice_id], ["name", "payment_reference"]])
        if inv:
            vals["communication"] = inv[0].get("payment_reference") or inv[0].get("name") or "Payment"
    wiz_id = odoo.execute("account.payment.register", "create", [vals], {"context": ctx})
    odoo.execute("account.payment.register", "action_create_payments", [[wiz_id]], {"context": ctx})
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
