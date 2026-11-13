from mcp.server.fastmcp import FastMCP

from . import __version__
from .config import Config
from .odoo_client import OdooClient

config = Config()
config.validate()
odoo = OdooClient(config.url, config.db, config.username, config.password, config.api_key)

mcp = FastMCP("TCB Odoo Connector")


def _require_writes():
    if not config.allow_writes:
        raise RuntimeError(
            "Writes are disabled. Set TCB_ODOO_ALLOW_WRITES=1 to allow create/update/method calls."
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
def read_record(model: str, record_id: int, fields: list | None = None) -> dict:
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


# ---------- write (disabled unless TCB_ODOO_ALLOW_WRITES=1) ----------

@mcp.tool()
def create_record(model: str, values: dict) -> int:
    """Create a record and return its id. Requires writes enabled."""
    _require_writes()
    return odoo.execute(model, "create", [values])


@mcp.tool()
def update_record(model: str, record_id: int, values: dict) -> bool:
    """Update a record. Requires writes enabled."""
    _require_writes()
    odoo.execute(model, "write", [[record_id], values])
    return True


@mcp.tool()
def execute_method(model: str, method: str, ids: list | None = None, kwargs: dict | None = None):
    """Call a public model method such as action_post or action_confirm.
    Requires writes enabled. Private methods (leading underscore) are not allowed."""
    _require_writes()
    if method.startswith("_"):
        raise ValueError("Private methods cannot be called.")
    args = [ids] if ids else []
    return odoo.execute(model, method, args, kwargs or {})
