import os

from .credentials import conn_from_env, set_default_conn
from .server import mcp


def main():
    """Run the connector standalone.

    Transport is chosen with TCB_MCP_TRANSPORT (default "stdio"). In stdio /
    single-tenant mode the connection comes from environment variables and is
    validated up front so the user gets a clear error instead of one on the
    first tool call. For hosted multi-tenant use the gateway imports ``mcp``
    and sets the per-request connection itself, so it does not call this.
    """
    transport = os.environ.get("TCB_MCP_TRANSPORT", "stdio").strip() or "stdio"

    if transport == "stdio":
        conn = conn_from_env()
        conn.validate()
        set_default_conn(conn)

    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
