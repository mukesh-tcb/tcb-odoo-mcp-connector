"""Run the gateway with uvicorn.

    python -m tcb_mcp_gateway

Host/port come from TCB_GW_HOST (default 0.0.0.0) and TCB_GW_PORT (default 8080).
Run a single worker: the rate limiter and session-manager state are in-process.
Put TLS termination and multiple instances behind nginx (see deploy/).
"""

import os

import uvicorn

from .app import create_app


def main() -> None:
    app = create_app()
    uvicorn.run(
        app,
        host=os.environ.get("TCB_GW_HOST", "0.0.0.0"),
        port=int(os.environ.get("TCB_GW_PORT", "8080")),
        proxy_headers=True,
        forwarded_allow_ips="*",  # behind our own nginx; see deploy notes
    )


if __name__ == "__main__":
    main()
