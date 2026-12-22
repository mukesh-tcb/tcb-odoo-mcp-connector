"""Small management CLI.

    python -m tcb_mcp_gateway.manage gen-fernet-key   # key for TCB_GW_FERNET_KEY
    python -m tcb_mcp_gateway.manage gen-secret        # value for TCB_GW_SESSION_SECRET
    python -m tcb_mcp_gateway.manage initdb            # create tables (v1 bootstrap)
"""

import secrets
import sys


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "gen-fernet-key":
        from cryptography.fernet import Fernet

        print(Fernet.generate_key().decode())
    elif cmd == "gen-secret":
        print(secrets.token_urlsafe(48))
    elif cmd == "initdb":
        from .db import create_all

        create_all()
        print("tables created")
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
