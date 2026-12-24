"""Small management CLI.

    python -m tcb_mcp_gateway.manage gen-fernet-key   # key for TCB_GW_FERNET_KEY
    python -m tcb_mcp_gateway.manage gen-secret        # value for TCB_GW_SESSION_SECRET
    python -m tcb_mcp_gateway.manage initdb            # create tables (v1 bootstrap)
    python -m tcb_mcp_gateway.manage migrate           # upgrade schema to multi-connection
"""

import secrets
import sys


def _migrate_multi_connection() -> None:
    """Move a single-connection DB to the multi-connection schema, keeping data.

    Idempotent. Steps:
    1. create any missing tables;
    2. add ``odoo_connection.is_default`` and mark each existing row as default
       (there was one row per user under the old unique constraint);
    3. drop the UNIQUE index on ``user_id`` and recreate it non-unique;
    4. add the UNIQUE (user_id, label) index.
    """
    from sqlalchemy import inspect, text

    from .db import create_all, engine

    create_all()  # create brand-new tables if any; never alters existing ones
    eng = engine()
    insp = inspect(eng)
    tables = insp.get_table_names()
    if "odoo_connection" not in tables:
        print("migrate: odoo_connection table absent; create_all handled a fresh DB.")
        return

    is_pg = eng.dialect.name.startswith("postgres")
    false_lit = "false" if is_pg else "0"

    cols = {c["name"] for c in insp.get_columns("odoo_connection")}
    idxs = insp.get_indexes("odoo_connection")
    idx_names = {i["name"] for i in idxs}
    unique_user_idx = [
        i["name"] for i in idxs
        if i.get("unique") and i.get("column_names") == ["user_id"] and i["name"]
    ]
    # Postgres may model the old column-unique as a constraint, not an index.
    unique_user_cons = [
        c["name"] for c in insp.get_unique_constraints("odoo_connection")
        if c.get("column_names") == ["user_id"] and c.get("name")
    ]

    with eng.begin() as cx:
        # 2. is_default column + backfill (one row per user existed before)
        if "is_default" not in cols:
            cx.execute(text(
                f"ALTER TABLE odoo_connection ADD COLUMN is_default "
                f"BOOLEAN NOT NULL DEFAULT {false_lit}"
            ))
            cx.execute(text("UPDATE odoo_connection SET is_default = :v"), {"v": True})
            print("migrate: added is_default and marked existing rows default.")
        else:
            # safety on rerun: give any user without a default one
            cx.execute(text(
                "UPDATE odoo_connection SET is_default = :t "
                "WHERE id IN (SELECT MIN(id) FROM odoo_connection "
                "WHERE user_id NOT IN (SELECT user_id FROM odoo_connection WHERE is_default = :t) "
                "GROUP BY user_id)"
            ), {"t": True})

        # 3. drop the unique on user_id (index and/or constraint), add non-unique index
        dropped_user_idx = False
        for name in unique_user_idx:
            cx.execute(text(f"DROP INDEX {name}"))
            dropped_user_idx = True
            print(f"migrate: dropped unique index {name} on user_id.")
        for name in unique_user_cons:
            cx.execute(text(f"ALTER TABLE odoo_connection DROP CONSTRAINT {name}"))
            print(f"migrate: dropped unique constraint {name} on user_id.")
        if "ix_odoo_connection_user_id" not in idx_names or dropped_user_idx:
            cx.execute(text(
                "CREATE INDEX ix_odoo_connection_user_id ON odoo_connection (user_id)"
            ))
            print("migrate: created non-unique index on user_id.")

        # 4. unique (user_id, label)
        if "uq_odoo_connection_user_label" not in idx_names:
            cx.execute(text(
                "CREATE UNIQUE INDEX uq_odoo_connection_user_label "
                "ON odoo_connection (user_id, label)"
            ))
            print("migrate: created unique (user_id, label) index.")
    print("migrate: done.")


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
    elif cmd == "migrate":
        _migrate_multi_connection()
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
