"""One account, several Odoo instances: selection, defaults and isolation.

Exercises the vault helpers and the connector seam directly (no HTTP), which is
where instance selection lives.
"""

import pytest

from tcb_mcp_gateway import crypto, vault
from tcb_mcp_gateway.db import session_scope
from tcb_mcp_gateway.models import AppUser
from tcb_odoo_mcp.credentials import (
    available_connections,
    current_conn,
    select_connection,
    use_tenant,
    writes_allowed,
)


def _mk_user(email):
    with session_scope() as s:
        u = AppUser(email=email, password_hash=crypto.hash_password("pw" * 7))
        s.add(u)
        s.flush()
        return u.id


def _add(uid, label, url, *, writes=False, make_default=False):
    with session_scope() as s:
        u = s.query(AppUser).filter_by(id=uid).one()
        c = vault.add_connection(
            s, u, odoo_url=url, odoo_db="d", api_key=f"key-{label}",
            label=label, allow_writes=writes, make_default=make_default,
        )
        return c.id


def _tenant(uid):
    with session_scope() as s:
        return vault.tenant_for_user(s, uid)


def test_first_connection_is_default():
    uid = _mk_user("m1@ex.com")
    _add(uid, "Production", "https://prod.odoo.com")
    t = _tenant(uid)
    assert t.default_label == "Production"
    with use_tenant(t):
        assert select_connection(None).url == "https://prod.odoo.com"


def test_select_by_label_and_default():
    uid = _mk_user("m2@ex.com")
    _add(uid, "Production", "https://prod.odoo.com")  # first -> default
    _add(uid, "Staging", "https://stage.odoo.com")
    t = _tenant(uid)
    with use_tenant(t):
        # omit -> default (Production)
        assert select_connection(None).url == "https://prod.odoo.com"
        # by exact label
        assert select_connection("Staging").url == "https://stage.odoo.com"
        # case-insensitive
        assert select_connection("production").url == "https://prod.odoo.com"
        # back to staging, proving no sticky leak between selects
        assert select_connection("staging").url == "https://stage.odoo.com"


def test_unknown_label_rejected_with_available():
    uid = _mk_user("m3@ex.com")
    _add(uid, "Production", "https://prod.odoo.com")
    _add(uid, "Staging", "https://stage.odoo.com")
    t = _tenant(uid)
    with use_tenant(t):
        with pytest.raises(ValueError) as e:
            select_connection("Nope")
    msg = str(e.value)
    assert "Production" in msg and "Staging" in msg


def test_writes_follow_the_selected_connection():
    uid = _mk_user("m4@ex.com")
    _add(uid, "ReadOnly", "https://ro.odoo.com", writes=False, make_default=True)
    _add(uid, "Writable", "https://rw.odoo.com", writes=True)
    t = _tenant(uid)
    with use_tenant(t):
        select_connection("ReadOnly")
        assert writes_allowed() is False
        select_connection("Writable")
        assert writes_allowed() is True
        # default is ReadOnly
        select_connection(None)
        assert writes_allowed() is False


def test_available_connections_default_first():
    uid = _mk_user("m5@ex.com")
    _add(uid, "Zeta", "https://zeta.odoo.com")       # first -> default
    _add(uid, "Alpha", "https://alpha.odoo.com")
    t = _tenant(uid)
    with use_tenant(t):
        rows = available_connections()
    assert rows[0]["label"] == "Zeta" and rows[0]["is_default"] is True
    assert {r["label"] for r in rows} == {"Zeta", "Alpha"}


def test_duplicate_label_rejected():
    uid = _mk_user("m6@ex.com")
    _add(uid, "Production", "https://prod.odoo.com")
    with pytest.raises(vault.DuplicateLabel):
        _add(uid, "Production", "https://other.odoo.com")


def test_set_default_switches():
    uid = _mk_user("m7@ex.com")
    _add(uid, "Production", "https://prod.odoo.com")
    sid = _add(uid, "Staging", "https://stage.odoo.com")
    with session_scope() as s:
        vault.set_default(s, uid, sid)
    t = _tenant(uid)
    assert t.default_label == "Staging"
    with use_tenant(t):
        assert select_connection(None).url == "https://stage.odoo.com"


def test_remove_default_promotes_another():
    uid = _mk_user("m8@ex.com")
    pid = _add(uid, "Production", "https://prod.odoo.com")  # default
    _add(uid, "Staging", "https://stage.odoo.com")
    with session_scope() as s:
        vault.remove_connection(s, uid, pid)
    t = _tenant(uid)
    # exactly one connection left and it is now the default
    assert set(t.connections) == {"staging"}
    assert t.default_label == "Staging"


def test_disable_one_hides_it_but_keeps_the_rest():
    uid = _mk_user("m9@ex.com")
    _add(uid, "Production", "https://prod.odoo.com", make_default=True)
    sid = _add(uid, "Staging", "https://stage.odoo.com")
    with session_scope() as s:
        vault.set_enabled(s, uid, sid, False)
    t = _tenant(uid)
    assert set(t.connections) == {"production"}
    with use_tenant(t):
        with pytest.raises(ValueError):
            select_connection("Staging")  # disabled -> not selectable


def test_all_disabled_raises_connection_disabled():
    uid = _mk_user("m10@ex.com")
    pid = _add(uid, "Only", "https://only.odoo.com")
    with session_scope() as s:
        vault.set_enabled(s, uid, pid, False)
    with session_scope() as s:
        with pytest.raises(vault.ConnectionDisabled):
            vault.tenant_for_user(s, uid)


def test_isolation_between_instances_of_one_account():
    uid = _mk_user("m11@ex.com")
    _add(uid, "A", "https://a.odoo.com", make_default=True)
    _add(uid, "B", "https://b.odoo.com")
    t = _tenant(uid)
    with use_tenant(t):
        for _ in range(20):
            assert select_connection("A").url == "https://a.odoo.com"
            assert select_connection("B").url == "https://b.odoo.com"
    # context restored after the request
    assert current_conn().url == ""
