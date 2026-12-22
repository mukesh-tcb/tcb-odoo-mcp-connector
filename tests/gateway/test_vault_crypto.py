from tcb_mcp_gateway import crypto, vault
from tcb_mcp_gateway.db import session_scope
from tcb_mcp_gateway.models import AppUser


def test_encrypt_roundtrip_and_tamper():
    token = crypto.encrypt("super-secret-key")
    assert token != b"super-secret-key"
    assert crypto.decrypt(token) == "super-secret-key"
    # tampered ciphertext must not decrypt
    import pytest

    with pytest.raises(RuntimeError):
        crypto.decrypt(token[:-2] + b"xx")


def test_password_hash_and_mask():
    h = crypto.hash_password("correct horse battery")
    assert crypto.verify_password(h, "correct horse battery")
    assert not crypto.verify_password(h, "wrong")
    assert crypto.mask_secret("abcd1234").endswith("1234")
    assert "abcd" not in crypto.mask_secret("abcd1234")


def test_vault_upsert_view_and_conn():
    with session_scope() as s:
        u = AppUser(email="vault@example.com", password_hash=crypto.hash_password("pw" * 7))
        s.add(u)
        s.flush()
        vault.upsert_connection(
            s, u, odoo_url="https://ex.odoo.com/", odoo_db="exdb",
            api_key="KEY-0001-SECRET", odoo_login="a@b.c", allow_writes=True,
        )
        uid = u.id

    with session_scope() as s:
        conn = vault.odoo_conn_for_user(s, uid)
        assert conn.url == "https://ex.odoo.com"  # trailing slash trimmed
        assert conn.db == "exdb"
        assert conn.api_key == "KEY-0001-SECRET"  # decrypted for request use
        assert conn.allow_writes is True

        from tcb_mcp_gateway.models import OdooConnection

        row = s.query(OdooConnection).filter_by(user_id=uid).one()
        # stored encrypted, masked for display, full key never in the view
        assert row.api_key_encrypted != b"KEY-0001-SECRET"
        v = vault.view(row)
        assert v.api_key_masked.endswith("CRET")
        assert "KEY-0001-SECRET" not in v.api_key_masked


def test_disabled_and_missing():
    import pytest

    with session_scope() as s:
        u = AppUser(email="off@example.com", password_hash=crypto.hash_password("pw" * 7))
        s.add(u)
        s.flush()
        uid = u.id
        with pytest.raises(vault.NoConnection):
            vault.odoo_conn_for_user(s, uid)
        vault.upsert_connection(s, u, odoo_url="https://x.odoo.com", odoo_db="d", api_key="k123")

    with session_scope() as s:
        from tcb_mcp_gateway.models import OdooConnection

        s.query(OdooConnection).filter_by(user_id=uid).one().is_enabled = False

    with session_scope() as s:
        with pytest.raises(vault.ConnectionDisabled):
            vault.odoo_conn_for_user(s, uid)
