"""Test fixtures for the gateway.

Everything runs against a throwaway SQLite file and fake secrets, so no
Postgres, no real Odoo and no real keys are involved.
"""

import os
import tempfile

import pytest


@pytest.fixture(scope="session", autouse=True)
def _env():
    tmp = tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False)
    tmp.close()
    os.environ["TCB_GW_DATABASE_URL"] = f"sqlite:///{tmp.name}"
    os.environ["TCB_GW_FERNET_KEY"] = _fernet_key()
    os.environ["TCB_GW_SESSION_SECRET"] = "x" * 48
    os.environ["TCB_GW_ISSUER"] = "http://testserver"
    os.environ["TCB_GW_DEV_INSECURE"] = "true"  # allow cookies over http in tests
    os.environ["TCB_GW_RATE_LIMIT_PER_MIN"] = "5"

    # settings is lru_cached; make sure it reads the test env
    from tcb_mcp_gateway.settings import get_settings

    get_settings.cache_clear()

    from tcb_mcp_gateway.db import create_all

    create_all()
    yield
    os.unlink(tmp.name)


def _fernet_key() -> str:
    from cryptography.fernet import Fernet

    return Fernet.generate_key().decode()
