"""Gateway configuration, read from the environment.

Every secret (database URL, Fernet key, session secret) comes from the
environment or a secret manager, never from code or git. ``.env.example`` lists
the variables with placeholder values.
"""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TCB_GW_", env_file=".env", extra="ignore")

    # Public base URL the AI client talks to, e.g. https://mcp.example.com .
    # Used as the OAuth issuer and to build discovery/endpoint URLs, so it must
    # match exactly what users enter in their AI client (scheme + host, no slash).
    issuer: str = "http://localhost:8080"

    # SQLAlchemy URL, e.g. postgresql+psycopg://user:pass@host:5432/tcb_mcp_gw
    database_url: str = "postgresql+psycopg://tcb_mcp:tcb_mcp@localhost:5432/tcb_mcp_gw"

    # Fernet key (urlsafe base64, 32 bytes) that encrypts Odoo API keys at rest.
    # Generate with:  python -m tcb_mcp_gateway.manage gen-fernet-key
    # Keep it OUT of the database and rotate on suspected compromise.
    fernet_key: str = ""

    # Secret that signs the onboarding session cookie (any long random string).
    session_secret: str = ""

    # Token lifetimes (seconds). Access tokens are short; refresh tokens rotate.
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 60 * 60 * 24 * 30
    auth_code_ttl: int = 300

    # Per-tenant request budget for MCP calls.
    rate_limit_per_min: int = Field(default=120, ge=1)

    # Local development only: allow the session cookie over plain HTTP.
    # MUST be false in production (cookie is then Secure-only).
    dev_insecure: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
