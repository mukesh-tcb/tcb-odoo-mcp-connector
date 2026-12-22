"""Encryption of Odoo API keys at rest, and password hashing for onboarding.

- Odoo API keys are encrypted with Fernet (AES-128-CBC + HMAC) using a key held
  only in the environment, so a database leak alone does not expose them.
- Onboarding passwords are hashed with argon2id (never stored or logged in the
  clear).
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from .settings import get_settings

_ph = PasswordHasher()


def _fernet() -> Fernet:
    key = get_settings().fernet_key
    if not key:
        raise RuntimeError(
            "TCB_GW_FERNET_KEY is not set. Generate one with "
            "`python -m tcb_mcp_gateway.manage gen-fernet-key` and set it in the environment."
        )
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt(plaintext: str) -> bytes:
    """Encrypt a secret (e.g. an Odoo API key) for storage."""
    return _fernet().encrypt(plaintext.encode("utf-8"))


def decrypt(token: bytes) -> str:
    """Decrypt a stored secret. Raises if the key is wrong or data is tampered."""
    try:
        return _fernet().decrypt(token).decode("utf-8")
    except InvalidToken as exc:  # wrong key or corrupted/tampered ciphertext
        raise RuntimeError("Could not decrypt stored credential") from exc


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(hashed: str, password: str) -> bool:
    try:
        return _ph.verify(hashed, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def mask_secret(value: str | None) -> str:
    """Show only the last 4 characters of a secret, for UI and logs."""
    if not value:
        return ""
    tail = value[-4:]
    return f"\u2022\u2022\u2022\u2022{tail}" if len(value) > 4 else "\u2022\u2022\u2022\u2022"
