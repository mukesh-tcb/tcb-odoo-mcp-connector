import os


class Config:
    """Reads connection settings from environment variables."""

    def __init__(self):
        self.url = os.environ.get("ODOO_URL", "").strip()
        self.db = os.environ.get("ODOO_DB", "").strip()
        self.username = os.environ.get("ODOO_USERNAME", "").strip() or None
        self.password = os.environ.get("ODOO_PASSWORD", "").strip() or None
        self.api_key = os.environ.get("ODOO_API_KEY", "").strip() or None
        # writes are off by default so a misused tool cannot change data
        self.allow_writes = os.environ.get("TCB_ODOO_ALLOW_WRITES", "").lower() in ("1", "true", "yes")

    def validate(self):
        missing = []
        if not self.url:
            missing.append("ODOO_URL")
        if not self.db:
            missing.append("ODOO_DB")
        if not self.api_key and not (self.username and self.password):
            missing.append("ODOO_API_KEY (or ODOO_USERNAME + ODOO_PASSWORD)")
        if missing:
            raise RuntimeError("Missing configuration: " + ", ".join(missing))
