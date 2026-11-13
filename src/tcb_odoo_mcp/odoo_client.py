import xmlrpc.client


class OdooClient:
    """Thin wrapper over Odoo's external API (XML-RPC).

    It logs in once with an API key (or username/password) and then runs
    any model method through execute_kw.
    """

    def __init__(self, url, db, username=None, password=None, api_key=None):
        self.url = url.rstrip("/")
        self.db = db
        self.username = username or "admin"
        # an API key is used in the same slot as a password
        self.secret = api_key or password
        self._uid = None
        self._models = None

    def _common(self):
        return xmlrpc.client.ServerProxy(f"{self.url}/xmlrpc/2/common", allow_none=True)

    def uid(self):
        if self._uid is None:
            self._uid = self._common().authenticate(self.db, self.username, self.secret, {})
            if not self._uid:
                raise RuntimeError(
                    "Odoo authentication failed. Check ODOO_URL, ODOO_DB, user and API key."
                )
        return self._uid

    def _object(self):
        if self._models is None:
            self._models = xmlrpc.client.ServerProxy(f"{self.url}/xmlrpc/2/object", allow_none=True)
        return self._models

    def execute(self, model, method, args=None, kwargs=None):
        return self._object().execute_kw(
            self.db, self.uid(), self.secret, model, method, args or [], kwargs or {}
        )

    def version(self):
        return self._common().version()
