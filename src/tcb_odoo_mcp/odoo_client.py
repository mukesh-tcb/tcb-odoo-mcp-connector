import json
import urllib.request


class OdooClient:
    """Thin wrapper over Odoo's external API using JSON-RPC.

    JSON-RPC is used (not XML-RPC) because it handles methods that return None,
    which XML-RPC rejects, and it is the supported transport on Odoo 19.
    It logs in once with an API key (or username/password) and then runs any
    model method through execute_kw.
    """

    def __init__(self, url, db, username=None, password=None, api_key=None):
        self.url = url.rstrip("/")
        self.db = db
        self.username = username or "admin"
        # an API key is used in the same slot as a password
        self.secret = api_key or password
        self._uid = None

    def _call(self, service, method, args):
        payload = {
            "jsonrpc": "2.0",
            "method": "call",
            "params": {"service": service, "method": method, "args": args},
            "id": 1,
        }
        req = urllib.request.Request(
            self.url + "/jsonrpc",
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                # a normal User-Agent; some WAFs (e.g. Cloudflare) block the default urllib one
                "User-Agent": "Mozilla/5.0 (compatible; TCB-Odoo-Connector)",
            },
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            body = json.loads(resp.read().decode())
        if body.get("error"):
            err = body["error"]
            data = err.get("data") or {}
            raise RuntimeError(data.get("message") or err.get("message") or str(err))
        return body.get("result")

    def uid(self):
        if self._uid is None:
            self._uid = self._call("common", "authenticate", [self.db, self.username, self.secret, {}])
            if not self._uid:
                raise RuntimeError(
                    "Odoo authentication failed. Check ODOO_URL, ODOO_DB, user and API key."
                )
        return self._uid

    def execute(self, model, method, args=None, kwargs=None):
        return self._call("object", "execute_kw",
                          [self.db, self.uid(), self.secret, model, method, args or [], kwargs or {}])

    def version(self):
        return self._call("common", "version", [])

    def list_databases(self):
        """List the databases on this Odoo server (needs list_db enabled there).

        Needs no authentication. Raises RuntimeError if the server has database
        listing turned off (list_db = False), which is common in production.
        """
        return self._call("db", "list", [])
