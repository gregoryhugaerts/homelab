"""Small mini-siem client for the lab tools. Stdlib only.

mini-siem wants two things on every call: the API key (header X-API-Key) and,
for anything that reads data, a login token. Both come from the root-only
directory /persist/siem on the host (override with LAB_SIEM_SECRETS):

  api-key  one line, the key the backend and frontend were started with
  users    lines of "<name> <password>", the accounts created in the SIEM

The tools log in as LAB_SIEM_USER (default lab-service).
"""
import json
import os
import urllib.error
import urllib.request

SECRETS = os.environ.get("LAB_SIEM_SECRETS", "/persist/siem")
USER = os.environ.get("LAB_SIEM_USER", "lab-service")


def _read(name):
    with open(os.path.join(SECRETS, name)) as fh:
        return fh.read()


def api_key():
    return _read("api-key").strip()


def password_for(user):
    for line in _read("users").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] == user:
            return parts[1].strip()
    raise SystemExit(f"no password for SIEM user {user!r} in {SECRETS}/users")


class Client:
    def __init__(self, base, user=USER, timeout=30):
        self.base = base.rstrip("/")
        self.user = user
        self.timeout = timeout
        self.key = api_key()
        self.token = None

    def _call(self, method, path, body=None, token=None):
        headers = {"X-API-Key": self.key, "Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.load(resp)

    def login(self):
        result = self._call("POST", "/auth/login", {
            "username": self.user, "password": password_for(self.user),
        })
        self.token = result["token"]

    def request(self, method, path, body=None, auth=False):
        """auth=True for endpoints that need a user (everything that reads data)."""
        if not auth:
            return self._call(method, path, body)
        if self.token is None:
            self.login()
        try:
            return self._call(method, path, body, self.token)
        except urllib.error.HTTPError as exc:
            if exc.code != 401:
                raise
            self.login()  # token expired or revoked
            return self._call(method, path, body, self.token)

    def search(self, query, page=1000):
        """All events matching a query, newest first, following the pages.

        Uses the cursor the SIEM returns, so events that arrive while we read
        (a live replay) do not shift the pages. A SIEM without cursors gets
        offsets instead."""
        from urllib.parse import quote
        base = f"/events/search?query={quote(query)}&limit={page}"
        items, extra, offset = [], "", 0
        while True:
            result = self.request("GET", base + extra, auth=True)
            items += result["items"]
            if "next_cursor" in result:
                if not result["next_cursor"]:
                    return items
                extra = f"&cursor={quote(result['next_cursor'])}"
            else:
                offset += len(result["items"])
                if not result["items"] or offset >= result["total"]:
                    return items
                extra = f"&offset={offset}"
