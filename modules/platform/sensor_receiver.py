"""Receive Suricata alerts from the lab firewall and store them in mini-siem. Stdlib only.

usage: sensor_receiver.py <port> <allowed address> <mini-siem url> <source name>

POST a JSON list of Suricata EVE records. The answer is 204 once the SIEM has stored them,
so the sender knows when to try again. See modules/platform/sensor.nix for the reasons.
"""
import json
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import siemclient

MAX_BODY = 8 * 1024 * 1024


def timestamp(value):
    """Suricata's time as UTC without an offset. The time of arrival if there is none."""
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        when = datetime.now(timezone.utc)
    return when.astimezone(timezone.utc).replace(tzinfo=None).isoformat()


def source_id(client, name):
    """Looked up for every batch: another scenario means another database."""
    for source in client.request("GET", "/sources", auth=True):
        if source["name"] == name:
            return source["id"]
    return client.request("POST", "/sources", {
        "name": name, "type": "ids", "description": "Suricata on the lab firewall",
    })["id"]


def store(client, name, records):
    source = source_id(client, name)
    client.request("POST", "/events", [
        {"timestamp": timestamp(r.get("timestamp")), "source": source, "data": r}
        for r in records
    ])


class Handler(BaseHTTPRequestHandler):
    timeout = 30  # one connection at a time, so a silent one may not block the rest

    def do_POST(self):
        if self.client_address[0] != self.server.allowed:
            return self.answer(403)
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.answer(411)
        if not 0 <= length <= MAX_BODY:
            return self.answer(413)
        try:
            records = json.loads(self.rfile.read(length))
        except ValueError:
            return self.answer(400)
        if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
            return self.answer(400)
        try:
            if records:
                store(self.server.siem, self.server.source, records)
        except (OSError, ValueError, KeyError) as exc:  # OSError includes urllib's errors
            print(f"SIEM did not store the alerts: {exc}", file=sys.stderr, flush=True)
            return self.answer(503)
        self.answer(204)

    def answer(self, status):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def main():
    port, allowed, url, source = sys.argv[1:]
    server = HTTPServer(("0.0.0.0", int(port)), Handler)
    server.allowed = allowed
    server.source = source
    server.siem = siemclient.Client(url, timeout=20)
    server.serve_forever()


if __name__ == "__main__":
    main()
