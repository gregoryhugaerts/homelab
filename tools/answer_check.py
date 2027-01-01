#!/usr/bin/env python3
"""answer-check: tells a player whether the answers typed into the brief's form are right.

  answer_check.py answers.json [run.json]   serves on the socket systemd passes (modules/platform/brief.nix)

The accepted answers stay on the host. The page gets the questions at build time
(lab_brief.py) and asks this service, which replies per row: right, wrong, incomplete (a
field is missing), repeat (given in an earlier row) or empty. A row with two fields is right
or wrong as a whole, so the reply never says which half to keep guessing at.

answers.json:
  {"checks": [{"prompt": "...", "rows": 2,
               "fields": [{"label": "Host", "placeholder": "..."},
                          {"label": "How", "options": ["...", "..."]}],
               "accept": [[["WS-1", "10.0.0.1"], ["evil.example", "*.evil.example"]]]}]}
accept lists the right rows: for each field, every spelling that counts (* is a wildcard).

In a scenario that differs per run, no check has accept. The replay then writes run.json, a list
with the accept of each check, for the run it started (tools/replay.py). It is read again for
every request, because a wipe starts a new run while this service keeps going.
"""
import fnmatch
import http.server
import json
import re
import socket
import sys

MAX_BODY = 8192
MAX_FIELD = 300


def norm(s):
    """Only the part that matters: no case, scheme, path, port or closing dot."""
    s = " ".join(str(s)[:MAX_FIELD].lower().split())
    s = re.sub(r"^[a-z]+://", "", s).split("/")[0]
    return re.sub(r":\d+$", "", s).rstrip(".")


def match(row, accept):
    """The number of the accepted row that these fields give, or None."""
    for n, fields in enumerate(accept):
        if all(any(fnmatch.fnmatchcase(v, norm(p)) for p in spellings)
               for v, spellings in zip(row, fields)):
            return n
    return None


def check_rows(check, rows):
    out, seen = [], set()
    for row in rows:
        row = [norm(v) for v in row]
        if not any(row):
            out.append("empty")
        elif not all(row):
            out.append("incomplete")
        else:
            n = match(row, check["accept"])
            out.append("wrong" if n is None else "repeat" if n in seen else "right")
            seen.add(n)
    return out


def check_all(checks, answers):
    """One list of results per check. Raises ValueError when the shape is not the form's."""
    if not isinstance(answers, list) or len(answers) != len(checks):
        raise ValueError("answers do not fit the form")
    for check, rows in zip(checks, answers):
        if not isinstance(rows, list) or len(rows) != check["rows"]:
            raise ValueError("answers do not fit the form")
        for row in rows:
            if (not isinstance(row, list) or len(row) != len(check["fields"])
                    or not all(isinstance(v, str) for v in row)):
                raise ValueError("answers do not fit the form")
    return [check_rows(c, r) for c, r in zip(checks, answers)]


def with_accept(checks, run_file):
    """The checks with their accepted rows. OSError or ValueError while a run has none yet."""
    if all("accept" in c for c in checks):
        return checks
    if run_file is None:
        raise ValueError("no answers for this run")
    with open(run_file) as f:
        accept = json.load(f)
    if len(accept) != len(checks):
        raise ValueError("the run's answers do not fit the form")
    return [dict(c, accept=a) for c, a in zip(checks, accept)]


def make_handler(checks, run_file=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "answer-check"
        sys_version = ""
        timeout = 10

        def log_message(self, fmt, *args):
            pass  # nginx logs the requests; nobody needs the answers in a log

        def reply(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            try:
                ready = with_accept(checks, run_file)
            except (OSError, ValueError):
                return self.reply(503, {"error": "the lab has not started"})
            try:
                size = int(self.headers.get("Content-Length") or 0)
                if not 0 < size <= MAX_BODY:
                    raise ValueError("bad size")
                body = json.loads(self.rfile.read(size))
                results = check_all(ready, body.get("answers") if isinstance(body, dict) else None)
            except (ValueError, RecursionError):
                return self.reply(400, {"error": "bad request"})
            self.reply(200, {"results": results})

    return Handler


def main():
    with open(sys.argv[1]) as f:
        checks = json.load(f)["checks"]
    srv = http.server.ThreadingHTTPServer(("", 0), make_handler(checks, *sys.argv[2:3]), bind_and_activate=False)
    srv.socket.close()
    srv.socket = socket.socket(fileno=3)  # the first socket systemd passes
    srv.serve_forever()


if __name__ == "__main__":
    main()
