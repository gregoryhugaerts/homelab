#!/usr/bin/env python3
"""practice: runs detection rules on random labs, and says what they caught and what they missed.

  practice.py serve conf.json                 on the socket systemd passes (modules/platform/practice.nix)
  practice.py make conf.json DIR              fills DIR with a new set of practice labs
  practice.py score conf.json DIR             reads rules from stdin, writes the result to stdout

conf.json: generator, historyMinutes, liveMinutes, labs (how many), names ({label in the
events: name on the page}), ruleSeconds and seconds (limits for one rule and one test).

A practice lab is a run of the scenario with a random seed of its own (lab_run.py), in a
database made by mini-siem. It has nothing to do with the run players hunt in, and never
touches the real SIEM. Rules go through mini-siem's own backtest, so they raise the alerts
the SIEM would raise. The events of the attacks are in a table next to it, which a query can't
reach. An alert is then

  right     at least half of its events are an attack's
  buried    some are, but most are normal: an analyst could easily overlook it
  false     none are

An attack without a name in conf.json stays "Attack 2" until a rule catches it or the player
asks what it was. Its real name comes from ATTACKS in the generator.

make and score run as processes of their own, one at a time, so a heavy rule can be stopped
and its memory is freed.
"""
import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import tomllib

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import lab_run  # noqa: E402

MAX_BODY = 128 * 1024
MAX_RULES = 50
EXAMPLES = 3  # alerts of each kind shown per rule
MAKE_SECONDS = 600


# Making the labs -------------------------------------------------------------------


def make(conf, folder):
    from mini_siem.models import Event, Source, create_database
    from sqlalchemy import insert
    from sqlmodel import create_engine
    from datetime import datetime, timedelta, timezone

    os.makedirs(folder)
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    for n in range(1, conf["labs"] + 1):
        run = lab_run.make_run(conf["generator"], 2 + secrets.randbits(62),
                               conf["historyMinutes"] * 60, conf["liveMinutes"] * 60)
        # The last event is now, so the times look like those of a lab that just finished.
        anchor = now - timedelta(seconds=run["events"][-1]["t"])
        # The numbers of the sources are the same as in the lab, see replay.py.
        ids = {name: i for i, name in enumerate(sorted({e["source"] for e in run["events"]}), 1)}
        engine = create_engine("sqlite:///" + os.path.join(folder, f"{n}.db"))
        create_database(engine)
        with engine.begin() as db:
            db.execute(insert(Source), [{"id": i, "name": name, "type": "log"} for name, i in ids.items()])
            db.execute(insert(Event), [
                {"id": i, "timestamp": anchor + timedelta(seconds=e["t"]), "source": ids[e["source"]], "data": e["data"]}
                for i, e in enumerate(run["events"], 1)])
            db.exec_driver_sql("CREATE TABLE attack (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            db.exec_driver_sql("CREATE TABLE attack_name (n INTEGER PRIMARY KEY, name TEXT NOT NULL, title TEXT NOT NULL)")
            labelled = [(i, e["attack"]) for i, e in enumerate(run["events"], 1) if "attack" in e]
            if labelled:
                db.exec_driver_sql("INSERT INTO attack VALUES (?, ?)", labelled)
                names = sorted(set(name for _, name in labelled)) if conf["names"] else dict.fromkeys(n for _, n in labelled)
                db.exec_driver_sql("INSERT INTO attack_name VALUES (?, ?, ?)", [
                    (n, name, run["names"].get(name, name)) for n, name in enumerate(names, 1)])
        engine.dispose()


# Scoring a rule --------------------------------------------------------------------


class BadRule(Exception):
    """Something to tell the person who wrote the rule."""


def read_rules(body):
    """The rules in a request: the one in the form, and rule files (TOML, as in ~/projects/detections)."""
    rules = [dict(f, name=f["name"] or "The rule in the form") for f in body.get("rules") or []]
    for file in body.get("files") or []:
        try:
            rule = tomllib.loads(file["text"])
        except tomllib.TOMLDecodeError as exc:
            rule = {"error": f"Not a rule file: {exc}"}
        rules.append(dict(rule, name=str(rule.get("name") or file["name"])))
    if not rules:
        raise BadRule("There is no rule")
    if len(rules) > MAX_RULES:
        raise BadRule(f"At most {MAX_RULES} rules at a time")
    return rules


def fit_sources(query, sources):
    """A rule written in another lab names that lab's sources, such as lab-bcn-proxy. Points it to
    this lab's source of the same kind. Returns the query and the names that have none here."""
    prefix = re.match(r"lab-[a-z0-9]+-", min(sources))
    kinds = {re.sub(r"^lab-[a-z0-9]+-", "", s) for s in sources}
    unknown = []

    def fit(m):
        if m[0] in sources or (prefix and (not m[1] or m[1] in kinds)):
            return m[0] if m[0] in sources else prefix[0] + m[1]
        unknown.append(m[0])
        return m[0]
    return re.sub(r"lab-[a-z0-9]+-([a-z0-9]*)", fit, query), sorted(set(unknown))


def check_rule(raw):
    """The rule's query, interval and window, or BadRule."""
    import lark
    from mini_siem import rules
    from mini_siem.models import BacktestRequest
    from mini_siem.parser import QueryError, parser
    from pydantic import ValidationError

    if "error" in raw:
        raise BadRule(raw["error"])
    try:
        rule = BacktestRequest(query=raw.get("query") or "", interval=raw.get("interval") or "5m",
                               window=raw.get("window") or None).model_dump()
    except ValidationError as exc:
        if exc.errors()[0]["loc"][0] == "query":
            raise BadRule("There is no query") from exc
        raise BadRule("Run every and look back: a number and s, m, h or d, such as 5m") from exc
    try:
        rules.check(rule["query"])
        tokens = parser.parse(rule["query"]).scan_values(lambda v: True)
    except lark.exceptions.UnexpectedInput as exc:
        raise BadRule(f"Invalid query at line {exc.line}, column {exc.column}" if exc.column > 0
                      else "The query is not complete") from exc
    except QueryError as exc:
        raise BadRule(str(exc)) from exc
    if any(t.type == "RELTIME" for t in tokens):
        # In a lab that ended a while ago nothing is recent, so every such rule would miss.
        raise BadRule("Leave out now: the look back already says how far the rule looks")
    return rule


def run_rule(db, rule):
    """Every alert the rule would raise, as (kind, attacks in it, alert, id of an event to show)."""
    from mini_siem import rules
    from mini_siem.models import Event
    from mini_siem.parser import compile_query
    from sqlalchemy import column, func, table
    from sqlmodel import select

    rules.BACKTEST_SAMPLE = sys.maxsize  # it returns the first 20 alerts, and here all of them count
    attack = table("attack", column("id"), column("name"))
    result = rules.backtest(db, rule["query"], rule["interval"], rule["window"])
    if len(result.first) != result.alerts:
        raise RuntimeError("mini-siem's backtest no longer returns every alert")
    for alert in result.first:
        parts = {}
        if alert.query is not None:  # None: a group without a value, the SIEM can't list its events either
            where = compile_query(alert.query, text_index=False).where
            joined = select(attack.c.name, func.count(), func.min(Event.id)).select_from(Event).outerjoin(
                attack, attack.c.id == Event.id).group_by(attack.c.name)
            parts = {name: (n, first) for name, n, first in
                     db.exec(joined if where is None else joined.where(where)).all()}
        bad = {name: n for name, (n, _) in parts.items() if name is not None}
        total = sum(n for n, _ in parts.values())
        kind = "false" if not bad else "right" if 2 * sum(bad.values()) >= total else "buried"
        # An event that made it right or false, to see what the rule reacts to. Not for a buried
        # one: naming the event would do the analyst's work.
        show = None if kind == "buried" else min(
            (first for name, (_, first) in parts.items() if (name is None) == (kind == "false")), default=None)
        yield kind, set(bad), alert, show


def score(conf, folder, body):
    from mini_siem.models import Event
    from mini_siem.parser import QueryError
    from sqlalchemy import exc as sql_exc
    from sqlmodel import Session, create_engine

    end = time.monotonic() + conf["seconds"]
    limit = [end]  # when the statement that runs now has to stop
    labs, tested = [], []
    for n in range(1, conf["labs"] + 1):
        engine = create_engine(f"sqlite:///file:{os.path.join(folder, f'{n}.db')}?mode=ro&immutable=1&uri=true")
        db = Session(engine)
        # Stops a query from inside, also between the many small ones of a backtest.
        db.connection().connection.set_progress_handler(lambda: time.monotonic() > limit[0], 10000)
        labs.append({"db": db, "caught": {}, "buried": {}, "names": db.connection().exec_driver_sql(
            "SELECT name, title FROM attack_name ORDER BY n").all()})
    sources = set(labs[0]["db"].connection().exec_driver_sql("SELECT name FROM source").scalars())

    for raw in read_rules(body):
        out = {"name": raw["name"][:200], "error": None, "note": None, "alerts": [],
               "examples": {"right": [], "buried": [], "false": []}}
        tested.append(out)
        found = []
        try:
            if time.monotonic() > end:
                raise BadRule("Not tested: no time left. Test fewer rules at once.")
            rule = check_rule(raw)
            rule["query"], unknown = fit_sources(rule["query"], sources)
            if unknown:
                out["note"] = "This lab has no source like " + ", ".join(unknown)
            limit[0] = min(end, time.monotonic() + conf["ruleSeconds"])
            for n, lab in enumerate(labs, 1):
                count = {"right": 0, "buried": 0, "false": 0}
                for kind, bad, alert, show in run_rule(lab["db"], rule):
                    count[kind] += 1
                    found += [(lab, "caught" if kind == "right" else "buried", name) for name in bad]
                    if len(out["examples"][kind]) < EXAMPLES:
                        event = None if show is None else lab["db"].get(Event, show).data
                        out["examples"][kind].append({
                            "lab": n, "at": alert.at.isoformat(sep=" ", timespec="seconds"),
                            "summary": alert.summary, "event": event})
                out["alerts"].append(count)
        except (BadRule, QueryError) as exc:  # QueryError: too many runs for a backtest
            out["error"] = str(exc)
        except sql_exc.OperationalError as exc:
            if "interrupted" not in str(exc):
                raise
            out["error"] = "Stopped, this takes too long. Narrow the query down before | stats, or run it less often."
        if out["error"]:  # half a result would look like a miss
            out["alerts"], out["examples"] = [], {}
            continue
        for lab, result, name in found:
            lab[result].setdefault(name, {})[out["name"]] = True

    return {"rules": tested, "labs": [[
        {"name": conf["names"].get(name) or (title if name in lab["caught"] else f"Attack {n}"),
         "result": "caught" if name in lab["caught"] else "buried" if name in lab["buried"] else "missed",
         "rules": list(lab["caught"].get(name) or lab["buried"].get(name) or {})}
        for n, (name, title) in enumerate(lab["names"], 1)] for lab in labs]}


# The service -----------------------------------------------------------------------


def missed_events(path, n):
    """What attack n was, when it was active, and a few of its events from each source."""
    db = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    try:
        found = db.execute("SELECT name, title FROM attack_name WHERE n = ?", (n,)).fetchone()
        if found is None:
            return None
        name, title = found
        rows = db.execute("""
            SELECT time, source, data FROM (
                SELECT e.timestamp AS time, s.name AS source, e.data AS data, e.id AS id,
                       row_number() OVER (PARTITION BY e.source ORDER BY e.id) AS n
                FROM attack a JOIN event e ON e.id = a.id JOIN source s ON s.id = e.source
                WHERE a.name = ?) WHERE n <= 2 ORDER BY id""", (name,)).fetchall()
        first, last, count = db.execute("""
            SELECT min(e.timestamp), max(e.timestamp), count(*)
            FROM attack a JOIN event e ON e.id = a.id WHERE a.name = ?""", (name,)).fetchone()
    finally:
        db.close()
    return {"title": title, "first": first[:19], "last": last[:19], "count": count,
            "events": [{"at": t[:19], "source": s, "event": json.loads(d)} for t, s, d in rows]}


class Practice:
    """The practice labs and the one job that may run at a time. A new set replaces the old one."""

    def __init__(self, conf_path, folder):
        with open(conf_path) as f:
            text = f.read()
        self.conf, self.conf_path, self.folder = json.loads(text), conf_path, folder
        # Another scenario, or a changed generator, needs other labs.
        self.prefix = hashlib.sha256(text.encode()).hexdigest()[:12] + "-"
        self.busy = threading.Lock()
        self.making = self.failed = False

    def current(self):
        found = [n for n in os.listdir(self.folder) if n.startswith(self.prefix)]
        return found[0] if found else None

    def job(self, args, seconds, text=None):
        # Without a limit of its own a rule could keep the service busy for minutes.
        return subprocess.run([sys.executable, os.path.realpath(__file__), *args], input=text, text=True,
                              stdout=subprocess.PIPE, timeout=seconds)

    def start_making(self):
        """Makes a new set in the background. False if a job is running."""
        if not self.busy.acquire(blocking=False):
            return False
        self.making, self.failed = True, False
        threading.Thread(target=self._make, daemon=True).start()
        return True

    def _make(self):
        new = os.path.join(self.folder, "new")
        try:
            for name in os.listdir(self.folder):  # first, so there is never room needed for two sets
                shutil.rmtree(os.path.join(self.folder, name), ignore_errors=True)
            if self.job(["make", self.conf_path, new], MAKE_SECONDS).returncode == 0:
                os.rename(new, os.path.join(self.folder, self.prefix + secrets.token_hex(8)))
            else:
                self.failed = True
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"practice: {exc}", file=sys.stderr)
            self.failed = True
        finally:
            self.making = False
            self.busy.release()

    def labs(self):
        """The current set, or None after answering why there is none: (set, code, reply)"""
        if self.making:
            return None, 202, {"making": True}
        current = self.current()
        if current:
            return current, 200, {}
        if self.failed:
            self.failed = False  # the next request tries again
            return None, 500, {"error": "Could not make the practice labs."}
        self.start_making()
        return None, 202, {"making": True}

    def test(self, body):
        current, code, reply = self.labs()
        if current is None:
            return code, reply
        if not self.busy.acquire(blocking=False):
            return 409, {"error": "Another rule is being tested. Try again in a moment."}
        try:
            job = self.job(["score", self.conf_path, os.path.join(self.folder, current)],
                           self.conf["seconds"] + 10, json.dumps(body))
        except subprocess.TimeoutExpired:  # score stops by itself, unless something hangs
            return 422, {"error": "Stopped, this takes too long. Test fewer rules at once."}
        finally:
            self.busy.release()
        if job.returncode != 0:
            return 500, {"error": "The test failed. A rule may need too much memory."}
        result = json.loads(job.stdout)
        if "error" in result:
            return 422, result
        return 200, dict(result, set=current)

    def missed(self, body):
        lab, attack = body.get("lab"), body.get("attack")
        if (type(lab) is not int or not 1 <= lab <= self.conf["labs"]
                or type(attack) is not int):
            return 400, {"error": "bad request"}
        current = self.current()
        if self.making or current is None or body.get("set") != current:
            return 409, {"error": "These labs have been replaced. Test the rule again."}
        found = missed_events(os.path.join(self.folder, current, f"{lab}.db"), attack)
        return (200, found) if found else (400, {"error": "bad request"})

    def new(self, _body):
        if not self.start_making() and not self.making:
            return 409, {"error": "A rule is being tested. Try again in a moment."}
        return 202, {"making": True}


def well_formed(body):
    """Whether the rules in a request have the types the rest counts on."""
    return all(isinstance(body.get(key) or [], list)
               and all(isinstance(x, dict) and set(x) == fields and all(isinstance(v, str) for v in x.values())
                       for x in body.get(key) or [])
               for key, fields in [("rules", {"name", "query", "interval", "window"}), ("files", {"name", "text"})])


def make_handler(practice):
    routes = {"/api/rule": practice.test, "/api/rule/missed": practice.missed, "/api/rule/new": practice.new}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "practice"
        sys_version = ""
        timeout = 10

        def log_message(self, fmt, *args):
            pass  # a player's rules are nobody else's business

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size)) if 0 < size <= MAX_BODY else None
                if not isinstance(body, dict) or self.path not in routes or not well_formed(body):
                    raise ValueError("bad request")
            except (ValueError, RecursionError):
                code, reply = 400, {"error": "bad request"}
            else:
                code, reply = routes[self.path](body)
            data = json.dumps(reply).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

    return Handler


def main():
    command, conf_path = sys.argv[1:3]
    if command == "serve":
        practice = Practice(conf_path, os.environ["CACHE_DIRECTORY"])
        srv = http.server.ThreadingHTTPServer(("", 0), make_handler(practice), bind_and_activate=False)
        srv.socket.close()
        srv.socket = socket.socket(fileno=3)  # the first socket systemd passes
        srv.serve_forever()
        return
    with open(conf_path) as f:
        conf = json.load(f)
    if command == "make":
        make(conf, sys.argv[3])
    elif command == "score":
        try:
            out = score(conf, sys.argv[3], json.load(sys.stdin))
        except BadRule as exc:
            out = {"error": str(exc)}
        json.dump(out, sys.stdout)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
