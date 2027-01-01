#!/usr/bin/env python3
"""Tests for practice.py. Needs mini-siem's Python:
~/projects/mini-siem/mini-siem/.venv/bin/python tools/test_practice.py"""
import http.client
import http.server
import json
import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import practice

# One hour of two hosts. ws1 is infected twice: "a" is easy, "b" hides in the proxy log.
GEN = '''
ATTACKS = {"a": "Easy one", "b": "Hidden one"}
def generate(rng, h, l):
    ev = [{"t": -float(t), "source": "lab-tst-proxy", "data": {"client": c, "host": "ok.example", "n": t}}
          for t in range(0, 3600, 60) for c in ("ws1", "ws2")]
    ev += [{"t": -float(t) - 5, "source": "lab-tst-proxy", "data": {"client": "ws1", "host": "evil.example"}, "attack": "a"}
           for t in range(600, 3000, 300)]
    ev += [{"t": -1000.5, "source": "lab-tst-dns", "data": {"client": "ws1", "q": "b.example"}, "attack": "b"}]
    return ev, {}
'''


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.dir = tmp.name
        with open(os.path.join(cls.dir, "gen.py"), "w") as f:
            f.write(GEN)
        cls.conf = {"generator": os.path.join(cls.dir, "gen.py"), "historyMinutes": 60, "liveMinutes": 1, "labs": 2,
                    "seconds": 60, "ruleSeconds": 20, "names": {}}
        cls.conf_path = os.path.join(cls.dir, "conf.json")
        with open(cls.conf_path, "w") as f:
            json.dump(cls.conf, f)


class Score(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.labs = os.path.join(cls.dir, "labs")
        practice.make(cls.conf, cls.labs)

    def score(self, query, interval="5m", window=""):
        """(result per attack in lab 1, alerts in lab 1, the whole answer)"""
        out = practice.score(self.conf, self.labs, {"rules": [
            {"name": "r", "query": query, "interval": interval, "window": window}]})
        self.assertIsNone(out["rules"][0]["error"])
        self.assertEqual(len(out["rules"][0]["alerts"]), 2)
        return [a["result"] for a in out["labs"][0]], out["rules"][0]["alerts"][0], out

    def error(self, query, interval="5m", **conf):
        out = practice.score(self.conf | conf, self.labs, {"rules": [
            {"name": "r", "query": query, "interval": interval, "window": ""}]})
        self.assertEqual({a["result"] for lab in out["labs"] for a in lab}, {"missed"})
        return out["rules"][0]["error"]

    def test_right(self):
        got, alerts, out = self.score('data.host = "evil.example"')
        self.assertEqual((got, alerts), (["caught", "missed"], {"right": 8, "buried": 0, "false": 0}))
        self.assertEqual(out["rules"][0]["examples"]["right"][0]["event"]["host"], "evil.example")

    def test_a_missed_attack_keeps_its_secret(self):
        _, _, out = self.score('data.host = "evil.example"')
        self.assertEqual([a["name"] for a in out["labs"][0]], ["Easy one", "Attack 2"])
        self.assertNotIn("Hidden", json.dumps(out))
        self.assertNotIn("b.example", json.dumps(out))

    def test_names_on_the_page(self):
        out = practice.score(self.conf | {"names": {"a": "Part 1", "b": "Part 2"}}, self.labs, {"rules": [
            {"name": "r", "query": "id < 0", "interval": "", "window": ""}]})
        self.assertEqual([a["name"] for a in out["labs"][0]], ["Part 1", "Part 2"])

    def test_buried_shows_no_event(self):
        got, alerts, out = self.score('source = "lab-tst-proxy"')
        self.assertEqual(got, ["buried", "missed"])
        self.assertEqual(alerts["right"], 0)
        self.assertGreater(alerts["false"], 0)
        examples = out["rules"][0]["examples"]
        self.assertTrue(all(x["event"] is None for x in examples["buried"]))
        self.assertEqual(examples["false"][0]["event"]["host"], "ok.example")
        self.assertEqual([a["name"] for a in out["labs"][0]], ["Attack 1", "Attack 2"])

    def test_stats(self):
        got, alerts, out = self.score(
            'source = "lab-tst-proxy" | stats count, dc(data.client) as clients by data.host | where clients = 1', "10m", "1h")
        self.assertEqual((got, alerts["false"]), (["caught", "missed"], 0))
        self.assertIn("evil.example", out["rules"][0]["examples"]["right"][0]["summary"])

    def test_more_than_twenty_alerts_all_count(self):
        self.assertEqual(self.score('data.client = "ws2"', "1m")[1]["false"], 60)

    def test_group_without_a_value(self):
        self.assertGreater(self.score("| stats count by data.q")[1]["false"], 0)

    def test_a_set_of_rules(self):
        files = [{"name": "one.toml", "text": 'name = "One"\nquery = \'data.host = "evil.example"\'\n'},
                 {"name": "two.toml", "text": 'name = "Two"\nquery = \'data.q = "b.example"\'\ninterval = "1h"\nseverity = "high"'},
                 {"name": "bad.toml", "text": "name = "}, {"name": "empty.toml", "text": ""},
                 {"name": "odd.toml", "text": 'name = 3\nquery = ["x"]\ninterval = 5'}]
        out = practice.score(self.conf, self.labs, {"files": files})
        self.assertEqual([(a["result"], a["rules"]) for a in out["labs"][1]], [("caught", ["One"]), ("caught", ["Two"])])
        self.assertEqual([x["name"] for x in out["rules"]], ["One", "Two", "bad.toml", "empty.toml", "3"])
        self.assertEqual([bool(x["error"]) for x in out["rules"]], [False, False, True, True, True])

    def test_rules_from_another_lab(self):
        self.assertEqual(self.score('source = "lab-bcn-dns"')[0], ["missed", "caught"])
        _, _, out = self.score('source = "lab-win-system"')
        self.assertIn("lab-win-system", out["rules"][0]["note"])
        fit = lambda q: practice.fit_sources(q, {"lab-tst-proxy", "lab-tst-dns"})
        self.assertEqual(fit('source startswith "lab-bcn-"'), ('source startswith "lab-tst-"', []))
        self.assertEqual(fit('source = "lab-tst-dns"'), ('source = "lab-tst-dns"', []))

    def test_bad_rules(self):
        for query, interval, text in [("", "5m", "no query"), ("data.x = ", "5m", "not complete|Invalid"), ("data.x ? 1", "5m", "column 8"),
                                      ("id > 0", "5 minutes", "Run every"), ("id > 0", "0m", "Run every"),
                                      ("timestamp > now-1h", "5m", "now"), ("id > 0 | where x > 1", "5m", "stats"),
                                      ("| stats count by data.host", "1s", "runs")]:
            with self.subTest(query=query):
                self.assertRegex(self.error(query, interval), text)
        with self.assertRaises(practice.BadRule):
            practice.score(self.conf, self.labs, {})

    def test_now_in_text_is_fine(self):
        self.score('data.host = "now"')

    def test_time_limits(self):
        slow = "| stats count by data.client, data.host, timestamp, id"
        self.assertIn("Stopped", self.error(slow, "2s", ruleSeconds=0.2))
        self.assertIn("Not tested", self.error("id > 0", seconds=-1))

    def test_missed_events(self):
        path = os.path.join(self.labs, "1.db")
        got = practice.missed_events(path, 1)
        self.assertEqual((got["title"], got["count"], len(got["events"]), got["events"][0]["source"]),
                         ("Easy one", 8, 2, "lab-tst-proxy"))
        self.assertLess(got["first"], got["last"])
        self.assertIsNone(practice.missed_events(path, 3))


def rules(query):
    return {"rules": [{"name": "", "query": query, "interval": "", "window": ""}]}


class Service(Base):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.p = practice.Practice(self.conf_path, self.folder)
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), practice.make_handler(self.p))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def post(self, path, body):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=60)
        c.request("POST", path, body if isinstance(body, str) else json.dumps(body))
        r = c.getresponse()
        out = r.status, json.loads(r.read())
        c.close()
        return out

    def ready(self, body):
        for _ in range(120):
            code, out = self.post("/api/rule", body)
            if code != 202:
                return code, out
            time.sleep(0.25)
        self.fail("no labs")

    def test_whole_round(self):
        rule = rules('data.host = "evil.example"')
        self.assertEqual(self.post("/api/rule", rule), (202, {"making": True}))
        code, out = self.ready(rule)
        self.assertEqual((code, [a["result"] for a in out["labs"][1]]), (200, ["caught", "missed"]))
        code, seen = self.post("/api/rule/missed", {"set": out["set"], "lab": 2, "attack": 2})
        self.assertEqual((code, seen["events"][0]["event"]["q"]), (200, "b.example"))
        self.assertEqual(self.post("/api/rule/new", {})[0], 202)
        self.assertEqual(self.post("/api/rule/missed", {"set": out["set"], "lab": 2, "attack": 2})[0], 409)
        code, after = self.ready(rule)
        self.assertNotEqual(after["set"], out["set"])
        self.assertEqual(len(os.listdir(self.folder)), 1)
        self.assertEqual(self.ready({})[0], 422)
        self.assertEqual(self.post("/api/rule/missed", {"set": after["set"], "lab": 2, "attack": 9})[0], 400)

    def test_time_limit_and_one_at_a_time(self):
        rule = rules("id > 0")
        self.ready(rule)
        self.p.conf["seconds"] = -9.95  # the service allows 10 seconds more than score does
        code, out = self.post("/api/rule", rule)
        self.assertEqual(code, 422)
        self.assertIn("Stopped", out["error"])
        with self.p.busy:
            self.assertEqual(self.post("/api/rule", rule)[0], 409)
            self.assertEqual(self.post("/api/rule/new", {})[0], 409)

    def test_bad_requests(self):
        for path, body in [("/api/rule", ""), ("/api/rule", "[]"), ("/api/rule", "[" * 5000), ("/x", "{}"), ("/api/rule", "x" * 200000), ("/api/rule", {"rules": ["x"]}),
                           ("/api/rule", {"rules": [{"name": "", "query": 1, "interval": "", "window": ""}]}), ("/api/rule", {"files": {}, "rules": 5}),
                           ("/api/rule/missed", {"set": "../..", "lab": "1", "attack": 1}),
                           ("/api/rule/missed", {"set": "", "lab": True, "attack": 0}),
                           ("/api/rule/missed", {"set": "", "lab": 9, "attack": 1})]:
            self.assertEqual(self.post(path, body)[0], 400, body)


if __name__ == "__main__":
    unittest.main()
