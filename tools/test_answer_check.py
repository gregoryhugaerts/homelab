#!/usr/bin/env python3
"""Tests for answer_check.py and the form on the brief. Run: python3 tools/test_answer_check.py"""
import functools
import http.client
import http.server
import json
import os
import re
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import answer_check
import lab_brief
import lab_run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = [{"prompt": "p", "rows": 3, "fields": [{"label": "Host"}, {"label": "Destination"}],
           "accept": [[["WS-1", "10.0.0.1"], ["evil.example", "*.evil.example"]],
                      [["WS-2"], ["10.9.9.9"]]]}]


@functools.cache
def run(scenario, seed):
    return lab_run.make_run(os.path.join(ROOT, "scenarios", scenario, "gen.py"), seed, 480 * 60, 50 * 60)


def scenarios(seeds=(1, 2, 3)):
    """(name, seed, form with its accepted rows) for each scenario with a form."""
    d = os.path.join(ROOT, "scenarios")
    for s in sorted(os.listdir(d)):
        if os.path.exists(os.path.join(d, s, "answers.json")):
            with open(os.path.join(d, s, "answers.json")) as f:
                spec = json.load(f)
            for seed in seeds:
                answers = run(s, seed)["answers"]
                if answers is not None:
                    assert len(answers) == len(spec["checks"])
                    spec = dict(spec, checks=[dict(c, accept=a) for c, a in zip(spec["checks"], answers)])
                yield s, seed, spec


class Check(unittest.TestCase):
    def check(self, *rows):
        rows = [list(r) for r in rows] + [["", ""]] * (3 - len(rows))
        return answer_check.check_all(CHECKS, [rows])[0]

    def test_right_in_any_order(self):
        self.assertEqual(self.check(("ws-2", "10.9.9.9"), ("WS-1", "evil.example")), ["right", "right", "empty"])

    def test_spelling(self):
        for host, dest in [(" ws-1 ", "EVIL.example."), ("10.0.0.1", "https://evil.example/gate.php?x=1"),
                           ("WS-1", "evil.example:443"), ("WS-1", "a1b2.evil.example")]:
            self.assertEqual(self.check((host, dest))[0], "right", (host, dest))

    def test_wrong(self):
        # A half-right row says no more than "wrong".
        for row in [("WS-1", "10.9.9.9"), ("WS-1", "x"), ("WS-3", "evil.example"), ("WS-1", "notevil.example"),
                    ("*", "*"), ("WS-1", "*.evil.exampl?")]:
            self.assertEqual(self.check(row)[0], "wrong", row)

    def test_incomplete_and_repeat(self):
        self.assertEqual(self.check(("WS-1", " "), ("WS-1", "evil.example"), ("10.0.0.1", "evil.example")),
                         ["incomplete", "right", "repeat"])
        self.assertEqual(self.check(("x", "y"), ("x", "y")), ["wrong", "wrong", "empty"])

    def test_refuses_other_shapes(self):
        for bad in [None, {}, [], [[]], [[["a", "b"]]], [[["a"], ["b"], ["c"]]], [[["a", 1]] * 3], [["ab"] * 3]]:
            with self.assertRaises(ValueError):
                answer_check.check_all(CHECKS, bad)


class Server(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), answer_check.make_handler(CHECKS))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def post(self, body):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=5)
        c.request("POST", "/api/check", body)
        r = c.getresponse()
        return r.status, r.read().decode()

    def test_replies_with_verdicts_only(self):
        code, out = self.post(json.dumps({"answers": [[["WS-1", "x"], ["WS-2", "10.9.9.9"], ["", ""]]]}))
        self.assertEqual((code, json.loads(out)), (200, {"results": [["wrong", "right", "empty"]]}))

    def test_bad_requests(self):
        for body in ["", "x", "[]", "{}", '{"answers": 1}', "[" * 5000, "x" * 9000]:
            code, out = self.post(body)
            self.assertEqual(code, 400, body[:20])
            self.assertNotIn("evil", out)


class Scenarios(unittest.TestCase):
    def test_every_accepted_row_is_right(self):
        for s, seed, spec in scenarios():
            for c in spec["checks"]:
                for row in c["accept"]:
                    self.assertEqual(len(row), len(c["fields"]), s)
                    for spelling in range(max(map(len, row))):
                        typed = [f[min(spelling, len(f) - 1)] for f in row]
                        got = answer_check.check_rows(c, [typed])
                        self.assertEqual(got, ["right"], (s, typed))

    def test_options_include_the_answer(self):
        for s, seed, spec in scenarios():
            for c in spec["checks"]:
                for n, f in enumerate(c["fields"]):
                    if "options" in f:
                        for row in c["accept"]:
                            self.assertIn(row[n][0], f["options"], s)

    def test_answers_are_in_the_logs(self):
        # Typed answers have to be findable: the first spelling of each is in some event.
        for s, seed, spec in scenarios():
            events = run(s, seed)["events"]
            seen = set()
            for e in events:
                for v in e["data"].values():
                    seen.update({str(v).lower(), str(v).lower().split(".")[0]})
            for c in spec["checks"]:
                for row in c["accept"]:
                    for f, spellings in zip(c["fields"], row):
                        # A technique or a count is a conclusion, not something in a log.
                        if "options" not in f and f["label"] not in ("Technique", "Number"):
                            self.assertTrue(spellings[0].lower() in seen, (s, spellings[0]))

    def test_beaconing_matches_the_generators_key(self):
        for s, seed, spec in scenarios():
            if s != "beaconing":
                continue
            infected = run(s, seed)["key"]["infected"].values()
            rows = [[i["host"], re.split(r"[ :,]", i["destination"])[0]] for i in infected]
            self.assertEqual(answer_check.check_rows(spec["checks"][0], rows), ["right"] * 4)
            for _, dest in rows:  # an implant is not legitimate traffic
                self.assertEqual(answer_check.check_rows(spec["checks"][1], [[dest]]), ["wrong"])


class Form(unittest.TestCase):
    def test_no_answer_in_the_page(self):
        for s, seed, spec in scenarios():
            with open(os.path.join(ROOT, "scenarios", s, "brief.org")) as f:
                text = f.read()
            page = lab_brief.portal(text, 5000, spec)
            added = page.replace(lab_brief.fragment(text)[1], "").lower()  # the brief names hosts
            for c in spec["checks"]:
                for row in c["accept"]:
                    for f, spellings in zip(c["fields"], row):
                        for x in spellings if "options" not in f and f["label"] != "Number" else []:
                            self.assertNotIn(x.lower().strip("*."), added, s)
            self.assertNotIn("accept", added)
            self.assertNotIn("spoiler", added)

    def test_options_in_alphabetical_order(self):  # so the order gives nothing away
        for s, seed, spec in scenarios():
            for c in spec["checks"]:
                for f in c["fields"]:
                    self.assertEqual(f.get("options", []), sorted(f.get("options", []), key=str.lower), s)

    def test_escapes(self):
        h = lab_brief.answer_form({"checks": [{"prompt": "<b>", "rows": 1, "accept": [], "fields": [
            {"label": "<i>", "placeholder": '"><script>'}, {"label": "x", "options": ["<u>"]}]}]})
        for bad in ["<b>", "<i>", "<script>", "<u>"]:
            self.assertNotIn(bad, h)

    def test_no_form_without_answers(self):
        self.assertNotIn("<form", lab_brief.portal("* A\n", 5000))


if __name__ == "__main__":
    unittest.main(verbosity=1)
