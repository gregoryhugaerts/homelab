#!/usr/bin/env python3
"""Tests for lab_run.py, the seeds in replay.py and the scenarios that use them.
Run: python3 tools/test_lab_run.py"""
import collections
import datetime
import grp
import hashlib
import json
import os
import random
import re
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import answer_check
import beacon_detect
import lab_run
import replay

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEACONING = os.path.join(ROOT, "scenarios", "beaconing", "gen.py")
SEEDS = [1, 2, 3] + [random.SystemRandom().getrandbits(62) for _ in range(7)]
GEN = '''
def details(seed): return seed % 1000
def generate(rng, h, l, d): return [{"t": -1.0, "source": "s", "data": {"d": d}, "attack": "a"}], {"d": d}
def answers(d): return [[[[str(d)]]]]
'''


def beaconing(seed):
    run = lab_run.make_run(BEACONING, seed, 480 * 60, 50 * 60)
    return run, lab_run.load_generator(BEACONING).details(seed)


class Reference(unittest.TestCase):
    def test_seed_1_never_changes(self):
        # Runs from before seeds were saved go on with seed 1, and README.org describes it.
        run, _ = beaconing(1)
        events = [{k: e[k] for k in ("t", "source", "data")} for e in run["events"]]
        self.assertEqual(hashlib.sha256(json.dumps(events).encode()).hexdigest(),
                         "926bf8c30423a9d2d4614640cbe9da0d0b93a64cfbaf2791ba14712c4024949d")


class Beaconing(unittest.TestCase):
    def test_same_seed_same_run(self):
        self.assertEqual(beaconing(5)[0], beaconing(5)[0])

    def test_details_and_answers_over_many_seeds(self):
        mod = lab_run.load_generator(BEACONING)
        seen = collections.defaultdict(set)
        for seed in range(2, 3000):
            d = mod.details(seed)
            self.assertEqual(len({d.t1_ip, d.t2_ip, d.t3_ip, d.t4_ip, *d.rmm}), 6, seed)
            infected, legitimate = mod.answers(d)
            dests = [x for row in infected for x in row[1]]
            self.assertEqual(len(dests), len(set(dests)), seed)
            self.assertFalse(set(dests) & {x for row in legitimate for x in row[0]}, seed)
            self.assertFalse({d.t1_addr, d.t2_addr, d.t3_addr, d.t4_addr}
                             & {mod.ip_of(h) for s in mod.SITES for h in [s[0]] + s[3]}, seed)
            for name in ("t1_ip", "t2_ip", "t3_ip", "t4_ip", "t1_host", "t2_host", "t3_host", "t4_addr"):
                seen[name].add(getattr(d, name))
        for name, values in seen.items():
            self.assertGreaterEqual(len(values), 12, name)

    def test_the_story_holds(self):
        """What the brief and README.org say has to be true for every seed."""
        for seed in SEEDS:
            with self.subTest(seed=seed):
                run, d = beaconing(seed)
                events = run["events"]
                proxy = [e["data"] for e in events if e["source"] == "lab-bcn-proxy"]
                clients, count = collections.defaultdict(set), collections.Counter()
                for p in proxy:
                    clients[p["host"]].add(p["client"])
                    count[p["host"]] += 1
                self.assertEqual({h for h in count if len(clients[h]) == 1 and count[h] > 20},
                                 {d.t1_host, d.t2_host, d.t3_host})
                direct = {(e["data"]["src"], e["data"]["dst"]) for e in events if e["source"] == "lab-bcn-flow"
                          and e["data"]["src"].startswith("10.30.1.") and not e["data"]["dst"].startswith("10.")}
                self.assertEqual(direct, {(d.t4_ip, d.t4_addr)})
                self.assertEqual({e["data"]["client"] for e in events if e["data"].get("qtype") == "TXT"}, {d.t4_ip})
                # The timing detector finds tiers 1 and 2, and misses tier 3.
                epoch = datetime.datetime(2026, 1, 1)
                rows = beacon_detect.analyse([
                    {"timestamp": (epoch + datetime.timedelta(seconds=e["t"])).isoformat(), "data": e["data"]}
                    for e in events if e["source"] == "lab-bcn-proxy"])
                verdict = {r["host"]: r["periodic"] for r in rows if r["clients_on_host"] == 1}
                self.assertEqual([verdict[h] for h in (d.t1_host, d.t2_host, d.t3_host)], [True, True, False])

    def test_attack_labels(self):
        for seed in SEEDS:
            run, d = beaconing(seed)
            ips = {"tier1": d.t1_ip, "tier2": d.t2_ip, "tier3": d.t3_ip, "tier4": d.t4_ip}
            marks = {"tier1": [d.t1_host, d.t1_addr], "tier2": [d.t2_host, d.t2_addr, d.t2_exe.split("\\")[1]],
                     "tier3": [d.t3_host, d.t3_addr, d.t3_file], "tier4": [d.t4_addr, d.t4_dns_zone, d.t4_dll]}
            if seed == 1:  # there, a legitimate CDN name happens to have an implant's address
                marks = {tier: [w for w in words if not re.fullmatch(r"[\d.]+", w)] for tier, words in marks.items()}
            self.assertEqual({e.get("attack") for e in run["events"]}, {None, *ips})
            for e in run["events"]:
                text = json.dumps(e["data"])
                for tier, words in marks.items():
                    if any(re.search(r"(?<![\w.])" + re.escape(w) + r"(?![\w.])", text) for w in words):
                        self.assertEqual(e.get("attack"), tier, (seed, e))


class WinLateral(unittest.TestCase):
    PATH = os.path.join(ROOT, "scenarios", "win-lateral", "gen.py")

    def run_with(self, seed):
        return lab_run.make_run(self.PATH, seed, 480 * 60, 50 * 60), lab_run.load_generator(self.PATH).details(seed)

    def test_seed_1_never_changes(self):
        # Runs from before this scenario had seeds go on with seed 1, and README.org describes it.
        events = [{k: e[k] for k in ("t", "source", "data")} for e in self.run_with(1)[0]["events"]]
        self.assertEqual(hashlib.sha256(json.dumps(events).encode()).hexdigest(),
                         "8acf263d199ee2d906a4a18387ee95a71d3ce7f1155ff3ea2ecefcf715f435b7")

    def test_same_seed_same_run(self):
        self.assertEqual(self.run_with(5)[0], self.run_with(5)[0])

    def test_details_over_many_seeds(self):
        mod = lab_run.load_generator(self.PATH)
        seen = collections.defaultdict(set)
        for seed in range(2, 3000):
            d = mod.details(seed)
            self.assertNotIn(d.foothold, ("WS05", d.admin2[0]), seed)
            self.assertNotIn(d.account, (mod.WS_USER[d.foothold], d.admin, d.name), seed)
            self.assertIn(d.account, d.order, seed)
            # The steps come after each other, and all of them within the live phase.
            self.assertLess(d.starts[0] + len(d.order) * (d.pace + 4), d.starts[1] + 1, seed)
            self.assertEqual(list(d.starts), sorted(d.starts), seed)
            self.assertLess(d.starts[4] + 60, 3000, seed)
            for k in ("foothold", "account", "method", "dump", "admin", "change", "name"):
                seen[k].add(getattr(d, k))
        self.assertEqual({k: len(v) for k, v in seen.items()},
                         {"foothold": 4, "account": 5, "method": 4, "dump": 3, "admin": 5, "change": 3, "name": 18})

    def test_the_story_holds(self):
        """Each step stands out by what the brief asks about, and no event ID gives it away."""
        for seed in SEEDS + list(range(10, 30)):
            with self.subTest(seed=seed):
                run, d = self.run_with(seed)
                mod = lab_run.load_generator(self.PATH)
                steps, normal = collections.defaultdict(list), []
                for e in run["events"]:
                    (steps[e["attack"]] if "attack" in e else normal).append(e["data"])
                self.assertEqual(sorted(steps), sorted(mod.ATTACKS))
                logon = {(e["TargetUserName"], e["IpAddress"], e["Computer"]) for e in normal if e["EventID"] == "4624"}
                self.assertNotIn(d.account, [u for u, ip, _ in logon if ip == mod.IP[d.foothold]])
                self.assertNotIn((d.admin, mod.IP["FS01"]), {(u, ip) for u, ip, _ in logon})
                self.assertIn(d.admin, [u for u, _, c in logon if c.startswith("DC01")])
                self.assertIn(d.account, [u for u, _, c in logon if c.startswith("FS01")])
                spray = [e["TargetUserName"] for e in steps["step1"] if e["EventID"] == "4625"]
                self.assertEqual(len(spray), len(d.order) - 1)
                if seed != 1:
                    ids = {e["EventID"] for step in ("step2", "step5") for e in steps[step]}
                    self.assertFalse(ids - {e["EventID"] for e in normal} - {"3"})


class Mystery(unittest.TestCase):
    PATH = os.path.join(ROOT, "scenarios", "mystery", "gen.py")

    def test_same_seed_same_run(self):
        a, b = (lab_run.make_run(self.PATH, 5, 480 * 60, 50 * 60) for _ in range(2))
        self.assertEqual(a, b)

    def test_choices_over_many_seeds(self):
        mod = lab_run.load_generator(self.PATH)
        counts, techniques, hosts = collections.Counter(), collections.Counter(), collections.Counter()
        for seed in range(3000):
            d = mod.details(seed)
            ips = [ip for _, ip, _ in d.attacks]
            self.assertEqual(len(set(ips + d.rmm)), len(ips) + 2, seed)
            self.assertNotIn((mod.new_admin, mod.ADMIN_IP), [(f, ip) for f, ip, _ in d.attacks])
            counts[len(ips)] += 1
            techniques.update(f for f, _, _ in d.attacks)
            hosts.update(ips)
            infected, (total,) = mod.answers(d)
            self.assertEqual((len(infected), total), (len(ips), [[str(len(ips))]]))
        self.assertEqual(sorted(counts), list(range(mod.MAX_ATTACKS + 1)))
        self.assertEqual((set(techniques), len(hosts)), (set(mod.TECHNIQUES), 12))
        self.assertGreater(min(techniques.values()), 300)

    def test_every_technique_and_lookalike(self):
        mod = lab_run.load_generator(self.PATH)
        clean = None
        for f in [None, *mod.TECHNIQUES, *mod.LOOKALIKES]:
            for t in (-27000.0, 1800.0):  # the earliest and the latest start
                with self.subTest(f=f and f.__name__, t=t):
                    d = mod.details(2)
                    ip = "10.40.1.104"
                    d.attacks = [(f, ip, t)] if f in mod.TECHNIQUES else []
                    d.lookalikes = [(f, ip, t)] if f in mod.LOOKALIKES else []
                    events, key = mod.generate(random.Random(3), 480 * 60, 50 * 60, d)
                    json.dumps([events, key])
                    labelled = [e for e in events if "attack" in e]
                    if clean is None:
                        clean = len(events)
                    if f in mod.TECHNIQUES:
                        self.assertGreaterEqual(len(labelled), 2)
                        self.assertEqual({e["attack"] for e in labelled}, {f.__name__})
                        self.assertTrue(all(-28800 <= e["t"] <= 3000 for e in labelled))
                        text = json.dumps([e["data"] for e in labelled])  # the workstation can be found
                        self.assertTrue(ip in text or "WS-104" in text)
                    else:
                        self.assertEqual(labelled, [])

    def test_addresses_and_sources_are_its_own(self):
        run = lab_run.make_run(self.PATH, 3, 480 * 60, 50 * 60)
        text = json.dumps(run["events"])
        self.assertNotRegex(text, r"10\.[23]0\.|lab-(bcn|win)-|WS0\d")
        self.assertEqual({e["source"][8:] for e in run["events"]}, {"proxy", "dns", "flow", "sysmon", "security", "system"})


class FakeSiem:
    sent = []

    def __init__(self, url, timeout=None):
        pass

    def request(self, method, path, body=None, auth=False):
        if path == "/events":
            FakeSiem.sent += body
        return [] if method == "GET" else {"id": 1}


class Replay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.file("gen.py", GEN)
        FakeSiem.sent = []
        patch = mock.patch.object(replay.siemclient, "Client", FakeSiem)
        patch.start()
        self.addCleanup(patch.stop)

    def path(self, name):
        return os.path.join(self.dir, name)

    def file(self, name, text):
        with open(self.path(name), "w") as f:
            f.write(text)

    def read(self, name):
        with open(self.path(name)) as f:
            return json.load(f)

    def run_replay(self, seed=None):
        self.file("conf.json", json.dumps({
            "url": "", "mode": "hybrid", "speed": 1, "seed": seed, "historyMinutes": 1, "liveMinutes": 1,
            "generator": self.path("gen.py"), "stateFile": self.path("state.json"), "keyFile": self.path("key.json"),
            "answersFile": self.path("answers.json"), "answersGroup": grp.getgrgid(os.getgid()).gr_name}))
        replay.main(self.path("conf.json"))
        return self.read("state.json")["seed"]

    def test_a_new_run_gets_a_random_seed_and_keeps_it(self):
        seed = self.run_replay()
        self.assertGreater(seed, 1)
        self.assertEqual(self.run_replay(), seed)
        self.assertEqual(self.run_replay(seed=9), seed)
        self.assertEqual(len(FakeSiem.sent), 1)
        for f in ("state.json", "key.json", "answers.json"):  # what a wipe removes
            os.remove(self.path(f))
        self.assertNotEqual(self.run_replay(), seed)

    def test_key_and_answers_follow_the_seed(self):
        self.assertEqual(self.run_replay(seed=1234), 1234)
        self.assertEqual(self.read("key.json"), {"d": 234, "seed": 1234})
        self.assertEqual(self.read("answers.json"), [[[["234"]]]])

    def test_a_run_from_before_seeds_stays_seed_1(self):
        self.file("state.json", '{"sent": 1, "total": 1, "anchor": 5}')
        self.assertEqual(self.run_replay(), 1)
        self.assertEqual(FakeSiem.sent, [])
        self.assertEqual(self.read("answers.json"), [[[["1"]]]])

    def test_files_are_private(self):
        os.umask(os.umask(0))
        self.run_replay()
        modes = {f: stat.S_IMODE(os.stat(self.path(f)).st_mode) for f in ("state.json", "key.json", "answers.json")}
        self.assertEqual(modes, {"state.json": 0o600, "key.json": 0o600, "answers.json": 0o640})

    def test_the_siem_never_gets_the_label(self):
        self.run_replay()
        self.assertEqual(set(FakeSiem.sent[0]), {"timestamp", "source", "data"})
        self.assertNotIn("attack", json.dumps(FakeSiem.sent))


class RunAnswers(unittest.TestCase):
    def test_answers_from_the_run(self):
        checks = [{"rows": 1, "fields": [{}]}]
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "run.json")
            for bad in (None, f):
                with self.assertRaises((OSError, ValueError)):
                    answer_check.with_accept(checks, bad)
            for answer in ("x", "y"):  # a wipe: the next request sees the new run
                lab_run.write_private(f, [[[[answer]]]])
                got = answer_check.with_accept(checks, f)
                self.assertEqual(answer_check.check_all(got, [[["x"]]]), [["right" if answer == "x" else "wrong"]])


if __name__ == "__main__":
    unittest.main()
