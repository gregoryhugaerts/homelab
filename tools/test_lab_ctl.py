#!/usr/bin/env python3
"""Tests for lab_ctl_root.py and lab_ctl.py. Run: python3 tools/test_lab_ctl.py"""
import http.client
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab_ctl
import lab_ctl_root


def script(path, body):
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


class RootHelper(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        t = self.t
        self.calls = os.path.join(t, "calls")
        self.active = os.path.join(t, "switch-active")
        os.makedirs(os.path.join(t, "flake/scenarios/beaconing"))
        os.makedirs(os.path.join(t, "flake/scenarios/win-lateral"))
        os.makedirs(os.path.join(t, "state/beaconing/var/lib/x"))
        os.makedirs(os.path.join(t, "state/win-lateral/deep/er"))
        open(os.path.join(t, "state/beaconing/var/lib/x/f"), "w").write("data")
        open(os.path.join(t, "state/win-lateral/deep/er/f"), "w").write("data")
        os.symlink("/tmp", os.path.join(t, "state/evil"))
        os.makedirs(os.path.join(t, "state/Upper"))
        script(os.path.join(t, "systemctl"), f'''
echo "systemctl $@" >> {self.calls}
case "$1" in
  is-active) if [ -e "{t}/$2" ]; then cat "{t}/$2"; else echo active; fi;;
  start|stop) if [ -e "{t}/fail-$1" ]; then echo "$1 failed" >&2; exit 1; fi;;
  show) if [ -e {self.active} ]; then echo "LoadState=loaded"; echo "ActiveState=active"; else echo "LoadState=not-found"; echo "ActiveState=inactive"; fi;;
esac
''')
        script(os.path.join(t, "systemd-run"), f'echo "systemd-run $@" >> {self.calls}\n')
        script(os.path.join(t, "chattr"), f'echo "chattr $@" >> {self.calls}\n')
        script(os.path.join(t, "journalctl"), 'echo line1; echo line2\n')
        self.conf = os.path.join(t, "conf.json")
        json.dump({
            "units": ["container@siem.service", "lab-replay.service"],
            "scenario": "beaconing", "host": "lab-blue1",
            "flakeDir": os.path.join(t, "flake"), "stateRoot": os.path.join(t, "state"),
            "stoppedDir": os.path.join(t, "stopped"), "stateDirs": ["/var/lib/x"],
            "replayState": os.path.join(t, "replay.json"),
            "systemctl": os.path.join(t, "systemctl"),
            "systemdRun": os.path.join(t, "systemd-run"),
            "journalctl": os.path.join(t, "journalctl"),
            "chattr": os.path.join(t, "chattr"),
            "rebuild": "/x/nixos-rebuild", "path": "/x",
        }, open(self.conf, "w"))
        self.replay({"anchor": 1, "sent": 42})

    def replay(self, state):
        with open(os.path.join(self.t, "replay.json"), "w") as f:
            json.dump(state, f)

    def unit_state(self, unit, state):
        with open(os.path.join(self.t, unit), "w") as f:
            f.write(state + "\n")

    def start_stop_calls(self):
        return [l for l in self.calls_text().splitlines()
                if l.startswith(("systemctl stop", "systemctl start"))]

    def call(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = lab_ctl_root.main(list(argv), self.conf)
        return code, json.loads(buf.getvalue())

    def calls_text(self):
        return open(self.calls).read() if os.path.exists(self.calls) else ""

    def test_status(self):
        code, out = self.call("status")
        self.assertEqual(code, 0)
        self.assertEqual(out["scenario"], "beaconing")
        self.assertEqual(out["scenarios"], ["beaconing", "win-lateral"])
        self.assertEqual(out["states"], ["beaconing", "win-lateral"])  # no symlink, no Upper
        self.assertEqual(out["replay"]["sent"], 42)
        self.assertEqual(out["lab"], {"stopped": False, "running": True, "complete": True})
        self.assertEqual(out["stoppedLabs"], [])
        self.assertFalse(out["switch"]["ran"])

    def test_unit_allowlist(self):
        self.assertEqual(self.call("unit", "restart", "lab-replay.service")[0], 0)
        self.assertIn("systemctl restart lab-replay.service", self.calls_text())
        for bad in [("unit", "restart", "sshd.service"),
                    ("unit", "restart", "lab-replay.service; id"),
                    ("unit", "restart", "container@siem.service "),
                    ("unit", "mask", "lab-replay.service"),
                    ("unit", "start"), ("unit", "start", "a", "b")]:
            self.assertEqual(self.call(*bad)[0], 1, bad)
        self.assertNotIn("sshd", self.calls_text())

    def test_unknown_command_and_extra_args(self):
        self.assertEqual(self.call("bash")[0], 1)
        self.assertEqual(self.call()[0], 1)
        self.assertEqual(self.call("status", "x")[0], 1)

    def test_switch(self):
        code, out = self.call("switch", "win-lateral")
        self.assertEqual(code, 0)
        txt = self.calls_text()
        self.assertIn("systemd-run --unit=lab-switch", txt)
        self.assertIn("switch --flake path:%s/flake#lab-blue1-win-lateral" % self.t, txt)
        for bad in ["../x", "nope", "win-lateral;id", "", "WIN", "baseline"]:
            self.assertEqual(self.call("switch", bad)[0], 1, bad)

    def test_refuses_while_switching(self):
        open(self.active, "w").close()
        for argv in [("switch", "win-lateral"), ("wipe", "win-lateral"),
                     ("unit", "stop", "lab-replay.service")]:
            code, out = self.call(*argv)
            self.assertEqual(code, 1, argv)
            self.assertIn("switch is running", out["error"])

    def test_wipe_other_scenario_removes_dir(self):
        code, out = self.call("wipe", "win-lateral")
        self.assertEqual(code, 0)
        self.assertFalse(out["current"])
        self.assertFalse(os.path.exists(os.path.join(self.t, "state/win-lateral")))
        self.assertTrue(os.path.exists(os.path.join(self.t, "state/beaconing")))
        self.assertNotIn("systemctl stop", self.calls_text())

    def test_wipe_current_keeps_dir_and_restarts_units(self):
        code, out = self.call("wipe", "beaconing")
        self.assertEqual(code, 0)
        self.assertTrue(out["current"])
        self.assertFalse(out["stopped"])
        self.assertEqual(self.start_stop_calls(), self.STOP + self.START)
        # Reset first: the units may have failed too often to start.
        self.assertIn("systemctl reset-failed container@siem.service lab-replay.service",
                      self.calls_text())

    STOP = ["systemctl stop lab-replay.service", "systemctl stop container@siem.service"]
    START = ["systemctl start container@siem.service", "systemctl start lab-replay.service"]

    def test_wipe_current_keeps_mounted_directories(self):
        # /var/lib/x is bind-mounted into the system: it must stay the same directory.
        d = os.path.join(self.t, "state/beaconing/var/lib/x")
        os.makedirs(os.path.join(d, "sub/dir"))
        os.symlink("/tmp", os.path.join(d, "link"))
        os.makedirs(os.path.join(self.t, "state/beaconing/var/lib/x-other"))
        before = os.stat(d).st_ino
        self.assertEqual(self.call("wipe", "beaconing")[0], 0)
        self.assertEqual(os.stat(d).st_ino, before)
        self.assertEqual(os.listdir(d), [])
        self.assertEqual(os.listdir(os.path.dirname(d)), ["x"])
        self.assertTrue(os.path.isdir("/tmp"))

    def test_wipe_and_leave_stopped(self):
        code, out = self.call("wipe", "beaconing", "stopped")
        self.assertEqual((code, out["stopped"]), (0, True))
        self.assertEqual(self.start_stop_calls(), self.STOP)
        self.assertTrue(self.call("status")[1]["lab"]["stopped"])
        # A stopped lab stays stopped when it is wiped again without asking for it.
        self.assertTrue(self.call("wipe", "beaconing")[1]["stopped"])
        self.assertNotIn("systemctl start", self.calls_text())
        self.assertEqual(self.call("wipe", "beaconing", "x")[0], 1)
        self.assertEqual(self.call("wipe", "win-lateral", "stopped")[0], 1)
        self.assertTrue(os.path.exists(os.path.join(self.t, "state/win-lateral/deep/er/f")))

    def test_wipe_deletes_nothing_when_the_lab_does_not_stop(self):
        open(os.path.join(self.t, "fail-stop"), "w").close()
        code, out = self.call("wipe", "beaconing")
        self.assertEqual(code, 1)
        self.assertIn("nothing wiped", out["error"])
        self.assertTrue(os.path.exists(os.path.join(self.t, "state/beaconing/var/lib/x/f")))

    def test_lab_stop_and_start(self):
        self.assertEqual(self.call("lab", "stop")[0], 0)
        self.assertEqual(self.start_stop_calls(), self.STOP)
        out = self.call("status")[1]
        self.assertTrue(out["lab"]["stopped"])
        self.assertEqual(out["stoppedLabs"], ["beaconing"])
        # systemd would silently skip these.
        for action in ("start", "restart"):
            code, out = self.call("unit", action, "lab-replay.service")
            self.assertEqual(code, 1)
            self.assertIn("start the lab first", out["error"])
        self.assertEqual(self.call("unit", "stop", "lab-replay.service")[0], 0)
        self.assertEqual(self.call("lab", "start")[0], 0)
        self.assertEqual(self.start_stop_calls()[-2:], self.START)
        self.assertFalse(self.call("status")[1]["lab"]["stopped"])
        self.assertEqual(self.call("lab", "start")[0], 0)  # starting twice is fine
        for bad in [(), ("restart",), ("stop", "x"), ("stop", "beaconing")]:
            self.assertEqual(self.call("lab", *bad)[0], 1, bad)

    def test_lab_errors(self):
        open(os.path.join(self.t, "fail-start"), "w").close()
        code, out = self.call("lab", "start")
        self.assertEqual(code, 1)
        self.assertIn("container@siem.service: start failed", out["error"])
        self.assertEqual(self.start_stop_calls(), self.START)  # tried both
        open(self.active, "w").close()
        self.assertEqual(self.call("lab", "stop")[0], 1)  # a switch is running
        self.assertFalse(os.path.exists(os.path.join(self.t, "stopped/beaconing")))

    def test_replay_phases(self):
        now = time.time()
        base = {"total": 100, "history": 80, "liveSeconds": 3000, "anchor": now, "ready": True}
        for unit, change, want in [
            ("active", {"sent": 0, "ready": False}, "starting"),
            ("active", {"sent": 79}, "history"),
            ("active", {"sent": 80}, "live"),
            ("active", {"sent": 90, "anchor": now - 4000}, "late"),
            ("active", {"sent": 100}, "finished"),
            ("inactive", {"sent": 100}, "finished"),
            ("inactive", {"sent": 90}, "stopped"),
            ("inactive", {"sent": 0}, "new"),
            ("activating", {"sent": 90}, "failed"),
            ("failed", {"sent": 0}, "failed"),
        ]:
            self.replay({**base, **change})
            self.unit_state("lab-replay.service", unit)
            out = self.call("status")[1]
            self.assertEqual(out["replay"]["phase"], want, (unit, change))
            self.assertEqual(out["lab"]["complete"], unit == "active" or want == "finished")
        for text in ["", "[]", "{", '{"sent": null}']:
            with open(os.path.join(self.t, "replay.json"), "w") as f:
                f.write(text)
            self.unit_state("lab-replay.service", "inactive")
            self.assertEqual(self.call("status")[1]["replay"]["phase"], "new", text)

    def test_status_without_a_replay(self):
        c = json.load(open(self.conf))
        c["units"] = ["container@siem.service"]
        json.dump(c, open(self.conf, "w"))
        out = self.call("status")[1]
        self.assertIsNone(out["replay"])
        self.assertTrue(out["lab"]["complete"])

    def test_wipe_validation(self):
        for bad in ["evil", "..", "../state", "Upper", "missing", "", "beaconing/x"]:
            self.assertEqual(self.call("wipe", bad)[0], 1, bad)
        self.assertTrue(os.path.isdir("/tmp"))

    def test_log(self):
        code, out = self.call("log")
        self.assertEqual(code, 0)
        self.assertIn("line1", out["log"])


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = tempfile.mkdtemp()
        cls.passfile = os.path.join(cls.t, "admin")
        with open(cls.passfile, "w") as f:
            f.write(lab_ctl.hash_password("correct horse battery") + "\n")
        cls.helper_calls = []

        def helper(*args):
            cls.helper_calls.append(args)
            return 0, {"ok": True, "args": list(args)}

        cls.auth = lab_ctl.Auth(cls.passfile)
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0),
                                      lab_ctl.make_handler(cls.auth, helper))
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        h = dict(headers or {})
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, path, data, h)
        r = c.getresponse()
        raw = r.read()
        try:
            js = json.loads(raw)
        except ValueError:
            js = None
        return r.status, js, r, raw

    def login(self):
        self.auth.fails.clear()
        st, js, r, _ = self.req("POST", "/api/login", {"password": "correct horse battery"})
        self.assertEqual(st, 200)
        cookie = r.getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return cookie.split(";")[0], js["csrf"]

    def test_page_and_headers(self):
        st, _, r, raw = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn(b"Lab control", raw)
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))

    def test_api_needs_login(self):
        for p in ["/api/status", "/api/log"]:
            self.assertEqual(self.req("GET", p)[0], 401)
        self.assertEqual(self.req("POST", "/api/unit", {"action": "stop", "unit": "x"})[0], 401)

    def test_login_wrong_password_and_rate_limit(self):
        self.auth.fails.clear()
        for _ in range(5):
            self.assertEqual(self.req("POST", "/api/login", {"password": "nope"})[0], 401)
        # Correct password is also refused while the limit is hit.
        self.assertEqual(self.req("POST", "/api/login", {"password": "correct horse battery"})[0], 429)
        self.auth.fails.clear()

    def test_csrf_and_origin(self):
        cookie, csrf = self.login()
        body = {"action": "restart", "unit": "lab-replay.service"}
        self.assertEqual(self.req("POST", "/api/unit", body, {"Cookie": cookie})[0], 403)
        self.assertEqual(self.req("POST", "/api/unit", body,
                                  {"Cookie": cookie, "X-CSRF": "wrong"})[0], 403)
        self.assertEqual(self.req("POST", "/api/unit", body,
                                  {"Cookie": cookie, "X-CSRF": csrf,
                                   "Origin": "http://evil.example"})[0], 403)
        n = len(self.helper_calls)
        st, js, _, _ = self.req("POST", "/api/unit", body, {"Cookie": cookie, "X-CSRF": csrf})
        self.assertEqual(st, 200)
        self.assertEqual(self.helper_calls[n:], [("unit", "restart", "lab-replay.service")])

    def test_routes_map_to_helper_subcommands(self):
        cookie, csrf = self.login()
        h = {"Cookie": cookie, "X-CSRF": csrf}
        n = len(self.helper_calls)
        self.req("POST", "/api/switch", {"scenario": "beaconing"}, h)
        self.req("POST", "/api/wipe", {"scenario": "baseline"}, h)
        self.req("POST", "/api/wipe", {"scenario": "baseline", "leaveStopped": True}, h)
        self.req("POST", "/api/wipe", {"scenario": "baseline", "leaveStopped": "no"}, h)
        self.req("POST", "/api/lab", {"action": "stop"}, h)
        self.req("GET", "/api/status", None, {"Cookie": cookie})
        self.assertEqual(self.helper_calls[n:], [
            ("switch", "beaconing"), ("wipe", "baseline"), ("wipe", "baseline", "stopped"),
            ("wipe", "baseline"), ("lab", "stop"), ("status",)])
        self.assertEqual(self.req("POST", "/api/rm", {}, h)[0], 404)

    def test_bad_bodies(self):
        cookie, csrf = self.login()
        h = {"Cookie": cookie, "X-CSRF": csrf}
        self.assertEqual(self.req("POST", "/api/unit", b"not json", h)[0], 400)
        self.assertEqual(self.req("POST", "/api/unit", b"[1]", h)[0], 400)
        self.assertEqual(self.req("POST", "/api/unit", b"x" * 5000, h)[0], 400)

    def test_logout(self):
        cookie, csrf = self.login()
        self.assertEqual(self.req("POST", "/api/logout", {}, {"Cookie": cookie, "X-CSRF": csrf})[0], 200)
        self.assertEqual(self.req("GET", "/api/status", None, {"Cookie": cookie})[0], 401)

    def test_password_hash(self):
        h = lab_ctl.hash_password("abc")
        self.assertTrue(lab_ctl.check_password("abc", h))
        self.assertFalse(lab_ctl.check_password("abd", h))
        self.assertFalse(lab_ctl.check_password("abc", "garbage"))
        self.assertFalse(lab_ctl.check_password("abc", "md5$1$2$3$4$5"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
