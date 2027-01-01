#!/usr/bin/env python3
"""lab-ctl: small web interface to start, stop, restart and switch labs.

Runs as an unprivileged user. Every privileged action goes through lab-ctl-root via sudo,
which validates its own arguments. This file only handles login, sessions and the page.

  lab-ctl --helper PATH --passfile FILE [--port 8080] [--sudo PATH]   serve
  lab-ctl --passfile FILE --set-password                              prompt and store the admin password
"""
import argparse
import base64
import collections
import getpass
import hashlib
import hmac
import http.server
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from urllib.parse import urlparse

COOKIE = "lab_ctl"
SESSION_SECONDS = 8 * 3600
MAX_BODY = 4096
FAIL_WINDOW = 60
FAIL_LIMIT = 5


# ---------- passwords ----------

def _b64(b):
    return base64.b64encode(b).decode()


def hash_password(pw, salt=None, n=2 ** 14, r=8, p=1):
    salt = salt or os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    return "scrypt$%d$%d$%d$%s$%s" % (n, r, p, _b64(salt), _b64(h))


def check_password(pw, stored):
    try:
        kind, n, r, p, salt, want = stored.strip().split("$")
        if kind != "scrypt":
            return False
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt),
                             n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(got, base64.b64decode(want))
    except (ValueError, TypeError):
        return False


def set_password(passfile):
    pw = getpass.getpass("New admin password: ")
    if len(pw) < 12:
        sys.exit("Use at least 12 characters.")
    if getpass.getpass("Again: ") != pw:
        sys.exit("The two entries differ.")
    tmp = passfile + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(hash_password(pw) + "\n")
    os.replace(tmp, passfile)
    print("Stored. Existing sessions stay valid until they expire or the service restarts.")


# ---------- sessions and rate limit ----------

class Auth:
    def __init__(self, passfile):
        self.passfile = passfile
        self.sessions = {}  # token -> (csrf, expiry)
        self.fails = collections.deque()
        self.lock = threading.Lock()

    def configured(self):
        try:
            return os.path.getsize(self.passfile) > 0
        except OSError:
            return False

    def login(self, pw):
        """Returns (token, csrf) or raises PermissionError / RuntimeError('rate')."""
        now = time.time()
        with self.lock:
            while self.fails and now - self.fails[0] > FAIL_WINDOW:
                self.fails.popleft()
            if len(self.fails) >= FAIL_LIMIT:
                raise RuntimeError("rate")
        try:
            with open(self.passfile) as f:
                stored = f.read()
        except OSError:
            raise PermissionError("no password set")
        if not check_password(pw, stored):
            with self.lock:
                self.fails.append(now)
            raise PermissionError("wrong password")
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[token] = (csrf, now + SESSION_SECONDS)
        return token, csrf

    def session(self, token):
        now = time.time()
        with self.lock:
            for t in [t for t, (_, exp) in self.sessions.items() if exp < now]:
                del self.sessions[t]
            s = self.sessions.get(token or "")
        return s[0] if s else None  # the csrf token

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token or "", None)


# ---------- the page ----------

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Lab control</title>
<style>
:root{color-scheme:dark;--bg:#0e1116;--card:#151a21;--line:#262e3a;--line2:#364152;--text:#d7dee8;--muted:#8a96a8;--accent:#4fb3ff;--onacc:#04121f;--ok:#4cc38a;--bad:#ff6b6b}
body{font:15px/1.4 system-ui,sans-serif;max-width:46rem;margin:1.5rem auto;padding:0 1rem;color:var(--text);background:var(--bg)}
h1{font-size:1.3rem;display:flex;align-items:center;gap:.6rem}
h1:before{content:"";width:.8rem;height:.8rem;border-radius:2px;background:var(--accent);box-shadow:0 0 8px var(--accent)}
h2{font-size:1.05rem;margin-top:1.6rem;border-bottom:1px solid var(--line)}
table{border-collapse:collapse;width:100%} td,th{padding:.3rem .4rem;text-align:left;border-bottom:1px solid var(--line)}
button,select,input{font:inherit;padding:.25rem .6rem;color:var(--text);background:var(--card);border:1px solid var(--line2);border-radius:6px}
input::placeholder{color:var(--muted)}
button{cursor:pointer} button:hover:not(:disabled){border-color:var(--accent)}
button:disabled{opacity:.5;cursor:default}
button:focus-visible,select:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
#loginform button{background:var(--accent);color:var(--onacc);border-color:var(--accent)}
.ok{color:var(--ok)} .bad{color:var(--bad)} .mut{color:var(--muted)}
pre{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:.6rem;overflow:auto;max-height:18rem;font-size:13px}
#msg{min-height:1.4rem;margin:.6rem 0} .row{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
#lab{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:.7rem .8rem;margin:.8rem 0}
#lab button{padding:.4rem 1rem} #replay{margin-top:.5rem}
progress{width:100%;height:.5rem;margin-top:.4rem;accent-color:var(--accent)}
</style></head><body>
<h1>Lab control</h1>
<div id="msg"></div>

<div id="login" hidden>
  <p id="nopass" class="bad" hidden>No admin password is set yet. On the host run: sudo lab-ctl-passwd</p>
  <form id="loginform" class="row">
    <input id="pw" type="password" placeholder="Admin password" autocomplete="current-password">
    <button>Log in</button>
  </form>
</div>

<div id="app" hidden>
  <div class="row"><div>Current scenario: <b id="scenario"></b></div>
    <div style="flex:1"></div><button id="logout">Log out</button></div>
  <div id="lab">
    <div class="row"><div id="labstate"></div><div style="flex:1"></div>
      <button id="labstart">Start lab</button><button id="labstop">Stop lab</button></div>
    <div id="replay" class="mut"></div>
    <progress id="bar" max="1" hidden></progress>
  </div>

  <h2>Units</h2>
  <div class="row"><button id="restartall">Restart all</button></div>
  <table><thead><tr><th>Unit</th><th>State</th><th></th></tr></thead><tbody id="units"></tbody></table>

  <h2>Switch scenario</h2>
  <div class="row"><select id="switchsel"></select><button id="switchbtn">Switch</button></div>
  <p class="mut">Rebuilds the host. This takes a minute or more; the page reconnects by itself.</p>

  <h2>Wipe saved state</h2>
  <div class="row"><select id="wipesel"></select><button id="wipebtn">Wipe...</button>
    <label><input type="checkbox" id="leave"> Leave stopped</label></div>
  <p class="mut">Deletes the logs, SIEM data and replay progress of that scenario. Cannot be undone.
  The current lab starts again from the beginning afterwards, unless you leave it stopped.</p>

  <h2>Last switch</h2>
  <div id="switchstate" class="mut"></div>
  <pre id="log"></pre>
</div>

<script>
"use strict";
let csrf = null, busy = false;
const $ = id => document.getElementById(id);
function say(t, bad){ const m=$("msg"); m.textContent=t||""; m.className=bad?"bad":"ok"; }

async function api(method, path, body){
  const opt = {method, headers:{}};
  if (method === "POST"){
    opt.headers["Content-Type"]="application/json";
    opt.headers["X-CSRF"]=csrf||"";
    opt.body = JSON.stringify(body||{});
  }
  const r = await fetch(path, opt);
  let j = {}; try { j = await r.json(); } catch(e){}
  if (r.status === 401){ showLogin(); throw new Error("login required"); }
  if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
  return j;
}

function showLogin(){ csrf=null; $("app").hidden=true; $("login").hidden=false; }
function showApp(){ $("login").hidden=true; $("app").hidden=false; }

function fill(sel, names, current, stopped){
  const keep = sel.value; sel.textContent = "";
  for (const n of names){
    const o = document.createElement("option"); o.value = n;
    o.textContent = n + (n === current ? " (current)" : "") + (stopped.includes(n) ? " (stopped)" : ""); sel.appendChild(o);
  }
  if (names.includes(keep)) sel.value = keep;
}

function clock(t){ return new Date(t*1000).toLocaleTimeString([], {hour:"2-digit", minute:"2-digit", hourCycle:"h23"}); }

function replayText(r){
  const of = r.sent + (r.total == null ? "" : " of " + r.total) + " events";
  const min = s => Math.max(0, Math.round(s/60));
  switch (r.phase){
    case "new": return "not started";
    case "starting": return "starting, waiting for the SIEM";
    case "history": return "loading the history, " + r.sent + " of " + r.history + " events";
    case "live": return "live, minute " + min(Date.now()/1000 - r.start) + " of " + min(r.liveSeconds) + ", finished around " + clock(r.end);
    case "late": return "catching up after a pause";
    case "finished": return "finished, all " + r.total + " events are in the SIEM";
    case "stopped": return "stopped, " + of + " sent";
    case "failed": return "failed, it keeps retrying. On the host: journalctl -u lab-replay";
  }
  return r.phase;
}

function renderLab(s){
  const l = s.lab, r = s.replay, m = $("labstate");
  m.textContent = l.stopped ? (l.running ? "Stopping, or partly stopped" : "Stopped. Stays off after a reboot.")
    : l.complete ? "Running" : l.running ? "Partly running" : "Not running. Starts again at the next reboot.";
  m.className = l.stopped ? "mut" : l.complete ? "ok" : "bad";
  $("labstart").disabled = busy || s.switch.active || (!l.stopped && l.complete);
  $("labstop").disabled = busy || s.switch.active || (l.stopped && !l.running);
  $("replay").textContent = r ? "Replay: " + replayText(r) : "";
  $("replay").className = r && r.phase === "finished" ? "ok" : r && r.phase === "failed" ? "bad" : "mut";
  const b = $("bar"); b.hidden = !r || !["history","live"].includes(r.phase);
  if (!b.hidden) b.value = r.phase === "history" ? r.sent / r.history : (Date.now()/1000 - r.start) / r.liveSeconds;
}

// "Leave stopped" is only a choice for the current lab, and only while it is not stopped yet.
function renderLeave(){
  const c = $("leave"), current = $("wipesel").value === scenario, forced = current && stopped;
  if (forced) c.checked = true; else if (!current || c.disabled) c.checked = false;
  c.disabled = !current || stopped;
}

let units = [], scenario = "", stopped = false;
function render(s){
  scenario = s.scenario; stopped = s.lab.stopped;
  $("scenario").textContent = s.scenario;
  renderLab(s);
  units = s.units.map(u => u.unit);
  const tb = $("units"); tb.textContent = "";
  for (const u of s.units){
    const tr = document.createElement("tr");
    const a = document.createElement("td"); a.textContent = u.unit;
    const b = document.createElement("td"); b.textContent = u.active; b.className = u.active === "active" ? "ok" : "mut";
    const c = document.createElement("td");
    for (const act of ["start","stop","restart"]){
      const x = document.createElement("button"); x.textContent = act; x.dataset.unit = u.unit; x.dataset.act = act;
      x.disabled = busy || (stopped && act !== "stop");
      c.appendChild(x); c.appendChild(document.createTextNode(" "));
    }
    tr.append(a,b,c); tb.appendChild(tr);
  }
  $("restartall").disabled = busy || stopped;
  fill($("switchsel"), s.scenarios, s.scenario, s.stoppedLabs);
  fill($("wipesel"), s.states, s.scenario, s.stoppedLabs);
  renderLeave();
  const sw = s.switch;
  $("switchstate").textContent = !sw.ran ? "No switch since boot." :
    sw.active ? "Running..." : (sw.result === "success" ? "Finished: success." : "Finished: " + sw.result + " (exit " + sw.exit + ").");
  $("switchbtn").disabled = $("wipebtn").disabled = busy || sw.active;
}

async function refresh(){
  try {
    const s = await api("GET", "/api/status"); render(s); showApp();
    const l = await api("GET", "/api/log"); const pre = $("log");
    const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 5;
    pre.textContent = l.log; if (atEnd) pre.scrollTop = pre.scrollHeight;
    if (!busy && $("msg").textContent === "Reconnecting...") say("");
  } catch(e){ if (!$("login").hidden) return; say("Reconnecting...", true); }
}

async function act(path, body, okmsg, waitmsg){
  busy = true;
  for (const b of $("app").querySelectorAll("button")) if (b.id !== "logout") b.disabled = true;
  if (waitmsg) say(waitmsg);
  let ok = true;
  try { await api("POST", path, body); say(okmsg); }
  catch(e){ say(e.message, true); ok = false; }
  busy = false;
  if (csrf) await refresh();
  return ok;
}

document.addEventListener("click", ev => {
  const t = ev.target;
  if (t.dataset && t.dataset.unit) act("/api/unit", {action:t.dataset.act, unit:t.dataset.unit}, t.dataset.act + ": " + t.dataset.unit);
});
$("restartall").onclick = async () => { for (const u of [...units])
  if (!await act("/api/unit", {action:"restart", unit:u}, "Restarted " + u + ".", "Restarting " + u + "...")) break; };
$("labstart").onclick = () => act("/api/lab", {action:"start"}, "Lab started.", "Starting the lab...");
$("labstop").onclick = () => act("/api/lab", {action:"stop"}, "Lab stopped. Its data is kept.", "Stopping the lab...");
$("wipesel").onchange = renderLeave;
$("switchbtn").onclick = () => { const n = $("switchsel").value; if (n && confirm("Switch the host to " + n + "?")) act("/api/switch", {scenario:n}, "Switch to " + n + " started."); };
$("wipebtn").onclick = () => {
  const n = $("wipesel").value, current = n === scenario, leave = current && $("leave").checked;
  const after = !current ? "" : leave ? " The lab stays stopped." : " The lab then starts again from the beginning.";
  if (n && confirm("Delete ALL saved state of " + n + "? This cannot be undone." + after))
    act("/api/wipe", {scenario:n, leaveStopped:leave}, "Wiped " + n + "." + after, "Wiping " + n + "...");
};
$("logout").onclick = async () => { try { await api("POST", "/api/logout", {}); } catch(e){} showLogin(); };
$("loginform").onsubmit = async ev => {
  ev.preventDefault();
  try {
    const r = await fetch("/api/login", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({password:$("pw").value})});
    const j = await r.json(); if (!r.ok) throw new Error(j.error || "login failed");
    csrf = j.csrf; $("pw").value = ""; say(""); await refresh();
  } catch(e){ say(e.message, true); }
};

(async () => {
  const r = await fetch("/api/session"); const j = await r.json();
  $("nopass").hidden = j.configured;
  if (j.authenticated){ csrf = j.csrf; await refresh(); } else showLogin();
  setInterval(() => { if (csrf) refresh(); }, 3000);
})();
</script></body></html>
"""

HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": ("default-src 'none'; script-src 'unsafe-inline'; "
                                "style-src 'unsafe-inline'; connect-src 'self'; "
                                "form-action 'none'; frame-ancestors 'none'"),
}


def make_handler(auth, call_helper):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "lab-ctl"
        sys_version = ""

        def log_message(self, fmt, *args):
            sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

        def send(self, code, body, ctype="application/json", extra=None):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in {**HEADERS, **(extra or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def js(self, code, obj, extra=None):
            self.send(code, json.dumps(obj), extra=extra)

        def token(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE:
                    return v
            return None

        def authed(self):
            """Returns the csrf token of a valid session, else None."""
            return auth.session(self.token())

        def same_origin(self):
            origin = self.headers.get("Origin")
            return origin is None or urlparse(origin).netloc == self.headers.get("Host")

        def body(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None
            if n > MAX_BODY:
                return None
            try:
                obj = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return None
            return obj if isinstance(obj, dict) else None

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/":
                return self.send(200, PAGE, "text/html; charset=utf-8")
            if path == "/api/session":
                csrf = self.authed()
                return self.js(200, {"configured": auth.configured(),
                                     "authenticated": csrf is not None, "csrf": csrf})
            if path in ("/api/status", "/api/log"):
                if not self.authed():
                    return self.js(401, {"error": "login required"})
                code, out = call_helper(path.rsplit("/", 1)[1])
                return self.js(200 if code == 0 else 500, out)
            self.js(404, {"error": "not found"})

        def do_POST(self):
            path = urlparse(self.path).path
            if not self.same_origin():
                return self.js(403, {"error": "cross-origin request refused"})
            data = self.body()
            if data is None:
                return self.js(400, {"error": "bad request body"})
            if path == "/api/login":
                try:
                    token, csrf = auth.login(str(data.get("password", "")))
                except RuntimeError:
                    return self.js(429, {"error": "too many attempts, wait a minute"})
                except PermissionError as e:
                    return self.js(401, {"error": str(e)})
                cookie = "%s=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d" % (
                    COOKIE, token, SESSION_SECONDS)
                return self.js(200, {"csrf": csrf}, {"Set-Cookie": cookie})
            csrf = self.authed()
            if not csrf:
                return self.js(401, {"error": "login required"})
            if not hmac.compare_digest(self.headers.get("X-CSRF") or "", csrf):
                return self.js(403, {"error": "bad CSRF token"})
            if path == "/api/logout":
                auth.logout(self.token())
                return self.js(200, {"ok": True}, {
                    "Set-Cookie": COOKIE + "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
            args = None
            if path == "/api/unit":
                args = ["unit", str(data.get("action", "")), str(data.get("unit", ""))]
            elif path == "/api/switch":
                args = ["switch", str(data.get("scenario", ""))]
            elif path == "/api/wipe":
                args = ["wipe", str(data.get("scenario", ""))]
                if data.get("leaveStopped") is True:
                    args.append("stopped")
            elif path == "/api/lab":
                args = ["lab", str(data.get("action", ""))]
            if args is None:
                return self.js(404, {"error": "not found"})
            code, out = call_helper(*args)
            self.js(200 if code == 0 else 400, out)

    return Handler


def make_helper_caller(sudo, helper):
    def call(*args):
        try:
            r = subprocess.run([sudo, "-n", helper, *args], capture_output=True,
                               text=True, timeout=180)
            return r.returncode, json.loads(r.stdout or "{}") if r.stdout.strip() else {
                "error": (r.stderr or "no output").strip()[-300:]}
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            return 1, {"error": "%s: %s" % (type(e).__name__, e)}
    return call


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--passfile", required=True)
    ap.add_argument("--helper")
    ap.add_argument("--sudo", default="/run/wrappers/bin/sudo")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--set-password", action="store_true")
    a = ap.parse_args()
    if a.set_password:
        return set_password(a.passfile)
    if not a.helper:
        ap.error("--helper is required to serve")
    auth = Auth(a.passfile)
    handler = make_handler(auth, make_helper_caller(a.sudo, a.helper))
    srv = http.server.ThreadingHTTPServer((a.bind, a.port), handler)
    print("lab-ctl listening on %s:%d" % (a.bind, a.port), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
