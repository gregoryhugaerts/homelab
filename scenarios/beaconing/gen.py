"""Log generator for scenario beaconing (see README.org, which holds the spoilers).

Twelve workstations on 10.30.1.0/24 browse the web through a proxy at 10.30.0.5.
Four of them are infected, each implant stealthier than the last:

  tier 1  fixed 30 s timer, odd user agent, young domain, runs from powershell
  tier 2  60 s +-30 % jitter, normal user agent, some uploads, scheduled task
  tier 3  7 min +-50 %, only while the user is active, hides inside the browser,
          cloud-storage domain the proxy does not inspect, normal-looking sizes
  tier 4  starts during the live phase, bypasses the proxy (direct TLS to an IP
          with no DNS lookup) and keeps a DNS-tunnel channel as fallback

Among them: legitimate pollers that are just as periodic (Teams presence, Outlook,
Windows update, an RMM agent on two hosts, a printer licence check).

Four sources: proxy, DNS, firewall flow, Sysmon. Pure functions of the random
generator: the same seed gives the same logs. Numbers are plain integers.
"""
import hashlib

PROXY_IP = "10.30.0.5"
RESOLVER = "10.30.0.2"
DOMAIN = "corp.lab"
SRC_PROXY, SRC_DNS, SRC_FLOW, SRC_SYSMON = "lab-bcn-proxy", "lab-bcn-dns", "lab-bcn-flow", "lab-bcn-sysmon"

USERS = ["alee", "bkoch", "tvermeer", "cvos", "dpeeters", "eclaes",
         "fjanssen", "gmertens", "hclaes", "ivermeulen", "jreyes", "kpauwels"]
CLIENTS = {f"10.30.1.{101 + i}": (f"WS-{101 + i}", u) for i, u in enumerate(USERS)}
PRINTER_IP = "10.30.2.20"
HOSTS = dict(CLIENTS)
HOSTS[PRINTER_IP] = ("PRN-01", "-")

T1, T2, T3, T4 = "10.30.1.103", "10.30.1.107", "10.30.1.109", "10.30.1.111"
RMM = ["10.30.1.101", "10.30.1.105"]

CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
UA_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
UA_OLD = "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; Trident/4.0)"
UA_TEAMS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Teams/1.7.00.4 Chrome/116.0.0.0 Electron/26.2.2"
UA_OUTLOOK = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17126; Pro)"
UA_RMM = "AcmeRMM-Agent/4.2.1"

# (domain, weight, category, asset domains)
SITES = [
    ("www.google.com", 10, "search", ["www.gstatic.com", "fonts.gstatic.com"]),
    ("www.bing.com", 3, "search", ["r.bing.com"]),
    ("en.wikipedia.org", 5, "reference", ["upload.wikimedia.org"]),
    ("www.vrt.be", 4, "news", ["images.vrt.be", "d2k8x7p0q1zt.cloudfront.net"]),
    ("www.nu.nl", 2, "news", ["media.nu.nl"]),
    ("github.com", 4, "technology", ["avatars.githubusercontent.com", "github.githubassets.com"]),
    ("stackoverflow.com", 4, "technology", ["cdn.sstatic.net"]),
    ("www.linkedin.com", 3, "social", ["static.licdn.com", "media.licdn.com"]),
    ("learn.microsoft.com", 3, "technology", ["learn.microsoft.com"]),
    ("www.youtube.com", 3, "streaming", ["i.ytimg.com", "rr3.googlevideo.com"]),
    ("www.booking.com", 1, "travel", ["cf.bstatic.com"]),
    ("www.bol.com", 2, "shopping", ["media.s-bol.com"]),
    ("sharepoint.corp.lab", 6, "intranet", ["sharepoint.corp.lab"]),
    ("tickets.corp.lab", 4, "intranet", ["tickets.corp.lab"]),
]
PATHS = ["/", "/search?q=" , "/news", "/docs", "/a/", "/index.html", "/login", "/home"]

SYS_NOISE = [  # benign process starts: (weight, image, command line, parent)
    (4, CHROME, "chrome.exe --type=renderer", CHROME),
    (2, "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "OUTLOOK.EXE",
     "C:\\Windows\\explorer.exe"),
    (2, "C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs -p",
     "C:\\Windows\\System32\\services.exe"),
    (1, "C:\\Windows\\System32\\SearchProtocolHost.exe", "SearchProtocolHost.exe Global",
     "C:\\Windows\\System32\\SearchIndexer.exe"),
    (1, "C:\\Windows\\System32\\taskhostw.exe", "taskhostw.exe", "C:\\Windows\\System32\\svchost.exe"),
]


def ip_of(domain):
    """Stable fake address in the documentation ranges (never a real host)."""
    fixed = {"update-srv-4f.example": "198.51.100.23", "static.cdn-sync.example": "203.0.113.45",
             "d3f81c2a7b9e.cloudfront.net": "192.0.2.77", "license.printvendor.example": "192.0.2.50"}
    if domain in fixed:
        return fixed[domain]
    h = int(hashlib.md5(domain.encode()).hexdigest()[:8], 16)
    return f"{['198.51.100', '203.0.113', '192.0.2'][h % 3]}.{1 + (h // 3) % 253}"


class World:
    def __init__(self, rng, start, end):
        self.rng, self.start, self.end = rng, start, end
        self.reqs, self.out = [], []
        self.truth = {}

    # ---- raw requests (pass 1) -------------------------------------------------
    def req(self, t, ip, host, method, uri, ua, bout, bin_, proc=CHROME, cat="uncategorized",
            via="proxy", ttl=300, dns=True, port=443, dst=None):
        if self.start <= t <= self.end:
            self.reqs.append({"t": t, "ip": ip, "host": host, "method": method, "uri": uri, "ua": ua,
                              "out": int(bout), "in": int(bin_), "proc": proc, "cat": cat,
                              "via": via, "ttl": ttl, "dns": dns, "port": port, "dst": dst})

    def activity(self):
        rng, out, t, n = self.rng, [], self.start + self.rng.uniform(0, 900), 0
        while t < self.end:
            dur = rng.uniform(2400, 5400)
            out.append((t, min(t + dur, self.end)))
            n += 1
            t += dur + (rng.uniform(300, 900) if n % 3 else rng.uniform(2400, 3000))  # lunch
        return out

    def browse(self, ip, intervals):
        rng = self.rng
        weights = [s[1] for s in SITES]
        for a, b in intervals:
            t = a + rng.expovariate(1 / 120)
            while t < b:
                domain, _, cat, assets = rng.choices(SITES, weights)[0]
                self.req(t, ip, domain, "GET", rng.choice(PATHS), UA_CHROME,
                         rng.randint(350, 900), rng.lognormvariate(10.5, 1.0), cat=cat)
                for _ in range(rng.randint(2, 6)):
                    host = rng.choice([domain] + assets)
                    ext = rng.choice(["js", "css", "png", "woff2"])
                    self.req(t + rng.uniform(0.1, 2.5), ip, host, "GET",
                             f"/static/{rng.getrandbits(24):06x}.{ext}", UA_CHROME,
                             rng.randint(300, 700), rng.lognormvariate(9.0, 1.2), cat=cat)
                t += rng.expovariate(1 / 120)

    def periodic(self, ip, start, interval, jitter, fn, active=None):
        """Call fn(t) at interval seconds with +-jitter (fraction, uniform). If active is
        given (list of intervals) the timer only runs while the user is active."""
        rng, t = self.rng, start
        while t < self.end:
            if active is not None:
                nxt = next((a for a, b in active if t <= b), None)
                if nxt is None:
                    break
                if t < nxt:
                    t = nxt + rng.uniform(0, 120)
            fn(t)
            t += interval * (1 + rng.uniform(-jitter, jitter))

    # ---- sysmon helpers --------------------------------------------------------
    def sysmon(self, t, ip, eid, **f):
        if self.start <= t <= self.end:
            comp, user = HOSTS[ip]
            data = {"EventID": str(eid), "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": f"{comp}.{DOMAIN}", "User": f"CORP\\{user}"}
            data.update(f)
            self.out.append({"t": t, "source": SRC_SYSMON, "data": data})

    # ---- derive dns / proxy / flow / sysmon 3 (pass 2) -------------------------
    def derive(self):
        rng = self.rng
        cache, agg_c, agg_d = {}, {}, {}
        for r in sorted(self.reqs, key=lambda r: r["t"]):
            t, ip = r["t"], r["ip"]
            comp, user = HOSTS[ip]
            if r["dns"] and cache.get((ip, r["host"]), -1.0e18) <= t:
                cache[(ip, r["host"])] = t + r["ttl"]
                self.out.append({"t": t - 0.04, "source": SRC_DNS, "data": {
                    "client": ip, "resolver": RESOLVER, "qname": r["host"], "qtype": "A",
                    "rcode": "NOERROR", "answer": r["dst"] or ip_of(r["host"]), "ttl": r["ttl"]}})
            dst = r["dst"] or ip_of(r["host"])
            if r["via"] == "proxy":
                connect = r["method"] == "CONNECT"
                self.out.append({"t": t, "source": SRC_PROXY, "data": {
                    "client": ip, "user": user, "method": r["method"], "host": r["host"],
                    "uri": "-" if connect else r["uri"], "status": 200, "bytes_out": r["out"],
                    "bytes_in": r["in"], "ua": r["ua"], "category": r["cat"],
                    "duration_ms": int(rng.lognormvariate(5.2, 0.7))}})
                w = int(t // 300) * 300
                a = agg_c.setdefault((ip, w), [0, 0, 0]); a[0] += r["out"]; a[1] += r["in"]; a[2] += 1
                d = agg_d.setdefault((dst, r["port"], w), [0, 0, 0]); d[0] += r["out"]; d[1] += r["in"]; d[2] += 1
                if r["proc"] != CHROME:
                    self.out.append({"t": t + 0.02, "source": SRC_SYSMON, "data": {
                        "EventID": "3", "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "Computer": f"{comp}.{DOMAIN}", "User": f"CORP\\{user}", "Image": r["proc"],
                        "SourceIp": ip, "DestinationIp": PROXY_IP, "DestinationPort": 3128,
                        "Protocol": "tcp"}})
            else:  # direct: no proxy, a flow of its own
                self.out.append({"t": t, "source": SRC_FLOW, "data": {
                    "src": ip, "dst": dst, "dport": r["port"], "proto": "tcp", "bytes_out": r["out"],
                    "bytes_in": r["in"], "flows": 1, "action": "allow"}})
                if r["proc"]:
                    self.out.append({"t": t + 0.02, "source": SRC_SYSMON, "data": {
                        "EventID": "3", "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "Computer": f"{comp}.{DOMAIN}", "User": f"CORP\\{user}", "Image": r["proc"],
                        "SourceIp": ip, "DestinationIp": dst, "DestinationPort": r["port"],
                        "Protocol": "tcp"}})
        # Five-minute flow summaries, as a firewall exports long-lived connections.
        for (ip, w), (bo, bi, n) in agg_c.items():
            self.out.append({"t": w + 299.0, "source": SRC_FLOW, "data": {
                "src": ip, "dst": PROXY_IP, "dport": 3128, "proto": "tcp", "bytes_out": bo,
                "bytes_in": bi, "flows": n, "action": "allow", "window_s": 300}})
        for (dst, port, w), (bo, bi, n) in agg_d.items():
            self.out.append({"t": w + 299.0, "source": SRC_FLOW, "data": {
                "src": PROXY_IP, "dst": dst, "dport": port, "proto": "tcp", "bytes_out": bo,
                "bytes_in": bi, "flows": n, "action": "allow", "window_s": 300}})


def background(w, act):
    rng = w.rng
    for ip, (comp, user) in CLIENTS.items():
        w.browse(ip, act[ip])
        # Teams presence every 2 minutes, Outlook sync every 5, Windows update every ~3 h.
        teams = "C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe"
        outlook = "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"
        w.periodic(ip, w.start + rng.uniform(0, 120), 120, 0.01, lambda t, ip=ip: w.req(
            t, ip, "presence.teams.microsoft.com", "GET", "/v1/presence", UA_TEAMS,
            700, rng.choice([1180, 1181, 1204]), proc=teams, cat="collaboration", ttl=60))
        w.periodic(ip, w.start + rng.uniform(0, 300), 300, 0.01, lambda t, ip=ip: w.req(
            t, ip, "outlook.office365.com", "POST", "/mapi/emsmdb/", UA_OUTLOOK,
            rng.randint(900, 1500), rng.lognormvariate(7.5, 1.0), proc=outlook, cat="collaboration"))
        w.periodic(ip, w.start + rng.uniform(0, 10800), 10800, 0.2, lambda t, ip=ip: w.req(
            t, ip, "ctldl.windowsupdate.com", "GET", "/msdownload/update/v3/static/trustedr/en/authrootstl.cab",
            "Microsoft-CryptoAPI/10.0", 300, 54000, proc="C:\\Windows\\System32\\svchost.exe",
            cat="technology"))
        weights = [s[0] for s in SYS_NOISE]
        for t in _poisson(rng, w.start, w.end, 300):
            _, image, cmd, parent = rng.choices(SYS_NOISE, weights)[0]
            w.sysmon(t, ip, 1, Image=image, CommandLine=cmd, ParentImage=parent)
    for ip in RMM:  # approved remote-management agent: periodic, rare destination, benign
        agent = "C:\\Program Files\\AcmeRMM\\agent.exe"
        w.periodic(ip, w.start + rng.uniform(0, 60), 60, 0.005, lambda t, ip=ip: w.req(
            t, ip, "gw.acme-rmm.example", "POST", "/agent/v2/heartbeat", UA_RMM, 512, 48,
            proc=agent, cat="technology"))
        for t in _poisson(rng, w.start, w.end, 7200):
            w.sysmon(t, ip, 1, Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                     CommandLine="powershell.exe -ExecutionPolicy Bypass -File C:\\ProgramData\\AcmeRMM\\inventory.ps1",
                     ParentImage=agent)
    # A printer checks its licence every 10 minutes, straight out (a firewall exception).
    w.periodic(PRINTER_IP, w.start + 100, 600, 0.01, lambda t: w.req(
        t, PRINTER_IP, "license.printvendor.example", "POST", "/check", "-", 380, 220, proc=None,
        via="direct", dns=False, port=443))


def _poisson(rng, start, end, mean):
    t = start + rng.uniform(0, mean)
    while t < end:
        yield t
        t += rng.expovariate(1.0 / mean)


def implants(w, act):
    rng = w.rng
    live = {}

    # Tier 1: naive timer.
    user = CLIENTS[T1][1]
    t0 = -21600.0
    w.sysmon(t0, T1, 1, Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
             CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
             ParentImage="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE")
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    w.periodic(T1, t0 + 5, 30, 0.0, lambda t: w.req(
        t, T1, "update-srv-4f.example", "GET", "/gate.php?id=WS103A", UA_OLD, 310, 24,
        proc=ps, cat="uncategorized", ttl=60))
    live["tier1"] = {"host": "WS-103", "user": user}

    # Tier 2: jitter, normal user agent, occasional uploads, scheduled task.
    user = CLIENTS[T2][1]
    t0 = -25200.0
    upd = f"C:\\Users\\{user}\\AppData\\Roaming\\Updater\\updater.exe"
    w.sysmon(t0, T2, 1, Image="C:\\Windows\\System32\\schtasks.exe",
             CommandLine=f'schtasks /create /tn "GoogleUpdateTaskUser" /tr "{upd} --silent" /sc minute /mo 1',
             ParentImage=upd)

    def t2(t):
        if rng.random() < 0.1:
            w.req(t, T2, "static.cdn-sync.example", "POST", "/v1/sync?cid=9c41e07a", UA_CHROME,
                  rng.randint(2000, 8000), rng.randint(200, 900), proc=upd, cat="technology")
        else:
            w.req(t, T2, "static.cdn-sync.example", "GET", f"/v1/sync?cid=9c41e07a&t={int(t) & 0xffff}",
                  UA_CHROME, 420, rng.randint(200, 2000), proc=upd, cat="technology")
    w.periodic(T2, t0 + 7, 60, 0.30, t2)
    live["tier2"] = {"host": "WS-107", "user": user}

    # Tier 3: long sleep, only while the user is active, inside the browser, uninspected domain.
    user = CLIENTS[T3][1]
    t0 = -26640.0
    w.sysmon(t0, T3, 8, SourceImage=f"C:\\Users\\{user}\\Downloads\\invoice_viewer.exe",
             TargetImage=CHROME, StartFunction="LoadLibraryA")
    w.periodic(T3, t0 + 40, 420, 0.50, lambda t: w.req(
        t, T3, "d3f81c2a7b9e.cloudfront.net", "CONNECT", "-", UA_CHROME,
        rng.lognormvariate(8.8, 1.1), rng.lognormvariate(9.2, 1.3), proc=CHROME,
        cat="cloud-storage", ttl=60), active=act[T3])
    live["tier3"] = {"host": "WS-109", "user": user}

    # Tier 4: appears during the live phase, direct to an IP, DNS tunnel as fallback.
    user = CLIENTS[T4][1]
    t0 = 600.0
    dll = f"C:\\Users\\{user}\\AppData\\Local\\Temp\\cache.dll"
    rundll = "C:\\Windows\\System32\\rundll32.exe"
    w.sysmon(t0, T4, 1, Image=rundll, CommandLine=f"rundll32.exe {dll},Start",
             ParentImage="C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE")
    w.req(t0 + 3, T4, "203.0.113.77", "-", "-", "-", 600, 182000, proc=rundll, via="direct",
          dns=False, port=443, dst="203.0.113.77")  # second stage download
    w.periodic(T4, t0 + 120, 120, 0.50, lambda t: w.req(
        t, T4, "203.0.113.77", "-", "-", "-", rng.randint(700, 1100), rng.randint(1200, 2500),
        proc=rundll, via="direct", dns=False, port=443, dst="203.0.113.77"))

    def dns_tunnel(t):
        label = "".join(rng.choice("0123456789abcdef") for _ in range(26))
        w.out.append({"t": t, "source": SRC_DNS, "data": {
            "client": T4, "resolver": RESOLVER, "qname": f"{label}.t.cdn-ns.example", "qtype": "TXT",
            "rcode": "NOERROR", "answer": "txt:" + "x" * rng.randint(40, 120), "ttl": 0}})
    w.periodic(T4, t0 + 200, 300, 0.30, dns_tunnel)
    live["tier4"] = {"host": "WS-111", "user": user}
    return live


def generate(rng, history_s, live_s):
    start, end = -float(history_s), float(live_s)
    w = World(rng, start, end)
    act = {ip: w.activity() for ip in CLIENTS}
    background(w, act)
    who = implants(w, act)
    w.derive()
    key = {
        "scenario": "beaconing",
        "note": "offsets are seconds relative to the moment the lab started; negative = before.",
        "infected": {
            "tier1": dict(who["tier1"], starts_s=-21600, technique=[
                "fixed 30 s timer", "MSIE 7 user agent", "young domain, TTL 60",
                "constant 24 byte reply", "runs from powershell (winword parent)"],
                destination="update-srv-4f.example (198.51.100.23)"),
            "tier2": dict(who["tier2"], starts_s=-25200, technique=[
                "60 s +-30 % jitter", "browser user agent", "10 % uploads (2-8 KB)",
                "varying reply size", "scheduled task, updater.exe in AppData"],
                destination="static.cdn-sync.example (203.0.113.45)"),
            "tier3": dict(who["tier3"], starts_s=-26640, technique=[
                "7 min +-50 %, only while the user is active", "injected into chrome.exe",
                "cloud-storage domain, proxy shows CONNECT only", "sizes drawn from the normal range"],
                destination="d3f81c2a7b9e.cloudfront.net (192.0.2.77), only this client"),
            "tier4": dict(who["tier4"], starts_s=600, technique=[
                "bypasses the proxy: direct TLS to an IP, no DNS lookup", "rundll32 from outlook",
                "182 KB second-stage download first", "120 s +-50 %",
                "DNS TXT tunnel fallback every ~5 min, 26-hex labels under t.cdn-ns.example"],
                destination="203.0.113.77:443 (flow log and Sysmon 3 only)"),
        },
        "benign_periodic": [
            "all 12 hosts: Teams presence every 120 s (constant size)",
            "all 12 hosts: Outlook sync every 300 s",
            "all 12 hosts: Windows update check every ~3 h",
            "WS-101 and WS-105: gw.acme-rmm.example every 60 s (approved RMM agent; also runs powershell)",
            "PRN-01 (10.30.2.20): printer licence check every 10 min, direct (firewall exception)",
        ],
        "useful_detections": [
            "proxy: per client/destination gap regularity, but weigh it by how many clients share the destination",
            "proxy: very few clients, regular, unusual user agent (tier 1) or new domain",
            "proxy: CONNECT-only destination with one client and a long, jittered rhythm (tier 3 needs a longer window and jitter-aware stats)",
            "flow: workstation to the internet without going through the proxy (tier 4, and the printer is the exception)",
            "dns: TXT queries from a workstation, high-entropy labels, TTL 0",
            "sysmon: non-browser process talking to the proxy (powershell, updater.exe) or rundll32 with a network connection",
        ],
    }
    return w.out, key
