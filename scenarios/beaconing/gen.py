"""Log generator for scenario beaconing (see README.org, which holds the spoilers).

Twelve workstations on 10.30.1.0/24 browse the web through a proxy at 10.30.0.5.
Four of them are infected, each implant stealthier than the last:

  tier 1  fixed timer (30 s), odd user agent, young domain, runs from powershell
  tier 2  60 s +-30 % jitter, normal user agent, some uploads, scheduled task
  tier 3  7 min +-50 %, only while the user is active, hides inside the browser,
          cloud-storage domain the proxy does not inspect, normal-looking sizes
  tier 4  starts during the live phase, bypasses the proxy (direct TLS to an IP
          with no DNS lookup) and keeps a DNS-tunnel channel as fallback

Among them: legitimate pollers that are just as periodic (Teams presence, Outlook,
Windows update, an RMM agent on two hosts, a printer licence check).

Four sources: proxy, DNS, firewall flow, Sysmon. Numbers are plain integers.

The attack differs per seed (details): which workstations, the domains, addresses, file
names, intervals and start times. The company and the techniques stay the same. The numbers
above are those of the reference run, REFERENCE, which is seed 1 and the one README.org
describes. The same seed always gives the same logs. An event of an implant has its tier
under "attack", next to "data", so the SIEM never gets it.
"""
import hashlib
import random
from dataclasses import dataclass

PROXY_IP = "10.30.0.5"
RESOLVER = "10.30.0.2"
DOMAIN = "corp.lab"
SRC_PROXY, SRC_DNS, SRC_FLOW, SRC_SYSMON = "lab-bcn-proxy", "lab-bcn-dns", "lab-bcn-flow", "lab-bcn-sysmon"

USERS = ["alee", "bkoch", "tvermeer", "cvos", "dpeeters", "eclaes",
         "fjanssen", "gmertens", "hclaes", "ivermeulen", "jreyes", "kpauwels"]
CLIENTS = {f"10.30.1.{101 + i}": (f"WS-{101 + i}", u) for i, u in enumerate(USERS)}
PRINTER_IP = "10.30.2.20"
TEAMS_HOST, OUTLOOK_HOST = "presence.teams.microsoft.com", "outlook.office365.com"
UPDATE_HOST, RMM_HOST = "ctldl.windowsupdate.com", "gw.acme-rmm.example"
PRINTER_HOST = "license.printvendor.example"
POLLED = [TEAMS_HOST, OUTLOOK_HOST, UPDATE_HOST, RMM_HOST, PRINTER_HOST]  # periodic and legitimate
HOSTS = dict(CLIENTS)
HOSTS[PRINTER_IP] = ("PRN-01", "-")

OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\"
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
    if domain == PRINTER_HOST:
        return "192.0.2.50"
    h = int(hashlib.md5(domain.encode()).hexdigest()[:8], 16)
    return f"{['198.51.100', '203.0.113', '192.0.2'][h % 3]}.{1 + (h // 3) % 253}"


# The attack labels, for a player who asks what a rule missed (tools/practice.py).
ATTACKS = {
    "tier1": "Implant 1: a script on a fixed timer, with an old user agent",
    "tier2": "Implant 2: a program in the user's profile, uneven intervals and some uploads",
    "tier3": "Implant 3: inside the browser, slow, to a cloud-storage name the proxy does not inspect",
    "tier4": "Implant 4: around the proxy, straight to an address, with a DNS tunnel as fallback",
}


@dataclass(frozen=True)
class Details:
    """What differs between runs. t1 to t4 are the tiers; starts are seconds from the lab's start."""
    rmm: tuple  # clients with the approved remote-management agent
    t1_ip: str
    t1_start: float
    t1_every: int
    t1_host: str
    t1_addr: str
    t1_uri: str
    t1_ua: str
    t1_sizes: tuple  # bytes out, bytes in
    t1_parent: str
    t2_ip: str
    t2_start: float
    t2_every: int
    t2_jitter: float
    t2_host: str
    t2_addr: str
    t2_uri: str
    t2_task: str
    t2_exe: str  # below AppData, Roaming
    t3_ip: str
    t3_start: float
    t3_every: int
    t3_host: str
    t3_addr: str
    t3_file: str
    t4_ip: str
    t4_start: float
    t4_every: int
    t4_addr: str
    t4_stage: int  # bytes of the second stage
    t4_dll: str
    t4_export: str
    t4_dns_every: int
    t4_dns_zone: str

    def addresses(self):
        return {self.t1_host: self.t1_addr, self.t2_host: self.t2_addr, self.t3_host: self.t3_addr}


REFERENCE = Details(
    rmm=("10.30.1.101", "10.30.1.105"),
    t1_ip="10.30.1.103", t1_start=-21600.0, t1_every=30,
    t1_host="update-srv-4f.example", t1_addr="198.51.100.23",
    t1_uri="/gate.php?id=WS103A", t1_ua=UA_OLD, t1_sizes=(310, 24), t1_parent="WINWORD.EXE",
    t2_ip="10.30.1.107", t2_start=-25200.0, t2_every=60, t2_jitter=0.30,
    t2_host="static.cdn-sync.example", t2_addr="203.0.113.45",
    t2_uri="/v1/sync?cid=9c41e07a", t2_task="GoogleUpdateTaskUser", t2_exe="Updater\\updater.exe",
    t3_ip="10.30.1.109", t3_start=-26640.0, t3_every=420,
    t3_host="d3f81c2a7b9e.cloudfront.net", t3_addr="192.0.2.77", t3_file="invoice_viewer.exe",
    t4_ip="10.30.1.111", t4_start=600.0, t4_every=120, t4_addr="203.0.113.77", t4_stage=182000,
    t4_dll="cache.dll", t4_export="Start", t4_dns_every=300, t4_dns_zone="t.cdn-ns.example")


def details(seed):
    """The details of the run with this seed. Uses a random generator of its own, so the
    background traffic does not depend on how many choices are made here."""
    if seed == 1:
        return REFERENCE
    rng = random.Random(f"beaconing:{seed}")

    def hexa(n):
        return "".join(rng.choice("0123456789abcdef") for _ in range(n))

    t1, t2, t3, t4, *rmm = rng.sample(sorted(CLIENTS), 6)
    # Addresses that nothing legitimate has: an address has to be a clear answer too.
    taken = {ip_of(h) for h in POLLED + [h for s in SITES for h in [s[0]] + s[3]]}
    free = [f"{net}.{n}" for net in ("198.51.100", "203.0.113", "192.0.2") for n in range(1, 255)]
    a1, a2, a3, a4 = rng.sample([a for a in free if a not in taken], 4)
    task, exe = rng.choice([
        ("GoogleUpdateTaskUser", "Updater\\updater.exe"), ("OneDrive Sync Helper", "SyncHelper\\synchelper.exe"),
        ("AdobeReaderRefresh", "ReaderSvc\\readersvc.exe"), ("Java Update Check", "JavaUpd\\jucheck32.exe"),
        ("ZoomMeetingCache", "ZoomCache\\zcache.exe"), ("Browser Assist", "BrowserAssist\\bassist.exe")])
    return Details(
        rmm=tuple(sorted(rmm)),
        t1_ip=t1, t1_start=float(rng.randint(-25200, -10800)), t1_every=rng.randint(20, 32),
        t1_host="{}-{}-{}.example".format(rng.choice(["update", "patch", "status", "verify", "time", "driver"]),
                                          rng.choice(["srv", "node", "host", "box", "svc"]), hexa(2)),
        t1_addr=a1,
        t1_uri="/{}.php?id=WS{}{}".format(rng.choice(["gate", "index2", "panel", "in", "ping", "task"]),
                                          CLIENTS[t1][0][3:], rng.choice("ABCDEF")),
        t1_ua=rng.choice([UA_OLD, "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)",
                          "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)",
                          "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)"]),
        t1_sizes=(rng.randint(260, 420), rng.randint(12, 64)),
        t1_parent=rng.choice(["WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE"]),
        t2_ip=t2, t2_start=float(rng.randint(-27000, -14400)), t2_every=rng.randint(45, 110),
        t2_jitter=rng.randint(20, 35) / 100,
        t2_host="{}.{}-{}.example".format(rng.choice(["static", "assets", "api", "edge", "dl"]),
                                          rng.choice(["cdn", "cloud", "web", "media", "app"]),
                                          rng.choice(["sync", "cache", "store", "relay", "hub"])),
        t2_addr=a2,
        t2_uri="/{}?cid={}".format(rng.choice(["v1/sync", "v2/status", "api/poll", "content/feed"]), hexa(8)),
        t2_task=task, t2_exe=exe,
        t3_ip=t3, t3_start=float(rng.randint(-27000, -19800)), t3_every=rng.randint(300, 540),
        t3_host="d" + hexa(11) + rng.choice([".cloudfront.net", ".azureedge.net", ".blob.core.windows.net"]),
        t3_addr=a3,
        t3_file=rng.choice(["invoice_viewer.exe", "scan_reader.exe", "order_form.exe", "payslip_tool.exe",
                            "tracking_label.exe", "quote_viewer.exe"]),
        t4_ip=t4, t4_start=float(rng.randint(300, 1200)), t4_every=rng.randint(90, 180), t4_addr=a4,
        t4_stage=rng.randint(120, 420) * 1000,
        t4_dll=rng.choice(["cache", "thumbs", "msdata", "wincfg", "prefetch"]) + ".dll",
        t4_export=rng.choice(["Start", "Run", "Init", "Open", "Update"]),
        t4_dns_every=rng.randint(200, 360),
        t4_dns_zone="{}.{}-{}.example".format(rng.choice("tqxrz"), rng.choice(["cdn", "net", "edge", "geo"]),
                                              rng.choice(["ns", "dns", "zone", "res"])))


def answers(d):
    """The right rows for each check in answers.json, in that order. Every spelling that counts."""
    def host(ip):
        name = CLIENTS[ip][0]
        return [name, name.replace("-", ""), f"{name}.{DOMAIN}", ip]
    zone = d.t4_dns_zone
    return [
        [[host(d.t1_ip), [d.t1_host, d.t1_addr]],
         [host(d.t2_ip), [d.t2_host, d.t2_addr]],
         [host(d.t3_ip), [d.t3_host, d.t3_addr]],
         [host(d.t4_ip), [d.t4_addr, zone, "*." + zone, zone.split(".", 1)[1]]]],
        # The printer goes out without a DNS lookup, so its address comes first.
        [[[h, ip_of(h)] if h != PRINTER_HOST else [ip_of(h), h]] for h in POLLED],
    ]


class World:
    def __init__(self, rng, start, end, d):
        self.rng, self.start, self.end, self.d = rng, start, end, d
        self.addresses = d.addresses()
        self.reqs, self.out = [], []
        self.truth = {}

    def ip_of(self, domain):
        return self.addresses.get(domain) or ip_of(domain)

    def emit(self, t, source, data, attack=None):
        self.out.append({"t": t, "source": source, "data": data} | ({"attack": attack} if attack else {}))

    # ---- raw requests (pass 1) -------------------------------------------------
    def req(self, t, ip, host, method, uri, ua, bout, bin_, proc=CHROME, cat="uncategorized",
            via="proxy", ttl=300, dns=True, port=443, dst=None, attack=None):
        if self.start <= t <= self.end:
            self.reqs.append({"t": t, "ip": ip, "host": host, "method": method, "uri": uri, "ua": ua,
                              "out": int(bout), "in": int(bin_), "proc": proc, "cat": cat,
                              "via": via, "ttl": ttl, "dns": dns, "port": port, "dst": dst, "attack": attack})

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
    def sysmon(self, t, ip, eid, attack=None, **f):
        if self.start <= t <= self.end:
            comp, user = HOSTS[ip]
            data = {"EventID": str(eid), "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": f"{comp}.{DOMAIN}", "User": f"CORP\\{user}"}
            data.update(f)
            self.emit(t, SRC_SYSMON, data, attack)

    # ---- derive dns / proxy / flow / sysmon 3 (pass 2) -------------------------
    def derive(self):
        rng = self.rng
        cache, agg_c, agg_d = {}, {}, {}
        for r in sorted(self.reqs, key=lambda r: r["t"]):
            t, ip = r["t"], r["ip"]
            comp, user = HOSTS[ip]
            if r["dns"] and cache.get((ip, r["host"]), -1.0e18) <= t:
                cache[(ip, r["host"])] = t + r["ttl"]
                self.emit(t - 0.04, SRC_DNS, {
                    "client": ip, "resolver": RESOLVER, "qname": r["host"], "qtype": "A",
                    "rcode": "NOERROR", "answer": r["dst"] or self.ip_of(r["host"]), "ttl": r["ttl"]}, r["attack"])
            dst = r["dst"] or self.ip_of(r["host"])
            if r["via"] == "proxy":
                connect = r["method"] == "CONNECT"
                self.emit(t, SRC_PROXY, {
                    "client": ip, "user": user, "method": r["method"], "host": r["host"],
                    "uri": "-" if connect else r["uri"], "status": 200, "bytes_out": r["out"],
                    "bytes_in": r["in"], "ua": r["ua"], "category": r["cat"],
                    "duration_ms": int(rng.lognormvariate(5.2, 0.7))}, r["attack"])
                w = int(t // 300) * 300
                a = agg_c.setdefault((ip, w), [0, 0, 0]); a[0] += r["out"]; a[1] += r["in"]; a[2] += 1
                d = agg_d.setdefault((dst, r["port"], w), [0, 0, 0, None]); d[0] += r["out"]; d[1] += r["in"]; d[2] += 1
                d[3] = d[3] or r["attack"]
                if r["proc"] != CHROME:
                    self.emit(t + 0.02, SRC_SYSMON, {
                        "EventID": "3", "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "Computer": f"{comp}.{DOMAIN}", "User": f"CORP\\{user}", "Image": r["proc"],
                        "SourceIp": ip, "DestinationIp": PROXY_IP, "DestinationPort": 3128,
                        "Protocol": "tcp"}, r["attack"])
            else:  # direct: no proxy, a flow of its own
                self.emit(t, SRC_FLOW, {
                    "src": ip, "dst": dst, "dport": r["port"], "proto": "tcp", "bytes_out": r["out"],
                    "bytes_in": r["in"], "flows": 1, "action": "allow"}, r["attack"])
                if r["proc"]:
                    self.emit(t + 0.02, SRC_SYSMON, {
                        "EventID": "3", "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "Computer": f"{comp}.{DOMAIN}", "User": f"CORP\\{user}", "Image": r["proc"],
                        "SourceIp": ip, "DestinationIp": dst, "DestinationPort": r["port"],
                        "Protocol": "tcp"}, r["attack"])
        # Five-minute flow summaries, as a firewall exports long-lived connections. Client to
        # proxy is all of a client's traffic together, so no attack label there.
        for (ip, w), (bo, bi, n) in agg_c.items():
            self.emit(w + 299.0, SRC_FLOW, {
                "src": ip, "dst": PROXY_IP, "dport": 3128, "proto": "tcp", "bytes_out": bo,
                "bytes_in": bi, "flows": n, "action": "allow", "window_s": 300})
        for (dst, port, w), (bo, bi, n, attack) in agg_d.items():
            self.emit(w + 299.0, SRC_FLOW, {
                "src": PROXY_IP, "dst": dst, "dport": port, "proto": "tcp", "bytes_out": bo,
                "bytes_in": bi, "flows": n, "action": "allow", "window_s": 300}, attack)


def background(w, act):
    rng = w.rng
    for ip, (comp, user) in CLIENTS.items():
        w.browse(ip, act[ip])
        # Teams presence every 2 minutes, Outlook sync every 5, Windows update every ~3 h.
        teams = "C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe"
        outlook = "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"
        w.periodic(ip, w.start + rng.uniform(0, 120), 120, 0.01, lambda t, ip=ip: w.req(
            t, ip, TEAMS_HOST, "GET", "/v1/presence", UA_TEAMS,
            700, rng.choice([1180, 1181, 1204]), proc=teams, cat="collaboration", ttl=60))
        w.periodic(ip, w.start + rng.uniform(0, 300), 300, 0.01, lambda t, ip=ip: w.req(
            t, ip, OUTLOOK_HOST, "POST", "/mapi/emsmdb/", UA_OUTLOOK,
            rng.randint(900, 1500), rng.lognormvariate(7.5, 1.0), proc=outlook, cat="collaboration"))
        w.periodic(ip, w.start + rng.uniform(0, 10800), 10800, 0.2, lambda t, ip=ip: w.req(
            t, ip, UPDATE_HOST, "GET", "/msdownload/update/v3/static/trustedr/en/authrootstl.cab",
            "Microsoft-CryptoAPI/10.0", 300, 54000, proc="C:\\Windows\\System32\\svchost.exe",
            cat="technology"))
        weights = [s[0] for s in SYS_NOISE]
        for t in _poisson(rng, w.start, w.end, 300):
            _, image, cmd, parent = rng.choices(SYS_NOISE, weights)[0]
            w.sysmon(t, ip, 1, Image=image, CommandLine=cmd, ParentImage=parent)
    for ip in w.d.rmm:  # approved remote-management agent: periodic, rare destination, benign
        agent = "C:\\Program Files\\AcmeRMM\\agent.exe"
        w.periodic(ip, w.start + rng.uniform(0, 60), 60, 0.005, lambda t, ip=ip: w.req(
            t, ip, RMM_HOST, "POST", "/agent/v2/heartbeat", UA_RMM, 512, 48,
            proc=agent, cat="technology"))
        for t in _poisson(rng, w.start, w.end, 7200):
            w.sysmon(t, ip, 1, Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                     CommandLine="powershell.exe -ExecutionPolicy Bypass -File C:\\ProgramData\\AcmeRMM\\inventory.ps1",
                     ParentImage=agent)
    # A printer checks its licence every 10 minutes, straight out (a firewall exception).
    w.periodic(PRINTER_IP, w.start + 100, 600, 0.01, lambda t: w.req(
        t, PRINTER_IP, PRINTER_HOST, "POST", "/check", "-", 380, 220, proc=None,
        via="direct", dns=False, port=443))


def _poisson(rng, start, end, mean):
    t = start + rng.uniform(0, mean)
    while t < end:
        yield t
        t += rng.expovariate(1.0 / mean)


def implants(w, act):
    rng, d = w.rng, w.d

    # Tier 1: naive timer.
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    w.sysmon(d.t1_start, d.t1_ip, 1, attack="tier1", Image=ps,
             CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
             ParentImage=OFFICE + d.t1_parent)
    w.periodic(d.t1_ip, d.t1_start + 5, d.t1_every, 0.0, lambda t: w.req(
        t, d.t1_ip, d.t1_host, "GET", d.t1_uri, d.t1_ua, *d.t1_sizes,
        proc=ps, cat="uncategorized", ttl=60, attack="tier1"))

    # Tier 2: jitter, normal user agent, occasional uploads, scheduled task.
    upd = f"C:\\Users\\{CLIENTS[d.t2_ip][1]}\\AppData\\Roaming\\{d.t2_exe}"
    w.sysmon(d.t2_start, d.t2_ip, 1, attack="tier2", Image="C:\\Windows\\System32\\schtasks.exe",
             CommandLine=f'schtasks /create /tn "{d.t2_task}" /tr "{upd} --silent" /sc minute /mo 1',
             ParentImage=upd)

    def t2(t):
        if rng.random() < 0.1:
            w.req(t, d.t2_ip, d.t2_host, "POST", d.t2_uri, UA_CHROME,
                  rng.randint(2000, 8000), rng.randint(200, 900), proc=upd, cat="technology", attack="tier2")
        else:
            w.req(t, d.t2_ip, d.t2_host, "GET", f"{d.t2_uri}&t={int(t) & 0xffff}",
                  UA_CHROME, 420, rng.randint(200, 2000), proc=upd, cat="technology", attack="tier2")
    w.periodic(d.t2_ip, d.t2_start + 7, d.t2_every, d.t2_jitter, t2)

    # Tier 3: long sleep, only while the user is active, inside the browser, uninspected domain.
    w.sysmon(d.t3_start, d.t3_ip, 8, attack="tier3",
             SourceImage=f"C:\\Users\\{CLIENTS[d.t3_ip][1]}\\Downloads\\{d.t3_file}",
             TargetImage=CHROME, StartFunction="LoadLibraryA")
    w.periodic(d.t3_ip, d.t3_start + 40, d.t3_every, 0.50, lambda t: w.req(
        t, d.t3_ip, d.t3_host, "CONNECT", "-", UA_CHROME,
        rng.lognormvariate(8.8, 1.1), rng.lognormvariate(9.2, 1.3), proc=CHROME,
        cat="cloud-storage", ttl=60, attack="tier3"), active=act[d.t3_ip])

    # Tier 4: appears during the live phase, direct to an IP, DNS tunnel as fallback.
    dll = f"C:\\Users\\{CLIENTS[d.t4_ip][1]}\\AppData\\Local\\Temp\\{d.t4_dll}"
    rundll = "C:\\Windows\\System32\\rundll32.exe"
    w.sysmon(d.t4_start, d.t4_ip, 1, attack="tier4", Image=rundll,
             CommandLine=f"rundll32.exe {dll},{d.t4_export}", ParentImage=OFFICE + "OUTLOOK.EXE")
    w.req(d.t4_start + 3, d.t4_ip, d.t4_addr, "-", "-", "-", 600, d.t4_stage, proc=rundll, via="direct",
          dns=False, port=443, dst=d.t4_addr, attack="tier4")  # second stage download
    w.periodic(d.t4_ip, d.t4_start + 120, d.t4_every, 0.50, lambda t: w.req(
        t, d.t4_ip, d.t4_addr, "-", "-", "-", rng.randint(700, 1100), rng.randint(1200, 2500),
        proc=rundll, via="direct", dns=False, port=443, dst=d.t4_addr, attack="tier4"))

    def dns_tunnel(t):
        label = "".join(rng.choice("0123456789abcdef") for _ in range(26))
        w.emit(t, SRC_DNS, {
            "client": d.t4_ip, "resolver": RESOLVER, "qname": f"{label}.{d.t4_dns_zone}", "qtype": "TXT",
            "rcode": "NOERROR", "answer": "txt:" + "x" * rng.randint(40, 120), "ttl": 0}, "tier4")
    w.periodic(d.t4_ip, d.t4_start + 200, d.t4_dns_every, 0.30, dns_tunnel)


def _every(s):
    return f"{s // 60} min" if s % 60 == 0 and s >= 300 else f"{s} s"


def generate(rng, history_s, live_s, d=REFERENCE):
    start, end = -float(history_s), float(live_s)
    w = World(rng, start, end, d)
    act = {ip: w.activity() for ip in CLIENTS}
    background(w, act)
    implants(w, act)
    w.derive()

    def who(ip, start):
        return {"host": CLIENTS[ip][0], "user": CLIENTS[ip][1], "starts_s": int(start)}
    rmm = " and ".join(CLIENTS[ip][0] for ip in d.rmm)
    key = {
        "scenario": "beaconing",
        "note": "offsets are seconds relative to the moment the lab started; negative = before.",
        "infected": {
            "tier1": dict(who(d.t1_ip, d.t1_start), technique=[
                f"fixed {d.t1_every} s timer", "old MSIE user agent", "young domain, TTL 60",
                f"constant {d.t1_sizes[1]} byte reply",
                f"runs from powershell ({d.t1_parent[:-4].lower()} parent)"],
                destination=f"{d.t1_host} ({d.t1_addr})"),
            "tier2": dict(who(d.t2_ip, d.t2_start), technique=[
                f"{d.t2_every} s +-{d.t2_jitter:.0%} jitter", "browser user agent", "10 % uploads (2-8 KB)",
                "varying reply size", f"scheduled task, {d.t2_exe.split(chr(92))[1]} in AppData"],
                destination=f"{d.t2_host} ({d.t2_addr})"),
            "tier3": dict(who(d.t3_ip, d.t3_start), technique=[
                f"{_every(d.t3_every)} +-50 %, only while the user is active", "injected into chrome.exe",
                "cloud-storage domain, proxy shows CONNECT only", "sizes drawn from the normal range"],
                destination=f"{d.t3_host} ({d.t3_addr}), only this client"),
            "tier4": dict(who(d.t4_ip, d.t4_start), technique=[
                "bypasses the proxy: direct TLS to an IP, no DNS lookup", "rundll32 from outlook",
                f"{d.t4_stage // 1000} KB second-stage download first", f"{d.t4_every} s +-50 %",
                f"DNS TXT tunnel fallback every ~{_every(d.t4_dns_every)}, 26-hex labels under {d.t4_dns_zone}"],
                destination=f"{d.t4_addr}:443 (flow log and Sysmon 3 only)"),
        },
        "benign_periodic": [
            "all 12 hosts: Teams presence every 120 s (constant size)",
            "all 12 hosts: Outlook sync every 300 s",
            "all 12 hosts: Windows update check every ~3 h",
            f"{rmm}: {RMM_HOST} every 60 s (approved RMM agent; also runs powershell)",
            "PRN-01 (10.30.2.20): printer licence check every 10 min, direct (firewall exception)",
        ],
        "useful_detections": [
            "proxy: per client/destination gap regularity, but weigh it by how many clients share the destination",
            "proxy: very few clients, regular, unusual user agent (tier 1) or new domain",
            "proxy: CONNECT-only destination with one client and a long, jittered rhythm (tier 3 needs a longer window and jitter-aware stats)",
            "flow: workstation to the internet without going through the proxy (tier 4, and the printer is the exception)",
            "dns: TXT queries from a workstation, high-entropy labels, TTL 0",
            "sysmon: non-browser process talking to the proxy (powershell, an exe in AppData) or rundll32 with a network connection",
        ],
    }
    return w.out, key
