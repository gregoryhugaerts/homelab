"""Log generator for scenario win-lateral (see README.org, which holds the spoilers).

A small Windows domain (corp.lab): one DC, one file server, five workstations.
History: a normal working day. Live phase: password spray from a workstation, remote
execution on the file server, credential dumping, then a domain admin logon and a change
on the DC. Background activity keeps going throughout.

The steps are the same for every seed. What differs (details): the workstation it starts
from, the accounts, how the code gets on the file server, the dump, the change on the DC, and
the times. REFERENCE is seed 1, the run from before there were seeds; its logs never change.
The same seed always gives the same logs. An event of the attack has its step under "attack",
next to "data", so the SIEM never gets it.
Event IDs are strings, so the SIEM query is  data.EventID = "4625".
"""
import random
from dataclasses import dataclass

DOMAIN = "corp.lab"
NB = "CORP"
DC = "DC01"
FS = "FS01"
IP = {
    "DC01": "10.20.0.10", "FS01": "10.20.0.20", "BACKUP01": "10.20.0.50",
    "WS01": "10.20.0.31", "WS02": "10.20.0.32", "WS03": "10.20.0.33",
    "WS04": "10.20.0.34", "WS05": "10.20.0.35",
}
WS_USER = {"WS01": "alee", "WS02": "bkoch", "WS03": "mdekker", "WS04": "cvos", "WS05": "jreyes"}
OTHER_ACCOUNTS = ["dpeeters", "eclaes", "fjanssen", "tvermeer", "svc-print", "svc-backup", "adm-jreyes"]
ALL_ACCOUNTS = sorted(list(WS_USER.values()) + OTHER_ACCOUNTS)

SECURITY = "lab-win-security"
SYSMON = "lab-win-sysmon"
SYSTEM = "lab-win-system"

SYS32 = "C:\\Windows\\System32\\"
PROCS = [  # (weight, image, command line, parent image)
    (6, "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
     "chrome.exe --type=renderer", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"),
    (2, "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "OUTLOOK.EXE",
     "C:\\Windows\\explorer.exe"),
    (2, "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "EXCEL.EXE /dde",
     "C:\\Windows\\explorer.exe"),
    (3, "C:\\Users\\Public\\Teams\\Teams.exe", "Teams.exe --type=utility",
     "C:\\Users\\Public\\Teams\\Teams.exe"),
    (3, SYS32 + "svchost.exe", "svchost.exe -k netsvcs -p", SYS32 + "services.exe"),
    (2, SYS32 + "SearchProtocolHost.exe", "SearchProtocolHost.exe Global",
     SYS32 + "SearchIndexer.exe"),
    (1, SYS32 + "taskhostw.exe", "taskhostw.exe", SYS32 + "svchost.exe"),
    (0.3, SYS32 + "ipconfig.exe", "ipconfig /all", SYS32 + "cmd.exe"),
]
ADMIN_CMDS = [  # what the real IT admin does on the DC from WS05 (benign decoys)
    (SYS32 + "mmc.exe", "mmc.exe dsa.msc"),
    (SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe Get-ADUser -Filter *"),
    (SYS32 + "net.exe", 'net.exe group "Domain Admins" /domain'),
]


# The attack labels, for a player who asks what a rule missed (tools/practice.py).
ATTACKS = {
    "step1": "Password spray against the domain controller (T1110.003)",
    "step2": "Remote execution on the file server (T1021, with T1569.002, T1053.005 or T1047)",
    "step3": "Credentials read from lsass on the file server (T1003.001)",
    "step4": "The stolen admin account used from the file server (T1078.002)",
    "step5": "A way back in on the domain controller (T1136.002, T1098.007 or T1543.003)",
}


@dataclass(frozen=True)
class Details:
    """What differs between runs. Times are seconds into the live phase."""
    foothold: str  # the workstation the attacker works from
    account: str  # falls to the password spray
    method: str  # service, task, wmi or winrm
    dump: str  # comsvcs, procdump or direct
    admin: str  # the domain admin whose credentials are stolen
    admin2: tuple  # (workstation, account) of a second real admin, or None
    change: str  # account, member or service
    name: str  # the account or service of that change
    order: tuple  # the accounts the spray tries
    pace: float  # seconds between two tries
    starts: tuple  # of the five steps


REFERENCE = Details(
    foothold="WS03", account="svc-backup", method="service", dump="comsvcs", admin="adm-jreyes", admin2=None,
    change="account", name="svc-sync", order=tuple(ALL_ACCOUNTS), pace=38, starts=(300.0, 1200.0, 1680.0, 2400.0, 2760.0))


def details(seed):
    """The details of the run with this seed, from a random generator of its own."""
    if seed == 1:
        return REFERENCE
    rng = random.Random(f"win-lateral:{seed}")
    # WS05 belongs to an admin already, so three other workstations are left for the attacker.
    admin_ws, foothold, *others = rng.sample(["WS01", "WS02", "WS03", "WS04"], 4)
    admin2 = (admin_ws, "adm-" + WS_USER[admin_ws])
    order = ALL_ACCOUNTS + [admin2[1]]
    if rng.random() < 0.5:
        rng.shuffle(order)
    else:
        order.sort()
    pace = rng.uniform(15, 50)
    t1 = rng.uniform(180, 480)
    t2 = t1 + len(order) * pace * 1.2 + rng.uniform(60, 400)
    t3 = t2 + rng.uniform(120, 600)
    t4 = t3 + rng.uniform(120, 500)
    t5 = t4 + rng.uniform(90, 300)
    change = rng.choice(["account", "member", "service"])
    name = rng.choice({
        "account": ["svc-sync", "svc-sql", "svc-monitor", "helpdesk2", "svc-scan", "adm-temp", "svc-update"],
        # Accounts that otherwise do nothing in these logs.
        "member": ["dpeeters", "eclaes", "fjanssen", "tvermeer", "svc-print"],
        "service": ["WinHealthSvc", "NetSyncSvc", "TimeCheckSvc", "DiagHubSvc", "PrintCacheSvc", "CertRenewSvc"],
    }[change])
    return Details(
        foothold=foothold,
        # All of them log on to the file server on a normal day, but from their own machine.
        account=rng.choice(["svc-backup", *(WS_USER[ws] for ws in others)]),
        method=rng.choice(["service", "task", "wmi", "winrm"]), dump=rng.choice(["comsvcs", "procdump", "direct"]),
        admin=rng.choice(["adm-jreyes", admin2[1]]), admin2=admin2, change=change, name=name,
        order=tuple(order), pace=pace, starts=(t1, t2, t3, t4, t5))


def answers(d):
    """The right rows for each check in answers.json, in that order. Every spelling that counts."""
    def account(user):
        return [user, f"{NB}\\{user}", f"{user}@{DOMAIN}"]
    method = {"service": [["New service"], ["7045"]], "task": [["Scheduled task"], ["4698"]],
              "wmi": [["WMI"], ["4688", "1"]], "winrm": [["WinRM"], ["4688", "1"]]}[d.method]
    member = ["Added an account to a group"]
    names = account(d.name) + [f"CN={d.name}"]
    group = ["Domain Admins", f"{NB}\\Domain Admins"]
    change = {"account": [[["Created an account"], names], [member, names + group]],
              "member": [[member, names + group]],
              "service": [[["Installed a service"], [d.name, f"{d.name}.exe"]]]}[d.change]
    return [[[account(d.account), [d.foothold, f"{d.foothold}.{DOMAIN}", IP[d.foothold]]]],
            [method], [[account(d.admin)]], change]


class Log:
    """Collects events and builds them in the shape of the Windows channels."""

    def __init__(self):
        self.events = []
        self.label = None  # the attack's step, for what is added next

    def add(self, t, source, channel, comp, eid, **fields):
        data = {"EventID": str(eid), "Channel": channel, "Computer": f"{comp}.{DOMAIN}"}
        data.update(fields)
        self.events.append({"t": t, "source": source, "data": data} | ({"attack": self.label} if self.label else {}))

    def sec(self, t, comp, eid, **f):
        self.add(t, SECURITY, "Security", comp, eid, **f)

    def sysmon(self, t, comp, eid, **f):
        self.add(t, SYSMON, "Microsoft-Windows-Sysmon/Operational", comp, eid, **f)

    def system(self, t, comp, eid, **f):
        self.add(t, SYSTEM, "System", comp, eid, **f)

    def logon(self, t, comp, user, ltype, ip, pkg="Kerberos"):
        self.sec(t, comp, 4624, TargetUserName=user, TargetDomainName=NB, LogonType=str(ltype),
                 IpAddress=ip, AuthenticationPackageName=pkg, WorkstationName=_ws_of(ip))

    def failed(self, t, comp, user, ltype, ip, status="0xC000006D", sub="0xC000006A"):
        self.sec(t, comp, 4625, TargetUserName=user, TargetDomainName=NB, LogonType=str(ltype),
                 IpAddress=ip, Status=status, SubStatus=sub, WorkstationName=_ws_of(ip),
                 AuthenticationPackageName="NTLM")

    def proc(self, t, comp, user, image, cmd, parent, sysmon_too=True):
        who = "SYSTEM" if user == "SYSTEM" else user
        self.sec(t, comp, 4688, SubjectUserName=who, NewProcessName=image, CommandLine=cmd,
                 ParentProcessName=parent)
        if sysmon_too:
            self.sysmon(t + 0.05, comp, 1, User=f"{NB}\\{who}" if who != "SYSTEM" else
                        "NT AUTHORITY\\SYSTEM", Image=image, CommandLine=cmd, ParentImage=parent)


def _ws_of(ip):
    for name, addr in IP.items():
        if addr == ip:
            return name
    return "-"


def times(rng, start, end, mean):
    """Poisson-ish event times between start and end."""
    t = start + rng.uniform(0, mean)
    while t < end:
        yield t
        t += rng.expovariate(1.0 / mean)


def baseline(rng, log, start, end):
    for ws, user in WS_USER.items():
        ip = IP[ws]
        for t in times(rng, start, end, 5400):  # screen unlock
            log.logon(t, ws, user, 7, "-")
        for t in times(rng, start, end, 3600):  # Kerberos ticket at the DC
            log.sec(t, DC, 4768, TargetUserName=user, IpAddress=ip, Status="0x0")
        for t in times(rng, start, end, 900):  # file share on FS01
            log.logon(t, FS, user, 3, ip)
            log.sec(t + 0.2, FS, 5140, SubjectUserName=user, ShareName="\\\\*\\Shared", IpAddress=ip)
        for t in times(rng, start, end, 10800):  # a typo, then the right password
            log.failed(t, ws, user, 7, "-")
            log.logon(t + rng.uniform(8, 25), ws, user, 7, "-")
        weights = [p[0] for p in PROCS]
        for t in times(rng, start, end, 50):
            _, image, cmd, parent = rng.choices(PROCS, weights)[0]
            log.proc(t, ws, user, image, cmd, parent, sysmon_too=rng.random() < 0.5)
    # The scheduled backup job: svc-backup from BACKUP01 to the file server, hourly.
    for t in times(rng, start, end, 3600):
        log.logon(t, FS, "svc-backup", 3, IP["BACKUP01"], pkg="NTLM")
    # IT admin: adm-jreyes works on the DC from WS05 (jreyes's own workstation).
    admin_work(rng, log, start, end, "adm-jreyes", "WS05")


def admin_work(rng, log, start, end, admin, ws):
    for t in times(rng, start, end, 2400):
        log.logon(t, DC, admin, 3, IP[ws], pkg="Kerberos")
        log.sec(t + 0.1, DC, 4672, SubjectUserName=admin,
                PrivilegeList="SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege")
        image, cmd = rng.choice(ADMIN_CMDS)
        log.proc(t + rng.uniform(5, 60), DC, admin, image, cmd, SYS32 + "cmd.exe")


def attack(rng, log, d):
    """Returns the key's phase list. Offsets are seconds into the live phase."""
    attacker = IP[d.foothold]
    phases = []

    def phase(number, name, attack_id, what):
        phases.append({"offset_s": round(d.starts[number - 1]), "name": name, "attack_id": attack_id, "what": what})

    # 1. Password spray against the DC: one try per account.
    log.label = "step1"
    t = d.starts[0]
    for user in d.order:
        if user == d.account:
            log.logon(t, DC, user, 3, attacker, pkg="NTLM")
        else:
            log.failed(t, DC, user, 3, attacker)
        t += d.pace + rng.uniform(-4, 4)
    phase(1, "password spray", "T1110.003",
          f"{d.foothold} ({attacker}) tries one password per account on DC01, about every "
          f"{d.pace:.0f} s; {d.account} succeeds.")

    # 2. Remote execution on FS01, with a name made at random.
    log.label = "step2"
    t = d.starts[1]
    name = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(8))
    exe = f"C:\\Windows\\{name}.exe"
    who, parent = "SYSTEM", exe  # who the attacker's commands run as, and below which program
    port = {"service": "445", "task": "445", "wmi": "135", "winrm": "5985"}[d.method]
    log.sysmon(t - 0.5, d.foothold, 3, Image="System" if port == "445" else SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe",
               SourceIp=attacker, DestinationIp=IP[FS], DestinationPort=port)
    log.logon(t, FS, d.account, 3, attacker, pkg="NTLM")
    if port == "445":
        log.sec(t + 0.3, FS, 5140, SubjectUserName=d.account, ShareName="\\\\*\\ADMIN$", IpAddress=attacker)
    if d.method == "service":
        log.system(t + 1.0, FS, 7045, ServiceName=name, ServiceFileName=f"%SystemRoot%\\{name}.exe",
                   ServiceType="user mode service", StartType="demand start", AccountName="LocalSystem")
        log.proc(t + 2.0, FS, "SYSTEM", exe, exe, SYS32 + "services.exe")
        how = f"installs service '{name}' (event 7045) and runs commands as SYSTEM"
    elif d.method == "task":
        log.sec(t + 1.0, FS, 4698, SubjectUserName=d.account, TaskName="\\" + name, TaskContent=exe)
        log.proc(t + 2.0, FS, "SYSTEM", exe, exe, SYS32 + "svchost.exe")
        how = f"makes the scheduled task '{name}' (event 4698) and runs commands as SYSTEM"
    else:
        who = d.account
        parent = SYS32 + ("wbem\\WmiPrvSE.exe" if d.method == "wmi" else "wsmprovhost.exe")
        how = f"runs commands as {who} through {'WMI' if d.method == 'wmi' else 'WinRM'} (below {parent.split(chr(92))[-1]})"
    log.proc(t + 4.0, FS, who, SYS32 + "cmd.exe", "cmd.exe /c whoami /all", parent)
    phase(2, "remote execution", {"service": "T1021.002 / T1569.002", "task": "T1021.002 / T1053.005",
                                  "wmi": "T1047", "winrm": "T1021.006"}[d.method],
          f"{d.account} logs on to FS01 from {d.foothold} (normally from its own machine), and {how}.")

    # 3. Credential dumping from lsass.
    log.label = "step3"
    t = d.starts[2]
    image, cmd, access, dumped = {
        "comsvcs": (SYS32 + "rundll32.exe", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, "
                    "MiniDump 704 C:\\Windows\\Temp\\d.dmp full", "0x1fffff", "C:\\Windows\\Temp\\d.dmp"),
        "procdump": ("C:\\Windows\\Temp\\pd64.exe", "pd64.exe -accepteula -ma lsass.exe C:\\Windows\\Temp\\report.dmp",
                     "0x1fffff", "C:\\Windows\\Temp\\report.dmp"),
        "direct": (f"C:\\Windows\\Temp\\{name[:4]}.exe", f"{name[:4]}.exe", "0x1010", None),
    }[d.dump]
    log.proc(t, FS, who, image, cmd, SYS32 + "cmd.exe")
    log.sysmon(t + 0.4, FS, 10, SourceImage=image, TargetImage="C:\\Windows\\System32\\lsass.exe",
               GrantedAccess=access)
    if dumped:
        log.sysmon(t + 1.2, FS, 11, Image=image, TargetFilename=dumped)
    phase(3, "credential dumping", "T1003.001",
          f"{image.split(chr(92))[-1]} reads lsass on FS01 (Sysmon 10, access {access}"
          + (f"; Sysmon 11 shows the dump file {dumped})." if dumped else "; no dump file)."))

    # 4. The stolen domain admin logs on to the DC from the file server and looks around.
    log.label = "step4"
    t = d.starts[3]
    log.logon(t, DC, d.admin, 3, IP[FS], pkg="NTLM")
    log.sec(t + 0.1, DC, 4672, SubjectUserName=d.admin,
            PrivilegeList="SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege")
    log.proc(t + 20, DC, d.admin, SYS32 + "net.exe", 'net.exe group "Domain Admins" /domain', SYS32 + "cmd.exe")
    log.proc(t + 35, DC, d.admin, SYS32 + "nltest.exe", "nltest.exe /dclist:corp.lab", SYS32 + "cmd.exe")
    phase(4, "domain admin from an unusual host", "T1078.002 / T1087.002",
          f"{d.admin} logs on to DC01 from FS01 (normally only from the admin's own workstation). The same net "
          "group command is routine from there, so the source host is what separates it.")

    # 5. Persistence on the DC.
    log.label = "step5"
    t = d.starts[4]
    if d.change == "service":
        log.system(t, DC, 7045, ServiceName=d.name, ServiceFileName=f"C:\\ProgramData\\{d.name}.exe",
                   ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem")
        phase(5, "new service on the DC", "T1543.003",
              f"The service {d.name} is installed on DC01 and starts with the machine (7045).")
    else:
        if d.change == "account":
            log.sec(t, DC, 4720, SubjectUserName=d.admin, TargetUserName=d.name)
            log.sec(t + 3, DC, 4724, SubjectUserName=d.admin, TargetUserName=d.name)
        log.sec(t + 6, DC, 4728, SubjectUserName=d.admin, MemberName=f"CN={d.name}", TargetUserName="Domain Admins")
        phase(5, "new domain admin", "T1136.002" if d.change == "account" else "T1098.007",
              f"{d.name} is {'created and ' if d.change == 'account' else ''}added to Domain Admins by {d.admin} "
              f"({'4720, 4724, ' if d.change == 'account' else ''}4728).")
    log.label = None
    return phases


def benign_extras(log, start):
    # A vendor agent installs a service on the file server: 7045 is not always an attack.
    log.system(start + 3600, FS, 7045, ServiceName="BackupAgentSvc",
               ServiceFileName='"C:\\Program Files\\BackupAgent\\agent.exe"',
               ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem")


def lookalikes(rng, log, start, end, d):
    """Harmless, but close to what the attack can do, so no event ID is an answer by itself."""
    admin_work(rng, log, start, end, d.admin2[1], d.admin2[0])
    t = rng.uniform(start + 600, -600)  # the backup agent makes its task
    log.sec(t, FS, 4698, SubjectUserName="svc-backup", TaskName="\\BackupAgent\\Verify",
            TaskContent="C:\\Program Files\\BackupAgent\\agent.exe")
    for t in times(rng, start, end, 7200):  # inventory over WMI
        log.proc(t, FS, "SYSTEM", SYS32 + "cmd.exe", "cmd.exe /c ver", SYS32 + "wbem\\WmiPrvSE.exe")
    for t in times(rng, start, end, 9000):  # an admin at work on the file server
        log.logon(t, FS, "adm-jreyes", 3, IP["WS05"])
        log.proc(t + 3, FS, "adm-jreyes", SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe",
                 "powershell.exe Get-SmbShare", SYS32 + "wsmprovhost.exe")
    for t in times(rng, start, end, 3600):  # the virus scanner looks at lsass too
        log.sysmon(t, rng.choice([FS, DC]), 10, SourceImage="C:\\Program Files\\Windows Defender\\MsMpEng.exe",
                   TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")
    t = rng.uniform(start + 600, -600)  # a new colleague
    for i, eid in enumerate((4720, 4724)):
        log.sec(t + 4 * i, DC, eid, SubjectUserName="adm-jreyes", TargetUserName="lmaes")
    log.sec(t + 9, DC, 4728, SubjectUserName="adm-jreyes", MemberName="CN=lmaes", TargetUserName="Sales")


def generate(rng, history_s, live_s, d=REFERENCE):
    log = Log()
    start = -float(history_s)
    baseline(rng, log, start, float(live_s))
    benign_extras(log, start)
    phases = attack(rng, log, d)
    if d.admin2:
        lookalikes(rng, log, start, float(live_s), d)
    key = {
        "scenario": "win-lateral",
        "note": "offset_s is seconds into the live phase at speed 1; divide by the replay speed.",
        "hosts": IP,
        "attacker_foothold": f"{d.foothold} ({IP[d.foothold]}), user {WS_USER[d.foothold]}",
        "phases": phases,
        "benign_lookalikes": [
            "svc-backup logs on to FS01 every hour from BACKUP01 (10.20.0.50)",
            "adm-jreyes logs on to DC01 from WS05 and runs net group 'Domain Admins' there",
            "BackupAgentSvc service install (7045) on FS01 in the history",
            "single failed logon followed by a success for every user (typos)",
        ] + ([
            f"{d.admin2[1]} does the same admin work from {d.admin2[0]}",
            "the backup agent makes a scheduled task on FS01 (4698), inventory runs cmd through WMI there",
            "adm-jreyes uses WinRM on FS01 from WS05",
            "the virus scanner opens lsass (Sysmon 10, 0x1010)",
            "adm-jreyes creates lmaes and adds the account to Sales",
        ] if d.admin2 else []),
        "useful_detections": [
            "4625 from one source against many different accounts in a few minutes",
            "4624 type 3 for an account from a host that is not its usual one",
            "a service (7045) or task (4698) with a random name, or cmd below WmiPrvSE or wsmprovhost",
            "Sysmon 10 with TargetImage lsass.exe from a program that is not the virus scanner",
            "adm-* account logon on the DC from a server instead of an admin workstation",
            "4728 to Domain Admins, or a new service on the DC",
        ],
    }
    return log.events, key
