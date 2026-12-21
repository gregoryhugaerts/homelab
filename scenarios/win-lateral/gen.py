"""Log generator for scenario win-lateral (see README.org, which holds the spoilers).

A small Windows domain (corp.lab): one DC, one file server, five workstations.
History: a normal working day. Live phase: password spray from WS03, a service-based
remote execution on the file server, credential dumping, then a domain admin logon
and a new privileged account on the DC. Background activity keeps going throughout.

Pure functions of the random generator: the same seed gives the same logs.
Event IDs are strings, so the SIEM query is  data.EventID = "4625".
"""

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


class Log:
    """Collects events and builds them in the shape of the Windows channels."""

    def __init__(self):
        self.events = []

    def add(self, t, source, channel, comp, eid, **fields):
        data = {"EventID": str(eid), "Channel": channel, "Computer": f"{comp}.{DOMAIN}"}
        data.update(fields)
        self.events.append({"t": t, "source": source, "data": data})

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
    for t in times(rng, start, end, 2400):
        log.logon(t, DC, "adm-jreyes", 3, IP["WS05"], pkg="Kerberos")
        log.sec(t + 0.1, DC, 4672, SubjectUserName="adm-jreyes",
                PrivilegeList="SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege")
        image, cmd = rng.choice(ADMIN_CMDS)
        log.proc(t + rng.uniform(5, 60), DC, "adm-jreyes", image, cmd, SYS32 + "cmd.exe")


def attack(rng, log, live):
    """Returns the key's phase list. Offsets are seconds into the live phase."""
    attacker = IP["WS03"]
    phases = []

    # 1. Password spray from WS03 against the DC: one try per account, alphabetical.
    t = 300.0
    for user in ALL_ACCOUNTS:
        if user == "svc-backup":
            log.logon(t, DC, user, 3, attacker, pkg="NTLM")
        else:
            log.failed(t, DC, user, 3, attacker)
        t += 38 + rng.uniform(-4, 4)
    phases.append({"offset_s": 300, "name": "password spray",
                   "attack_id": "T1110.003",
                   "what": "WS03 (10.20.0.33) tries one password per account on DC01, in "
                           "alphabetical order, about every 38 s; svc-backup succeeds."})

    # 2. Remote execution on FS01 through a new service named at random.
    t = 1200.0
    name = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(8))
    exe = f"C:\\Windows\\{name}.exe"
    log.sysmon(t - 0.5, "WS03", 3, Image="System", SourceIp=attacker, DestinationIp=IP[FS],
               DestinationPort="445")
    log.logon(t, FS, "svc-backup", 3, attacker, pkg="NTLM")
    log.sec(t + 0.3, FS, 5140, SubjectUserName="svc-backup", ShareName="\\\\*\\ADMIN$",
            IpAddress=attacker)
    log.system(t + 1.0, FS, 7045, ServiceName=name, ServiceFileName=f"%SystemRoot%\\{name}.exe",
               ServiceType="user mode service", StartType="demand start", AccountName="LocalSystem")
    log.proc(t + 2.0, FS, "SYSTEM", exe, exe, SYS32 + "services.exe")
    log.proc(t + 4.0, FS, "SYSTEM", SYS32 + "cmd.exe", "cmd.exe /c whoami /all", exe)
    phases.append({"offset_s": 1200, "name": "remote execution via service",
                   "attack_id": "T1021.002 / T1569.002",
                   "what": f"svc-backup logs on to FS01 from WS03 (its job normally runs from "
                           f"BACKUP01), touches ADMIN$, installs service '{name}' (event 7045) "
                           f"and runs commands as SYSTEM."})

    # 3. Credential dumping from lsass.
    t = 1680.0
    dump = (SYS32 + "rundll32.exe", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, "
            "MiniDump 704 C:\\Windows\\Temp\\d.dmp full")
    log.proc(t, FS, "SYSTEM", dump[0], dump[1], SYS32 + "cmd.exe")
    log.sysmon(t + 0.4, FS, 10, SourceImage=dump[0], TargetImage="C:\\Windows\\System32\\lsass.exe",
               GrantedAccess="0x1fffff")
    log.sysmon(t + 1.2, FS, 11, Image=dump[0], TargetFilename="C:\\Windows\\Temp\\d.dmp")
    phases.append({"offset_s": 1680, "name": "credential dumping",
                   "attack_id": "T1003.001",
                   "what": "rundll32 loads comsvcs.dll MiniDump against lsass on FS01 "
                           "(Sysmon 10 shows the lsass access, Sysmon 11 the dump file)."})

    # 4. The stolen domain admin logs on to the DC from the file server and looks around.
    t = 2400.0
    log.logon(t, DC, "adm-jreyes", 3, IP[FS], pkg="NTLM")
    log.sec(t + 0.1, DC, 4672, SubjectUserName="adm-jreyes",
            PrivilegeList="SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege")
    log.proc(t + 20, DC, "adm-jreyes", SYS32 + "net.exe", 'net.exe group "Domain Admins" /domain',
             SYS32 + "cmd.exe")
    log.proc(t + 35, DC, "adm-jreyes", SYS32 + "nltest.exe", "nltest.exe /dclist:corp.lab",
             SYS32 + "cmd.exe")
    phases.append({"offset_s": 2400, "name": "domain admin from an unusual host",
                   "attack_id": "T1078.002 / T1087.002",
                   "what": "adm-jreyes logs on to DC01 from FS01 (normally only from WS05). "
                           "The same net group command is routine from WS05, so the source "
                           "host is what separates it."})

    # 5. Persistence: a new domain admin.
    t = 2760.0
    log.sec(t, DC, 4720, SubjectUserName="adm-jreyes", TargetUserName="svc-sync")
    log.sec(t + 3, DC, 4724, SubjectUserName="adm-jreyes", TargetUserName="svc-sync")
    log.sec(t + 6, DC, 4728, SubjectUserName="adm-jreyes", MemberName="CN=svc-sync",
            TargetUserName="Domain Admins")
    phases.append({"offset_s": 2760, "name": "new privileged account",
                   "attack_id": "T1136.002",
                   "what": "svc-sync is created and added to Domain Admins by adm-jreyes "
                           "(4720, 4724, 4728)."})
    return phases


def benign_extras(log, start):
    # A vendor agent installs a service on the file server: 7045 is not always an attack.
    log.system(start + 3600, FS, 7045, ServiceName="BackupAgentSvc",
               ServiceFileName='"C:\\Program Files\\BackupAgent\\agent.exe"',
               ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem")


def generate(rng, history_s, live_s):
    log = Log()
    start = -float(history_s)
    baseline(rng, log, start, float(live_s))
    benign_extras(log, start)
    phases = attack(rng, log, live_s)
    key = {
        "scenario": "win-lateral",
        "note": "offset_s is seconds into the live phase at speed 1; divide by the replay speed.",
        "hosts": IP,
        "attacker_foothold": "WS03 (10.20.0.33), user mdekker",
        "phases": phases,
        "benign_lookalikes": [
            "svc-backup logs on to FS01 every hour from BACKUP01 (10.20.0.50)",
            "adm-jreyes logs on to DC01 from WS05 and runs net group 'Domain Admins' there",
            "BackupAgentSvc service install (7045) on FS01 in the history",
            "single failed logon followed by a success for every user (typos)",
        ],
        "useful_detections": [
            "4625 from one source against many different accounts in a few minutes",
            "4624 type 3 for a service account from a host that is not its usual one",
            "7045 with a random service name, followed by cmd as SYSTEM",
            "Sysmon 10 with TargetImage lsass.exe, or comsvcs.dll MiniDump on a command line",
            "adm-* account logon on the DC from a server instead of an admin workstation",
            "4720 then 4728 to Domain Admins by the same account within seconds",
        ],
    }
    return log.events, key
