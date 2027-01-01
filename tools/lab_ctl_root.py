#!/usr/bin/env python3
"""Root-side helper for lab-ctl (the web interface).

The web service runs as an unprivileged user and may call this program through sudo,
one fixed subcommand at a time (see modules/platform/ctl.nix). Everything the web side
sends is untrusted: this program validates every argument itself.

  status                      JSON: scenario, lab, units, scenarios, saved states, switch, replay
  log                         JSON: state and last lines of the switch unit
  unit <start|stop|restart> <unit>   unit must be in the allowlist from the config
  lab <start|stop>            the whole current lab; a stopped lab stays off after a reboot
  switch <scenario>           start nixos-rebuild switch as the transient unit lab-switch
  wipe <scenario> [stopped]   delete the saved state of one scenario; with "stopped" the
                              current lab is not started again afterwards

A stopped lab is a file <stoppedDir>/<scenario>. The lab's units have a condition on it
(modules/platform/ctl.nix), so neither a boot nor a rebuild starts them.

Output is one JSON object. Exit code 0 on success, 1 on a refusal or failure.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

CONF = "/etc/lab-ctl/conf.json"
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
ACTIONS = ("start", "stop", "restart")
SWITCH_UNIT = "lab-switch.service"
REPLAY_UNIT = "lab-replay.service"


class Refused(Exception):
    pass


def run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def systemctl(c, *args, timeout=120):
    return run([c["systemctl"], *args], timeout=timeout)


def scenarios(c):
    d = os.path.join(c["flakeDir"], "scenarios")
    try:
        names = os.listdir(d)
    except OSError:
        return []
    return sorted(n for n in names if NAME.match(n) and os.path.isdir(os.path.join(d, n)))


def states(c):
    d = c["stateRoot"]
    try:
        names = os.listdir(d)
    except OSError:
        return []
    out = []
    for n in sorted(names):
        p = os.path.join(d, n)
        if NAME.match(n) and os.path.isdir(p) and not os.path.islink(p):
            out.append(n)
    return out


def switch_state(c):
    r = systemctl(c, "show", SWITCH_UNIT, "-p", "LoadState", "-p", "ActiveState",
                  "-p", "Result", "-p", "ExecMainStatus")
    d = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    loaded = d.get("LoadState") == "loaded"
    active = d.get("ActiveState") in ("active", "activating")
    return {
        "ran": loaded,
        "active": active,
        "result": d.get("Result", "") if loaded else "",
        "exit": d.get("ExecMainStatus", "") if loaded else "",
    }


def require_idle(c):
    if switch_state(c)["active"]:
        raise Refused("a scenario switch is running")


def stopped_file(c, scenario):
    return os.path.join(c["stoppedDir"], scenario)


def is_stopped(c, scenario):
    return os.path.exists(stopped_file(c, scenario))


def mark_stopped(c, scenario):
    os.makedirs(c["stoppedDir"], mode=0o755, exist_ok=True)
    with open(stopped_file(c, scenario), "w"):
        pass


def each_unit(c, action):
    """Start or stop all units in order. Tries every one, returns the error messages."""
    errors = []
    if action == "start":
        # A unit that failed too often in a row otherwise refuses to start.
        systemctl(c, "reset-failed", *c["units"])
    for u in (reversed(c["units"]) if action == "stop" else c["units"]):
        try:
            r = systemctl(c, action, u)
        except subprocess.TimeoutExpired:
            errors.append("%s: %s takes too long" % (u, action))
            continue
        if r.returncode != 0:
            errors.append("%s: %s" % (u, (r.stderr or r.stdout).strip() or "systemctl failed"))
    return errors


def replay_status(c, active):
    """How far the replay is. `active` is the state of its unit; None if there is no replay.

    phase: new, starting, history, live, late (events are overdue after a pause), finished,
    stopped or failed. The unit restarts by itself after an error, and is "activating"
    only while it waits to do so.
    """
    if active is None:
        return None
    try:
        with open(c["replayState"]) as f:
            s = json.load(f)
        sent = int(s.get("sent", 0))
        total = int(s["total"]) if "total" in s else None
        history = int(s.get("history", 0))
        live = float(s.get("liveSeconds", 0))
        anchor = float(s["anchor"]) if "anchor" in s else None
        ready = bool(s.get("ready", True))
    except (OSError, ValueError, TypeError, AttributeError):
        sent, total, history, live, anchor, ready = 0, None, 0, 0.0, None, False
    end = anchor + live if anchor is not None else None
    if total is not None and sent >= total:
        phase = "finished"
    elif active in ("failed", "activating"):
        phase = "failed"
    elif active != "active":
        phase = "stopped" if sent else "new"
    elif not ready or end is None:
        phase = "starting"
    elif sent < history:
        phase = "history"
    else:
        phase = "live" if time.time() <= end else "late"
    return {"phase": phase, "sent": sent, "total": total, "history": history,
            "liveSeconds": live, "start": anchor, "end": end}


def cmd_status(c, args):
    if args:
        raise Refused("usage: status")
    units = []
    for u in c["units"]:
        units.append({"unit": u, "active": systemctl(c, "is-active", u).stdout.strip()})
    active = {u["unit"]: u["active"] for u in units}
    replay = replay_status(c, active.get(REPLAY_UNIT))
    # A finished replay has exited, which is fine: the lab is still complete.
    needed = [a for u, a in active.items()
              if not (u == REPLAY_UNIT and replay["phase"] == "finished")]
    return {
        "scenario": c["scenario"],
        "lab": {
            "stopped": is_stopped(c, c["scenario"]),
            "running": any(a not in ("inactive", "failed") for a in active.values()),
            "complete": all(a == "active" for a in needed),
        },
        "stoppedLabs": [n for n in scenarios(c) if is_stopped(c, n)],
        "units": units,
        "scenarios": scenarios(c),
        "states": states(c),
        "switch": switch_state(c),
        "replay": replay,
    }


def cmd_log(c, args):
    if args:
        raise Refused("usage: log")
    r = run([c["journalctl"], "-u", SWITCH_UNIT, "--no-pager", "-o", "cat", "-n", "300"])
    return {"switch": switch_state(c), "log": r.stdout[-20000:]}


def cmd_unit(c, args):
    if len(args) != 2:
        raise Refused("usage: unit <start|stop|restart> <unit>")
    action, unit = args
    if action not in ACTIONS:
        raise Refused("action not allowed")
    if unit not in c["units"]:
        raise Refused("unit not in the allowlist")
    require_idle(c)
    # systemd would skip the start without an error, because of the condition on the unit.
    if action != "stop" and is_stopped(c, c["scenario"]):
        raise Refused("the lab is stopped, start the lab first")
    r = systemctl(c, action, unit)
    if r.returncode != 0:
        raise Refused((r.stderr or r.stdout).strip() or "systemctl failed")
    return {"ok": True}


def cmd_lab(c, args):
    if args not in (["start"], ["stop"]):
        raise Refused("usage: lab <start|stop>")
    (action,) = args
    require_idle(c)
    if action == "stop":
        mark_stopped(c, c["scenario"])  # first, so nothing can bring a unit back
    else:
        try:
            os.remove(stopped_file(c, c["scenario"]))
        except FileNotFoundError:
            pass
    errors = each_unit(c, action)
    if errors:
        raise Refused("; ".join(errors))
    return {"ok": True}


def cmd_switch(c, args):
    if len(args) != 1:
        raise Refused("usage: switch <scenario>")
    (scenario,) = args
    if not NAME.match(scenario) or scenario not in scenarios(c):
        raise Refused("unknown scenario")
    require_idle(c)
    systemctl(c, "reset-failed", SWITCH_UNIT)
    flake = "path:%s#%s-%s" % (c["flakeDir"], c["host"], scenario)
    r = run([
        c["systemdRun"], "--unit=lab-switch",
        "--description=lab-ctl scenario switch",
        "--setenv=PATH=" + c["path"],
        c["rebuild"], "switch", "--flake", flake,
    ])
    if r.returncode != 0:
        raise Refused((r.stderr or r.stdout).strip() or "systemd-run failed")
    return {"ok": True, "flake": flake}


def remove_contents(path, keep=()):
    """Empty a directory without following symlinks. Mount points stay (EBUSY is counted).

    The directories in `keep` are emptied but not removed themselves.
    """
    left = []

    def note(func, p, exc):
        left.append(p)

    for entry in os.listdir(path):
        full = os.path.join(path, entry)
        if (os.path.isdir(full) and not os.path.islink(full)
                and any(k == full or k.startswith(full + os.sep) for k in keep)):
            left += remove_contents(full, keep)
            continue
        if os.path.islink(full) or not os.path.isdir(full):
            try:
                os.remove(full)
            except OSError:
                left.append(full)
            continue
        try:
            shutil.rmtree(full, onexc=lambda f, p, e: note(f, p, e))
        except TypeError:  # Python before 3.12
            shutil.rmtree(full, onerror=lambda f, p, e: note(f, p, e))
    return left


def cmd_wipe(c, args):
    if len(args) not in (1, 2) or args[1:] not in ([], ["stopped"]):
        raise Refused("usage: wipe <scenario> [stopped]")
    scenario = args[0]
    if not NAME.match(scenario) or scenario not in states(c):
        raise Refused("no saved state for that scenario")
    require_idle(c)
    root = os.path.realpath(c["stateRoot"])
    path = os.path.realpath(os.path.join(root, scenario))
    if os.path.dirname(path) != root:
        raise Refused("state path escapes the state root")
    current = scenario == c["scenario"]
    if args[1:] and not current:
        raise Refused("only the current lab can be left stopped")
    keep = ()
    if current:
        if args[1:]:
            mark_stopped(c, scenario)
        errors = each_unit(c, "stop")
        if errors:
            raise Refused("nothing wiped, could not stop the lab: " + "; ".join(errors))
        # These are bind-mounted into the running system. Removing one leaves the mount on a
        # deleted directory, and nothing can write there until the next reboot.
        keep = [os.path.join(path, d.lstrip("/")) for d in c["stateDirs"]]
    # Container roots contain immutable directories (var/empty); clear the flag first.
    run([c["chattr"], "-R", "-i", path])
    left = remove_contents(path, keep)
    stopped = is_stopped(c, scenario)
    if current:
        # A lab that was already stopped stays stopped.
        errors = [] if stopped else each_unit(c, "start")
        if errors:
            raise Refused("wiped, but not everything started: " + "; ".join(errors))
    else:
        try:
            os.rmdir(path)
        except OSError:
            pass
    return {"ok": True, "current": current, "stopped": stopped, "leftInPlace": len(left)}


COMMANDS = {
    "status": cmd_status,
    "log": cmd_log,
    "unit": cmd_unit,
    "lab": cmd_lab,
    "switch": cmd_switch,
    "wipe": cmd_wipe,
}


def main(argv, conf_path=CONF):
    try:
        if not argv or argv[0] not in COMMANDS:
            raise Refused("unknown command")
        with open(conf_path) as f:
            c = json.load(f)
        out = COMMANDS[argv[0]](c, argv[1:])
        print(json.dumps(out))
        return 0
    except Refused as e:
        print(json.dumps({"error": str(e)}))
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(json.dumps({"error": "%s: %s" % (type(e).__name__, e)}))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
