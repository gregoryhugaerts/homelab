"""Send Suricata's alerts to the lab host (modules/platform/sensor.nix). Stdlib only.

usage: ship_alerts.py <log dir> <state file> <url>

Suricata writes one eve-<date>.json per day. How far each file was sent is kept in the
state file, and only moves after the SIEM has stored the lines. So nothing is lost while
the lab host is off, and at worst a batch arrives twice. Without a state file it begins
with what comes next: older alerts were not meant for the lab.
"""
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

INTERVAL = 5
BATCH = 200
MAX_READ = 1024 * 1024


def load(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def save(path, state):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    os.replace(tmp, path)


def read_new(path, offset):
    """Return (lines, new offset): at most BATCH lines, and only complete ones."""
    with path.open("rb") as fh:
        if fh.seek(0, os.SEEK_END) < offset:
            offset = 0  # the file was replaced
        fh.seek(offset)
        chunk = fh.read(MAX_READ)
    lines = chunk.splitlines(keepends=True)[:BATCH]
    if lines and not lines[-1].endswith(b"\n"):
        lines.pop()
    return lines, offset + sum(map(len, lines))


def parse(lines):
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except ValueError:
            print(f"skipped a broken line: {line[:80]!r}", file=sys.stderr)
    return events


def send(url, events):
    req = urllib.request.Request(url, data=json.dumps(events).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30):
        pass


def run_once(log_dir, state_file, url):
    paths = sorted(log_dir.glob("eve-*.json"))
    if not state_file.exists():
        save(state_file, {p.name: p.stat().st_size for p in paths})
    state = {name: at for name, at in load(state_file).items() if (log_dir / name).exists()}
    for path in paths:
        while True:
            lines, offset = read_new(path, state.get(path.name, 0))
            if not lines:
                break
            events = parse(lines)
            if events:
                send(url, events)
            state[path.name] = offset
            save(state_file, state)


def main():
    log_dir, state_file, url = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    failing = False
    while True:
        try:
            run_once(log_dir, state_file, url)
            if failing:
                print("sending works again", flush=True)
            failing = False
        except OSError as exc:  # includes urllib's errors
            if not failing:  # once, not every few seconds while the lab host is off
                print(f"cannot send, will keep trying: {exc}", file=sys.stderr, flush=True)
            failing = True
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
