#!/usr/bin/env python3
"""Ship JSON-lines logs from lab containers to mini-siem.

Run periodically (systemd timer, modules/shipper.nix). Stdlib only.

Config (JSON file, argv[1]):
  url        mini-siem base URL
  stateFile  where offsets are kept
  sources    [{name, type, description, container, path}], path is the host path
             of a file holding one JSON object per line. A "ts" field (epoch
             seconds, as nginx $msec) becomes the event timestamp.

Offsets only move after a successful POST, so a mini-siem outage means a retry,
not a gap. A partial last line is left for the next run. If a file shrinks or
changes inode (log rotation, scenario teardown) it is read again from the start.
"""
import json
import os
import sys
import urllib.error
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import siemclient  # noqa: E402  (API key and login, see siemclient.py)

BATCH = 500
MAX_READ = 5 * 1024 * 1024


def load_state(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"offsets": {}}


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


def source_ids(client, wanted):
    """Map source name -> id, creating missing ones. Looked up each run so a
    reset mini-siem database does not leave stale ids behind."""
    existing = {s["name"]: s["id"] for s in client.request("GET", "/sources", auth=True)}
    for src in wanted:
        if src["name"] not in existing:
            created = client.request("POST", "/sources", {
                "name": src["name"], "type": src["type"],
                "description": src.get("description"),
            })
            existing[src["name"]] = created["id"]
    return existing


def read_new(path, saved):
    """Return (lines, new_saved). Only complete lines are returned."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return [], saved
    offset = saved.get("offset", 0)
    if saved.get("inode") != st.st_ino or st.st_size < offset:
        offset = 0
    with open(path, "rb") as fh:
        fh.seek(offset)
        chunk = fh.read(MAX_READ)
    end = chunk.rfind(b"\n")
    if end < 0:
        return [], {"inode": st.st_ino, "offset": offset}
    lines = chunk[: end + 1].decode("utf-8", "replace").splitlines()
    return lines, {"inode": st.st_ino, "offset": offset + end + 1}


def to_event(line, source_id, container):
    try:
        data = json.loads(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    ts = data.pop("ts", None)
    try:
        when = datetime.fromtimestamp(float(ts), timezone.utc)
    except (TypeError, ValueError):
        when = datetime.now(timezone.utc)
    data["container"] = container
    return {
        "timestamp": when.replace(tzinfo=None).isoformat(),
        "source": source_id,
        "data": data,
    }


def main(config_path):
    with open(config_path) as fh:
        cfg = json.load(fh)
    client = siemclient.Client(cfg["url"], timeout=15)
    state = load_state(cfg["stateFile"])
    offsets = state.setdefault("offsets", {})
    ids = source_ids(client, cfg["sources"])
    total = 0
    for src in cfg["sources"]:
        lines, new_saved = read_new(src["path"], offsets.get(src["path"], {}))
        events = [e for e in (to_event(l, ids[src["name"]], src["container"]) for l in lines) if e]
        for i in range(0, len(events), BATCH):
            client.request("POST", "/events", events[i:i + BATCH])
        offsets[src["path"]] = new_saved
        save_state(cfg["stateFile"], state)  # after each source, so a later failure keeps progress
        total += len(events)
    print(f"shipped {total} events")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (urllib.error.URLError, OSError) as exc:
        print(f"lab-shipper: {exc}", file=sys.stderr)
        sys.exit(1)
