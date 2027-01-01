#!/usr/bin/env python3
"""One run of a generated scenario, made from its seed. Stdlib only.

  lab_run.py scenarios/beaconing/gen.py --seed 7 --out run.json    write a run, no lab needed

replay.py uses the same code, so a run made here is exactly what a lab with that seed gets.
SPOILERS: the file holds the answers, so only its owner can read it.

Generator contract (scenarios/<name>/gen.py):
  generate(rng, history_s, live_s) -> (events, key)
      events are dicts {"t": seconds from the scenario's start (negative = the past),
      "source": name, "data": {...}}. An event of the attack may also have "attack", the name
      of its part. It never goes to the SIEM. key is any JSON-able answer key.
  details(seed), answers(details)
      Optional, for a scenario that differs per seed. details picks what varies, and generate
      gets the result as a fourth argument. answers gives the accepted rows for each check in
      answers.json, in the same order (format: answer_check.py).
  ATTACKS
      Optional: what each "attack" label stands for, {label: description}. Shown to a player who
      asks what a rule missed (practice.py).
"""
import argparse
import importlib.util
import json
import os
import random


def load_generator(path):
    spec = importlib.util.spec_from_file_location("lab_generator", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_run(generator, seed, history_s, live_s):
    """{"seed", "events" in order of time, "key", "answers" (None if the same for every seed),
    "names" of the attacks}"""
    mod = load_generator(generator)
    rng, answers = random.Random(seed), None
    if hasattr(mod, "details"):
        details = mod.details(seed)
        events, key = mod.generate(rng, history_s, live_s, details)
        answers = mod.answers(details)
    else:
        events, key = mod.generate(rng, history_s, live_s)
    events.sort(key=lambda e: e["t"])  # stable, so the order is the same every time
    return {"seed": seed, "events": events, "key": dict(key, seed=seed), "answers": answers,
            "names": getattr(mod, "ATTACKS", {})}


def write_private(path, obj, group=None, indent=None):
    """Replace a JSON file that only its owner, and the group (a gid) if given, can read."""
    tmp = path + ".tmp"
    try:
        os.remove(tmp)
    except FileNotFoundError:
        pass
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as fh:
        json.dump(obj, fh, indent=indent)
        if group is not None:
            os.fchown(fh.fileno(), -1, group)
            os.fchmod(fh.fileno(), 0o640)
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("generator")
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--history-minutes", type=int, default=480)
    ap.add_argument("--live-minutes", type=int, default=50)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    run = make_run(a.generator, a.seed, a.history_minutes * 60, a.live_minutes * 60)
    write_private(a.out, run)
    print(f"{len(run['events'])} events, {sum('attack' in e for e in run['events'])} of the attack: {a.out}")


if __name__ == "__main__":
    main()
