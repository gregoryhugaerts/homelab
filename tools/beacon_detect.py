#!/usr/bin/env python3
"""Find beaconing in web-proxy events stored in mini-siem. Stdlib only.

Works on the proxy log of the beaconing scenario (fields client, host, bytes_in,
ua, uri; the older nginx field names remote_addr and bytes also work).
Groups events by (client, destination host), measures how regular the gaps
between requests are, and ranks the pairs. Regularity is the coefficient of
variation (CV = stdev / mean) of the inter-arrival times: human browsing is
bursty (CV near 1), a beacon with jitter is tight (CV about 0.1-0.3), and a
fixed timer is almost zero. Low CV alone is not proof: benign pollers look the
same, so the report also shows how many clients talk to the destination and how
constant the response size is. Use --allow to suppress known-good destinations.

Needs the SIEM API key and the lab-service login, which only root can read
(/persist/siem), so run it through the lab-beacon-detect command.

  beacon_detect.py [--url URL] [--prefix lab-bcn-proxy] [--min-events 8] [--max-cv 0.35]
                   [--allow gw.acme-rmm.example,...]

It only looks at timing, so it is expected to miss a beacon that sleeps long or
jitters widely, and to flag legitimate pollers. That is the point of the exercise.
"""
import argparse
import json
import os
import statistics
import sys
import urllib.error
from collections import defaultdict
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import siemclient  # noqa: E402  (API key and login, see siemclient.py)


def fetch_events(client, prefix):
    sources = [s for s in client.request("GET", "/sources", auth=True) if s["name"].startswith(prefix)]
    events = []
    for src in sources:
        events += client.search(f"source = {src['id']}")
    return events


def analyse(events, min_events=8, max_cv=0.35, allow=()):
    """Return one dict per (client, host) pair, most regular first."""
    groups = defaultdict(list)
    clients_per_host = defaultdict(set)
    for ev in events:
        d = ev.get("data") or {}
        client, host = d.get("client") or d.get("remote_addr"), d.get("host")
        if not client or not host:
            continue
        clients_per_host[host].add(client)
        groups[(client, host)].append((datetime.fromisoformat(ev["timestamp"]), d))
    rows = []
    for (client, host), items in groups.items():
        if host in allow or len(items) < min_events:
            continue
        items.sort(key=lambda x: x[0])
        gaps = [(b[0] - a[0]).total_seconds() for a, b in zip(items, items[1:])]
        mean = statistics.fmean(gaps)
        if mean <= 0:
            continue
        cv = statistics.pstdev(gaps) / mean
        sizes = {d.get("bytes_in", d.get("bytes")) for _, d in items}
        rows.append({
            "client": client, "host": host, "events": len(items),
            "median_gap": round(statistics.median(gaps), 1),
            "cv": round(cv, 3),
            "const_size": len(sizes) == 1,
            "uris": len({d.get("uri", "").split("?")[0] for _, d in items}),
            "clients_on_host": len(clients_per_host[host]),
            "ua": next(iter({d.get("ua") for _, d in items})),
            "periodic": cv <= max_cv,
        })
    return sorted(rows, key=lambda r: r["cv"])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--url", default=os.environ.get("MINI_SIEM_API_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--prefix", default="lab-bcn-proxy", help="only sources whose name starts with this")
    ap.add_argument("--min-events", type=int, default=8)
    ap.add_argument("--max-cv", type=float, default=0.35)
    ap.add_argument("--allow", default="", help="comma-separated destination hosts to ignore")
    args = ap.parse_args()
    allow = {h for h in args.allow.split(",") if h}
    events = fetch_events(siemclient.Client(args.url), args.prefix)
    rows = analyse(events, args.min_events, args.max_cv, allow)
    print(f"{len(events)} events, {len(rows)} client/destination pairs with >= {args.min_events} requests\n")
    print(f"{'client':<14}{'destination':<34}{'n':>5}{'gap(s)':>9}{'cv':>7}  {'size':<6}{'clients':>8}  verdict")
    for r in rows:
        verdict = "PERIODIC" if r["periodic"] else "-"
        print(f"{r['client']:<14}{r['host']:<34}{r['events']:>5}{r['median_gap']:>9}{r['cv']:>7}  "
              f"{'const' if r['const_size'] else 'varies':<6}{r['clients_on_host']:>8}  {verdict}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except urllib.error.HTTPError as exc:
        sys.exit(f"beacon_detect: SIEM answered {exc.code}: check the API key and the lab-service login")
    except (urllib.error.URLError, OSError) as exc:
        sys.exit(f"beacon_detect: {exc}")
