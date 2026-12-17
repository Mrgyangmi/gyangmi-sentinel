"""Small, repeatable throughput check for a lab installation (standard library only).

What it does:
1. Signs in with an administrator account and creates a log source "benchmark-<time>".
2. Sends N synthetic Linux authentication lines (labelled ``synthetic=true``, documentation IP
   range 192.0.2.0/24, successful logins only so no alerts are raised) in batches.
3. Runs the same event search several times and reports the median and slowest time.

It measures this machine and this configuration only; it is not a capacity guarantee.
Run it only against an installation you own. Example (Docker stack on this computer):

    python scripts/benchmark.py --url http://localhost:8080 --org gyangmi-lab \
        --email admin@gyangmi.example.com --events 20000

The administrator password is read from SENTINEL_BENCH_PASSWORD or asked for (hidden).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def _call(url: str, method: str = "GET", body: object = None, headers: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(  # noqa: S310 - scheme checked in main()
        url, data=data, method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )  # fmt: skip
    with urllib.request.urlopen(request, timeout=60) as resp:  # noqa: S310  # nosec B310
        return json.load(resp)


def _line(i: int, run: str) -> str:
    stamp = f"Dec 12 10:{(i // 60) % 60:02d}:{i % 60:02d}"
    return (
        f"{stamp} bench-host sshd[{1000 + i % 5000}]: Accepted publickey for bench{i % 50} "
        f"from 192.0.2.{i % 250 + 1} port {20000 + i % 40000} ssh2 run={run} seq={i}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://localhost:8080")
    parser.add_argument("--org", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--events", type=int, default=20000)
    parser.add_argument("--batch-size", type=int, default=1000)
    parser.add_argument("--searches", type=int, default=20)
    args = parser.parse_args()
    if urllib.parse.urlsplit(args.url).scheme not in ("http", "https"):
        print("error: --url must start with http:// or https://", file=sys.stderr)
        return 2
    api = args.url.rstrip("/") + "/api/v1"
    password = os.environ.get("SENTINEL_BENCH_PASSWORD") or getpass.getpass("Admin password: ")

    try:
        credentials = {"organization": args.org, "email": args.email, "password": password}
        login = _call(f"{api}/auth/login", "POST", credentials)
    except urllib.error.HTTPError as exc:
        print(f"error: sign-in failed ({exc.code})", file=sys.stderr)
        return 1
    if "access_token" not in login:
        print("error: this account needs MFA; use an account without MFA in a lab", file=sys.stderr)
        return 1
    auth = {"Authorization": f"Bearer {login['access_token']}"}
    run = time.strftime("%Y%m%d-%H%M%S")
    new_source = {
        "name": f"benchmark-{run}",
        "source_type": "linux_auth",
        "description": "Synthetic benchmark data",
        "retention_days": 1,
    }
    source = _call(f"{api}/logs/sources", "POST", new_source, auth)
    key = {"X-Sentinel-Source-Key": source["api_key"]}

    accepted = failed = 0
    started = time.perf_counter()
    for start in range(0, args.events, args.batch_size):
        batch = [
            {"message": _line(i, run), "labels": {"synthetic": "true", "benchmark": run}}
            for i in range(start, min(start + args.batch_size, args.events))
        ]
        try:
            result = _call(f"{api}/events/ingest", "POST", {"events": batch}, key)
        except urllib.error.HTTPError as exc:
            hint = " (batch larger than SENTINEL_INGEST_MAX_EVENTS)" if exc.code == 413 else ""
            print(f"error: ingest failed with HTTP {exc.code}{hint}", file=sys.stderr)
            return 1
        accepted += result.get("accepted", 0)
        failed += result.get("failed", 0)
    elapsed = time.perf_counter() - started
    print(f"ingest: {accepted} accepted, {failed} failed in {elapsed:.1f} s "
          f"({accepted / elapsed:.0f} events/s, batches of {args.batch_size})")  # fmt: skip

    time.sleep(2)  # let Elasticsearch refresh
    query = urllib.parse.urlencode({"q": "bench7", "source_id": source["id"], "size": 50})
    timings = []
    for _ in range(args.searches):
        t = time.perf_counter()
        page = _call(f"{api}/events?{query}", headers=auth)
        timings.append((time.perf_counter() - t) * 1000)
    print(f"search: {args.searches} searches, median {statistics.median(timings):.0f} ms, "
          f"slowest {max(timings):.0f} ms, total matches {page.get('total')}")  # fmt: skip
    print(f"Delete the source 'benchmark-{run}' in Log Explorer > Sources when you are done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
