#!/usr/bin/env python3
"""How much a server takes: logs sent by several senders at once, then the questions people ask.

    INGEST_TOKEN=ipt_… READ_TOKEN=ipt_… python3 scripts/load.py https://intel.example.org --events 60000 --senders 4

Sends made-up logs (documentation addresses, a few attacks among them) and prints the rate, then asks each
question a few times and prints the middle and the slowest answer. Standard library only. Point it at a
server of your own: it fills the workspace the tokens belong to, and counts against its daily budget.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ASKED = {
    "overview": "/api/siem/overview?hours=24",
    "alerts": "/api/alerts?limit=50",
    "entities": "/api/entities?limit=50",
    "search: everything, 24 h": "/api/search?hours=24",
    "search: a field": "/api/search?hours=168&q=" + urllib.parse.quote("user:user42 outcome:failure"),
    "search: a network": "/api/search?hours=168&q=" + urllib.parse.quote("src:203.0.113.0/24"),
    "search: words in the line": "/api/search?hours=24&q=" + urllib.parse.quote('"failed password"'),
    "search: a rare word, 7 days": "/api/search?hours=168&q=nowhere-to-be-found",
    "figures: by address": "/api/search?hours=24&q=" + urllib.parse.quote("outcome:failure | stats count, dc(user) by src"),
}


def lines(r: random.Random, count: int) -> str:
    now, out = time.time(), []
    for _ in range(count):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - r.random() * 600))
        host, user, inside = f"web-{r.randrange(40):02}", f"user{r.randrange(300)}", f"10.20.{r.randrange(9)}.{r.randrange(1, 250)}"
        kind = r.random()
        if kind < 0.45:
            out.append(f"{stamp} {host} sshd[{r.randrange(9999)}]: Accepted publickey for {user} from {inside} port {r.randrange(1024, 65000)} ssh2")
        elif kind < 0.5:
            out.append(f"{stamp} {host} sshd[{r.randrange(9999)}]: Failed password for {user} from 203.0.113.{r.randrange(1, 250)} port {r.randrange(1024, 65000)} ssh2")
        elif kind < 0.75:
            out.append(json.dumps({"timestamp": stamp, "event_type": "flow", "src_ip": inside, "dest_ip": "198.51.100.7", "dest_port": 443, "proto": "TCP", "host": host}))
        else:
            out.append(f"{stamp} fw-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.{r.randrange(1, 250)} DST={inside} PROTO=TCP SPT={r.randrange(1024, 65000)} DPT={r.choice([22, 445, 3389, 8080])}")
    return "\n".join(out)


def call(base: str, path: str, token: str, body: bytes | None = None) -> tuple[float, bytes]:
    request = urllib.request.Request(base + path, data=body, headers={"Authorization": f"Bearer {token}"})
    began = time.perf_counter()
    while True:
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:
                return time.perf_counter() - began, answer.read()
        except urllib.error.HTTPError as error:
            if error.code != 429 or "event_budget" in (said := error.read().decode("utf-8", "replace")):
                raise SystemExit(f"{path}: {error.code} {said if error.code == 429 else error.read().decode('utf-8', 'replace')[:200]}") from error
            time.sleep(float(error.headers.get("Retry-After", 1)))


def main() -> None:
    ask = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ask.add_argument("url")
    ask.add_argument("--events", type=int, default=20_000)
    ask.add_argument("--senders", type=int, default=4)
    ask.add_argument("--batch", type=int, default=1_000)
    ask.add_argument("--times", type=int, default=5, help="how often each question is asked")
    args = ask.parse_args()
    base, send, read = args.url.rstrip("/"), os.environ.get("INGEST_TOKEN", ""), os.environ.get("READ_TOKEN", "")
    if args.events and send:
        batches = [lines(random.Random(i), args.batch).encode() for i in range(max(1, args.events // args.batch))]
        took: list[float] = []

        def sender() -> None:
            while batches:
                try:
                    body = batches.pop()
                except IndexError:
                    return
                took.append(call(base, "/api/events", send, body)[0])

        began, count = time.perf_counter(), len(batches) * args.batch
        threads = [threading.Thread(target=sender) for _ in range(args.senders)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        spent = time.perf_counter() - began
        print(f"sent {count:,} events from {args.senders} senders in {spent:.1f} s: {count / spent:,.0f} a second; a batch of {args.batch:,} took {statistics.median(took):.2f} s, at most {max(took):.2f} s")
    if read:
        for name, path in ASKED.items():
            answers = [call(base, path, read) for _ in range(args.times)]
            said = json.loads(answers[-1][1])
            found = f"{said['total']:,} found" if isinstance(said, dict) and "events" in said and "search" in path else ""
            print(f"{name:32} {statistics.median(t for t, _ in answers) * 1000:7.0f} ms, at most {max(t for t, _ in answers) * 1000:6.0f} ms  {found}")


if __name__ == "__main__":
    main()
