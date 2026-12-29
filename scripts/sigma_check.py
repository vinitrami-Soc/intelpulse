#!/usr/bin/env python3
"""How much of SigmaHQ's public rule set this engine runs, and whether it catches what it should.

    git clone --depth 1 https://github.com/SigmaHQ/sigma /tmp/sigma
    backend/.venv/bin/python scripts/sigma_check.py /tmp/sigma

Loads every rule, then runs each rule that has a recorded Windows event in `regression_data` against
that event. Prints what was refused and why, and every miss. Nothing from the repository is copied
here: its rules are under the Detection Rule License.
"""
from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import yaml  # noqa: E402

from app.siem.parse import parse  # noqa: E402
from app.siem.query import compile_test  # noqa: E402
from app.siem.sigma import SigmaError, load  # noqa: E402


def records(text: str):
    """One JSON document, or several one after another."""
    decoder, at = json.JSONDecoder(), 0
    while (at := at + len(text[at:]) - len(text[at:].lstrip())) < len(text):
        value, at = decoder.raw_decode(text, at)
        yield from value if isinstance(value, list) else [value]


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    sigma = Path(sys.argv[1])
    loaded, total, refused = {}, 0, collections.Counter()
    for path in sorted(sigma.glob("rules*/**/*.yml")):
        text = path.read_text(encoding="utf-8", errors="replace")
        total += 1
        name = next((line[4:].strip() for line in text.splitlines() if line.startswith("id: ")), path.name)
        try:
            loaded[name] = path.name, load(text, {})[0]
        except SigmaError as exc:
            refused[str(exc)] += 1
    print(f"rules loaded: {len(loaded)} of {total} ({len(loaded) / max(total, 1):.1%})")
    for why, count in refused.most_common(10):
        print(f"  {count:4} {why}")

    caught, missed = 0, []
    for info in sorted(sigma.glob("regression_data/**/info.yml")):
        for meta in yaml.safe_load(info.read_text(encoding="utf-8")).get("rule_metadata", []):
            sample = info.parent / f"{meta['id']}.json"
            if meta["id"] not in loaded or not sample.exists():
                continue
            name, rule = loaded[meta["id"]]
            test = compile_test(rule["where"])
            events = records(sample.read_text(encoding="utf-8", errors="replace"))
            if any(test(parse(event, 1_800_000_000_000).view()) for event in events):
                caught += 1
            else:
                missed.append(name)
    print(f"recorded attacks caught: {caught} of {caught + len(missed)}")
    for name in missed:
        print(f"  missed {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
