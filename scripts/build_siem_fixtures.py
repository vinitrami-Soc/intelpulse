#!/usr/bin/env python
"""What the server's SIEM engine answers, for the browser's engine to answer too.

    python scripts/build_siem_fixtures.py                  writes backend/tests/fixtures/siem_parity.json
    python scripts/build_siem_fixtures.py --fuzz 5000 7    prints as much, from 5,000 damaged inputs, seed 7

web/tests/siem.test.mjs reads either (PARITY=file) and allows no different answer.
backend/tests/test_siem_parity.py fails when the first is out of date.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.siem.detect import RuleSet, run  # noqa: E402
from app.siem.pack import builtin  # noqa: E402
from app.siem.parse import parse as parse_event  # noqa: E402
from app.siem.query import QueryError, compile_test, simplify  # noqa: E402
from app.siem.query import parse as parse_query  # noqa: E402
from tests.siem_samples import BASE, CASES  # noqa: E402
from tests.test_siem_parse import LINES  # noqa: E402

FIXTURE = ROOT / "backend" / "tests" / "fixtures" / "siem_parity.json"
RULES = RuleSet(builtin().values())

QUERIES = r"""
|user:alice|user:(bob or alice)|user:(bob, alice)|host:dc-*|host:DC-0?|ip:203.0.113.10|source.ip:203.0.113.0/24|ip:10.0.0.0/8
|status>=500|status:>400|status<600 and status>402|port:443|failed password|"failed password"|fail*root|100%|cmd:*\system32\*
|cmd:/whoami$/|cmd:/system32\\cmd\.exe/|not user:root|user!=root|user != root|status >= 404|status = 404|user:* and not nothing:*
|(user:root or user:deploy) host:web-01|outcome:failure NOT user:root|file.name:a*|ipv6:2001:db8::/32|http://nowhere or root|10:00:00
|user:|(a or b|a or|and a|"abc|a)|status>x|ip:300.1.1.1/8|x:/(?<=a)b/|x:/(a)\1/|x:/a(/|user:()|x:/a++/|x:/\pL/|x:/[[:alpha:]]/|x:/a{300}/|x:/a{1/
|rule:auth_failure|category:web|url:/\.php\?.*union/|proc:/^(sshd|sudo)$/|src:/\b203\./|message:/[^a-z\d]{3,}/|_raw:x|proc:*sh*|host:???-01
|cmd:"-enc"|user.name>5|user.name:10.0.0.0/8|dataset:(linux.sshd or web.access) not outcome:success|url:/%[0-9a-f]{2}/|winlog.TargetUserName:*
"""
PIPES = ["| stats count", "| stats count, dc(user) by src, host", "outcome:failure | stats count by user", "| top 3 user", "| rare process.name",
         "| top process.name, host", "a | foo", "a | stats dc", "a | top 5", "a|top 3 b|top 3 c", "a | stats count by b,c,d,e,f",
         "| stats sum(network.bytes), max(http.response.status_code) by host", "a | stats count(x)", "a |", "| stats count,"]
STRANGE = ["\0", "\x1c", "\x85", "\xa0", "\u2028", "\u0660", "é", "É", "İ", "ı", "ſ", "K", "ß", "\U0001f600", "\\", '"', "'", "=", "|", ":", "%", "{", "}", "[", "]",
           "(", ")", "*", "?", " ", "  ", "\t", "\n", "-", "0", "/", ",", ";", "<", ">", "::", "a\\"]
VALUES: list[Any] = [None, True, False, 0, -1, 1.5, -0.0, 1e16, 1e21, 1e22, 1.5e-7, 0.00001, 123456789012345678901, [], {}, [1, "a", [2, None]], {"a": {"b": 1}},
                     "", "-", " ", "::ffff:10.0.0.1", "[2001:db8::1]:443", "CORP\\bob", "1798538400", "é", "\U0001f600", "a\0b", "\ud83d", "x\ude00y"]


def queries() -> list[str]:
    return ["", *(q for line in QUERIES.strip().splitlines() for q in line.split("|") if q), *PIPES]


def raw(record: Any) -> str:
    return record if isinstance(record, str) else json.dumps(record, ensure_ascii=False)


def events_of(records: list[str]) -> tuple[list[list[Any]], list[dict[str, str]]]:
    out, views = [], []
    for record in records:
        event = parse_event(record, BASE)
        view = event.view()
        views.append(view)
        out.append([record, event.t, event.fields, sorted(RULES.match(view)), None if event.message == record else event.message])
    return out, views


def answers(texts: list[str], views: list[dict[str, str]]) -> list[list[Any]]:
    out = []
    for text in texts:
        try:
            query = parse_query(text)
        except QueryError as wrong:
            # a character outside the BMP is two places long in a browser
            out.append([text, None, str(wrong), wrong.at if text.isprintable() and max(map(ord, text), default=0) < 65_536 else None])
            continue
        test, short = compile_test(query["where"]), simplify(query["where"])
        out.append([text, query, short, [i for i, view in enumerate(views) if test(view)]])
    return out


def alerts_of(steps: list[tuple[float, Any]]) -> list[Any]:
    timed = [(BASE + int(at * 1000), raw(record)) for at, record in steps]
    found = run(RULES, [(event.t, event.view()) for at, record in timed for event in (parse_event(record, at),)])
    return [timed, found]


def damage(rng: random.Random, text: str, other: str) -> str:
    for _ in range(rng.randint(1, 4)):
        at, end = sorted((rng.randint(0, len(text)), rng.randint(0, len(text))))
        end = min(end, at + rng.choice([1, 1, 2, 5, 40]))
        text = rng.choice([
            lambda t, a=at, e=end: t[:a] + t[e:], lambda t, a=at, e=end: t[:a] + rng.choice(STRANGE) + t[a:],
            lambda t, a=at, e=end: t[:a] + rng.choice(STRANGE) + t[e:], lambda t, a=at, e=end: t[:e] + t[a:],
            lambda t, a=at, e=end: t[:a] + other[a:e + 20] + t[e:], lambda t, a=at, e=end: t[:a] + t[a:e].swapcase() + t[e:],
        ])(text)
    return text


def damage_json(rng: random.Random, node: Any, depth: int = 0) -> Any:
    if isinstance(node, dict) and node:
        out = {k: damage_json(rng, v, depth + 1) for k, v in node.items() if rng.random() > 0.05}
        if rng.random() < 0.2:
            out[rng.choice(["message", "x y", "é", "a.b", "Data", "log", *node])] = rng.choice(VALUES)
        return out
    if rng.random() < 0.12:
        return rng.choice(VALUES)
    return damage(rng, node, "x") if isinstance(node, str) and node and rng.random() < 0.08 else node


def fuzzed(count: int, seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    base = [raw(record) for record, *_ in LINES] + [raw(r) for catch, ignore in CASES.values() for steps in (*catch, *ignore) for _, r in steps[:3]]
    records = []
    for _ in range(count):
        text = rng.choice(base)
        if text.startswith("{") and rng.random() < 0.7:
            text = json.dumps(damage_json(rng, json.loads(text)), ensure_ascii=rng.random() < 0.5)
        else:
            text = damage(rng, text, rng.choice(base))
        records.append(text)
    written, views = events_of(records)
    known, words = queries(), ["(", ")", " or ", " and ", " not ", "*", "?", '"', "user:", "host:", ">", "/", "|", "10.0.0.0/8", "\\", "[", "]", "{2,3}", "+", "$", "^", "\\b", "."]
    texts = []
    for _ in range(count):
        text = rng.choice(known)
        for _ in range(rng.randint(1, 3)):
            at = rng.randint(0, len(text))
            text = text[:at] + rng.choice([rng.choice(words), rng.choice(STRANGE), rng.choice(known)]) + text[at + rng.randint(0, 2):]
        texts.append(text)
    patterns = ["x:/" + "".join(rng.choice(["a", "b", "\\d", "\\w", "\\s", "\\S", "\\b", "\\B", ".", "$", "^", "[a-c]", "[^\\w-]", "[]a]", "(", "(?:", ")", "|", "*", "+", "?", "{2}", "{1,}",
                                             "\\.", "\\-", "-", "[\\d-]", "[a\\-z]", "{", "}", "]", "é", "\\n", "é*"]) for _ in range(rng.randint(1, 8))) + "/" for _ in range(count // 4)]
    small = [{"x": "".join(rng.choice("ab1 _-.é\n\U0001f600AB") for _ in range(rng.randint(0, 9)))} for _ in range(60)]
    return {"events": written, "queries": answers(texts, views[:400]), "over": 400, "patterns": answers(patterns, small), "values": small, "cases": []}


def fixture() -> dict[str, Any]:
    records = [raw(record) for record, *_ in LINES]
    for catch, ignore in CASES.values():
        records += [raw(steps[0][1]) for steps in (catch[0], ignore[0])]
    written, views = events_of(list(dict.fromkeys(records)))
    cases = [alerts_of(steps) for catch, ignore in CASES.values() for steps in (*catch, *ignore) if len(steps) <= 60]
    return {"events": written, "queries": answers(queries(), views), "over": len(views), "patterns": [], "values": [], "cases": cases}


def text_of(data: dict[str, Any]) -> str:
    return "{" + ",\n".join(f"{json.dumps(k)}: " + ("[\n" + ",\n".join(json.dumps(x, ensure_ascii=True, separators=(",", ":")) for x in v) + "\n]"
                                                  if isinstance(v, list) else json.dumps(v)) for k, v in {"base": BASE, **data}.items()) + "}\n"


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fuzz"]:
        sys.stdout.write(text_of(fuzzed(int(sys.argv[2]), int(sys.argv[3]))))
    else:
        FIXTURE.write_text(text_of(fixture()), encoding="utf-8")
        print(f"wrote {FIXTURE.relative_to(ROOT)}: {FIXTURE.stat().st_size:,} bytes")
