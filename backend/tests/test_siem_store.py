"""Events in the database: the same question answered in SQL and in memory, and alerts from batches."""
from __future__ import annotations

import asyncio
import json
import random

import pytest
from sqlalchemy import select

from app.db import engine, session_scope
from app.models import Alert, AlertEntity, FeedEntry, ListEntry, LogEvent
from app.services import logs
from app.siem import sql
from app.siem.detect import RuleSet, run
from app.siem.pack import builtin
from app.siem.parse import parse as read
from app.siem.query import QueryError, compile_test, simplify
from app.siem.query import parse as parse_query

from .siem_samples import BASE, CASES, aws, case, connection, failed, ssh, worked
from .test_siem_query import EVENT

SAMPLES = [record for catch, ignore in CASES.values() for steps in (catch[0], ignore[0]) for _, record in steps[:3]]

QUERIES = [
    "", "outcome:failure", "not outcome:failure", "user:root", "not user:root", "user!=root and host:web-01",
    "ip:203.0.113.10", "ip:203.0.113.0/24", "src:10.0.0.0/8", "not ip:203.0.113.0/24", "user.name:10.0.0.0/8",
    "host:WEB-*", "host:*-ws-????", "not host:*web*", "cmd:*powershell*", r"cmd:*\system32\*", r'cmd:"cmd.exe /c whoami"',
    "status>=400", "status<400", "port>1000 and port<=3389", "aws.userIdentity.type:Root", "not aws.userIdentity.type:*",
    "winlog.LogonType:(3 or 10)", "event.code:4624", "failed", '"failed password"', "100%", "a_b", r"not \\ and failed",
    "cmd:/net1? user/", r"url:/\bphp\b/", "message:/^Dec/", "user:/^[a-z]+$/", "file.name:*.locked", "rule:auth_failure", "not rule:*",
    "nothing.here:*", "(user:root or host:lon*) and not outcome:success", "event.dataset:windows.* status:*", "category:web failed",
]


async def _store(records) -> list[LogEvent]:
    await logs.take_in(1, records, sender="t", received=BASE)
    async with session_scope() as db:
        return list((await db.execute(select(LogEvent).order_by(LogEvent.id))).scalars())


async def test_sql_and_memory_give_the_same_answer(clean_db):
    odd = [{"message": "100% a_b \\ x", "user": "ÉCOLE", "n": "12"}, {"message": "éa", "user": "École", "n": "-3.5"},
           {"user": "x" * 300, "n": "1e5", "ip": "999.1.1.1"}, {"q": 'a"b', "n": "٣"}, dict(EVENT)]
    events = await _store([*SAMPLES, *odd])
    views = {e.id: {**e.fields, "message": e.message} | ({"detection.rules": e.rules} if e.rules else {}) for e in events}
    queries = [*QUERIES, "user:ÉCOLE", "user:école", "user:" + "x" * 300, "user:" + "x" * 255, "n>0", "n<=-3", 'q:"a\\"b"',
               "kv.ip:0.0.0.0/0", "source.ip:::/0", "user:*É*"]
    async with session_scope() as db:
        for query in queries:
            tree = simplify(parse_query(query)["where"])
            if "rule:" in query:       # one field holds several ids: SQL looks inside it, memory has it as text
                continue
            stored = set((await db.execute(select(LogEvent.id).where(sql.where(tree, engine.dialect.name)))).scalars())
            test = compile_test(tree)
            assert stored == {i for i, view in views.items() if test(view)}, query


async def test_random_queries_agree_too(clean_db):
    events = await _store(SAMPLES)
    views = {e.id: {**e.fields, "message": e.message} for e in events}
    random.seed(5)
    leaves = [q for q in QUERIES[1:] if "rule" not in q]

    def grow(depth: int) -> str:
        if not depth or random.random() < 0.3:
            return f"({random.choice(leaves)})"
        return random.choice([f"not {grow(depth - 1)}", f"({grow(depth - 1)} or {grow(depth - 1)})", f"({grow(depth - 1)} {grow(depth - 1)})"])

    async with session_scope() as db:
        for _ in range(120):
            query = grow(3)
            tree = simplify(parse_query(query)["where"])
            stored = set((await db.execute(select(LogEvent.id).where(sql.where(tree, engine.dialect.name)))).scalars())
            assert stored == {i for i, view in views.items() if compile_test(tree)(view)}, query


async def test_regular_expressions_mean_the_same_in_the_database(clean_db):
    rng = random.Random(3)
    values = ["".join(rng.choice("abAB1 _-.é\n") for _ in range(rng.randint(1, 9))) for _ in range(60)]
    events = await _store([json.dumps({"x": value}) for value in values])
    pieces = ["a", "b", r"\d", r"\w", r"\s", r"\S", r"\b", r"\B", ".", "$", "^", "[a-c]", r"[^\w-]", "[]a]", "(", ")", "|", "*", "+", "?", "{2}",
              "{1,}", r"\.", "-", r"[\d-]", "{", "]", "é", r"\n", "B"]
    tried = 0
    async with session_scope() as db:
        while tried < 250:
            try:
                tree = parse_query("generic.x:/" + "".join(rng.choice(pieces) for _ in range(rng.randint(1, 7))) + "/")["where"]
            except QueryError:
                continue
            if "re" not in tree:
                continue
            tried += 1
            stored = set((await db.execute(select(LogEvent.id).where(sql.where(tree, engine.dialect.name)))).scalars())
            assert stored == {e.id for e in events if compile_test(tree)({**e.fields, "message": e.message})}, tree


async def test_damaged_records_are_stored_and_found(clean_db):
    """Whatever a sender sends, the batch is stored: half a line, broken JSON, NUL, half a character."""
    rng = random.Random(9)
    strange = ["\0", "\\u0000", "\ud83d", "\\ud83d", "\U0001f600", '"', "\\", "\n", "é", "{", "=", " "]
    records = []
    for _ in range(600):
        text = rng.choice(SAMPLES)
        for _ in range(rng.randint(1, 4)):
            at = rng.randint(0, len(text))
            text = text[:at] + rng.choice([rng.choice(strange), "", text[:30]]) + text[at + rng.randint(0, 6):]
        records.append(text)
    events = await _store(records)
    assert len(events) == len(records)
    assert not any("\0" in e.message or any("\0" in f"{k}{v}" for k, v in e.fields.items()) for e in events)


async def test_a_search_by_rule(clean_db):
    events = await _store(SAMPLES)
    async with session_scope() as db:
        for query, wanted in [("rule:auth_*", lambda r: r.startswith("auth_")), ("rule:*_failure", lambda r: r.endswith("_failure")),
                              ("rule:web_xss", lambda r: r == "web_xss"), ("rule:*", bool)]:
            where = sql.where(simplify(parse_query(query)["where"]), engine.dialect.name)
            stored = set((await db.execute(select(LogEvent.id).where(where))).scalars())
            assert stored == {e.id for e in events if any(map(wanted, e.rules.split()))} != set(), query


async def test_a_field_name_is_never_part_of_the_statement(clean_db):
    for name in ("a'b", 'a"b', "a b", "a;drop table events", "", "x" * 200, "a->>b"):
        with pytest.raises(QueryError):
            sql.value_of(name)


# -- alerts, from the database and from memory ---------------------------------------------------------
async def _alerts() -> list[tuple]:
    async with session_scope() as db:
        rows = (await db.execute(select(Alert).order_by(Alert.first, Alert.rule_id, Alert.key))).scalars()
        return [(a.rule_id, a.first, a.last, a.count, a.group) for a in rows]


def _records(steps):
    return [(BASE + int(at * 1000), record) for at, record in steps]


async def _send(timed, size: int):
    for start in range(0, len(timed), size):
        await logs.take_in(1, [logs.Sent(r, at) for at, r in timed[start:start + size]], sender="t")


STORY = _records(case((failed("user{i}"), 9, 20), (failed(), 14, 4), (worked("root"), 1, 60), (ssh("Connection closed by 203.0.113.10 port 5"), 1, 5),
                      (failed(ip="198.51.100.42"), 11, 2), (connection("203.0.113.10", "10.20.4.15", "1{i}"), 25, 1)))


@pytest.mark.parametrize("size", [1, 7, 1000])
async def test_the_database_finds_what_memory_finds_however_events_are_batched(clean_db, size):
    events = [(at, read(record, at)) for at, record in STORY]
    expected = [(a["rule"], a["first"], a["last"], a["count"], a["group"])
                for a in run(RuleSet(builtin().values()), [(e.t, e.view()) for _, e in events])]
    assert len(expected) >= 5
    await _send(STORY, size)
    assert await _alerts() == expected


async def test_two_senders_at_once_make_one_alert(clean_db):
    halves = STORY[::2], STORY[1::2]
    await asyncio.gather(*(logs.take_in(1, [logs.Sent(r, at) for at, r in half], sender=str(n)) for n, half in enumerate(halves)))
    rules = [a[0] for a in await _alerts()]
    assert rules.count("auth_bruteforce_success") == 1
    assert len(rules) == len(set(zip(rules, (str(a[4]) for a in await _alerts()), strict=True)))


async def test_a_batch_is_stored_whole_or_not_at_all(clean_db, monkeypatch):
    async def broken(*_args, **_kwargs):
        raise RuntimeError("the database went away")
    monkeypatch.setattr(logs, "_count", broken)
    with pytest.raises(RuntimeError):
        await logs.take_in(1, [failed()] * 20, sender="t")
    async with session_scope() as db:
        assert not (await db.execute(select(LogEvent.id))).all() and not (await db.execute(select(Alert.id))).all()


async def test_a_known_bad_address_is_marked_unless_allowed(clean_db):
    async with session_scope() as db:
        db.add_all([FeedEntry(value="203.0.113.10", feed="feodo", malware_family="SampleBot"), FeedEntry(value="10.0.0.9", feed="x"),
                    FeedEntry(value="198.51.100.42", feed="feodo"), ListEntry(workspace_id=1, value="198.51.100.42", list_type="allow"),
                    ListEntry(workspace_id=1, value="evil.example.org", list_type="block")])
    records = [record for _, record in case(worked(), worked(ip="198.51.100.42"), connection("10.0.0.9", "10.0.0.8", "443"),
                                            {"@timestamp": "{ts}", "host": "h", "query": "evil.example.org"})]
    events = await _store(records)
    assert [(e.fields.get("threat.indicator"), e.fields.get("threat.feed"), e.fields.get("threat.family")) for e in events] == [
        ("203.0.113.10", "feodo", "SampleBot"), (None, None, None), (None, None, None), ("evil.example.org", "block list", None)]
    assert "threat_intel_match" in {a[0] for a in await _alerts()}


async def test_forgetting_the_sample_leaves_the_rest(clean_db):
    await logs.take_in(1, [failed()] * 12, sender="sample", sample=True)
    await logs.take_in(1, [worked()], sender="t")
    async with session_scope() as db:
        assert await logs.forget(db, 1, sample=True) == 12
    async with session_scope() as db:
        assert await logs.stored(db, 1) == 1
        assert not (await db.execute(select(Alert.id))).all() and not (await db.execute(select(AlertEntity.name))).all()


async def test_events_go_when_their_days_are_over_and_alerts_stay(clean_db):
    from datetime import timedelta

    from app.models import utcnow
    from app.services import retention
    day = 86_400_000
    now = logs.now_ms()
    await logs.take_in(1, [logs.Sent(aws("StopLogging"), now - 40 * day)] * 12 + [logs.Sent("fresh", now)], sender="t", received=now)
    async with session_scope() as db:
        assert await retention.sweep_events(db) == {1: 12}
        assert await logs.stored(db, 1) == 1 and await _alerts()
        assert await retention.sweep_events(db, now=utcnow() + timedelta(days=31)) == {1: 1}


async def test_a_source_that_stops_is_an_alert_once(clean_db):
    now = logs.now_ms()
    await logs.take_in(1, ["a line"] * 150, sender="fw", received=now - 30 * 3_600_000)
    await logs.take_in(1, ["a line"] * 5, sender="barely", received=now - 30 * 3_600_000)
    await logs.take_in(1, ["a line"] * 150, sender="fine", received=now)
    assert await logs.raise_quiet_sources() == 1
    assert await logs.raise_quiet_sources() == 0
    async with session_scope() as db:
        (alert,) = (await db.execute(select(Alert))).scalars()
        assert alert.rule_id == "log_source_quiet" and alert.group["log.sender"] == "fw"
    assert await logs.raise_quiet_sources(now + 36 * 3_600_000) == 1     # now `fine` has stopped too
