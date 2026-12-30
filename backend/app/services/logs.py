"""Taking events in: read, matched against threat intelligence and the rules, stored, and turned
into alerts, in one transaction.

A workspace's batches go one at a time (a lock in this process and one in Postgres), because a
correlation has to see the matches of the batch before. Different workspaces do not wait for each
other. The parsing and the matching run in a thread, so a large batch does not hold up the server.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import and_, delete, func, insert, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import session_scope
from ..models import Alert, AlertEntity, FeedEntry, ListEntry, LogEvent, LogSource, LogUsage
from ..siem.detect import Hit, Rule, RuleSet, Span, advance, entities_of, group_of, key_of
from ..siem.events import Event, is_private
from ..siem.pack import SOURCE_QUIET
from ..siem.parse import parse
from ..siem.query import REGEX_BATCH, fold, patience
from ..siem.sql import COLUMNS, SIZES, as_number, folded
from . import notify
from .detections import now_ms, ruleset

logger = logging.getLogger("intelpulse.logs")

MAX_BATCH = 10_000
CONTEXT = 5_000            # earlier matches a correlation looks back at, for one group
DAY_MS = 86_400_000
SAMPLE_SENDER = "sample data"
_locks: dict[int, asyncio.Lock] = {}

Record = str | dict[str, Any]


@dataclass(frozen=True)
class Sent:
    """A record whose sender said, beside it, when it happened and on which host."""

    record: Record
    at: int | None = None
    host: str = ""


@dataclass
class Intake:
    accepted: int = 0
    alerts: int = 0                                   # new ones; repeats join what is open
    opened: list[int] = field(default_factory=list)   # their ids
    datasets: dict[str, int] = field(default_factory=dict)


@dataclass
class _Row:
    event: Event
    size: int
    rules: list[str] = field(default_factory=list)
    id: int = 0

    @property
    def view(self) -> dict[str, str]:
        return self.event.view()


def _cut(name: str, value: str | None) -> str | None:
    return None if value is None else fold(value)[:SIZES[name]]


def _values(row: _Row, workspace_id: int, received: int, sample: bool) -> dict[str, Any]:
    fields = row.event.fields
    return {
        "workspace_id": workspace_id, "t": row.event.t, "received": received, "sample": sample,
        **{column.key: _cut(name, fields.get(name)) or ("" if not column.nullable else None)
           for name, column in COLUMNS.items()},
        "rules": f" {' '.join(row.rules)} " if row.rules else "",
        "fields": fields, "message": row.event.message,
    }


# -- threat intelligence, from the offline feeds and the workspace's own list ---------------------
_INDICATORS = ("destination.ip", "source.ip", "dns.question.name", "url.domain", "destination.domain",
               "url.full", "file.hash.sha256", "file.hash.sha1", "file.hash.md5")


def _candidates(event: Event) -> list[str]:
    found = []
    for name in _INDICATORS:
        value = event.fields.get(name)
        if value and not (name.endswith(".ip") and is_private(value)):
            found.append(value.lower())
    return found


async def _intelligence(db: AsyncSession, workspace_id: int, rows: list[_Row]) -> None:
    """Mark each event that names a known-bad indicator, unless the workspace has allowed it."""
    wanted = {value for row in rows for value in _candidates(row.event)}
    if not wanted:
        return
    known: dict[str, tuple[str, str]] = {}
    allowed: set[str] = set()
    values = sorted(wanted)
    for start in range(0, len(values), 500):
        some = values[start:start + 500]
        for value, feed, family in (await db.execute(
            select(FeedEntry.value, FeedEntry.feed, FeedEntry.malware_family).where(FeedEntry.value.in_(some))
        )).all():
            known.setdefault(value, (feed, family or ""))
        for value, kind in (await db.execute(
            select(ListEntry.value, ListEntry.list_type).where(ListEntry.workspace_id == workspace_id, ListEntry.value.in_(some))
        )).all():
            if kind == "allow":
                allowed.add(value)
            else:
                known[value] = ("block list", "")
    for row in rows:
        hit = next((v for v in _candidates(row.event) if v in known and v not in allowed), None)
        if hit:
            feed, family = known[hit]
            row.event.fields |= {"threat.indicator": hit, "threat.feed": feed} | ({"threat.family": family} if family else {})


@dataclass
class _Group:
    """New matches of one rule that belong together."""

    rule: Rule
    key: str
    group: dict[str, str]
    first: _Row
    hits: list[Hit] = field(default_factory=list)


# -- alerts ---------------------------------------------------------------------------------------
def _hashed(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()


async def _open_alerts(db: AsyncSession, workspace_id: int, groups: list[_Group]) -> dict[tuple[str, str], Alert]:
    """The latest alert of each of these rules and groups that a new match could join, closed or not:
    a repeat just after someone closed it is the same thing, not news."""
    if not groups:
        return {}
    since = min(g.hits[0].t - g.rule["fold"] * 1000 for g in groups)
    keys = sorted({_hashed(g.key) for g in groups})
    found: dict[tuple[str, str], Alert] = {}
    for start in range(0, len(keys), 500):
        for alert in (await db.execute(
            select(Alert).where(Alert.workspace_id == workspace_id, Alert.last >= since, Alert.key.in_(keys[start:start + 500]))
            .order_by(Alert.last, Alert.id)
        )).scalars():
            found[alert.rule_id, alert.key] = alert
    return found


async def _reached(db: AsyncSession, workspace_id: int, rule: Rule, first: int, last: int) -> set[str]:
    """The groups with enough matches near this batch to be worth a look, in one query for the rule.

    Most groups of most batches are one address doing one thing: asking for each of them what came
    before would be thousands of queries, to find nothing."""
    dialect, window = db.bind.dialect.name, rule["window"] * 1000
    names = sorted(rule["group_by"])
    columns = [folded(name, dialect).label(f"g{n}") for n, name in enumerate(names)]
    if rule["type"] == "value_count":
        enough = func.count(func.distinct(folded(rule["field"], dialect))) >= rule["at_least"]
    elif rule["type"] == "value_sum":
        enough = func.sum(as_number(rule["field"], dialect)) >= rule["at_least"]
    else:
        enough = func.count() >= (rule["at_least"] if rule["type"] == "event_count" else sum(step["need"] for step in rule["steps"]))
    rows = (await db.execute(
        select(*columns).where(LogEvent.workspace_id == workspace_id, LogEvent.t > first - window, LogEvent.t < last + window,
                               _any_of(rule["bases"]), *(c.is_not(None) for c in columns))
        .group_by(*columns).having(enough))).all()
    return {key_of(dict(zip(names, row, strict=True))) for row in rows}


def _any_of(bases: Sequence[str]):
    return or_(*(LogEvent.rules.contains(f" {base} ", autoescape=True) for base in bases))


async def _around(db: AsyncSession, workspace_id: int, rule: Rule, group: dict[str, str], new: list[Hit]) -> list[Hit]:
    """The group's earlier matches near the new ones, for the window to look at."""
    window = rule["window"] * 1000
    dialect = db.bind.dialect.name
    conditions = [LogEvent.workspace_id == workspace_id,
                  LogEvent.t > new[0].t - window, LogEvent.t < new[-1].t + window,
                  _any_of(rule["bases"])]
    for name, value in group.items():
        conditions.append(folded(name, dialect) == (_cut(name, value) if name in COLUMNS else fold(value)))
    looked_at = folded(rule["field"], dialect) if rule["field"] else LogEvent.outcome
    rows = (await db.execute(
        select(LogEvent.id, LogEvent.t, LogEvent.rules, looked_at).where(and_(*conditions))
        .order_by(LogEvent.t.desc(), LogEvent.id.desc()).limit(CONTEXT)
    )).all()
    bases, ids = frozenset(rule["bases"]), {hit.id for hit in new}
    return [Hit(t, i, bases & frozenset(rules.split()), value if rule["field"] else None, new=False)
            for i, t, rules, value in rows if i not in ids and (value is not None or not rule["field"])]


def _groups(rules: RuleSet, rows: list[_Row]) -> list[_Group]:
    """The new matches, by rule and by what the rule groups on."""
    out: dict[tuple[str, str], _Group] = {}
    for row in rows:
        if not row.rules:
            continue
        view, matched = row.view, frozenset(row.rules)
        for rid in row.rules:
            if rid in rules.alerting:
                rule = rules.rules[rid]
                group = group_of(rule, view)
                key = key_of(group)
                out.setdefault((rid, key), _Group(rule, key, group, row)).hits.append(Hit(row.event.t, row.id))
        for rule in rules.correlations:
            bases = matched.intersection(rule["bases"])
            if not bases:
                continue
            value = view.get(rule["field"]) if rule["field"] else None
            group = group_of(rule, view)
            if group is None or (rule["field"] and value is None) or rules.excepted(rule, view):
                continue
            key = key_of(group)
            out.setdefault((rule["id"], key), _Group(rule, key, group, row)).hits.append(
                Hit(row.event.t, row.id, bases, fold(value) if value is not None else None))
    return list(out.values())


async def _raise(db: AsyncSession, workspace_id: int, rules: RuleSet, rows: list[_Row], *, sample: bool) -> list[int]:
    """Alerts from a stored batch (in time order): new ones made, open ones extended. Returns the new ones' ids."""
    by_id = {row.id: row for row in rows}
    opened: list[int] = []
    groups = _groups(rules, rows)
    open_alerts = await _open_alerts(db, workspace_id, groups)
    ready: dict[str, set[str]] = {}
    for g in groups:
        rule, alert = g.rule, open_alerts.get((g.rule["id"], _hashed(g.key)))
        if alert is not None and alert.last < g.hits[0].t - rule["fold"] * 1000:
            alert = None
        span = Span(alert.first, alert.last, alert.count, list(alert.event_ids), alert.distinct) if alert else None
        hits = g.hits
        if rule["kind"] == "correlation":
            if rule["id"] not in ready:
                ready[rule["id"]] = await _reached(db, workspace_id, rule, rows[0].event.t, rows[-1].event.t)
            # a value longer than its column compares by its beginning there: look rather than miss it
            if span is None and g.key not in ready[rule["id"]] and max(map(len, g.group.values())) < 200:
                continue
            hits = sorted(hits + await _around(db, workspace_id, rule, g.group, hits), key=lambda h: (h.t, h.id))
        for changed in advance(rule, hits, span):
            if changed is span and alert is not None:
                alert.first, alert.last, alert.count = changed.first, changed.last, changed.count
                alert.event_ids = list(changed.ids)
                made = alert
            else:
                made = Alert(
                    workspace_id=workspace_id, rule_id=rule["id"], title=rule["title"], level=rule["level"],
                    techniques=rule["techniques"], key=_hashed(g.key), group=g.group, first=changed.first, last=changed.last,
                    count=changed.count, distinct=changed.distinct, event_ids=list(changed.ids), created_at=now_ms(), sample=sample)
                db.add(made)
                await db.flush()
                opened.append(made.id)
            await _name_entities(db, made, [by_id[i].view for i in changed.ids if i in by_id] or [g.first.view], changed is span)
    return opened


async def _name_entities(db: AsyncSession, alert: Alert, events: list[dict[str, str]], existing: bool) -> None:
    named = {(e["kind"], fold(e["name"])[:255]): e["name"][:255] for event in events for e in entities_of(event)}
    if existing:
        have = {(k, n) for k, n in (await db.execute(
            select(AlertEntity.kind, AlertEntity.name).where(AlertEntity.alert_id == alert.id))).all()}
        named = {} if len(have) >= 40 else {k: v for k, v in named.items() if k not in have}
    for (kind, name), shown in list(named.items())[:40]:
        db.add(AlertEntity(alert_id=alert.id, kind=kind, name=name, workspace_id=alert.workspace_id, shown=shown))


# -- who sends what ---------------------------------------------------------------------------------
async def _count(db: AsyncSession, workspace_id: int, sender: str, rows: list[_Row], received: int) -> None:
    per: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for row in rows:
        tally = per[row.event.fields.get("event.dataset", "generic")[:64]]
        tally[0] += 1
        tally[1] += row.size
    for dataset, (events, size) in per.items():
        source = (await db.execute(select(LogSource).where(
            LogSource.workspace_id == workspace_id, LogSource.dataset == dataset, LogSource.sender == sender))).scalars().first()
        if source is None:
            source = LogSource(workspace_id=workspace_id, dataset=dataset, sender=sender, events=0, bytes=0,
                               first_seen=received, last_seen=received)
            db.add(source)
        source.events += events
        source.bytes += size
        source.last_seen = received
    day = received // DAY_MS
    usage = await db.get(LogUsage, (workspace_id, day))
    if usage is None:
        usage = LogUsage(workspace_id=workspace_id, day=day, events=0, bytes=0)
        db.add(usage)
    usage.events += len(rows)
    usage.bytes += sum(row.size for row in rows)


async def used_today(db: AsyncSession, workspace_id: int) -> int:
    usage = await db.get(LogUsage, (workspace_id, now_ms() // DAY_MS))
    return usage.events if usage else 0


async def take_in(workspace_id: int, records: Sequence[Record | Sent], *, sender: str, host: str = "", sample: bool = False,
                  received: int | None = None) -> Intake:
    """Store one batch and raise its alerts. All of it, or, if anything fails, none."""
    sent = [r if isinstance(r, Sent) else Sent(r) for r in records]
    sent = [s for s in sent if (s.record.strip() if isinstance(s.record, str) else s.record)]
    if not sent:
        return Intake()
    received = received or now_ms()

    def read() -> list[_Row]:
        return [_Row(parse(s.record, s.at or received, host=s.host or host),
                     len(s.record.encode("utf-8", "replace")) if isinstance(s.record, str) else len(json.dumps(s.record)))
                for s in sent]

    rows = await asyncio.to_thread(read)
    async with _locks.setdefault(workspace_id, asyncio.Lock()), session_scope() as db:
        if db.bind.dialect.name == "postgresql":
            await db.execute(text("SELECT pg_advisory_xact_lock(:space, :id)"), {"space": 0x4950, "id": workspace_id})
        rules = await ruleset(db, workspace_id)
        await _intelligence(db, workspace_id, rows)

        def match() -> dict[str, float]:
            with patience() as spent:
                for row in rows:
                    row.rules = rules.match(row.view)
            return spent

        for pattern, seconds in (await asyncio.to_thread(match)).items():
            if seconds > REGEX_BATCH:
                logger.warning("a rule's regular expression is too slow and was left out of part of a batch",
                               extra={"workspace_id": workspace_id, "pattern": pattern[:200], "seconds": round(seconds, 1)})
        rows.sort(key=lambda r: r.event.t)
        for start in range(0, len(rows), 500):
            some = rows[start:start + 500]
            ids = (await db.execute(insert(LogEvent).returning(LogEvent.id, sort_by_parameter_order=True),
                                    [_values(row, workspace_id, received, sample) for row in some])).scalars().all()
            for row, new_id in zip(some, ids, strict=True):
                row.id = new_id
        opened = await _raise(db, workspace_id, rules, rows, sample=sample)
        if not sample:
            await notify.alerts_opened(db, workspace_id, opened)
        await _count(db, workspace_id, sender[:120], rows, received)
        datasets: dict[str, int] = defaultdict(int)
        for row in rows:
            datasets[row.event.fields["event.dataset"]] += 1
    return Intake(len(rows), len(opened), opened, dict(datasets))


QUIET_MS = (DAY_MS, 3 * DAY_MS)      # silent for a day, and not for so long that it is old news
USUAL = 100                          # events a source must have sent before its silence means anything


async def raise_quiet_sources(now: int | None = None) -> int:
    """An alert for each source that has sent nothing for a day. Returns how many were made."""
    now, made = now or now_ms(), 0
    async with session_scope() as db:
        quiet = (await db.execute(select(LogSource).where(
            LogSource.last_seen < now - QUIET_MS[0], LogSource.last_seen > now - QUIET_MS[1], LogSource.events >= USUAL,
            LogSource.sender != SAMPLE_SENDER))).scalars().all()
        for source in quiet:
            rule = (await ruleset(db, source.workspace_id)).rules[SOURCE_QUIET["id"]]
            group = {"event.dataset": source.dataset, "log.sender": source.sender}
            earlier = (await db.execute(select(Alert.id).where(
                Alert.workspace_id == source.workspace_id, Alert.rule_id == rule["id"], Alert.key == _hashed(key_of(group)),
                Alert.first == source.last_seen))).first()
            if rule["enabled"] and earlier is None:
                alert = Alert(workspace_id=source.workspace_id, rule_id=rule["id"], title=rule["title"], level=rule["level"],
                             techniques=rule["techniques"], key=_hashed(key_of(group)), group=group, first=source.last_seen,
                             last=now, count=1, event_ids=[], created_at=now)
                db.add(alert)
                await db.flush()
                await notify.alerts_opened(db, source.workspace_id, [alert.id])
                made += 1
    return made


async def forget(db: AsyncSession, workspace_id: int, *, before: int | None = None, sample: bool = False) -> int:
    """Delete events: those before a time, the sample data (with its alerts), or, with neither, all."""
    conditions = [LogEvent.workspace_id == workspace_id]
    if before is not None:
        conditions.append(LogEvent.t < before)
    if sample:
        conditions.append(LogEvent.sample.is_(True))
        await db.execute(delete(Alert).where(Alert.workspace_id == workspace_id, Alert.sample.is_(True)))
        await db.execute(delete(LogSource).where(LogSource.workspace_id == workspace_id, LogSource.sender == SAMPLE_SENDER))
    return (await db.execute(delete(LogEvent).where(*conditions))).rowcount or 0


async def stored(db: AsyncSession, workspace_id: int) -> int:
    return (await db.execute(select(func.count(LogEvent.id)).where(LogEvent.workspace_id == workspace_id))).scalar_one()
