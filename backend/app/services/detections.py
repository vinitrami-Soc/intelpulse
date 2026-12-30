"""A workspace's detections: the built-in pack as it has tuned it, and its own rules."""
from __future__ import annotations

import asyncio
import re
import time
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, DetectionRule, LogEvent
from ..platform import audit
from ..platform.auth import Actor
from ..platform.errors import ApiError
from ..siem import attack, sql
from ..siem.detect import RuleSet, run
from ..siem.pack import builtin
from ..siem.query import QueryError, patience, simplify
from ..siem.query import parse as parse_query
from ..siem.sigma import LEVELS, SigmaError, from_query, load

MAX_OWN = 200               # rules of its own a workspace may have
MAX_EXCEPTIONS = 50
TRY_EVENTS = 20_000         # events a correlation is tried on before it is saved
WEEK_MS = 7 * 86_400_000

_cache: dict[int, tuple[tuple[int, int], RuleSet]] = {}


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def where_of(query: str) -> dict[str, Any]:
    """A query with no figures in it, as a tree; a 422 that says what is wrong with it."""
    try:
        parsed = parse_query(query)
    except QueryError as exc:
        raise ApiError(422, "query", str(exc)) from exc
    if parsed["stats"]:
        raise ApiError(422, "query", "leave out the part after `|`: a rule tests single events")
    if "all" in parsed["where"]:
        raise ApiError(422, "query", "an empty query matches everything: say what to look for")
    return simplify(parsed["where"])


def compile_source(source: dict[str, Any], known: dict[str, dict[str, Any]], *, slug: str = "") -> dict[str, Any]:
    """One rule out of what a person wrote: Sigma, or a search with a title. 422 with the reason."""
    if "sigma" in source:
        try:
            rules = load(source["sigma"], known)
        except SigmaError as exc:
            raise ApiError(422, "sigma", str(exc)) from exc
        if len(rules) != 1:
            raise ApiError(422, "sigma", "one rule at a time: save the rules a correlation counts first")
        return rules[0]
    title = source["title"]
    name = slug or re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:80] or "search"
    try:
        return from_query(title, where_of(source["query"]), level=source["level"], group_by=source["group_by"], slug=name)
    except SigmaError as exc:
        raise ApiError(422, "rule", str(exc)) from exc


async def _rows(db: AsyncSession, workspace_id: int) -> list[DetectionRule]:
    return list((await db.execute(
        select(DetectionRule).where(DetectionRule.workspace_id == workspace_id).order_by(DetectionRule.id)
    )).scalars())


def _merged(rows: list[DetectionRule]) -> dict[str, dict[str, Any]]:
    rules = {rid: {**rule, "enabled": True, "exceptions": []} for rid, rule in builtin().items()}
    for row in rows:
        if row.source is not None:
            try:
                rule = compile_source(row.source, rules, slug=row.rule_id)
            except ApiError:      # a rule it counted is gone: it stays, off, until someone looks
                rule = {"id": row.rule_id, "title": row.source.get("title") or row.rule_id, "kind": "broken", "silent": True,
                        "level": "low", "techniques": [], "group_by": [], "description": "", "falsepositives": [],
                        "references": [], "author": "", "fold": 3600, "respond": [], "source": ""}
            rules[row.rule_id] = {**rule, "builtin": False, "written": row.source, "exceptions": []}
        elif row.rule_id not in rules:
            continue
        rule = rules[row.rule_id]
        rule["enabled"] = row.enabled and rule["kind"] != "broken"
        rule["default_level"] = rule["level"]
        if row.level in LEVELS:
            rule["level"] = row.level
        rule["exceptions"] = [{**e, "where": where_of(e["query"])} for e in row.exceptions or []]
        rule["updated_at"] = row.updated_at
    return rules


async def ruleset(db: AsyncSession, workspace_id: int) -> RuleSet:
    """The compiled rules, kept until the workspace changes one."""
    version = (await db.execute(
        select(func.count(DetectionRule.id), func.coalesce(func.max(DetectionRule.updated_at), 0))
        .where(DetectionRule.workspace_id == workspace_id)
    )).one()
    cached = _cache.get(workspace_id)
    if cached and cached[0] == tuple(version):
        return cached[1]
    made = RuleSet(r for r in _merged(await _rows(db, workspace_id)).values() if r["kind"] != "broken")
    if len(_cache) > 500:
        _cache.clear()
    _cache[workspace_id] = tuple(version), made
    return made


def shown(rule: dict[str, Any]) -> dict[str, Any]:
    """A rule as the console and the API see it."""
    keep = ("id", "title", "description", "level", "kind", "falsepositives", "references", "author", "group_by", "fold",
            "respond", "source", "enabled", "builtin")
    out = {k: rule.get(k) for k in keep}
    out["default_level"] = rule.get("default_level", rule["level"])
    out["techniques"] = attack.describe_all(rule["techniques"])
    out["exceptions"] = [{k: e.get(k) for k in ("query", "note", "by", "at")} for e in rule.get("exceptions") or []]
    out["written"] = rule.get("written")
    out["updated_at"] = rule.get("updated_at")
    if rule["kind"] == "correlation":
        out |= {"type": rule["type"], "window": rule["window"], "at_least": rule["at_least"], "field": rule["field"],
                "bases": rule["bases"], "steps": rule["steps"]}
    elif rule["kind"] == "event":
        out["where"] = rule["where"]
    return out


async def listed(db: AsyncSession, workspace_id: int) -> list[dict[str, Any]]:
    """Every rule that can alert, with how often it has in the last week."""
    since = now_ms() - WEEK_MS
    counts = {rid: (n, last) for rid, n, last in (await db.execute(
        select(Alert.rule_id, func.count(Alert.id), func.max(Alert.last))
        .where(Alert.workspace_id == workspace_id, Alert.last >= since).group_by(Alert.rule_id)
    )).all()}
    rules = _merged(await _rows(db, workspace_id))
    return [{**shown(r), "alerts_7d": counts.get(r["id"], (0, None))[0], "last_alert": counts.get(r["id"], (0, None))[1]}
            for r in rules.values() if not r["silent"] or r["kind"] == "broken"]


async def _one(db: AsyncSession, workspace_id: int, rule_id: str) -> DetectionRule | None:
    return (await db.execute(
        select(DetectionRule).where(DetectionRule.workspace_id == workspace_id, DetectionRule.rule_id == rule_id)
    )).scalars().first()


def _next(row: DetectionRule) -> int:
    """Always later than it was, so the cached rules are noticed as old even twice in a millisecond."""
    return max(now_ms(), (row.updated_at or 0) + 1)


async def create(db: AsyncSession, actor: Actor, source: dict[str, Any]) -> dict[str, Any]:
    rows = await _rows(db, actor.workspace_id)
    if sum(r.source is not None for r in rows) >= MAX_OWN:
        raise ApiError(422, "limit", f"a workspace has at most {MAX_OWN} rules of its own")
    known = _merged(rows)
    rule = compile_source(source, known)
    if rule["id"] in known:
        raise ApiError(409, "taken", f"there is a rule called `{rule['id']}` already: give this one another name")
    row = DetectionRule(workspace_id=actor.workspace_id, rule_id=rule["id"], enabled=True, exceptions=[], source=source,
                        created_by=actor.user_id, updated_at=now_ms())
    db.add(row)
    await db.flush()
    await audit.record(db, action="rule.created", actor=actor.label, workspace_id=actor.workspace_id, target=rule["id"],
                       detail={"title": rule["title"], "level": rule["level"]})
    return shown({**rule, "enabled": True, "builtin": False, "written": source, "updated_at": row.updated_at})


async def update(db: AsyncSession, actor: Actor, rule_id: str, changes: dict[str, Any]) -> dict[str, Any]:
    """Turn a rule on or off, change its level, set its exceptions, or rewrite one of your own."""
    rules = _merged(await _rows(db, actor.workspace_id))
    rule = rules.get(rule_id)
    if rule is None or (rule["silent"] and rule["kind"] != "broken"):
        raise ApiError(404, "not_found", "no such rule")
    row = await _one(db, actor.workspace_id, rule_id)
    if row is None:
        row = DetectionRule(workspace_id=actor.workspace_id, rule_id=rule_id, enabled=True, exceptions=[],
                            created_by=actor.user_id, updated_at=0)
        db.add(row)
    before = {"enabled": row.enabled, "level": row.level, "exceptions": len(row.exceptions or [])}
    if "enabled" in changes:
        row.enabled = changes["enabled"]
    if "level" in changes:
        row.level = changes["level"]
    if "exceptions" in changes:
        kept = {e["query"]: e for e in row.exceptions or []}
        fresh = []
        for exception in changes["exceptions"][:MAX_EXCEPTIONS]:
            where_of(exception["query"])
            old = kept.get(exception["query"])
            fresh.append({**old, "note": exception.get("note", "")} if old else
                         {"query": exception["query"], "note": exception.get("note", ""), "by": actor.label, "at": now_ms()})
        row.exceptions = fresh
    if "source" in changes:
        if row.source is None:
            raise ApiError(422, "builtin", "a built-in rule cannot be rewritten: turn it off and save your own")
        others = {k: v for k, v in rules.items() if k != rule_id}
        made = compile_source(changes["source"], others, slug=rule_id)
        if made["id"] != rule_id:
            raise ApiError(422, "name", f"this rule is called `{rule_id}`: a new name is a new rule")
        row.source = changes["source"]
    row.updated_at = _next(row)
    await db.flush()
    after = {"enabled": row.enabled, "level": row.level, "exceptions": len(row.exceptions or [])}
    await audit.record(db, action="rule.updated", actor=actor.label, workspace_id=actor.workspace_id, target=rule_id,
                       detail={k: {"from": before[k], "to": after[k]} for k in after if before[k] != after[k]}
                       | ({"rewritten": True} if "source" in changes else {}))
    return shown(_merged(await _rows(db, actor.workspace_id))[rule_id])


async def remove(db: AsyncSession, actor: Actor, rule_id: str) -> None:
    row = await _one(db, actor.workspace_id, rule_id)
    if row is None or row.source is None:
        raise ApiError(404, "not_found", "no such rule of your own; a built-in rule is turned off, not deleted")
    counting = [r["title"] for r in _merged(await _rows(db, actor.workspace_id)).values()
                if r["kind"] == "correlation" and rule_id in r["bases"]]
    if counting:
        raise ApiError(409, "in_use", f"`{counting[0]}` counts this rule: delete that one first")
    # another row's time moves too, or deleting the newest one could leave the version as it was
    await db.delete(row)
    _cache.pop(actor.workspace_id, None)
    await audit.record(db, action="rule.deleted", actor=actor.label, workspace_id=actor.workspace_id, target=rule_id)


async def attempt(db: AsyncSession, workspace_id: int, source: dict[str, Any], hours: int) -> dict[str, Any]:
    """What a rule would have found in the events of the last `hours`, without saving it."""
    known = _merged(await _rows(db, workspace_id))
    rule = {**compile_source(source, known), "enabled": True}
    rules = RuleSet([rule, *({**known[b], "enabled": False} for b in rule.get("bases", ()))])
    dialect = db.bind.dialect.name
    wanted = [sql.where(rules.where(r), dialect) for r in rules.tests]
    rows = (await sql.bounded(db,
        select(LogEvent.t, LogEvent.fields, LogEvent.message, LogEvent.id)
        .where(LogEvent.workspace_id == workspace_id, LogEvent.t >= now_ms() - hours * 3_600_000, or_(*wanted))
        .order_by(LogEvent.t.desc(), LogEvent.id.desc()).limit(TRY_EVENTS + 1)
    )).all()
    # by position: SQLAlchemy keeps `row.t` for itself
    events = [(at, {**fields, "message": message}) for at, fields, message, _ in rows[:TRY_EVENTS]]

    def tried() -> list[dict[str, Any]]:
        with patience():
            return run(rules, events)

    alerts = await asyncio.to_thread(tried)       # seconds of work: the server answers others meanwhile
    ids = [row[3] for row in rows]
    return {
        "rule": shown({**rule, "builtin": False}),
        "hours": hours,
        "events": len(events),
        "truncated": len(rows) > TRY_EVENTS,
        "alert_count": len(alerts),
        "alerts": [{"first": a["first"], "last": a["last"], "count": a["count"], "distinct": a["distinct"], "group": a["group"],
                    "event_ids": [ids[i] for i in a["ids"]]} for a in reversed(alerts[-50:])],
    }
