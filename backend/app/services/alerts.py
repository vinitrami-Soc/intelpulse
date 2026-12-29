"""Alerts as people work them, the risk of the hosts, people and addresses they name, and the
overview that is counted from both."""
from __future__ import annotations

import math
import statistics
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from sqlalchemy import case as when
from sqlalchemy import exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, AlertEntity, Case, LogEvent, LogSource, User
from ..platform import audit
from ..platform.auth import Actor
from ..platform.errors import ApiError
from ..siem import attack
from ..siem.pack import builtin
from ..siem.query import fold
from ..siem.sigma import LEVELS
from . import search, workflow
from .detections import now_ms

STATUSES = ("open", "acknowledged", "closed")
VERDICTS = workflow.CLOSED_REASONS
RANK = {level: n for n, level in enumerate(LEVELS)}
HOUR, DAY = 3_600_000, 86_400_000
# How likely an alert of a level is worth an analyst's time: the p in the risk formula.
WEIGHT = {"critical": 0.8, "high": 0.5, "medium": 0.25, "low": 0.1, "informational": 0.02}
HALF_LIFE = 48 * HOUR
RISK_DAYS = 7
QUIET_AFTER = 24 * HOUR


def _level_order():
    return when(dict(RANK), value=Alert.level, else_=0)


# -- risk ----------------------------------------------------------------------------------
def risk(alerts: Iterable[dict[str, Any]], now: int) -> dict[str, Any]:
    """100 × (1 − Π(1 − pᵢ)) over distinct rules: weak signals add up, one noisy rule does not.

    Each rule counts once, at its strongest: its level's weight, halved for every 48 hours since the
    alert's last event. An alert closed as a false positive or benign counts for nothing.
    """
    best: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        if alert.get("verdict") in ("false_positive", "benign"):
            continue
        p = WEIGHT.get(alert["level"], 0) * 0.5 ** (max(0, now - alert["last"]) / HALF_LIFE)
        if alert["rule_id"] not in best or p > best[alert["rule_id"]]["p"]:
            best[alert["rule_id"]] = {"rule_id": alert["rule_id"], "title": alert["title"], "level": alert["level"],
                                      "last": alert["last"], "p": p}
    left = math.prod(1 - part["p"] for part in best.values())
    parts = sorted(best.values(), key=lambda part: (-part["p"], part["rule_id"]))
    return {"score": math.floor(100 * (1 - left) + 0.5), "parts": [{**part, "p": round(part["p"], 4)} for part in parts]}


async def _risky_rows(db: AsyncSession, workspace_id: int, now: int, *conditions) -> dict[tuple[str, str], dict[str, Any]]:
    rows = (await db.execute(
        select(AlertEntity.kind, AlertEntity.name, AlertEntity.shown, Alert.id, Alert.rule_id, Alert.title, Alert.level,
               Alert.first, Alert.last, Alert.verdict, Alert.status)
        .join(Alert, Alert.id == AlertEntity.alert_id)
        .where(AlertEntity.workspace_id == workspace_id, Alert.last >= now - RISK_DAYS * DAY, *conditions)
        .order_by(Alert.last.desc(), Alert.id).limit(20_000)
    )).all()
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        entity = found.setdefault((r.kind, r.name), {"kind": r.kind, "name": r.shown, "alerts": []})
        entity["alerts"].append({"id": r.id, "rule_id": r.rule_id, "title": r.title, "level": r.level, "first": r.first,
                                 "last": r.last, "verdict": r.verdict, "status": r.status})
    return found


def _entity(found: dict[str, Any], now: int) -> dict[str, Any]:
    alerts = found["alerts"]
    return {"kind": found["kind"], "name": found["name"], "risk": risk(alerts, now)["score"], "alerts": len(alerts),
            "open": sum(a["status"] != "closed" for a in alerts),
            "level": max((a["level"] for a in alerts), key=lambda level: RANK.get(level, 0)),
            "first": min(a["first"] for a in alerts), "last": max(a["last"] for a in alerts)}


async def entities(db: AsyncSession, workspace_id: int, *, kind: str | None = None, q: str = "", limit: int = 100) -> list[dict]:
    """The hosts, people and addresses alerts have named in the last seven days, riskiest first."""
    now = now_ms()
    conditions = [AlertEntity.kind == kind] if kind else []
    if q.strip():
        conditions.append(AlertEntity.name.contains(fold(q.strip()), autoescape=True))
    rows = [_entity(f, now) for f in (await _risky_rows(db, workspace_id, now, *conditions)).values()]
    return sorted(rows, key=lambda e: (-e["risk"], -e["last"], e["name"]))[:limit]


async def entity(db: AsyncSession, workspace_id: int, kind: str, name: str) -> dict[str, Any]:
    """One of them: its risk with the arithmetic, its alerts, and what its events have in common."""
    now = now_ms()
    found = await _risky_rows(db, workspace_id, now, AlertEntity.kind == kind, AlertEntity.name == fold(name)[:255])
    alerts = next(iter(found.values()))["alerts"] if found else []
    columns = {"host": (LogEvent.host,), "user": (LogEvent.user,), "ip": (LogEvent.src_ip, LogEvent.dst_ip)}[kind]
    where = (LogEvent.workspace_id == workspace_id) & (LogEvent.t >= now - RISK_DAYS * DAY) & \
        or_(*(column == fold(name)[:column.type.length] for column in columns))
    first, last, total = (await search.bounded(db, select(func.min(LogEvent.t), func.max(LogEvent.t), func.count()).where(where))).one()
    if not total and not alerts:
        raise ApiError(404, "not_found", "nothing here names it in the last seven days")
    step, bars = await search.histogram(db, where, now - RISK_DAYS * DAY, now)
    return {
        "kind": kind, "name": next(iter(found.values()))["name"] if found else name,
        "risk": risk(alerts, now), "alerts": alerts[:100], "events": total, "first": first, "last": last,
        "step": step, "histogram": bars, "facets": await search.facets(db, where),
    }


# -- the queue ------------------------------------------------------------------------------
def shown(alert: Alert, assignee: User | None = None) -> dict[str, Any]:
    rule = builtin().get(alert.rule_id)
    order = rule["group_by"] if rule else sorted(alert.group)
    return {
        "id": alert.id, "rule_id": alert.rule_id, "title": alert.title, "level": alert.level,
        "group": {n: alert.group[n] for n in [*order, *sorted(alert.group)] if n in alert.group},
        "techniques": attack.describe_all(alert.techniques), "first": alert.first, "last": alert.last, "count": alert.count,
        "distinct": alert.distinct, "status": alert.status, "verdict": alert.verdict, "assignee": workflow.person(assignee),
        "case_id": alert.case_id, "created_at": alert.created_at, "acknowledged_at": alert.acknowledged_at,
        "closed_at": alert.closed_at, "sample": alert.sample,
    }


async def listed(db: AsyncSession, workspace_id: int, *, status: str | None = None, level: str | None = None,
                 rule: str | None = None, q: str = "", kind: str | None = None, name: str = "", assignee: int | None = None,
                 since: int | None = None, sort: str = "level", limit: int = 50, offset: int = 0) -> dict[str, Any]:
    conditions = [Alert.workspace_id == workspace_id]
    if status == "active":
        conditions.append(Alert.status != "closed")
    elif status:
        conditions.append(Alert.status == status)
    if level:
        conditions.append(Alert.level == level)
    if rule:
        conditions.append(Alert.rule_id == rule)
    if assignee is not None:
        conditions.append(Alert.assignee_id == assignee if assignee else Alert.assignee_id.is_(None))
    if since:
        conditions.append(Alert.last >= since)
    named = select(AlertEntity.alert_id).where(AlertEntity.alert_id == Alert.id)
    if kind and name:
        conditions.append(exists(named.where(AlertEntity.kind == kind, AlertEntity.name == fold(name)[:255])))
    if q.strip():
        text = fold(q.strip())
        conditions.append(or_(func.lower(Alert.title).contains(text, autoescape=True),
                              exists(named.where(AlertEntity.name.contains(text, autoescape=True)))))
    order = (_level_order().desc(), Alert.last.desc()) if sort == "level" else (Alert.last.desc(),)
    rows = (await db.execute(
        select(Alert, User).outerjoin(User, User.id == Alert.assignee_id).where(*conditions)
        .order_by(*order, Alert.id.desc()).limit(limit).offset(offset))).all()
    counts = dict((await db.execute(select(Alert.level, func.count()).where(*conditions).group_by(Alert.level))).all())
    entities_of = defaultdict(list)
    if rows:
        for e in (await db.execute(select(AlertEntity).where(AlertEntity.alert_id.in_([a.id for a, _ in rows]))
                                   .order_by(AlertEntity.kind, AlertEntity.name))).scalars():
            entities_of[e.alert_id].append({"kind": e.kind, "name": e.shown})
    return {"total": sum(counts.values()), "levels": {lv: counts.get(lv, 0) for lv in reversed(LEVELS)},
            "alerts": [{**shown(a, u), "entities": entities_of[a.id]} for a, u in rows]}


async def get(db: AsyncSession, workspace_id: int, alert_id: int) -> Alert:
    alert = await db.get(Alert, alert_id)
    if alert is None or alert.workspace_id != workspace_id:
        raise ApiError(404, "not_found", "no such alert")
    return alert


async def detail(db: AsyncSession, workspace_id: int, alert_id: int) -> dict[str, Any]:
    alert = await get(db, workspace_id, alert_id)
    assignee = await db.get(User, alert.assignee_id) if alert.assignee_id else None
    named = (await db.execute(select(AlertEntity).where(AlertEntity.alert_id == alert.id)
                              .order_by(AlertEntity.kind, AlertEntity.name))).scalars().all()
    events = (await db.execute(select(LogEvent).where(LogEvent.workspace_id == workspace_id, LogEvent.id.in_(alert.event_ids or [0]))
                               .order_by(LogEvent.t, LogEvent.id))).scalars().all()
    related = (await db.execute(
        select(Alert, User).outerjoin(User, User.id == Alert.assignee_id)
        .where(Alert.workspace_id == workspace_id, Alert.id != alert.id, Alert.last >= alert.first - DAY,
                            Alert.first <= alert.last + DAY,
                            exists(select(AlertEntity.alert_id).where(
                                AlertEntity.alert_id == Alert.id,
                                or_(*((AlertEntity.kind == e.kind) & (AlertEntity.name == e.name) for e in named))
                                if named else AlertEntity.alert_id.is_(None))))
        .order_by(Alert.first, Alert.id).limit(50))).all()
    return {**shown(alert, assignee), "entities": [{"kind": e.kind, "name": e.shown} for e in named],
            "events": [search.shown(e) for e in events], "events_gone": len(alert.event_ids or []) - len(events),
            "related": [shown(a, u) for a, u in related]}


async def update(db: AsyncSession, actor: Actor, ids: list[int], changes: dict[str, Any]) -> int:
    """Status, verdict and assignee, for one alert or many. Closing needs a verdict; reopening drops it."""
    rows = (await db.execute(select(Alert).where(Alert.workspace_id == actor.workspace_id, Alert.id.in_(ids)))).scalars().all()
    if len(rows) != len(set(ids)):
        raise ApiError(404, "not_found", "no such alert")
    if changes.get("assignee_id") is not None and await workflow.member(db, actor.workspace_id, changes["assignee_id"]) is None:
        raise ApiError(422, "invalid", "the assignee must be an active member of this workspace")
    now, changed = now_ms(), 0
    for alert in rows:
        before = (alert.status, alert.verdict, alert.assignee_id)
        status = changes.get("status", alert.status)
        if "assignee_id" in changes:
            alert.assignee_id = changes["assignee_id"]
        if status == "closed":
            verdict = changes.get("verdict", alert.verdict)
            if verdict not in VERDICTS:
                raise ApiError(422, "invalid", "closing an alert needs a verdict: " + ", ".join(VERDICTS))
            alert.verdict = verdict
            alert.closed_at = alert.closed_at if alert.status == "closed" else now
        else:
            if changes.get("verdict"):
                raise ApiError(422, "invalid", "only a closed alert has a verdict")
            alert.verdict = alert.closed_at = None
        if status != "open" and alert.acknowledged_at is None:
            alert.acknowledged_at = now
        alert.status = status
        changed += before != (alert.status, alert.verdict, alert.assignee_id)
    if changed:
        await audit.record(db, action="alert.updated", actor=actor.label, workspace_id=actor.workspace_id,
                           target=",".join(str(i) for i in sorted(set(ids)))[:500],
                           detail={"alerts": changed, **{k: v for k, v in changes.items() if v is not None or k == "assignee_id"}})
    return changed


async def join_case(db: AsyncSession, actor: Actor, alert: Alert, case: Case) -> None:
    """Another alert of the same story, in a case someone already has. The case is as urgent as the worst of them."""
    if case.status == "closed":
        raise ApiError(409, "closed", "that case is closed: reopen it, or open another")
    alert.case_id = case.id
    if RANK[alert.level] > RANK.get(case.priority, 0):
        case.priority = alert.level
    if alert.status == "open":
        alert.status, alert.acknowledged_at = "acknowledged", now_ms()
    await audit.record(db, action="case.alert_added", actor=actor.label, workspace_id=actor.workspace_id, target=case.id,
                       detail={"alert": alert.id, "title": alert.title})


# -- the overview ----------------------------------------------------------------------------
async def overview(db: AsyncSession, workspace_id: int, *, hours: int) -> dict[str, Any]:
    """Everything the first screen shows, over one window, and the same figures for the window before it."""
    now = now_ms()
    start, span = now - hours * HOUR, hours * HOUR

    async def count(low: int, high: int) -> tuple[int, int]:
        events = (await db.execute(select(func.count()).select_from(LogEvent).where(
            LogEvent.workspace_id == workspace_id, LogEvent.t >= low, LogEvent.t < high))).scalar_one()
        alerts = (await db.execute(select(func.count()).select_from(Alert).where(
            Alert.workspace_id == workspace_id, Alert.first >= low, Alert.first < high))).scalar_one()
        return events, alerts

    events, alerts = await count(start, now + HOUR)
    events_before, alerts_before = await count(start - span, start)
    active = dict((await db.execute(select(Alert.level, func.count()).where(
        Alert.workspace_id == workspace_id, Alert.status != "closed").group_by(Alert.level))).all())
    rows = (await db.execute(select(Alert.level, Alert.first, Alert.techniques, Alert.rule_id, Alert.title,
                                    Alert.created_at, Alert.acknowledged_at, Alert.closed_at).where(
        Alert.workspace_id == workspace_id, Alert.last >= start))).all()
    step = search.step_for(start, now)
    bars: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    techniques: dict[str, int] = defaultdict(int)
    by_rule: dict[str, list] = {}
    for r in rows:
        at = max(r.first, start)
        bars[at - at % step][r.level] += 1
        for tid in r.techniques:
            techniques[tid] += 1
        by_rule.setdefault(r.rule_id, [r.title, r.level, 0])[2] += 1
    where = (LogEvent.workspace_id == workspace_id) & (LogEvent.t >= start) & (LogEvent.t < now + HOUR)
    _, volume = await search.histogram(db, where, start, now)
    acknowledged = [r.acknowledged_at - r.created_at for r in rows if r.acknowledged_at]
    closed = [r.closed_at - r.created_at for r in rows if r.closed_at]
    risky = await entities(db, workspace_id, limit=8)
    sources = await log_sources(db, workspace_id)
    return {
        "hours": hours, "from": start, "to": now, "step": step,
        "events": events, "events_before": events_before, "alerts": alerts, "alerts_before": alerts_before,
        "active": {level: active.get(level, 0) for level in reversed(LEVELS)},
        "volume": volume, "alert_bars": [[t, dict(levels)] for t, levels in sorted(bars.items())],
        "techniques": dict(sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rules": [{"rule_id": rid, "title": t, "level": lv, "alerts": n} for rid, (t, lv, n) in
                  sorted(by_rule.items(), key=lambda kv: (-RANK[kv[1][1]], -kv[1][2], kv[0]))[:8]],
        "median_ack_ms": round(statistics.median(acknowledged)) if acknowledged else None,
        "median_close_ms": round(statistics.median(closed)) if closed else None,
        "entities": risky, "sources": len(sources), "quiet": [s for s in sources if s["quiet"]],
    }


async def log_sources(db: AsyncSession, workspace_id: int) -> list[dict[str, Any]]:
    """Who sends what, how much, and who has stopped."""
    now = now_ms()
    names = _dataset_names()
    rows = (await db.execute(select(LogSource).where(LogSource.workspace_id == workspace_id)
                             .order_by(LogSource.last_seen.desc(), LogSource.dataset, LogSource.sender))).scalars()
    return [{"dataset": s.dataset, "name": names.get(s.dataset, s.dataset), "sender": s.sender, "events": s.events, "bytes": s.bytes,
             "first_seen": s.first_seen, "last_seen": s.last_seen, "quiet": now - s.last_seen > QUIET_AFTER} for s in rows]


def _dataset_names() -> dict[str, str]:
    from ..siem.parse import sources
    return {s["id"]: s["name"] for s in sources()} | {
        "windows.security": "Windows Security", "windows.sysmon": "Sysmon", "windows.powershell": "PowerShell",
        "windows.defender": "Microsoft Defender", "windows.system": "Windows System", "windows": "Windows events",
        "syslog": "Other syslog", "generic": "Unrecognised text"}
