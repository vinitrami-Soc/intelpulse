"""Searching events: the matching lines, when they happened, what they have in common, and figures."""
from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any

from sqlalchemy import ColumnElement, and_, distinct, func, or_, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import LogEvent, SavedSearch
from ..platform.errors import ApiError
from ..siem import sql
from ..siem.query import QueryError, parse
from .detections import now_ms

COUNT_LIMIT = 100_000       # a total above this is shown as "more than"
FACET_ROWS = 10_000         # the newest matches the common values are counted over
SECONDS = 15                # a search that takes longer is stopped
BUCKETS = 60
STEPS = [n * 1000 for n in (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10_800, 21_600, 43_200, 86_400, 604_800)]
FACETS = ("event.dataset", "event.action", "event.outcome", "host.name", "user.name", "source.ip", "destination.ip")
MAX_RANGE_MS = 366 * 86_400_000


def step_for(start: int, end: int) -> int:
    """The bar width that gives at most about BUCKETS bars, one a person can name."""
    wanted = max(1, (end - start) // BUCKETS)
    return next((s for s in STEPS if s >= wanted), STEPS[-1])


def shown(event: LogEvent) -> dict[str, Any]:
    return {"id": event.id, "t": event.t, "received": event.received, "fields": event.fields, "message": event.message,
            "rules": event.rules.split()}


def window(start: int | None, end: int | None, hours: int = 24) -> tuple[int, int]:
    end = now_ms() + 60_000 if end is None else end
    start = end - hours * 3_600_000 if start is None else start
    if start >= end:
        raise ApiError(422, "range", "the search ends before it starts")
    if end - start > MAX_RANGE_MS:
        raise ApiError(422, "range", "a search spans at most a year")
    return start, end


async def bounded(db: AsyncSession, statement) -> Any:
    """Run a search under a time limit, and say so in words when it runs out."""
    if db.bind.dialect.name == "postgresql":
        await db.execute(text(f"SET LOCAL statement_timeout = {SECONDS * 1000}"))
    try:
        return await db.execute(statement)
    except DBAPIError as exc:
        if "statement timeout" in str(exc.orig) or "canceling" in str(exc.orig):
            raise ApiError(422, "slow", f"this search took more than {SECONDS} seconds: "
                                        "make the time range shorter, or start with a host, a user or an address") from exc
        raise


def matching(db: AsyncSession, workspace_id: int, query: str, start: int, end: int) -> tuple[ColumnElement[bool], dict | None]:
    try:
        parsed = parse(query)
        where = sql.where(parsed["where"], db.bind.dialect.name)
    except QueryError as exc:
        raise ApiError(422, "query", str(exc), extra={"at": exc.at}) from exc
    return and_(LogEvent.workspace_id == workspace_id, LogEvent.t >= start, LogEvent.t < end, where), parsed["stats"]


async def search(db: AsyncSession, workspace_id: int, query: str, *, start: int, end: int, limit: int = 50,
                 before: tuple[int, int] | None = None, details: bool = True) -> dict[str, Any]:
    """The newest matching events. `details` adds the total, the histogram and the common values;
    a later page (`before`, the last event's time and id) does without them."""
    began = time.perf_counter()
    where, stats = matching(db, workspace_id, query, start, end)
    out: dict[str, Any] = {"from": start, "to": end, "stats": None}
    if stats:
        out["stats"] = await figures(db, where, stats)
    page = where
    if before:
        t, last_id = before
        page = and_(where, or_(LogEvent.t < t, and_(LogEvent.t == t, LogEvent.id < last_id)))
    rows = [] if stats else (await bounded(db, select(LogEvent).where(page).order_by(LogEvent.t.desc(), LogEvent.id.desc())
                                           .limit(limit + 1))).scalars().all()
    out["events"] = [shown(e) for e in rows[:limit]]
    out["next"] = [rows[limit - 1].t, rows[limit - 1].id] if len(rows) > limit else None
    if details:
        some = select(LogEvent.id).where(where).limit(COUNT_LIMIT + 1).subquery()
        total = (await bounded(db, select(func.count()).select_from(some))).scalar_one()
        out["total"], out["capped"] = min(total, COUNT_LIMIT), total > COUNT_LIMIT
        out["step"], out["histogram"] = await histogram(db, where, start, end)
        out["facets"] = {} if stats else await facets(db, where)
    out["took_ms"] = round((time.perf_counter() - began) * 1000)
    return out


async def histogram(db: AsyncSession, where: ColumnElement[bool], start: int, end: int) -> tuple[int, list[list[int]]]:
    """[bucket start, events, of which matched a rule], for the buckets that have any."""
    step = step_for(start, end)
    bucket = (LogEvent.t - LogEvent.t % step).label("bucket")
    rows = await bounded(db, select(bucket, func.count(), func.count().filter(LogEvent.rules != ""))
                         .where(where).group_by(bucket).order_by(bucket))
    return step, [[int(b), n, flagged] for b, n, flagged in rows]


async def facets(db: AsyncSession, where: ColumnElement[bool], names: Sequence[str] = FACETS, top: int = 6) -> dict[str, list]:
    """The most common values of the leading fields, over the newest matches."""
    columns = [sql.COLUMNS[name].label(f"f{n}") for n, name in enumerate(names)]
    recent = select(*columns).where(where).order_by(LogEvent.t.desc()).limit(FACET_ROWS).subquery()
    found = {}
    for n, name in enumerate(names):
        value = recent.c[f"f{n}"]
        rows = (await bounded(db, select(value, func.count()).where(value.is_not(None), value != "").group_by(value)
                              .order_by(func.count().desc(), value).limit(top))).all()
        if rows:
            found[name] = [[v, c] for v, c in rows]
    return found


async def figures(db: AsyncSession, where: ColumnElement[bool], stats: dict[str, Any]) -> dict[str, Any]:
    """`| stats …`: one row for each group, the largest first."""
    dialect = db.bind.dialect.name
    groups = [sql.folded(f, dialect).label(f"g{n}") for n, f in enumerate(stats["by"])]
    made = []
    for n, agg in enumerate(stats["aggs"]):
        if agg["fn"] == "count":
            made.append(func.count().label(f"a{n}"))
        elif agg["fn"] == "dc":
            made.append(func.count(distinct(sql.folded(agg["field"], dialect))).label(f"a{n}"))
        else:
            number = sql.as_number(agg["field"], dialect)
            made.append(getattr(func, agg["fn"])(number).label(f"a{n}"))
    order = made[0].asc() if stats["order"] == "asc" else made[0].desc()
    statement = select(*groups, *made).where(where, *(g.is_not(None) for g in groups), *(g != "" for g in groups))
    if groups:
        statement = statement.group_by(*groups).order_by(order.nulls_last(), *groups)
    rows = (await bounded(db, statement.limit(stats["limit"]))).all()
    names = [a["fn"] if a["fn"] == "count" else f"{a['fn']}({a['field']})" for a in stats["aggs"]]
    tidy = lambda v: round(v, 6) if isinstance(v, float) else v  # noqa: E731
    return {"columns": [*stats["by"], *names], "groups": len(stats["by"]), "rows": [[tidy(v) for v in row] for row in rows]}


# -- saved searches ------------------------------------------------------------------------
async def saved(db: AsyncSession, workspace_id: int) -> list[dict[str, Any]]:
    rows = (await db.execute(select(SavedSearch).where(SavedSearch.workspace_id == workspace_id).order_by(SavedSearch.name))).scalars()
    return [{"id": s.id, "name": s.name, "query": s.query, "hours": s.hours} for s in rows]
