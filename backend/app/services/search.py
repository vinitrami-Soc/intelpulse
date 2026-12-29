"""Searching events: the matching lines, when they happened, what they have in common, and figures."""
from __future__ import annotations

import time
from collections import Counter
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
    a later page (`before`, the last event's time and id) does without them.

    The events are read twice at most, however much is asked: once for the histogram, which is also the
    total, and once for the newest matches, which hold both the page and the common values."""
    began = time.perf_counter()
    where, stats = matching(db, workspace_id, query, start, end)
    out: dict[str, Any] = {"from": start, "to": end, "stats": await figures(db, where, stats) if stats else None, "events": [], "next": None}
    newest: ColumnElement[bool] | None = where
    if details:
        out["step"], out["histogram"] = await histogram(db, where, start, end)
        out["total"], out["facets"] = sum(n for _, n, _ in out["histogram"]), {}
        newest = and_(where, LogEvent.t >= _reaching(out["histogram"], FACET_ROWS, start)) if out["total"] else None
    if before:
        t, last_id = before
        newest = and_(where, or_(LogEvent.t < t, and_(LogEvent.t == t, LogEvent.id < last_id)))
    if not stats and newest is not None:
        columns = [sql.COLUMNS[name] for name in FACETS] if details else []
        rows = (await bounded(db, select(LogEvent.id, *columns).where(newest).order_by(LogEvent.t.desc(), LogEvent.id.desc())
                              .limit(FACET_ROWS if details else limit + 1))).all()
        page = [row[0] for row in rows[:limit]]
        found = {e.id: e for e in (await db.execute(select(LogEvent).where(LogEvent.id.in_(page)))).scalars()}
        out["events"] = [shown(found[i]) for i in page if i in found]
        out["next"] = [found[page[-1]].t, page[-1]] if len(rows) > limit else None
        if details:
            out["facets"] = common(rows)
    out["took_ms"] = round((time.perf_counter() - began) * 1000)
    return out


def _reaching(bars: Sequence[Sequence[int]], rows: int, start: int) -> int:
    """Since when there are at least `rows` matches: the newest of many need not look at the oldest."""
    for bucket, n, _ in reversed(bars):
        rows -= n
        if rows <= 0:
            return max(start, bucket)
    return start


def common(rows: Sequence[Any], top: int = 6) -> dict[str, list]:
    """The most common values of the leading fields. A row is an id and then a value for each."""
    counted = {name: Counter(row[n] for row in rows if row[n]) for n, name in enumerate(FACETS, 1)}
    return {name: [[v, c] for v, c in sorted(values.items(), key=lambda item: (-item[1], item[0]))[:top]] for name, values in counted.items() if values}


async def histogram(db: AsyncSession, where: ColumnElement[bool], start: int, end: int) -> tuple[int, list[list[int]]]:
    """[bucket start, events, of which matched a rule], for the buckets that have any."""
    step = step_for(start, end)
    bucket = (LogEvent.t - LogEvent.t % step).label("bucket")
    rows = await bounded(db, select(bucket, func.count(), func.count().filter(LogEvent.rules != ""))
                         .where(where).group_by(bucket).order_by(bucket))
    return step, [[int(b), n, flagged] for b, n, flagged in rows]


async def facets(db: AsyncSession, where: ColumnElement[bool]) -> dict[str, list]:
    """The common values over the newest matches, for a view that does not list them."""
    return common((await bounded(db, select(LogEvent.id, *(sql.COLUMNS[name] for name in FACETS)).where(where)
                                 .order_by(LogEvent.t.desc(), LogEvent.id.desc()).limit(FACET_ROWS))).all())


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
