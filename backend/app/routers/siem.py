"""The SIEM over HTTP: sending events, searching them, and working what the detections find."""
from __future__ import annotations

import json
import zlib
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_session
from ..models import LogEvent, SavedSearch
from ..platform import audit, auth, scope, server_settings
from ..platform.auth import Actor
from ..platform.budget import spend_triage
from ..platform.deps import require_actor, require_member, require_session_admin, token_allows
from ..platform.errors import ApiError
from ..schemas import AlertIn
from ..services import alerts as queue
from ..services import detections, logs
from ..services import search as finder
from ..services.intake import open_case
from ..services.logs import Sent
from ..siem import attack
from ..siem.events import parse_time
from ..siem.parse import sources as formats
from ..text import clean_label

router = APIRouter(tags=["siem"])
collector = APIRouter(tags=["siem"])
MAX_UNPACKED = 25 * 1024 * 1024


# -- sending events ----------------------------------------------------------------------------------
def _unpack(body: bytes, encoding: str) -> str:
    """The body as text. A small gzip can hold gigabytes, so unpacking stops at a limit."""
    if encoding in ("gzip", "deflate"):
        opener = zlib.decompressobj(47)     # gzip or zlib, by its header
        try:
            body = opener.decompress(body, MAX_UNPACKED)
        except zlib.error as exc:
            raise ApiError(400, "encoding", f"the body is not valid {encoding}") from exc
        if opener.unconsumed_tail:
            raise ApiError(413, "too_large", f"the batch unpacks to more than {MAX_UNPACKED // 1024 // 1024} MB: send it in parts")
    elif encoding not in ("", "identity"):
        raise ApiError(415, "encoding", "send the body plain or as gzip")
    return body.decode("utf-8", "replace")


def read_records(text: str) -> list[logs.Record]:
    """Events out of a body: a JSON array, {"events": […]}, one JSON object, or a record on each line."""
    start = text.lstrip()[:1]
    if start in ("[", "{") and len(text) <= MAX_UNPACKED:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data, dict):
            data = data["events"] if isinstance(data.get("events"), list) else [data]
        if isinstance(data, list):
            return [r for r in data if isinstance(r, str | dict)]
    return [line for line in text.split("\n") if line.strip()]


async def _room(db: AsyncSession, workspace_id: int, wanted: int) -> None:
    if wanted > logs.MAX_BATCH:
        raise ApiError(413, "too_many", f"a batch holds at most {logs.MAX_BATCH:,} events: this one has {wanted:,}")
    budget = await server_settings.event_budget(db)
    used = await logs.used_today(db, workspace_id)
    if used + wanted > budget:
        raise ApiError(429, "event_budget", f"this workspace has used {used:,} of its {budget:,} events for today (UTC): "
                                            "send less, or ask the server's owner for a larger budget", {"Retry-After": "3600"})


@router.post("/events", status_code=202)
async def receive_events(request: Request, host: str = Query("", max_length=200), sample: bool = False,
                         actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """Send logs: text with a line for each event, NDJSON, or a JSON array. gzip is welcome.

    Each record's own format is recognised, whatever it is mixed with; what is not recognised is kept
    as text. Needs a session or an API token with the `ingest` scope. `sample=true` marks events that
    `DELETE /api/events?what=sample` removes again, with their alerts."""
    text = _unpack(await request.body(), request.headers.get("content-encoding", "").lower().strip())
    records = await run_in_threadpool(read_records, text)
    await _room(db, actor.workspace_id, len(records))
    await db.commit()      # nothing of this session may wait while the batch is written by its own
    taken = await logs.take_in(actor.workspace_id, records, sender=logs.SAMPLE_SENDER if sample else actor.label, host=host, sample=sample)
    return {"accepted": taken.accepted, "alerts": taken.alerts, "datasets": taken.datasets}


# Splunk's HTTP Event Collector, so Vector, Fluent Bit, the OpenTelemetry Collector, Docker's splunk
# driver, Cribl and the rest send here with only an address and a token.
def _hec(status: int, code: int, text: str) -> JSONResponse:
    return JSONResponse({"text": text, "code": code}, status_code=status)


async def _hec_actor(request: Request, db: AsyncSession) -> Actor | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() not in ("splunk", "bearer") or not token.strip().startswith(auth.TOKEN_PREFIX):
        return None
    return await auth.find_token(db, token.strip())


def read_hec(text: str) -> list[Sent] | None:
    """`{"event": …, "time": …, "host": …}`, one after another with or without space between."""
    decoder, at, found = json.JSONDecoder(), 0, []
    while True:
        while at < len(text) and text[at] in " \t\r\n":
            at += 1
        if at >= len(text):
            return found
        try:
            envelope, at = decoder.raw_decode(text, at)
        except (ValueError, RecursionError):
            return None
        for item in envelope if isinstance(envelope, list) else [envelope]:
            if not isinstance(item, dict) or not isinstance(item.get("event"), str | dict) or not item["event"]:
                return None
            record = item["event"]
            if isinstance(record, dict) and isinstance(item.get("fields"), dict):
                record = {**item["fields"], **record}
            when = item.get("time")
            stamp = parse_time(str(when), detections.now_ms()) if isinstance(when, str | int | float) and when else None
            found.append(Sent(record, stamp, str(item.get("host") or "")[:200]))


@collector.get("/services/collector/health", include_in_schema=False)
async def hec_health() -> JSONResponse:
    return _hec(200, 17, "HEC is healthy")


@collector.post("/services/collector")
@collector.post("/services/collector/event")
@collector.post("/services/collector/event/1.0", include_in_schema=False)
async def hec_events(request: Request, db: AsyncSession = Depends(get_session)) -> JSONResponse:
    """Splunk's event endpoint: `Authorization: Splunk <an ingest token>`."""
    return await _collect(request, db, raw=False)


@collector.post("/services/collector/raw")
@collector.post("/services/collector/raw/1.0", include_in_schema=False)
async def hec_raw(request: Request, db: AsyncSession = Depends(get_session)) -> JSONResponse:
    """Splunk's raw endpoint: a line for each event."""
    return await _collect(request, db, raw=True)


async def _collect(request: Request, db: AsyncSession, *, raw: bool) -> JSONResponse:
    actor = await _hec_actor(request, db)
    if actor is None:
        return _hec(401, 3, "Invalid authorization") if request.headers.get("authorization") else _hec(401, 2, "Token is required")
    if not token_allows(actor.scope, "POST", "app.routers.siem.receive_events"):
        return _hec(403, 4, "Invalid token")
    text = _unpack(await request.body(), request.headers.get("content-encoding", "").lower().strip())
    host = request.query_params.get("host", "")[:200]
    records = [line for line in text.split("\n") if line.strip()] if raw else await run_in_threadpool(read_hec, text)
    if records is None:
        return _hec(400, 6, "Invalid data format")
    if not records:
        return _hec(400, 5, "No data")
    await _room(db, actor.workspace_id, len(records))
    await db.commit()
    await logs.take_in(actor.workspace_id, records, sender=actor.label, host=host)
    return _hec(200, 0, "Success")


# -- searching --------------------------------------------------------------------------------------
Text = Annotated[str, Query(max_length=4_000)]
Millis = Annotated[int | None, Query(ge=0, le=7_258_118_400_000)]


@router.get("/search")
async def search_events(q: Text = "", start: Annotated[int | None, Query(alias="from", ge=0)] = None,
                        end: Annotated[int | None, Query(alias="to", ge=0)] = None, hours: int = Query(24, ge=1, le=8_784),
                        limit: int = Query(50, ge=1, le=500), before: str = Query("", max_length=60, pattern=r"^(\d+\.\d+)?$"),
                        actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """Search events by time (epoch milliseconds, or the last `hours`), newest first: the events, how
    many there are, when they happened, and their most common values. `… | stats count by field`
    answers with figures instead. `before` is `next` from the page before, joined with a dot."""
    low, high = finder.window(start, end, hours)
    page = tuple(int(n) for n in before.split(".")) if before else None
    return await finder.search(db, actor.workspace_id, q, start=low, end=high, limit=limit, before=page, details=page is None)


@router.get("/events/{event_id}")
async def read_event(event_id: int, actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    event = await db.get(LogEvent, event_id)
    if event is None or event.workspace_id != actor.workspace_id:
        raise ApiError(404, "not_found", "no such event")
    return finder.shown(event)


@router.delete("/events")
async def delete_events(what: Literal["sample", "all"] = "sample", actor: Actor = Depends(require_session_admin),
                        db: AsyncSession = Depends(get_session)) -> dict[str, int]:
    """Delete the sample data with its alerts, or every event this workspace has."""
    deleted = await logs.forget(db, actor.workspace_id, sample=what == "sample")
    await audit.record(db, action="events.deleted", actor=actor.label, workspace_id=actor.workspace_id,
                       detail={"what": what, "events": deleted})
    return {"deleted": deleted}


class SavedIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    query: str = Field(..., max_length=4_000)
    hours: int = Field(24, ge=1, le=8_784)

    @field_validator("name")
    @classmethod
    def _one_line(cls, value: str) -> str:
        return clean_label(value, 120) or "Saved search"


@router.get("/searches")
async def list_searches(actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> list[dict[str, Any]]:
    return await finder.saved(db, actor.workspace_id)


@router.post("/searches", status_code=201)
async def save_search(body: SavedIn, actor: Actor = Depends(require_member), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    finder.matching(db, actor.workspace_id, body.query, 0, 1)     # refuses a query that cannot run
    if (await db.execute(select(func.count(SavedSearch.id)).where(SavedSearch.workspace_id == actor.workspace_id))).scalar_one() >= 200:
        raise ApiError(422, "limit", "a workspace keeps at most 200 saved searches")
    row = SavedSearch(workspace_id=actor.workspace_id, name=body.name, query=body.query, hours=body.hours,
                      created_by=actor.user_id, created_at=detections.now_ms())
    db.add(row)
    await db.flush()
    return {"id": row.id, "name": row.name, "query": row.query, "hours": row.hours}


@router.delete("/searches/{search_id}", status_code=204)
async def delete_search(search_id: int, actor: Actor = Depends(require_member), db: AsyncSession = Depends(get_session)) -> None:
    row = await db.get(SavedSearch, search_id)
    if row is None or row.workspace_id != actor.workspace_id:
        raise ApiError(404, "not_found", "no such saved search")
    await db.delete(row)


# -- alerts --------------------------------------------------------------------------------------------
Level = Literal["critical", "high", "medium", "low", "informational"]
Kind = Literal["host", "user", "ip"]


@router.get("/alerts")
async def list_alerts(status: Literal["active", "open", "acknowledged", "closed"] | None = None, level: Level | None = None,
                      rule: str | None = Query(None, max_length=80), q: str = Query("", max_length=200), kind: Kind | None = None,
                      name: str = Query("", max_length=255), assignee: int | None = Query(None, ge=0), hours: int | None = Query(None, ge=1, le=8_784),
                      sort: Literal["level", "last"] = "level", limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=100_000),
                      actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """What the detections found, most serious first. `status=active` is open and acknowledged;
    `assignee=0` is nobody's."""
    since = detections.now_ms() - hours * queue.HOUR if hours else None
    return await queue.listed(db, actor.workspace_id, status=status, level=level, rule=rule, q=q, kind=kind, name=name,
                              assignee=assignee, since=since, sort=sort, limit=limit, offset=offset)


class AlertUpdate(BaseModel):
    """Send only what changes. Closing needs a verdict."""

    model_config = {"extra": "forbid"}
    status: Literal["open", "acknowledged", "closed"] | None = None
    verdict: Literal["true_positive", "false_positive", "benign", "duplicate"] | None = None
    assignee_id: int | None = Field(None, ge=1, le=2**31 - 1)

    @model_validator(mode="after")
    def _something(self) -> AlertUpdate:
        if not self.model_fields_set & {"status", "verdict", "assignee_id"}:
            raise ValueError("nothing to change: send status, verdict or assignee_id")
        return self

    def changes(self) -> dict[str, Any]:
        sent = self.model_dump(include=self.model_fields_set & {"status", "verdict", "assignee_id"})
        return {k: v for k, v in sent.items() if v is not None or k == "assignee_id"}


class AlertsUpdate(AlertUpdate):
    ids: list[int] = Field(..., min_length=1, max_length=200)


@router.patch("/alerts")
async def update_alerts(body: AlertsUpdate, actor: Actor = Depends(require_member), db: AsyncSession = Depends(get_session)) -> dict[str, int]:
    """The same change to many alerts at once."""
    return {"changed": await queue.update(db, actor, body.ids, body.changes())}


@router.get("/alerts/{alert_id}")
async def read_alert(alert_id: int, actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """One alert: its events, the rule behind it, and the other alerts that name the same things."""
    found = await queue.detail(db, actor.workspace_id, alert_id)
    rules = {r["id"]: r for r in await detections.listed(db, actor.workspace_id)}
    return {**found, "rule": rules.get(found["rule_id"])}


@router.patch("/alerts/{alert_id}")
async def update_alert(alert_id: int, body: AlertUpdate, actor: Actor = Depends(require_member),
                       db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    await queue.update(db, actor, [alert_id], body.changes())
    await db.flush()
    return await queue.detail(db, actor.workspace_id, alert_id)


class CaseFor(BaseModel):
    case_id: str = Field("", max_length=36, description="an open case to add the alert to, instead of a new one")


@router.post("/alerts/{alert_id}/case", status_code=201, dependencies=[Depends(spend_triage)])
async def open_alert_case(alert_id: int, body: CaseFor | None = None, actor: Actor = Depends(require_member),
                          db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """Open a case from an alert: its indicators are looked up and scored, and the ticket is written.
    With `case_id`, the alert joins that case."""
    alert = await queue.get(db, actor.workspace_id, alert_id)
    if body and body.case_id:
        case = await scope.case_in(db, actor, body.case_id)
        await queue.join_case(db, actor, alert, case)
        return {"case_id": case.id, "verdict": case.verdict, "score": case.max_score, "duplicate": True}
    found = await queue.detail(db, actor.workspace_id, alert_id)
    rule = (await detections.ruleset(db, actor.workspace_id)).rules.get(alert.rule_id, {})
    techniques = [t for t in alert.techniques if t in attack.TECHNIQUES]
    stamp = lambda ms: f"{ms / 1000:.3f}"  # noqa: E731
    answer = await open_case(db, actor, AlertIn(
        source="intelpulse", alert_id=f"alert-{alert.id}", title=alert.title, severity=alert.level,
        description=str(rule.get("description") or "")[:4_000],
        entities=[{"kind": e["kind"], "name": e["name"][:200]} for e in found["entities"][:50]],
        attack_techniques=techniques, first_seen=stamp(alert.first), last_seen=stamp(alert.last),
        evidence=[{"time": stamp(e["t"]), "label": e["fields"].get("event.dataset", ""), "text": e["message"][:4_000]}
                  for e in found["events"]],
    ), origin="detection")
    alert.case_id = answer.case_id
    if alert.status == "open":
        await queue.update(db, actor, [alert.id], {"status": "acknowledged"})
    return {"case_id": answer.case_id, "verdict": answer.verdict, "score": answer.score, "duplicate": answer.duplicate}


# -- rules -----------------------------------------------------------------------------------------------
class QueryRule(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    query: str = Field(..., min_length=1, max_length=4_000)
    level: Level = "medium"
    group_by: list[Annotated[str, Field(pattern=r"^[A-Za-z_@][A-Za-z0-9_.@-]{0,119}$")]] = Field(default_factory=list, max_length=5)

    @field_validator("title")
    @classmethod
    def _one_line(cls, value: str) -> str:
        return clean_label(value, 200) or "Rule"


class SigmaRule(BaseModel):
    sigma: str = Field(..., min_length=10, max_length=64_000)


class RuleException(BaseModel):
    query: str = Field(..., min_length=1, max_length=2_000)
    note: str = Field("", max_length=300)


class RuleUpdate(BaseModel):
    """Send only what changes; `level: null` goes back to the rule's own."""

    model_config = {"extra": "forbid"}
    enabled: bool | None = None
    level: Level | None = None
    exceptions: list[RuleException] | None = Field(None, max_length=detections.MAX_EXCEPTIONS)
    source: SigmaRule | QueryRule | None = None


@router.get("/rules")
async def list_rules(actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> list[dict[str, Any]]:
    """Every detection, built in and your own, as this workspace has tuned it."""
    return await detections.listed(db, actor.workspace_id)


@router.post("/rules", status_code=201)
async def create_rule(body: SigmaRule | QueryRule, actor: Actor = Depends(require_session_admin),
                      db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """A rule of your own: Sigma YAML, or a search with a title. It runs on events from now on."""
    return await detections.create(db, actor, body.model_dump())


@router.post("/rules/try")
async def try_rule(body: SigmaRule | QueryRule, hours: int = Query(24, ge=1, le=720), actor: Actor = Depends(require_member),
                   db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """What a rule would have found in the last `hours`. Nothing is saved."""
    return await detections.attempt(db, actor.workspace_id, body.model_dump(), hours)


@router.patch("/rules/{rule_id}")
async def update_rule(rule_id: str, body: RuleUpdate, actor: Actor = Depends(require_session_admin),
                      db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    changes = body.model_dump(include=body.model_fields_set)
    changes = {k: v for k, v in changes.items() if v is not None or k == "level"}
    if not changes:
        raise ApiError(422, "invalid", "nothing to change: send enabled, level, exceptions or source")
    return await detections.update(db, actor, rule_id, changes)


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: str, actor: Actor = Depends(require_session_admin), db: AsyncSession = Depends(get_session)) -> None:
    await detections.remove(db, actor, rule_id)


# -- entities, sources, the overview -----------------------------------------------------------------------
@router.get("/entities")
async def list_entities(kind: Kind | None = None, q: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=500),
                        actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> list[dict[str, Any]]:
    """The hosts, people and addresses alerts have named in seven days, riskiest first."""
    return await queue.entities(db, actor.workspace_id, kind=kind, q=q, limit=limit)


@router.get("/entity")
async def read_entity(kind: Kind, name: str = Query(..., min_length=1, max_length=255), actor: Actor = Depends(require_actor),
                      db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """One of them, with the arithmetic behind its risk."""
    return await queue.entity(db, actor.workspace_id, kind, name)


@router.get("/logsources")
async def list_log_sources(actor: Actor = Depends(require_actor), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """Who sends what and who has stopped, the formats read, and today's budget."""
    return {"sources": await queue.log_sources(db, actor.workspace_id), "formats": formats(),
            "today": await logs.used_today(db, actor.workspace_id), "budget": await server_settings.event_budget(db),
            "stored": await logs.stored(db, actor.workspace_id), "max_batch_bytes": settings.max_ingest_bytes}


@router.get("/siem/overview")
async def read_overview(hours: int = Query(24, ge=1, le=720), actor: Actor = Depends(require_actor),
                        db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """The first screen: volume, alerts by level, what is at risk, and how fast alerts are worked."""
    return await queue.overview(db, actor.workspace_id, hours=hours)
