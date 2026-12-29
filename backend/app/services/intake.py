"""An alert becomes a case: its indicators triaged, its account of itself sealed beside the case,
and its ticket raised if it asked for one. Used for alerts another SIEM pushes and for our own."""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..ioc import Indicator, classify, extract, refang
from ..models import Case, PushedAlert
from ..platform import audit
from ..platform.auth import Actor
from ..platform.box import server_box
from ..platform.errors import ApiError
from ..reporting import ticket_level
from ..schemas import AlertIn, AlertOut
from . import case_inputs, notify, workflow
from . import workspace_settings as ws_settings
from .reports import case_markdown
from .tickets import TicketError, create_ticket
from .triage import persist_case, triage

logger = logging.getLogger(__name__)


def _indicators(alert: AlertIn) -> list[Indicator]:
    """Explicit indicators, then those in the evidence; one of each, capped like a triage."""
    found: list[Indicator] = []
    for raw in alert.indicators:
        raw = refang(raw.strip())
        if not raw:
            continue
        ioc_type = classify(raw)
        if ioc_type is None:
            found.extend(extract(raw))  # not one indicator: perhaps a line with some in it
        else:
            found.append(Indicator(value=raw if ioc_type in ("url", "cve") else raw.lower(), type=ioc_type, original=raw))
    found.extend(extract(_evidence_text(alert)))
    unique: dict[str, Indicator] = {}
    for indicator in found:
        unique.setdefault(indicator.value, indicator)
    return list(unique.values())[: settings.max_iocs_per_request]


def _evidence_text(alert: AlertIn) -> str:
    return "\n".join([alert.description, *(item.text for item in alert.evidence)]).strip()


def _answer(case: Case, alert: dict, *, duplicate: bool, ticket=None, ticket_error=None) -> AlertOut:
    return AlertOut(
        case_id=case.id,
        duplicate=duplicate,
        alert_severity=alert["severity"],
        verdict=case.verdict,
        score=case.max_score,
        indicator_count=case.indicator_count,
        ticket_level=ticket_level(case.verdict, alert),
        report=f"/api/cases/{case.id}/report",
        ticket=ticket,
        ticket_error=ticket_error,
    )


async def open_case(session: AsyncSession, actor: Actor, alert: AlertIn, *, origin: str = "webhook") -> AlertOut:
    """Triage an alert into a case, or return the case an earlier copy of it made (`duplicate`)."""
    earlier = (
        await session.execute(
            select(PushedAlert).where(
                PushedAlert.workspace_id == actor.workspace_id,
                PushedAlert.source == alert.source,
                PushedAlert.alert_id == alert.alert_id,
            )
        )
    ).scalar_one_or_none()
    if earlier is not None:
        case = await session.get(Case, earlier.case_id)
        if case is not None:
            return _answer(case, earlier.payload, duplicate=True)
        await session.delete(earlier)  # its case is gone: this push starts a new one
        await session.flush()

    # the description and each evidence item's text are tier 1: sealed with the case, not in the payload
    tier1, stored = case_inputs.split_alert(alert.model_dump(mode="json", exclude={"ticket"}))
    outcome = await triage(_indicators(alert), workspace_id=actor.workspace_id, title=alert.title)
    case = await persist_case(
        session,
        outcome,
        workspace_id=actor.workspace_id,
        created_by=actor.user_id,
        raw_input=_evidence_text(alert),
        alert_input=tier1,
        source=origin,
        actor=actor.label,
    )
    case.priority = ticket_level(case.verdict, stored)
    session.add(PushedAlert(case_id=case.id, workspace_id=actor.workspace_id, source=alert.source,
                            alert_id=alert.alert_id, severity=alert.severity, payload=stored))
    try:
        await session.flush()
    except IntegrityError as exc:
        # The same alert arrived twice at once, and the other push stored it first.
        raise ApiError(409, "busy", "this alert is already being received; retry to get its case") from exc
    await audit.record(
        session,
        action="alert.received",
        actor=actor.label,
        workspace_id=actor.workspace_id,
        target=case.id,
        detail={"source": alert.source, "alert_id": alert.alert_id, "severity": alert.severity,
                "indicator_count": len(outcome.verdicts)},
    )

    await notify.case_opened(session, case)

    ticket = ticket_error = None
    if alert.ticket:
        body, meta = await case_markdown(session, case)
        try:
            config = await ws_settings.sink_config(session, server_box(), actor.workspace_id)
            filed = await create_ticket(meta, body, alert.ticket, config)
        except TicketError as exc:
            # The case is stored either way; the sender is told why the tracker said no.
            ticket_error = str(exc)
        else:
            ticket = filed.as_dict()
            await workflow.record_ticket(session, actor, case, filed)
    logger.info("alert received", extra={"source": alert.source, "case": case.id, "severity": alert.severity})
    return _answer(case, stored, duplicate=False, ticket=ticket, ticket_error=ticket_error)
