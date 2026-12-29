"""Webhook ingestion: a SIEM pushes an alert, and it is triaged into a case.

The alert brings two things. Its own account of what happened (which host,
which account, which techniques, the events behind it) is kept beside the case
and opens its ticket. Its indicators go through the same extraction and triage
as a paste: explicit ones first, then whatever the extractor finds in the
evidence, refanged, with private addresses and file names dropped as always.

A sender retries when it does not hear back, so `source` and `alert_id` name
the alert: a second push of the same one returns the first case without
spending any vendor quota. An alert with no enrichable indicator is still a
case, because the detection itself is what the SOC needs to see.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..platform.auth import Actor
from ..platform.budget import spend_triage
from ..platform.deps import require_actor
from ..schemas import AlertIn, AlertOut
from ..services.intake import open_case

router = APIRouter(tags=["alerts"])


@router.post(
    "/alerts",
    response_model=AlertOut,
    status_code=201,
    responses={
        200: {"description": "This alert was received before; its case is returned and nothing is triaged again"},
        409: {"description": "The same alert is being received by another request at this moment"},
    },
)
async def receive_alert(
    alert: AlertIn,
    response: Response,
    actor: Actor = Depends(require_actor),
    session: AsyncSession = Depends(get_session),
    _budget: None = Depends(spend_triage),
) -> AlertOut:
    """Triage a pushed alert into a case (201), or return the case an earlier push made (200)."""
    answer = await open_case(session, actor, alert)
    if answer.duplicate:
        response.status_code = 200
    return answer
