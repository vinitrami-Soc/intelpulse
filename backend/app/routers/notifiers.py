"""Where a workspace is told about alerts and cases (services/notify.py). Admins set it up."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..models import Notifier
from ..platform import audit, mail
from ..platform.auth import Actor
from ..platform.deps import require_session_admin
from ..platform.errors import ApiError
from ..services import notify
from ..text import clean_label

router = APIRouter(tags=["notifiers"])
Level = Literal["critical", "high", "medium", "low", "informational"]
MOST = 20


class NotifierIn(BaseModel):
    kind: Literal["slack", "teams", "discord", "webhook", "email"]
    name: str = Field(..., min_length=1, max_length=120)
    url: str = Field("", max_length=2_000)
    secret: str = Field("", max_length=200, description="signs a webhook's body: X-IntelPulse-Signature, HMAC-SHA256")
    min_level: Level = "high"
    cases: bool = True

    @field_validator("name")
    @classmethod
    def _one_line(cls, value: str) -> str:
        return clean_label(value, 120) or "Channel"


class NotifierUpdate(BaseModel):
    model_config = {"extra": "forbid"}
    enabled: bool | None = None
    min_level: Level | None = None
    cases: bool | None = None


async def _one(db: AsyncSession, actor: Actor, notifier_id: int) -> Notifier:
    row = await db.get(Notifier, notifier_id)
    if row is None or row.workspace_id != actor.workspace_id:
        raise ApiError(404, "not_found", "no such channel")
    return row


@router.get("/notifiers")
async def list_notifiers(actor: Actor = Depends(require_session_admin), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """The channels, without their addresses: whoever has one can post there."""
    rows = (await db.execute(select(Notifier).where(Notifier.workspace_id == actor.workspace_id).order_by(Notifier.id))).scalars()
    return {"notifiers": [notify.shown(n) for n in rows], "email": mail.enabled()}


@router.post("/notifiers", status_code=201)
async def add_notifier(body: NotifierIn, actor: Actor = Depends(require_session_admin), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    if (await db.execute(select(func.count(Notifier.id)).where(Notifier.workspace_id == actor.workspace_id))).scalar_one() >= MOST:
        raise ApiError(422, "limit", f"a workspace has at most {MOST} channels")
    target = notify.checked(body.kind, body.url, body.secret if body.kind == "webhook" else "")
    row = Notifier(workspace_id=actor.workspace_id, kind=body.kind, name=body.name, min_level=body.min_level, cases=body.cases, enabled=True)
    db.add(row)
    await db.flush()
    notify.seal(row, target)
    await audit.record(db, action="notifier.added", actor=actor.label, workspace_id=actor.workspace_id, target=str(row.id),
                       detail={"kind": row.kind, "name": row.name, "min_level": row.min_level})
    return notify.shown(row)


@router.patch("/notifiers/{notifier_id}")
async def update_notifier(notifier_id: int, body: NotifierUpdate, actor: Actor = Depends(require_session_admin),
                          db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    row = await _one(db, actor, notifier_id)
    changes = {k: v for k, v in body.model_dump(include=body.model_fields_set).items() if v is not None}
    if not changes:
        raise ApiError(422, "invalid", "nothing to change: send enabled, min_level or cases")
    for name, value in changes.items():
        setattr(row, name, value)
    await audit.record(db, action="notifier.updated", actor=actor.label, workspace_id=actor.workspace_id, target=str(row.id), detail=changes)
    return notify.shown(row)


@router.delete("/notifiers/{notifier_id}", status_code=204)
async def remove_notifier(notifier_id: int, actor: Actor = Depends(require_session_admin), db: AsyncSession = Depends(get_session)) -> None:
    row = await _one(db, actor, notifier_id)
    await audit.record(db, action="notifier.removed", actor=actor.label, workspace_id=actor.workspace_id, target=str(row.id),
                       detail={"kind": row.kind, "name": row.name})
    await db.delete(row)


@router.post("/notifiers/{notifier_id}/test")
async def test_notifier(notifier_id: int, actor: Actor = Depends(require_session_admin), db: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """Send a test message there now: whether it arrived, and if not, why."""
    error = await notify.try_out(db, await _one(db, actor, notifier_id))
    return {"arrived": not error, "error": error}
