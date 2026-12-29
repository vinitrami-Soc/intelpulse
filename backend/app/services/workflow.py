"""The case workflow (spec 8.3): status, assignee, closing, and the tickets raised.

A case starts `new`, is worked `in_progress` and is `closed` with a reason.
Closing stamps `closed_at`; reopening clears it and the reason. The assignee is
a member of the case's workspace who can still sign in. Every change is audited
with what it was and what it became.
"""
from __future__ import annotations

from datetime import UTC
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, AuditLog, Case, CaseNote, CaseTicket, User, utcnow
from ..platform import audit
from ..platform.auth import Actor
from ..platform.box import server_box
from ..platform.errors import ApiError
from .detections import now_ms
from .tickets import Ticket

STATUSES = ("new", "in_progress", "closed")
CLOSED_REASONS = ("true_positive", "false_positive", "benign", "duplicate")


def iso(at) -> str | None:
    """UTC, always with its offset: SQLite hands datetimes back without one."""
    if not at:
        return None
    return (at if at.tzinfo is not None else at.replace(tzinfo=UTC)).isoformat()


async def member(db: AsyncSession, workspace_id: int, user_id: int) -> User | None:
    """A member of this workspace who can still sign in, or None."""
    user = await db.get(User, user_id)
    if user is None or user.workspace_id != workspace_id or user.disabled:
        return None
    return user


def person(user: User | None) -> dict[str, Any] | None:
    return None if user is None else {"id": user.id, "username": user.username, "display_name": user.display_name}


async def update_case(db: AsyncSession, actor: Actor, case: Case, changes: dict[str, Any]) -> dict[str, Any]:
    """Apply `changes` (status, assignee_id, closed_reason) to `case`; returns what changed."""
    before = {"status": case.status, "assignee_id": case.assignee_id, "closed_reason": case.closed_reason}
    status = changes.get("status", case.status)
    reason = changes.get("closed_reason", case.closed_reason if status == "closed" else None)

    if "assignee_id" in changes:
        assignee_id = changes["assignee_id"]
        if assignee_id is not None and await member(db, case.workspace_id, assignee_id) is None:
            raise ApiError(422, "invalid", "the assignee must be an active member of this workspace")
        case.assignee_id = assignee_id

    if status == "closed":
        if reason not in CLOSED_REASONS:
            raise ApiError(422, "invalid", "closing a case needs a reason: " + ", ".join(CLOSED_REASONS))
        if case.status != "closed" or case.closed_at is None:
            case.closed_at = utcnow()
        case.closed_reason = reason
    else:
        if "closed_reason" in changes and changes["closed_reason"] is not None:
            raise ApiError(422, "invalid", "only a closed case has a closing reason")
        case.closed_at = None
        case.closed_reason = None
    case.status = status

    if status == "closed":
        # the alerts it was opened for were what it was about: they close with it, and say the same
        now = now_ms()
        await db.execute(update(Alert).where(Alert.case_id == case.id, Alert.status != "closed").values(
            status="closed", verdict=case.closed_reason, closed_at=now, acknowledged_at=func.coalesce(Alert.acknowledged_at, now)))

    after = {"status": case.status, "assignee_id": case.assignee_id, "closed_reason": case.closed_reason}
    changed = {key: {"from": before[key], "to": after[key]} for key in after if before[key] != after[key]}
    if changed:
        await audit.record(db, action="case.updated", actor=actor.label, workspace_id=case.workspace_id,
                           target=case.id, detail=changed)
    return changed


async def record_ticket(db: AsyncSession, actor: Actor, case: Case, ticket: Ticket) -> CaseTicket:
    """Keep the ticket with the case, and audit it."""
    row = CaseTicket(workspace_id=case.workspace_id, case_id=case.id, sink=ticket.sink, key=ticket.key[:120],
                     url=ticket.url[:500], created_by=actor.user_id)
    db.add(row)
    await audit.record(db, action="ticket.created", actor=actor.label, workspace_id=case.workspace_id,
                       target=case.id, detail=ticket.as_dict())
    return row


async def tickets_for(db: AsyncSession, case_id: str) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(CaseTicket, User.username)
            .outerjoin(User, User.id == CaseTicket.created_by)
            .where(CaseTicket.case_id == case_id)
            .order_by(CaseTicket.id)
        )
    ).all()
    return [{"sink": t.sink, "key": t.key, "url": t.url, "created_by": username, "created_at": iso(t.created_at)}
            for t, username in rows]


async def ticket_counts(db: AsyncSession, case_ids: list[str]) -> dict[str, int]:
    if not case_ids:
        return {}
    rows = await db.execute(
        select(CaseTicket.case_id, func.count(CaseTicket.id))
        .where(CaseTicket.case_id.in_(case_ids)).group_by(CaseTicket.case_id)
    )
    return dict(rows.all())


# -- notes: what people write on a case, sealed like its input -----------------------------------------
NOTE_LIMIT = 8_000
NOTES_EACH = 200


def _bound(case_id: str) -> str:
    return f"case_notes:sealed:{case_id}"


def shown_note(note: CaseNote, author: User | None) -> dict[str, Any]:
    text = server_box().open(note.sealed, _bound(note.case_id)).decode("utf-8")
    return {"id": note.id, "text": text, "author": person(author), "created_at": iso(note.created_at), "edited_at": iso(note.edited_at)}


async def notes_for(db: AsyncSession, case_id: str) -> list[dict[str, Any]]:
    rows = (await db.execute(select(CaseNote, User).outerjoin(User, User.id == CaseNote.author_id)
                             .where(CaseNote.case_id == case_id).order_by(CaseNote.id))).all()
    return [shown_note(note, author) for note, author in rows]


async def add_note(db: AsyncSession, actor: Actor, case: Case, text: str) -> dict[str, Any]:
    if (await db.execute(select(func.count(CaseNote.id)).where(CaseNote.case_id == case.id))).scalar_one() >= NOTES_EACH:
        raise ApiError(422, "limit", f"a case holds at most {NOTES_EACH} notes")
    note = CaseNote(case_id=case.id, workspace_id=case.workspace_id, author_id=actor.user_id,
                    sealed=server_box().seal(text.encode("utf-8"), _bound(case.id)))
    db.add(note)
    await db.flush()
    return shown_note(note, await db.get(User, actor.user_id) if actor.user_id else None)


async def _note(db: AsyncSession, actor: Actor, case: Case, note_id: int, *, admin: bool) -> CaseNote:
    note = await db.get(CaseNote, note_id)
    if note is None or note.case_id != case.id:
        raise ApiError(404, "not_found", "no such note")
    if note.author_id != actor.user_id and not (admin and actor.is_admin):
        raise ApiError(403, "forbidden", "only the person who wrote a note changes it")
    return note


async def edit_note(db: AsyncSession, actor: Actor, case: Case, note_id: int, text: str) -> dict[str, Any]:
    note = await _note(db, actor, case, note_id, admin=False)
    note.sealed, note.edited_at = server_box().seal(text.encode("utf-8"), _bound(case.id)), utcnow()
    await db.flush()
    return shown_note(note, await db.get(User, note.author_id) if note.author_id else None)


async def remove_note(db: AsyncSession, actor: Actor, case: Case, note_id: int) -> None:
    await db.delete(await _note(db, actor, case, note_id, admin=True))
    await audit.record(db, action="case.note_deleted", actor=actor.label, workspace_id=case.workspace_id, target=case.id, detail={"note": note_id})


# -- the timeline: what happened to a case, from the audit log -------------------------------------------
TIMELINE = ("triage.completed", "alert.received", "case.updated", "case.alert_added", "ticket.created", "case.held", "case.released",
            "case.input_deleted", "case.note_deleted")


async def timeline(db: AsyncSession, case: Case) -> list[dict[str, Any]]:
    """Each change, oldest first: when, who, what. The audit log is an admin's; these rows are the case's."""
    rows = (await db.execute(select(AuditLog).where(AuditLog.workspace_id == case.workspace_id, AuditLog.target == case.id, AuditLog.action.in_(TIMELINE))
                             .order_by(AuditLog.id).limit(500))).scalars().all()
    ids = {row.detail["assignee_id"]["to"] for row in rows if isinstance((row.detail or {}).get("assignee_id"), dict) and row.detail["assignee_id"].get("to")}
    people = {u.id: u.display_name or u.username for u in (await db.execute(select(User).where(User.id.in_(ids or {0})))).scalars()}
    out = []
    for row in rows:
        detail = row.detail or {}
        said: dict[str, Any] = {k: detail[k] for k in ("status", "closed_reason") if k in detail}
        if "assignee_id" in detail:
            to = detail["assignee_id"].get("to")
            said["assignee"] = people.get(to, "someone who has left") if to else None
        said |= {k: detail[k] for k in ("sink", "key", "alert", "title", "source", "severity") if k in detail}
        out.append({"at": iso(row.created_at), "by": row.actor, "what": row.action, "detail": said})
    return out
