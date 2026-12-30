"""Telling people: Slack, Teams, Discord, a webhook of your own, or email.

A message is written down in the transaction that made the alert and sent after it, so a crash
between the two loses nothing and a slow channel never holds up the intake. What could not be sent is
tried again for about an hour. One batch of logs is one message, however many alerts it raised, and a
channel is told at most 30 times an hour: a page that never stops is a page nobody reads.

Text in a message came out of a log, so an attacker may have written it. It is escaped the way each
service needs, mentions are switched off, and the only link is to this server.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
from collections import Counter
from typing import Any

import httpx
from sqlalchemy import delete, event, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import session_scope
from ..models import Alert, Case, Notice, Notifier, User, Workspace, utcnow
from ..net import EgressBlocked, build_client
from ..platform import mail
from ..platform.box import server_box
from ..platform.errors import ApiError
from ..siem.sigma import LEVELS
from .detections import now_ms

logger = logging.getLogger(__name__)

KINDS = ("slack", "teams", "discord", "webhook", "email")
HOSTS = {"slack": ("hooks.slack.com",), "discord": ("discord.com", "discordapp.com"),
         "teams": (".webhook.office.com", ".logic.azure.com", ".api.powerplatform.com")}
NAMES = {"slack": "Slack", "teams": "Teams", "discord": "Discord"}
RETRY_MS = [60_000, 180_000, 600_000, 1_200_000, 1_800_000]
CLAIM_MS = 60_000            # a notice being sent is not due again for a minute, whoever looks
AN_HOUR = 30
SHOWN = 5
RANK = {level: n for n, level in enumerate(LEVELS)}
_sending: set[asyncio.Task] = set()
at_once = False              # the API turns it on: a worker's loop stops between tasks, and it has its own minute


def bound_to(notifier_id: int) -> str:
    return f"notifiers:sealed:{notifier_id}"


# -- where to -------------------------------------------------------------------------------
def checked(kind: str, address: str, secret: str = "") -> dict[str, str]:
    """The address a message goes to, or 422 with what is wrong with it."""
    if kind == "email":
        return {}
    try:
        url = httpx.URL(address.strip())
    except httpx.InvalidURL as exc:
        raise ApiError(422, "invalid", "that is not a web address") from exc
    host = (url.host or "").lower()
    if url.scheme != "https" or not host or url.userinfo:
        raise ApiError(422, "invalid", "the address must start with https:// and hold no user name")
    allowed = HOSTS.get(kind)
    if allowed and not any(host == h or (h.startswith(".") and host.endswith(h)) for h in allowed):
        raise ApiError(422, "invalid", f"that is not a {NAMES[kind]} webhook address: copy it from {NAMES[kind]} as it is")
    return {"url": str(url), **({"secret": secret} if secret else {})}


def seal(notifier: Notifier, target: dict[str, str]) -> None:
    notifier.sealed = server_box().seal(json.dumps(target).encode(), bound_to(notifier.id)) if target else None


def _target(notifier: Notifier) -> dict[str, str]:
    return json.loads(server_box().open(notifier.sealed, bound_to(notifier.id))) if notifier.sealed else {}


def shown(notifier: Notifier) -> dict[str, Any]:
    """Without its address: only the host, and that there is one."""
    host = httpx.URL(_target(notifier)["url"]).host if notifier.sealed else ""
    return {"id": notifier.id, "kind": notifier.kind, "name": notifier.name, "host": host, "min_level": notifier.min_level, "cases": notifier.cases,
            "enabled": notifier.enabled, "last_ok": notifier.last_ok.isoformat() if notifier.last_ok else None, "last_error": notifier.last_error}


# -- writing it down --------------------------------------------------------------------------
async def _tell(db: AsyncSession, workspace_id: int, about: dict[str, Any], level: str, *, case: bool = False) -> int:
    query = select(Notifier).where(Notifier.workspace_id == workspace_id, Notifier.enabled.is_(True))
    wanted = [n for n in (await db.execute(query)).scalars() if (n.cases if case else RANK[level] >= RANK.get(n.min_level, 0))]
    now, told = now_ms(), 0
    for notifier in wanted:
        lately = (await db.execute(select(func.count(Notice.id)).where(Notice.notifier_id == notifier.id, Notice.created_at > now - 3_600_000))).scalar_one()
        if lately >= AN_HOUR:
            notifier.last_error = f"held back: more than {AN_HOUR} messages in an hour"
            continue
        ids = about
        if not case:       # only the alerts this channel asked for
            rows = (await db.execute(select(Alert.id, Alert.level).where(Alert.id.in_(about["alerts"])))).all()
            ids = {"alerts": [i for i, lv in rows if RANK[lv] >= RANK.get(notifier.min_level, 0)]}
        db.add(Notice(notifier_id=notifier.id, workspace_id=workspace_id, about=ids, created_at=now, due_at=now, tries=0))
        told += 1
    if told and at_once:
        event.listen(db.sync_session, "after_commit", _soon, once=True)
    return told


async def alerts_opened(db: AsyncSession, workspace_id: int, ids: list[int]) -> int:
    """New alerts, told in one message. In the transaction that made them."""
    if not ids:
        return 0
    levels = (await db.execute(select(Alert.level).where(Alert.id.in_(ids)))).scalars().all()
    return await _tell(db, workspace_id, {"alerts": ids}, max(levels, key=RANK.__getitem__))


async def case_opened(db: AsyncSession, case: Case) -> int:
    return await _tell(db, case.workspace_id, {"case": case.id}, case.priority, case=True)


def _soon(_session: Any = None) -> None:
    """Send what is due without anyone waiting for it. The worker's minute catches the rest."""
    task = asyncio.get_running_loop().create_task(_quietly())
    _sending.add(task)
    task.add_done_callback(_sending.discard)


async def _quietly() -> None:
    try:
        await deliver()
    except Exception:       # noqa: BLE001 - nobody is waiting for the answer; the notice stays due
        logger.exception("notices could not be sent now")


# -- the message ----------------------------------------------------------------------------------
def _link(path: str) -> str:
    base = settings.public_url.strip().rstrip("/")
    return f"{base}/#/console/{path}" if base else ""


async def _message(db: AsyncSession, notice: Notice) -> dict[str, Any] | None:
    """{title, lines, link, event, items}; None when what it was about is gone."""
    workspace = await db.get(Workspace, notice.workspace_id)
    where = workspace.name if workspace else ""
    if "case" in notice.about:
        case = await db.get(Case, notice.about["case"])
        if case is None:
            return None
        return {"event": "case.opened", "workspace": where, "title": f"[{case.priority}] New case: {case.title}", "link": _link(f"cases/{case.id}"),
                "lines": [f"{case.indicator_count} indicator(s), verdict {case.verdict}, score {case.max_score}"],
                "items": [{"id": case.id, "title": case.title, "priority": case.priority, "verdict": case.verdict, "score": case.max_score}]}
    alerts = (await db.execute(select(Alert).where(Alert.id.in_(notice.about["alerts"] or [0])))).scalars().all()
    if not alerts:
        return None
    alerts = sorted(alerts, key=lambda a: (-RANK[a.level], a.first))
    items = [{"id": a.id, "rule": a.rule_id, "title": a.title, "level": a.level, "group": a.group, "count": a.count, "first": a.first, "last": a.last,
              "techniques": a.techniques} for a in alerts]
    if len(alerts) == 1:
        a = alerts[0]
        return {"event": "alert.opened", "workspace": where, "title": f"[{a.level}] {a.title}", "link": _link(f"alerts/{a.id}"),
                "lines": [" · ".join(map(str, a.group.values())), f"{a.count} event(s)"], "items": items}
    levels = Counter(a.level for a in alerts)
    said = ", ".join(f"{levels[lv]} {lv}" for lv in reversed(LEVELS) if levels[lv])
    lines = [f"[{a.level}] {a.title}: " + " · ".join(map(str, a.group.values())) for a in alerts[:SHOWN]]
    if len(alerts) > SHOWN:
        lines.append(f"and {len(alerts) - SHOWN} more")
    return {"event": "alert.opened", "workspace": where, "title": f"{len(alerts)} new alerts: {said}", "link": _link("alerts"), "lines": lines, "items": items}


def _one_line(text: str, limit: int = 300) -> str:
    """One line of plain text, with no address in it that a chat would turn into a link."""
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())[:limit]
    return re.sub(r"(?i)\b(h)tt(ps?://)", r"\1xx\2", text)


def _slack(text: str) -> str:
    return _one_line(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _markdown(text: str) -> str:
    return "".join("\\" + c if c in "\\`*_{}[]()#+-.!|~>@" else c for c in _one_line(text))


def body_for(kind: str, m: dict[str, Any]) -> dict[str, Any]:
    if kind == "slack":
        text = f"*{_slack(m['title'])}*\n" + "\n".join(_slack(line) for line in m["lines"]) + (f"\n<{m['link']}|Open in IntelPulse>" if m["link"] else "")
        return {"text": text, "unfurl_links": False}
    if kind == "discord":
        text = f"**{_markdown(m['title'])}**\n" + "\n".join(_markdown(line) for line in m["lines"]) + (f"\n<{m['link']}>" if m["link"] else "")
        return {"content": text[:1_900], "allowed_mentions": {"parse": []}}
    if kind == "teams":
        blocks = [{"type": "TextBlock", "text": _markdown(m["title"]), "weight": "Bolder", "size": "Medium", "wrap": True},
                  *({"type": "TextBlock", "text": _markdown(line), "wrap": True, "spacing": "Small"} for line in m["lines"])]
        card: dict[str, Any] = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": blocks}
        if m["link"]:
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in IntelPulse", "url": m["link"]}]
        return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}
    return {k: m[k] for k in ("event", "workspace", "title", "link")} | {("cases" if m["event"] == "case.opened" else "alerts"): m["items"]}


# -- sending ---------------------------------------------------------------------------------------
async def _send(db: AsyncSession, notifier: Notifier, m: dict[str, Any]) -> None:
    """Raises when it was not taken."""
    if notifier.kind == "email":
        people = (await db.execute(select(User.email).where(User.workspace_id == notifier.workspace_id, User.disabled.is_(False),
                                                            User.email_confirmed_at.is_not(None)))).scalars().all()
        if not mail.enabled():
            raise ValueError("this server sends no email: its owner sets SMTP up")
        if not people:
            raise ValueError("no member has confirmed an email address")
        text = "\n".join([_one_line(m["title"]), "", *(_one_line(line) for line in m["lines"]), "", m["link"]]).strip() + "\n"
        taken = [await mail.send(to, "IntelPulse: " + _one_line(m["title"], 150), text) for to in sorted(set(people))[:50]]
        if not any(taken):
            raise ValueError("the mail server did not take it")
        return
    target = _target(notifier)
    content = json.dumps(body_for(notifier.kind, m), ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "IntelPulse"}
    if target.get("secret"):
        headers["X-IntelPulse-Signature"] = "sha256=" + hmac.new(target["secret"].encode(), content, hashlib.sha256).hexdigest()
    host = (httpx.URL(target["url"]).host or "").lower()
    try:
        async with asyncio.timeout(20), build_client(extra_hosts=frozenset({host}), follow_redirects=False, timeout=15) as client, \
                client.stream("POST", target["url"], content=content, headers=headers) as answer:
            status = answer.status_code            # the rest of the answer is not read
    except EgressBlocked as exc:                   # an admin of one workspace is not told what a name is inside this network
        logger.warning("a channel's address was refused", extra={"host": host, "reason": str(exc)})
        raise ValueError("this server may not reach that address") from exc
    except TimeoutError as exc:
        raise ValueError("it took too long to answer") from exc
    if status >= 300:
        raise ValueError(f"it answered {status}")


async def deliver(limit: int = 50) -> int:
    """Send what is due. Returns how many were taken."""
    async with session_scope() as db:
        due = (await db.execute(select(Notice.id).where(Notice.due_at <= now_ms()).order_by(Notice.id).limit(limit))).scalars().all()
    sent = 0
    for notice_id in due:
        now = now_ms()
        async with session_scope() as db:      # whoever moves it first sends it
            claimed = (await db.execute(update(Notice).where(Notice.id == notice_id, Notice.due_at <= now).values(
                due_at=now + CLAIM_MS, tries=Notice.tries + 1))).rowcount
        if claimed:
            sent += await _deliver_one(notice_id)
    return sent


async def _deliver_one(notice_id: int) -> bool:
    async with session_scope() as db:
        notice = await db.get(Notice, notice_id)
        notifier = await db.get(Notifier, notice.notifier_id) if notice else None
        if notice is None or notifier is None:
            return False
        message = await _message(db, notice) if notifier.enabled else None
        if message is None:
            notice.due_at = None
            return False
        try:
            await _send(db, notifier, message)
        except (httpx.HTTPError, ValueError, OSError) as exc:
            reason = str(exc) or type(exc).__name__
            wait = RETRY_MS[notice.tries - 1] if notice.tries <= len(RETRY_MS) else None
            notice.due_at = now_ms() + wait if wait else None
            notifier.last_error = _one_line(reason, 300)
            logger.warning("a notice was not taken", extra={"kind": notifier.kind, "tries": notice.tries, "error": type(exc).__name__})
            return False
        notice.due_at, notice.sent_at = None, now_ms()
        notifier.last_ok, notifier.last_error = utcnow(), None
        return True


async def try_out(db: AsyncSession, notifier: Notifier) -> str:
    """A test message, now. Returns why it did not arrive, or an empty string."""
    message = {"event": "test", "workspace": "", "title": "IntelPulse can reach you here", "lines": [f"This is a test of {notifier.name}."], "link": _link("dashboard"), "items": []}
    try:
        await _send(db, notifier, message)
    except (httpx.HTTPError, ValueError, OSError) as exc:
        notifier.last_error = _one_line(str(exc) or type(exc).__name__)
        return notifier.last_error
    notifier.last_ok, notifier.last_error = utcnow(), None
    return ""


async def forget_old(db: AsyncSession, before: int) -> None:
    await db.execute(delete(Notice).where(Notice.due_at.is_(None), Notice.created_at < before))
