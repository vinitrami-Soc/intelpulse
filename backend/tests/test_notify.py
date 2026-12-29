"""Telling people: what is sent, where it may go, and what happens when nobody answers."""
from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import pytest
from sqlalchemy import select, update

from app.config import settings
from app.db import session_scope
from app.models import AuditLog, Notice, Notifier, User, utcnow
from app.services import logs, notify
from app.services.detections import now_ms

from .conftest import PASSWORD
from .siem_samples import failed, worked
from .test_siem_api import ATTACK, at, lines, send

SLACK = "https://hooks.slack.com/services/T000/B000/not-a-real-hook"
HOOK = {"kind": "webhook", "name": "SOAR", "url": "https://soar.example.com/hook", "secret": "shared-secret"}


class Outside:
    """What the world was sent, and what it answers."""

    def __init__(self) -> None:
        self.got: list[httpx.Request] = []
        self.answer: int | Exception = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.got.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return httpx.Response(self.answer)

    def bodies(self) -> list[dict]:
        return [json.loads(r.content) for r in self.got]


@pytest.fixture
def outside(monkeypatch):
    world = Outside()
    allowed: list[frozenset[str]] = []

    def client(*, extra_hosts=frozenset(), **kwargs):
        allowed.append(extra_hosts)
        return httpx.AsyncClient(transport=httpx.MockTransport(world), **kwargs)
    monkeypatch.setattr(notify, "build_client", client)
    monkeypatch.setattr(settings, "public_url", "https://soc.example.org")
    world.allowed = allowed
    return world


@pytest.fixture
async def owner(people):
    return await people.set_up()


async def _add(client, **body) -> dict:
    answer = await client.post("/api/notifiers", json={"kind": "slack", "name": "SOC", "url": SLACK, **body})
    assert answer.status_code == 201, answer.text
    return answer.json()


async def _notices() -> list[Notice]:
    async with session_scope() as db:
        return list((await db.execute(select(Notice).order_by(Notice.id))).scalars())


async def _make_due() -> None:
    async with session_scope() as db:
        await db.execute(update(Notice).where(Notice.due_at.is_not(None)).values(due_at=now_ms() - 1))


# -- what is sent -----------------------------------------------------------------------------------------
async def test_one_batch_is_one_message_of_what_the_channel_asked_for(owner, outside):
    await _add(owner, min_level="high")
    await send(owner, ATTACK)
    assert outside.got == []                                    # written down, not yet sent: the intake never waits
    assert await notify.deliver() == 1
    (body,) = outside.bodies()
    assert body["text"].startswith("*2 new alerts: 1 critical, 1 high*\n") and "<https://soc.example.org/#/console/alerts|Open in IntelPulse>" in body["text"]
    assert "[medium]" not in body["text"] and outside.allowed == [frozenset({"hooks.slack.com"})]
    assert await notify.deliver() == 0 and len(outside.got) == 1
    channel = (await owner.get("/api/notifiers")).json()["notifiers"][0]
    assert channel["last_ok"] and channel["last_error"] is None


async def test_an_alert_that_only_grows_is_not_told_again(owner, outside):
    await _add(owner, min_level="low")
    await send(owner, ATTACK)
    await send(owner, lines(failed(), 3, ago=30))
    assert len(await _notices()) == 1


async def test_a_quiet_channel_is_told_nothing(owner, outside):
    await _add(owner, min_level="critical", cases=False)
    paused = await _add(owner, name="Paused", min_level="low")
    assert (await owner.patch(f"/api/notifiers/{paused['id']}", json={"enabled": False})).json()["enabled"] is False
    await send(owner, lines(failed(), 12))                      # a medium alert
    assert await _notices() == []


async def test_sample_data_tells_nobody(owner, outside):
    await _add(owner, min_level="informational")
    await owner.post("/api/events?sample=true", content=ATTACK)
    assert await _notices() == []


async def test_a_new_case_is_told_with_its_priority(owner, outside):
    await _add(owner, **{**HOOK, "min_level": "critical"})
    await send(owner, ATTACK)
    alert = (await owner.get("/api/alerts")).json()["alerts"][0]
    case_id = (await owner.post(f"/api/alerts/{alert['id']}/case")).json()["case_id"]
    assert await notify.deliver() == 2
    opened = next(b for b in outside.bodies() if b["event"] == "case.opened")
    assert opened["cases"][0]["id"] == case_id and opened["cases"][0]["priority"] == "critical"
    assert opened["link"] == f"https://soc.example.org/#/console/cases/{case_id}"


async def test_a_webhook_is_signed(owner, outside):
    await _add(owner, **HOOK)
    await send(owner, ATTACK)
    await notify.deliver()
    (request,) = outside.got
    signed = "sha256=" + hmac.new(b"shared-secret", request.content, hashlib.sha256).hexdigest()
    assert request.headers["x-intelpulse-signature"] == signed and request.headers["user-agent"] == "IntelPulse"
    assert {a["level"] for a in json.loads(request.content)["alerts"]} == {"critical", "high"}


@pytest.mark.parametrize("kind", ["slack", "discord", "teams"])
def test_what_an_attacker_wrote_stays_text(kind):
    """A user name reaches these messages from a log line. It may not mention, link or format."""
    evil = "<!channel> @everyone [click](https://evil.example) *x* `y`\n# big"
    body = notify.body_for(kind, {"title": evil, "lines": [evil], "link": "https://soc.example.org/", "event": "alert.opened", "workspace": "", "items": []})
    text = json.dumps(body)
    assert "<!channel>" not in text and "https://evil" not in text and "\\n# big" not in text
    if kind == "discord":
        assert body["allowed_mentions"] == {"parse": []} and "\\@everyone" in body["content"]


# -- where it may go --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("kind", "url"), [
    ("slack", "https://evil.example/services/x"), ("slack", "https://hooks.slack.com.evil.example/x"), ("slack", "http://hooks.slack.com/x"),
    ("discord", "https://notdiscord.com/api/webhooks/1/x"), ("teams", "https://webhook.office.com.evil.example/x"), ("teams", "https://evilwebhook.office.com/x"),
    ("webhook", "http://soar.example.com/"), ("webhook", "https://user:pw@soar.example.com/"), ("webhook", "file:///etc/passwd"), ("webhook", ""), ("webhook", "https://"),
])
async def test_an_address_that_is_not_the_services_is_refused(owner, kind, url):
    assert (await owner.post("/api/notifiers", json={"kind": kind, "name": "x", "url": url})).status_code == 422


@pytest.mark.parametrize(("kind", "url"), [
    ("slack", SLACK), ("discord", "https://discord.com/api/webhooks/1/x"), ("teams", "https://example.webhook.office.com/webhookb2/x"),
    ("teams", "https://prod-1.westeurope.logic.azure.com:443/workflows/x?sig=y"), ("webhook", "https://soar.example.com:8443/hook"),
])
async def test_an_address_is_kept_sealed_and_never_shown(owner, kind, url):
    made = await _add(owner, kind=kind, url=url)
    shown = json.dumps([made, (await owner.get("/api/notifiers")).json()])
    assert url not in shown and httpx.URL(url).path not in shown and made["host"] == httpx.URL(url).host
    async with session_scope() as db:
        row = (await db.execute(select(Notifier))).scalar_one()
        audited = str([r.detail for r in (await db.execute(select(AuditLog))).scalars()])
    assert httpx.URL(url).path.encode() not in row.sealed and httpx.URL(url).path not in audited


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "10.0.0.5", "::ffff:10.0.0.5"])
async def test_a_webhook_cannot_reach_inside(owner, monkeypatch, address):
    """The real client, and a name that answers with an inside address."""
    async def inside(_host):
        return (address,)
    monkeypatch.setattr("app.net.resolve", inside)
    made = await _add(owner, **HOOK)
    answer = (await owner.post(f"/api/notifiers/{made['id']}/test")).json()
    # and is not told what the name is inside: that would map the network for whoever may add a channel
    assert answer == {"arrived": False, "error": "this server may not reach that address"}


async def test_a_redirect_is_not_followed(owner, outside):
    made = await _add(owner, **HOOK)
    outside.answer = 302
    assert (await owner.post(f"/api/notifiers/{made['id']}/test")).json() == {"arrived": False, "error": "it answered 302"}
    assert len(outside.got) == 1


# -- when nobody answers ----------------------------------------------------------------------------------------------
async def test_it_is_tried_again_and_then_given_up(owner, outside):
    await _add(owner, **HOOK)
    await send(owner, ATTACK)
    outside.answer = httpx.ConnectError("no route to https://soar.example.com/hook")
    for tries in range(1, 7):
        assert await notify.deliver() == 0
        (notice,) = await _notices()
        assert notice.tries == tries and (notice.due_at is None) == (tries == 6)
        assert await notify.deliver() == 0 and len(outside.got) == tries       # not before it is due
        await _make_due()
    channel = (await owner.get("/api/notifiers")).json()["notifiers"][0]
    assert "no route" in channel["last_error"] and channel["last_ok"] is None


async def test_it_gets_through_the_second_time(owner, outside):
    await _add(owner, **HOOK)
    await send(owner, ATTACK)
    outside.answer = 503
    await notify.deliver()
    outside.answer = 200
    await _make_due()
    assert await notify.deliver() == 1
    assert (await owner.get("/api/notifiers")).json()["notifiers"][0]["last_error"] is None


async def test_two_senders_send_it_once(owner, outside):
    """The API and the worker look at the same time."""
    import asyncio
    await _add(owner, **HOOK)
    await send(owner, ATTACK)
    assert sum(await asyncio.gather(notify.deliver(), notify.deliver(), notify.deliver())) == 1
    assert len(outside.got) == 1


async def test_a_channel_is_told_so_much_an_hour_and_no_more(owner, outside, monkeypatch):
    monkeypatch.setattr(notify, "AN_HOUR", 2)
    await _add(owner, min_level="low")
    for n in range(4):
        await send(owner, at(worked("root").replace("203.0.113.10", f"203.0.113.{20 + n}"), 60 - n))
    assert len(await _notices()) == 2
    assert "held back" in (await owner.get("/api/notifiers")).json()["notifiers"][0]["last_error"]


async def test_the_api_sends_as_soon_as_the_alert_is_stored(owner, outside, monkeypatch):
    import asyncio
    monkeypatch.setattr(notify, "at_once", True)
    await _add(owner, **HOOK)
    await send(owner, ATTACK)
    for _ in range(100):
        if outside.got:
            break
        await asyncio.sleep(0.02)
    await asyncio.gather(*notify._sending)
    assert len(outside.got) == 1 and (await _notices())[0].sent_at


async def test_a_source_gone_quiet_is_told(owner, outside):
    await _add(owner, min_level="low")
    await logs.take_in(1, ["a line"] * 150, sender="fw", received=now_ms() - 30 * 3_600_000)      # enough for its silence to mean something
    assert await logs.raise_quiet_sources() == 1
    assert await notify.deliver() == 1 and "quiet" in outside.bodies()[-1]["text"].lower()


# -- email -------------------------------------------------------------------------------------------------------------
async def test_email_goes_to_the_members(owner, people, monkeypatch):
    sent: list[tuple[str, str, str]] = []

    async def send_mail(to, subject, text):
        sent.append((to, subject, text))
        return True
    made = await owner.post("/api/notifiers", json={"kind": "email", "name": "Everyone"})
    assert made.status_code == 201 and made.json()["host"] == ""
    refused = (await owner.post(f"/api/notifiers/{made.json()['id']}/test")).json()
    assert refused["arrived"] is False and "SMTP" in refused["error"]
    monkeypatch.setattr(notify.mail, "enabled", lambda: True)
    monkeypatch.setattr(notify.mail, "send", send_mail)
    assert (await owner.patch("/api/profile", json={"email": "owner@example.com", "current_password": PASSWORD})).status_code == 200
    await send(owner, ATTACK)
    assert await notify.deliver() == 0                         # nobody has shown that the address is theirs
    sent.clear()
    async with session_scope() as db:
        await db.execute(update(User).values(email_confirmed_at=utcnow()))
    await _make_due()
    assert await notify.deliver() == 1
    assert [(to, subject) for to, subject, _ in sent] == [("owner@example.com", "IntelPulse: 2 new alerts: 1 critical, 1 high")]


# -- whose it is -----------------------------------------------------------------------------------------------------------
async def test_channels_are_the_admins_of_their_workspace(owner, people, outside):
    made = await _add(owner)
    await people.member("bea")
    bea, script = await people.signed_in("bea"), await people.token(owner, "read")
    for caller in (bea, script):
        assert (await caller.get("/api/notifiers")).status_code == 403
    other = await people.workspace("Globex SOC")
    await people.member("bob", role="admin", workspace_id=other)
    bob = await people.signed_in("bob")
    assert (await bob.get("/api/notifiers")).json()["notifiers"] == []
    path = f"/api/notifiers/{made['id']}"
    assert [(await bob.request(m, p, json=b)).status_code for m, p, b in (
        ("PATCH", path, {"enabled": False}), ("DELETE", path, None), ("POST", path + "/test", None))] == [404, 404, 404]
    await send(bob, ATTACK)                                    # Globex's alerts are not Acme's news
    assert await _notices() == []
    assert (await owner.patch(path, json={})).status_code == 422
    assert (await owner.delete(path)).status_code == 204 and (await owner.get("/api/notifiers")).json()["notifiers"] == []
