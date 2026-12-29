"""A case as the place an incident is worked: priority, its alerts, notes, the timeline and STIX."""
from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import select

from app.db import session_scope
from app.models import Case, CaseNote, IndicatorResult
from app.services.stix import bundle, pattern

from .test_siem_api import ATTACK, send

BAD = "185.220.101.34"


@pytest.fixture
async def owner(people):
    return await people.set_up()


async def _attacked(client) -> list[dict]:
    # an address outside the documentation ranges, which the triage leaves out
    assert (await send(client, ATTACK.replace("203.0.113.10", BAD))).json()["alerts"] == 3
    return (await client.get("/api/alerts")).json()["alerts"]


async def _opened(client) -> tuple[str, list[dict]]:
    alerts = await _attacked(client)
    made = await client.post(f"/api/alerts/{alerts[0]['id']}/case")
    assert made.status_code == 201, made.text
    return made.json()["case_id"], alerts


# -- priority ---------------------------------------------------------------------------------------
async def test_a_case_is_as_urgent_as_what_opened_it(owner):
    """No feed has heard of these indicators, so the verdict is low. The detection was critical."""
    case_id, _ = await _opened(owner)
    quiet = (await owner.post("/api/triage", json={"indicators": ["intranet.example.com"], "title": "Nothing much"})).json()["case_id"]
    case = (await owner.get(f"/api/cases/{case_id}")).json()
    assert case["priority"] == "critical" != case["verdict"]
    listed = (await owner.get("/api/cases", params={"sort": "priority"})).json()
    assert [c["id"] for c in listed] == [case_id, quiet]
    assert [c["id"] for c in (await owner.get("/api/cases")).json()] == [quiet, case_id]
    assert [c["id"] for c in (await owner.get("/api/cases", params={"priority": "critical"})).json()] == [case_id]
    assert listed[1]["priority"] == listed[1]["verdict"]


# -- the alerts of a case --------------------------------------------------------------------------------
async def test_a_second_alert_joins_the_case_and_all_close_with_it(owner):
    case_id, alerts = await _opened(owner)
    joined = await owner.post(f"/api/alerts/{alerts[1]['id']}/case", json={"case_id": case_id})
    assert joined.status_code == 201 and joined.json()["case_id"] == case_id
    case = (await owner.get(f"/api/cases/{case_id}")).json()
    assert {a["id"] for a in case["alerts"]} == {alerts[0]["id"], alerts[1]["id"]}
    assert (await owner.get(f"/api/alerts/{alerts[1]['id']}")).json()["status"] == "acknowledged"

    await owner.patch(f"/api/cases/{case_id}", json={"status": "closed", "closed_reason": "true_positive"})
    states = {a["id"]: (a["status"], a["verdict"]) for a in (await owner.get("/api/alerts")).json()["alerts"]}
    assert states[alerts[0]["id"]] == states[alerts[1]["id"]] == ("closed", "true_positive")
    assert states[alerts[2]["id"]] == ("open", None)
    late = await owner.post(f"/api/alerts/{alerts[2]['id']}/case", json={"case_id": case_id})
    assert late.status_code == 409 and late.json()["error"] == "closed"


async def test_a_less_urgent_alert_does_not_calm_a_case(owner):
    alerts = await _attacked(owner)
    case_id = (await owner.post(f"/api/alerts/{alerts[2]['id']}/case")).json()["case_id"]
    assert (await owner.get(f"/api/cases/{case_id}")).json()["priority"] == "medium"
    await owner.post(f"/api/alerts/{alerts[0]['id']}/case", json={"case_id": case_id})
    await owner.post(f"/api/alerts/{alerts[1]['id']}/case", json={"case_id": case_id})
    assert (await owner.get(f"/api/cases/{case_id}")).json()["priority"] == "critical"


async def test_an_alert_cannot_join_another_workspaces_case(owner, people):
    case_id, _ = await _opened(owner)
    other = await people.workspace("Globex SOC")
    await people.member("bob", role="admin", workspace_id=other)
    bob = await people.signed_in("bob")
    theirs = await _attacked(bob)
    assert (await bob.post(f"/api/alerts/{theirs[0]['id']}/case", json={"case_id": case_id})).status_code == 404
    for method, path, body in (("POST", f"/api/cases/{case_id}/notes", {"text": "hello"}), ("GET", f"/api/cases/{case_id}/stix", None)):
        assert (await bob.request(method, path, json=body)).status_code == 404


# -- notes --------------------------------------------------------------------------------------------------
async def test_notes_are_written_changed_and_removed_by_their_author(owner, people):
    case_id, _ = await _opened(owner)
    await people.member("bea")
    bea = await people.signed_in("bea")
    note = (await bea.post(f"/api/cases/{case_id}/notes", json={"text": "  <b>web-01</b> is isolated.\x00 "})).json()
    assert note["text"] == "<b>web-01</b> is isolated." and note["author"]["username"] == "bea" and note["edited_at"] is None
    path = f"/api/cases/{case_id}/notes/{note['id']}"
    assert (await owner.patch(path, json={"text": "Not my words"})).status_code == 403
    changed = (await bea.patch(path, json={"text": "Isolated at 14:02."})).json()
    assert changed["text"] == "Isolated at 14:02." and changed["edited_at"]
    async with session_scope() as db:
        (row,) = (await db.execute(select(CaseNote))).scalars().all()
        assert b"Isolated" not in row.sealed                    # sealed, like the input
    assert (await owner.delete(path)).status_code == 204        # an admin may
    case = (await owner.get(f"/api/cases/{case_id}")).json()
    assert case["notes"] == [] and "case.note_deleted" in [t["what"] for t in case["timeline"]]


@pytest.mark.parametrize("text", ["", "   ", "\x00", "x" * 8_001])
async def test_a_note_has_something_in_it_and_an_end(owner, text):
    case_id, _ = await _opened(owner)
    assert (await owner.post(f"/api/cases/{case_id}/notes", json={"text": text})).status_code == 422


async def test_a_note_belongs_to_its_case(owner):
    case_id, alerts = await _opened(owner)
    other = (await owner.post(f"/api/alerts/{alerts[1]['id']}/case")).json()["case_id"]
    note = (await owner.post(f"/api/cases/{case_id}/notes", json={"text": "Here"})).json()
    assert (await owner.patch(f"/api/cases/{other}/notes/{note['id']}", json={"text": "There"})).status_code == 404
    assert (await owner.delete(f"/api/cases/{other}/notes/{note['id']}")).status_code == 404
    assert (await owner.delete(f"/api/cases/{case_id}")).status_code == 204
    async with session_scope() as db:
        assert (await db.execute(select(CaseNote))).scalars().all() == []


# -- the timeline -----------------------------------------------------------------------------------------------
async def test_the_timeline_tells_an_analyst_what_happened(owner, people):
    """The audit log is an admin's; a case's own part of it is everyone's who works the case."""
    case_id, alerts = await _opened(owner)
    await people.member("bea")
    bea = await people.signed_in("bea")
    bea_id = (await bea.get("/api/profile")).json()["id"]
    await owner.patch(f"/api/cases/{case_id}", json={"status": "in_progress", "assignee_id": bea_id})
    await owner.post(f"/api/alerts/{alerts[1]['id']}/case", json={"case_id": case_id})
    await bea.patch(f"/api/cases/{case_id}", json={"status": "closed", "closed_reason": "true_positive"})
    told = (await bea.get(f"/api/cases/{case_id}")).json()["timeline"]
    assert [t["what"] for t in told] == ["triage.completed", "alert.received", "case.updated", "case.alert_added", "case.updated"]
    assert told[2]["by"] == "owner" and told[2]["detail"] == {"status": {"from": "new", "to": "in_progress"}, "assignee": "bea"}
    assert told[3]["detail"] == {"alert": alerts[1]["id"], "title": alerts[1]["title"]}
    assert told[4]["by"] == "bea" and told[4]["detail"]["closed_reason"] == {"from": None, "to": "true_positive"}


# -- STIX ------------------------------------------------------------------------------------------------------------
STIX_ID = re.compile(r"^[a-z-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
REQUIRED = {"indicator": {"pattern", "pattern_type", "valid_from"}, "malware": {"is_family"}, "attack-pattern": {"name"}, "vulnerability": {"name"},
            "relationship": {"relationship_type", "source_ref", "target_ref"}, "grouping": {"context", "object_refs"}, "identity": {"name"}}


async def test_a_case_leaves_as_stix(owner):
    case_id, _ = await _opened(owner)
    answer = await owner.get(f"/api/cases/{case_id}/stix")
    assert answer.status_code == 200 and answer.headers["content-type"].startswith("application/stix+json")
    bundle = answer.json()
    assert bundle == (await owner.get(f"/api/cases/{case_id}/stix")).json()        # the same case, the same ids
    objects = {o["id"]: o for o in bundle["objects"]}
    assert len(objects) == len(bundle["objects"]) and bundle["type"] == "bundle" and "spec_version" not in bundle
    for o in objects.values():
        assert STIX_ID.match(o["id"]) and o["id"].startswith(o["type"] + "--") and o["spec_version"] == "2.1"
        assert REQUIRED[o["type"]] <= set(o) and None not in o.values()
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", o["created"]) and o["created"] <= o["modified"]
        assert {o.get("source_ref"), o.get("target_ref"), o.get("created_by_ref"), *o.get("object_refs", [])} - {None} <= set(objects)
    assert f"[ipv4-addr:value = '{BAD}']" in [o.get("pattern") for o in objects.values()]
    assert "T1110" in [r["external_id"] for o in objects.values() if o["type"] == "attack-pattern" for r in o["external_references"]]


def _known_case() -> tuple[Case, list[IndicatorResult], list[str]]:
    """A case with one of everything a bundle can hold, and text that needs escaping."""
    case = Case(id="1f0c8a52-6f0e-4a3b-9d61-0a4b8c7d2e10", workspace_id=1, title="It's “loud” \\ odd", verdict="high", max_score=84, priority="critical",
                created_at=datetime(2026, 12, 29, 9, 30, 0, 250_000, tzinfo=UTC))
    def row(value, kind, **more):
        given = {"score": 84, "verdict": "high", "confidence": 0.655, "malware_families": [], "payload": {}, **more}
        return IndicatorResult(value=value, ioc_type=kind, **given)
    return case, [
        row(BAD, "ip", malware_families=["Zeta", "Alpha Bot", "Zeta"], payload={"tags": ["ssh", "brute", "ssh", ""], "attack_techniques": [{"id": "T1110"}, {"id": "T1071.004"}]}),
        row("2001:db8::1", "ip", verdict="low", score=15, confidence=0.125), row("evil.example.com", "domain", verdict="informational", score=0, confidence=None),
        row("https://evil.example.com/?q='a\\b'", "url", malware_families=["alpha bot"]), row("d" * 32, "hash"), row("e" * 40, "hash"), row("f" * 64, "hash"),
        row("a@evil.example.com", "email"), row("cve-2024-3400", "cve"), row("cve-2024-3400", "cve")], ["T1110", "T1059.001"]


def test_the_browser_writes_the_same_bundle():
    """web/tests/engine.test.mjs reads this file and compares its own. WRITE_CONTRACT=1 writes it again."""
    case, rows, techniques = _known_case()
    made = {"case": {"id": case.id, "workspace_id": 1, "title": case.title, "verdict": case.verdict, "max_score": case.max_score, "priority": case.priority,
                     "created_at": case.created_at.isoformat(), "indicators": [{"value": r.value, "type": r.ioc_type, "score": r.score, "verdict": r.verdict,
                         "confidence": r.confidence, "malware_families": r.malware_families, **r.payload} for r in rows]},
            "techniques": techniques, "workspace": "Example Freight", "bundle": bundle(case, rows, techniques, workspace="Example Freight")}
    path = Path(__file__).parent / "fixtures" / "stix.json"
    if os.environ.get("WRITE_CONTRACT"):
        path.write_text(json.dumps(made, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    assert json.loads(path.read_text(encoding="utf-8")) == json.loads(json.dumps(made))


async def test_a_case_with_nothing_to_share_is_still_a_bundle(owner):
    made = await owner.post("/api/triage", json={"indicators": ["CVE-2024-3400"], "title": "One CVE"})
    objects = (await owner.get(f"/api/cases/{made.json()['case_id']}/stix")).json()["objects"]
    assert [o["type"] for o in objects] == ["identity", "vulnerability", "grouping"]


@pytest.mark.parametrize(("kind", "value", "expected"), [
    ("ip", "203.0.113.10", "[ipv4-addr:value = '203.0.113.10']"), ("ip", "2001:db8::1", "[ipv6-addr:value = '2001:db8::1']"),
    ("domain", "evil.example", "[domain-name:value = 'evil.example']"), ("url", "http://x/?a='\\", "[url:value = 'http://x/?a=\\'\\\\']"),
    ("hash", "d" * 64, "[file:hashes.'SHA-256' = '" + "d" * 64 + "']"), ("hash", "d" * 32, "[file:hashes.MD5 = '" + "d" * 32 + "']"),
    ("hash", "abc", None), ("registry", "HKLM", None),
])
def test_an_indicator_is_written_in_stix(kind, value, expected):
    assert pattern(kind, value) == expected
