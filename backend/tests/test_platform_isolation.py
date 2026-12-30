"""One workspace never reads, changes or learns of another's data (spec 6.1).

The owner's organization holds a case, a list entry, a token and audit records.
Bob is the admin of a second organization. Everything of the owner's is 404 to
Bob, exactly like an id that does not exist, and nothing of it shapes his answers.
"""
from __future__ import annotations

import re
import time

import pytest

from app.main import app

KNOWN = "185.220.101.34"
TRIAGE = {"indicators": [KNOWN], "title": "the owner's case"}


@pytest.fixture
async def two(people):
    """(owner, bob, the owner's case id, the owner's list entry id, the owner's token id)."""
    owner = await people.set_up("ada", "Acme SOC")
    other = await people.workspace("Globex SOC")
    await people.member("bob", role="admin", workspace_id=other)
    bob = await people.signed_in("bob")
    case_id = (await owner.post("/api/triage", json=TRIAGE)).json()["case_id"]
    entry = await owner.post("/api/lists", json={"value": "8.8.4.4", "list_type": "block", "reason": "IR-7"})
    token = await owner.post("/api/tokens", json={"name": "ada-script", "scope": "read"})
    return owner, bob, case_id, entry.json()["id"], token.json()["id"]


async def test_another_workspace_sees_no_cases_and_no_numbers(two):
    _owner, bob, _case, _entry, _token = two
    assert (await bob.get("/api/cases")).json() == []
    stats = (await bob.get("/api/stats")).json()
    assert stats["cases"] == 0 and stats["indicators"] == 0 and stats["cases_by_verdict"] == {}


@pytest.mark.parametrize(("method", "path", "params"), [
    ("GET", "/api/cases/{case}", {}),
    ("GET", "/api/cases/{case}/report", {}),
    ("GET", "/api/cases/{case}/report", {"fmt": "json"}),
    ("POST", "/api/cases/{case}/ticket", {"sink": "jira"}),
    ("DELETE", "/api/cases/{case}", {}),
    ("DELETE", "/api/lists/{entry}", {}),
    ("DELETE", "/api/tokens/{token}", {}),
])
async def test_another_workspaces_ids_are_404_like_ids_that_do_not_exist(two, method, path, params):
    owner, bob, case_id, entry_id, token_id = two
    real = path.format(case=case_id, entry=entry_id, token=token_id)
    made_up = path.format(case="00000000-0000-0000-0000-000000000000", entry=999_999, token=999_999)
    theirs = await bob.request(method, real, params=params)
    nothing = await bob.request(method, made_up, params=params)
    assert theirs.status_code == nothing.status_code == 404
    assert theirs.json() == nothing.json()
    # and it is all still there for its owner
    assert (await owner.get(f"/api/cases/{case_id}")).status_code == 200
    assert len((await owner.get("/api/lists")).json()) == 1
    assert len((await owner.get("/api/tokens")).json()) == 1


async def test_lists_belong_to_one_workspace(two):
    owner, bob, _case, _entry, _token = two
    assert (await bob.get("/api/lists")).json() == []
    # the same value can be listed in both, each with its own reason
    assert (await bob.post("/api/lists", json={"value": "8.8.4.4", "list_type": "block"})).status_code == 201
    assert len((await owner.get("/api/lists")).json()) == 1


async def test_one_workspaces_block_list_does_not_change_anothers_verdict(two):
    owner, bob, _case, _entry, _token = two
    await owner.post("/api/lists", json={"value": KNOWN, "list_type": "block", "reason": "IR-9"})
    mine = (await owner.post("/api/triage", json=TRIAGE)).json()
    theirs = (await bob.post("/api/triage", json=TRIAGE)).json()
    assert mine["indicators"][0]["score"] >= 90
    assert theirs["indicators"][0]["score"] < 90


async def test_history_diffs_compare_only_with_the_same_workspace(two):
    owner, bob, _case, _entry, _token = two
    theirs = (await bob.post("/api/triage", json=TRIAGE)).json()
    mine = (await owner.post("/api/triage", json=TRIAGE)).json()
    assert theirs["diffs"][0]["previous_case_id"] is None      # first time Globex sees it
    assert mine["diffs"][0]["previous_case_id"] is not None    # Acme saw it in the fixture


async def test_the_same_pushed_alert_makes_a_case_in_each_workspace(two, people):
    owner, bob, _case, _entry, _token = two
    alert = {"source": "dwellwatch", "alert_id": "dw-1", "title": "Staging", "severity": "high",
             "indicators": [KNOWN]}
    acme = await (await people.token(owner, "ingest", "acme-dw")).post("/api/alerts", json=alert)
    globex = await (await people.token(bob, "ingest", "globex-dw")).post("/api/alerts", json=alert)
    assert acme.status_code == globex.status_code == 201
    assert acme.json()["case_id"] != globex.json()["case_id"]
    assert (await bob.get(f"/api/cases/{acme.json()['case_id']}")).status_code == 404


async def test_a_token_reaches_only_its_own_workspace(two, people):
    owner, bob, case_id, _entry, _token = two
    globex_script = await people.token(bob, "read", "globex-read")
    assert (await globex_script.get(f"/api/cases/{case_id}")).status_code == 404
    assert (await globex_script.get("/api/cases")).json() == []


async def test_the_audit_log_shows_each_workspace_its_own_records(two):
    owner, bob, case_id, _entry, _token = two
    seen_by_bob = (await bob.get("/api/audit")).json()
    assert all(r["actor"] == "bob" for r in seen_by_bob)
    assert not any(r["target"] == case_id for r in seen_by_bob)
    # the owner also sees the server's records, such as the setup
    actions = {r["action"] for r in (await owner.get("/api/audit")).json()}
    assert {"server.setup", "triage.completed", "token.created"} <= actions


# -- everything, from the OpenAPI document ------------------------------------------------------------
# what a write needs to get as far as looking for the row; a route with an id that is not here fails the test
BODIES = {
    ("PATCH", "/api/alerts/{alert_id}"): {"status": "acknowledged"}, ("POST", "/api/alerts/{alert_id}/case"): {},
    ("PATCH", "/api/cases/{case_id}"): {"status": "in_progress"}, ("POST", "/api/cases/{case_id}/notes"): {"text": "bob was here"},
    ("PATCH", "/api/cases/{case_id}/notes/{note_id}"): {"text": "bob was here"}, ("PATCH", "/api/notifiers/{notifier_id}"): {"enabled": False},
    ("PATCH", "/api/rules/{rule_id}"): {"enabled": False}, ("PATCH", "/api/users/{user_id}"): {"display_name": "bob was here"},
}
SHARED = {"/api/intel/cve/{cve_id}", "/api/intel/feeds/{feed}/refresh", "/api/settings/providers/{name}/test"}   # not a row's id
MARK = "acme-only"


async def test_no_route_reads_or_changes_another_workspaces_anything(two):
    """The owner's workspace holds one of each thing, every one with a word in it that is nobody else's.
    Bob, an admin next door, asks every route there is for them, by their real ids."""
    owner, bob, case_id, entry_id, token_id = two

    async def made(path: str, **body) -> dict:
        answer = await owner.post(path, json=body)
        assert answer.status_code in (200, 201, 202), answer.text
        return answer.json()

    line = "2026-12-29T10:00:00Z {}-host sshd[1]: {} password for {}-user from 185.220.101.34 port 5 ssh2"
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    log = "\n".join([line.format(MARK, "Failed", MARK)] * 12 + [line.format(MARK, "Accepted", MARK)]).replace("2026-12-29T10:00:00Z", when)
    assert (await owner.post("/api/events", content=log)).json()["alerts"]
    alert = (await owner.get("/api/alerts")).json()["alerts"][0]
    mine = {
        "case_id": case_id, "entry_id": entry_id, "token_id": token_id, "alert_id": alert["id"],
        "event_id": (await owner.get("/api/search")).json()["events"][0]["id"],
        "note_id": (await made(f"/api/cases/{case_id}/notes", text=f"{MARK} note"))["id"],
        "search_id": (await made("/api/searches", name=f"{MARK} search", query="user:x"))["id"],
        "rule_id": (await made("/api/rules", title=f"{MARK} rule", query="user:x"))["id"],
        "notifier_id": (await made("/api/notifiers", kind="slack", name=f"{MARK} channel", url="https://hooks.slack.com/services/T/B/x"))["id"],
        "invite_id": (await made("/api/invites", role="analyst"))["id"],
        "user_id": next(u["id"] for u in (await owner.get("/api/users")).json()),
    }
    await made(f"/api/alerts/{alert['id']}/case", case_id=case_id)

    async def seen() -> dict:
        return {path: (await owner.get(path)).json() for path in (
            f"/api/cases/{case_id}", f"/api/alerts/{alert['id']}", "/api/lists", "/api/tokens", "/api/users", "/api/rules", "/api/searches",
            "/api/notifiers", "/api/invites")}

    before, asked = await seen(), 0
    for path, item in app.openapi()["paths"].items():
        for method in map(str.upper, item):
            ids = re.findall(r"\{(\w+)\}", path)
            if ids and path not in SHARED:
                assert set(ids) <= mine.keys(), f"{path}: say what the owner has of these"
                assert method in ("GET", "DELETE") or (method, path) in BODIES or path.endswith(("/hold", "/ticket", "/test")), f"{method} {path}: say what it takes"
                answer = await bob.request(method, path.format(**mine), params={"sink": "jira"}, json=BODIES.get((method, path)))
                assert answer.status_code == 404, f"{method} {path} answered {answer.status_code} {answer.text[:200]}"
            elif method == "GET" and not ids:
                answer = await bob.get(path, params={"kind": "host", "name": f"{MARK}-host"} if path == "/api/entity" else {})
                assert answer.status_code == (404 if path == "/api/entity" else 403 if path == "/api/server" else 200), f"{path} {answer.status_code}"
            else:
                continue
            asked += 1
            assert MARK not in answer.text and case_id not in answer.text, f"{method} {path} says {answer.text[:300]}"
    # nor through a body: a list of alerts to change, or a case to put one's own alert in
    assert (await bob.patch("/api/alerts", json={"ids": [alert["id"]], "status": "acknowledged"})).status_code == 404
    assert (await bob.post("/api/events", content=log.replace(MARK, "globex"))).json()["alerts"]
    his = (await bob.get("/api/alerts")).json()["alerts"][0]["id"]
    assert (await bob.post(f"/api/alerts/{his}/case", json={"case_id": case_id})).status_code == 404
    assert (await bob.patch(f"/api/alerts/{his}", json={"assignee_id": mine["user_id"]})).status_code in (404, 422)
    assert asked > 55 and await seen() == before
