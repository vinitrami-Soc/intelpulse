"""The SIEM over HTTP: who may send, search and change, and what each answer holds."""
from __future__ import annotations

import asyncio
import gzip
import json
import time

import pytest

from app.config import settings
from app.services import logs
from app.services.detections import now_ms

from .conftest import PASSWORD
from .siem_samples import aws, failed, process, stamp, worked

NOW = object()


def at(record, seconds_ago: float = 60, i: int = 0) -> str:
    """A sample record, dated a moment ago."""
    text = record if isinstance(record, str) else json.dumps(record)
    return text.replace("{ts}", stamp(now_ms() / 1000 - 1_798_538_400 - seconds_ago)).replace("{i}", str(i))


def lines(record, times: int = 1, *, ago: float = 120, every: float = 2) -> str:
    return "\n".join(at(record, ago - n * every, n) for n in range(times))


ATTACK = lines(failed(), 12) + "\n" + lines(worked("root"), 1, ago=60)


@pytest.fixture
async def owner(people):
    return await people.set_up()


async def send(client, body, **headers):
    return await client.post("/api/events", content=body, headers=headers)


# -- sending ------------------------------------------------------------------------------------------
async def test_lines_become_events_and_an_attack_becomes_alerts(owner):
    answer = await send(owner, ATTACK)
    assert answer.status_code == 202
    assert answer.json() == {"accepted": 13, "alerts": 3, "datasets": {"linux.sshd": 13}}
    queue = (await owner.get("/api/alerts")).json()
    assert [a["rule_id"] for a in queue["alerts"]] == ["auth_bruteforce_success", "ssh_root_from_internet", "auth_bruteforce"]
    assert queue["levels"] == {"critical": 1, "high": 1, "medium": 1, "low": 0, "informational": 0}
    top = queue["alerts"][0]
    assert top["count"] == 13 and top["group"] == {"source.ip": "203.0.113.10", "host.name": "web-01"}
    assert {"kind": "ip", "name": "203.0.113.10"} in top["entities"] and top["techniques"][0]["id"] == "T1110"


@pytest.mark.parametrize("body", [
    json.dumps([aws("StopLogging")]), json.dumps(aws("StopLogging")), json.dumps({"events": [aws("StopLogging")]}),
    json.dumps(aws("StopLogging")) + "\n\n", "[" + json.dumps(json.dumps(aws("StopLogging"))) + "]",
])
async def test_every_shape_of_json_is_read(owner, body):
    assert (await send(owner, body)).json()["datasets"] == {"aws.cloudtrail": 1}


async def test_gzip_is_read_and_a_gzip_bomb_is_not(owner):
    assert (await send(owner, gzip.compress(ATTACK.encode()), **{"Content-Encoding": "gzip"})).json()["accepted"] == 13
    bomb = gzip.compress(b"a\n" * 40_000_000)
    assert len(bomb) < 200_000
    answer = await send(owner, bomb, **{"Content-Encoding": "gzip"})
    assert answer.status_code == 413 and "unpacks to more" in answer.json()["detail"]
    assert (await send(owner, b"not gzip", **{"Content-Encoding": "gzip"})).status_code == 400
    assert (await send(owner, b"x", **{"Content-Encoding": "br"})).status_code == 415


async def test_sample_data_comes_and_goes(owner):
    await send(owner, lines(failed("real"), 3))
    assert (await owner.post("/api/events?sample=true", content=ATTACK)).json()["alerts"] == 3
    assert (await owner.get("/api/alerts")).json()["alerts"][0]["sample"] is True
    assert {s["sender"] for s in (await owner.get("/api/logsources")).json()["sources"]} == {"owner", "sample data"}
    assert (await owner.request("DELETE", "/api/events")).json() == {"deleted": 13}
    assert (await owner.get("/api/alerts")).json()["total"] == 0 and (await owner.get("/api/search")).json()["total"] == 3
    assert [s["sender"] for s in (await owner.get("/api/logsources")).json()["sources"]] == ["owner"]


async def test_limits_on_a_batch(owner, monkeypatch):
    assert (await send(owner, "x\n" * (logs.MAX_BATCH + 1))).status_code == 413
    assert (await send(owner, "x" * (settings.max_ingest_bytes + 1))).status_code == 413
    assert (await send(owner, "")).json() == {"accepted": 0, "alerts": 0, "datasets": {}}
    monkeypatch.setattr("app.platform.server_settings.EVENTS_DEFAULT", 20)
    assert (await send(owner, ATTACK)).status_code == 202
    over = await send(owner, ATTACK)
    assert over.status_code == 429 and over.json()["error"] == "event_budget" and "13 of its 20" in over.json()["detail"]


async def test_only_an_ingest_token_or_a_person_sends(owner, people, browser):
    assert (await send(browser, ATTACK)).status_code == 401
    ingest, triage, read = [await people.token(owner, scope, scope) for scope in ("ingest", "triage", "read")]
    assert (await send(ingest, ATTACK)).status_code == 202
    assert (await send(triage, ATTACK)).status_code == 403 and (await send(read, ATTACK)).status_code == 403
    for path in ("/api/search", "/api/alerts", "/api/rules", "/api/entities", "/api/logsources", "/api/siem/overview"):
        assert (await ingest.get(path)).status_code == 403, path       # it can write, and see nothing
        assert (await read.get(path)).status_code == 200, path
    sources = (await owner.get("/api/logsources")).json()
    assert sources["sources"][0]["sender"] == "token:ingest" and sources["today"] == 13 and len(sources["formats"]) > 15


# -- Splunk's collector ------------------------------------------------------------------------------------
async def test_a_splunk_sender_works_as_it_is(owner, people):
    ingest = await people.token(owner, "ingest")
    ingest.headers["Authorization"] = ingest.headers["Authorization"].replace("Bearer", "Splunk")
    seconds = now_ms() / 1000 - 30
    body = json.dumps({"event": "sshd[1]: hello", "host": "h1", "time": seconds}) + \
        json.dumps({"event": {"action": "login", "user": "bob"}, "time": str(seconds), "fields": {"site": "lon"}})
    for path in ("/services/collector", "/services/collector/event"):
        answer = await ingest.post(path, content=body)
        assert (answer.status_code, answer.json()) == (200, {"text": "Success", "code": 0})
    found = (await owner.get("/api/search", params={"q": "user:bob"})).json()["events"]
    assert len(found) == 2 and found[0]["fields"]["site"] == "lon" and found[0]["t"] == int(seconds * 1000)
    assert (await owner.get("/api/search", params={"q": "host:h1"})).json()["total"] == 2
    raw = await ingest.post("/services/collector/raw?host=web-9", content="one\ntwo\n")
    assert raw.status_code == 200 and (await owner.get("/api/search", params={"q": "host:web-9"})).json()["total"] == 2


async def test_splunks_own_refusals(owner, people, browser):
    ingest, read = await people.token(owner, "ingest"), await people.token(owner, "read", "r")
    for client, content, status, code in [
        (browser, "{}", 401, 2), (read, "{}", 403, 4), (ingest, "nonsense", 400, 6), (ingest, "", 400, 5), (ingest, '{"event": ""}', 400, 6),
    ]:
        answer = await client.post("/services/collector", content=content)
        assert (answer.status_code, answer.json()["code"]) == (status, code)
    ingest.headers["Authorization"] = "Splunk ipt_wrong"
    assert (await ingest.post("/services/collector", content="{}")).json()["code"] == 3
    assert (await browser.get("/services/collector/health")).json()["code"] == 17


# -- searching -----------------------------------------------------------------------------------------------
async def test_a_search_says_what_when_and_what_it_has_in_common(owner):
    await send(owner, ATTACK)
    found = (await owner.get("/api/search", params={"q": "outcome:failure", "limit": 5})).json()
    assert found["total"] == 12 and len(found["events"]) == 5
    assert found["events"][0]["t"] > found["events"][-1]["t"]
    assert sum(n for _, n, _ in found["histogram"]) == 12 and found["step"] >= 1000
    assert found["facets"]["source.ip"] == [["203.0.113.10", 12]]
    assert "auth_failure" in found["events"][0]["rules"]
    seen = [e["id"] for e in found["events"]]
    while found["next"]:
        found = (await owner.get("/api/search", params={"q": "outcome:failure", "limit": 5, "before": "{}.{}".format(*found["next"])})).json()
        assert "histogram" not in found
        seen += [e["id"] for e in found["events"]]
    assert len(seen) == len(set(seen)) == 12


async def test_figures_and_errors(owner):
    await send(owner, ATTACK + "\n" + lines(failed("bob", "198.51.100.42"), 3))
    stats = (await owner.get("/api/search", params={"q": "outcome:failure | stats count, dc(user) by src"})).json()["stats"]
    assert stats["columns"] == ["source.ip", "count", "dc(user.name)"]
    assert stats["rows"] == [["203.0.113.10", 12, 1], ["198.51.100.42", 3, 1]]
    assert (await owner.get("/api/search", params={"q": "| rare user"})).json()["stats"]["rows"][0] == ["bob", 3]
    assert (await owner.get("/api/search", params={"q": "x:nothing | stats count"})).json()["stats"]["rows"] == [[0]]
    wrong = await owner.get("/api/search", params={"q": "user:"})
    assert wrong.status_code == 422 and wrong.json() == {"error": "query", "detail": "`user:` needs a value", "at": 0}
    assert (await owner.get("/api/search", params={"from": 10, "to": 5})).json()["error"] == "range"


async def test_a_search_can_be_kept(owner):
    made = (await owner.post("/api/searches", json={"name": "Failures", "query": "outcome:failure", "hours": 48})).json()
    assert (await owner.post("/api/searches", json={"name": "x", "query": "user:"})).status_code == 422
    assert (await owner.get("/api/searches")).json() == [made]
    assert (await owner.delete(f"/api/searches/{made['id']}")).status_code == 204
    assert (await owner.get("/api/searches")).json() == []


# -- working alerts -------------------------------------------------------------------------------------------
async def test_an_alert_is_worked_from_open_to_closed(owner):
    await send(owner, ATTACK)
    top = (await owner.get("/api/alerts")).json()["alerts"][0]
    url = f"/api/alerts/{top['id']}"
    detail = (await owner.get(url)).json()
    assert len(detail["events"]) == 13 and detail["events_gone"] == 0 and detail["rule"]["respond"]
    assert {r["rule_id"] for r in detail["related"]} == {"auth_bruteforce", "ssh_root_from_internet"}
    assert (await owner.patch(url, json={"status": "closed"})).status_code == 422
    assert (await owner.patch(url, json={"verdict": "benign"})).status_code == 422
    me = (await owner.get("/api/session")).json()["user"]["id"]
    worked_on = (await owner.patch(url, json={"status": "acknowledged", "assignee_id": me})).json()
    assert worked_on["assignee"]["username"] == "owner" and worked_on["acknowledged_at"]
    closed = (await owner.patch(url, json={"status": "closed", "verdict": "true_positive"})).json()
    assert closed["status"] == "closed" and closed["closed_at"]
    assert (await owner.get("/api/alerts", params={"status": "active"})).json()["total"] == 2
    await send(owner, lines(failed(), 1, ago=20))       # a repeat just after joins it, closed as it is
    again = (await owner.get(url)).json()
    assert again["count"] == 14 and again["status"] == "closed"
    reopened = (await owner.patch(url, json={"status": "open"})).json()
    assert reopened["verdict"] is None and reopened["closed_at"] is None


async def test_many_alerts_at_once_and_the_filters(owner):
    await send(owner, ATTACK)
    ids = [a["id"] for a in (await owner.get("/api/alerts")).json()["alerts"]]
    assert (await owner.patch("/api/alerts", json={"ids": ids[:2], "status": "closed", "verdict": "benign"})).json() == {"changed": 2}
    assert (await owner.patch("/api/alerts", json={"ids": [*ids, 999], "status": "open"})).status_code == 404

    async def count(**params):
        return (await owner.get("/api/alerts", params=params)).json()["total"]
    assert await count(status="closed") == 2 and await count(level="medium") == 1 and await count(q="GUESSED") == 1
    assert await count(kind="ip", name="203.0.113.10") == 3 and await count(q="web-0") == 3 and await count(assignee=0) == 3
    assert await count(rule="auth_bruteforce") == 1 and await count(hours=1) == 3


async def test_an_alert_opens_one_case(owner):
    await send(owner, ATTACK)
    top = (await owner.get("/api/alerts")).json()["alerts"][0]
    first = await owner.post(f"/api/alerts/{top['id']}/case")
    assert first.status_code == 201, first.text
    again = (await owner.post(f"/api/alerts/{top['id']}/case")).json()
    assert again["case_id"] == first.json()["case_id"] and again["duplicate"]
    alert = (await owner.get(f"/api/alerts/{top['id']}")).json()
    assert alert["case_id"] == again["case_id"] and alert["status"] == "acknowledged"
    report = (await owner.get(f"/api/cases/{again['case_id']}/report")).text
    assert "Password guessed after many failures" in report and "web-01" in report and "T1110" in report


# -- rules -----------------------------------------------------------------------------------------------------
async def test_a_rule_is_tuned(owner):
    rules = {r["id"]: r for r in (await owner.get("/api/rules")).json()}
    assert len(rules) >= 60 and "auth_failure" not in rules and rules["auth_bruteforce"]["techniques"][0]["tactic"] == "Credential Access"
    url = "/api/rules/auth_bruteforce"
    assert (await owner.patch(url, json={"enabled": False})).json()["enabled"] is False
    assert (await send(owner, lines(failed(), 12))).json()["alerts"] == 0
    changed = (await owner.patch(url, json={"enabled": True, "level": "high", "exceptions": [{"query": "src:198.51.100.0/24", "note": "scanner"}]})).json()
    assert changed["level"] == "high" and changed["default_level"] == "medium" and changed["exceptions"][0]["by"] == "owner"
    assert (await send(owner, lines(failed(ip="198.51.100.42"), 12))).json()["alerts"] == 0
    assert (await send(owner, lines(failed(ip="192.0.2.5"), 12))).json()["alerts"] == 1
    assert (await owner.get("/api/alerts")).json()["alerts"][0]["level"] == "high"
    assert (await owner.patch(url, json={"exceptions": [{"query": "user:"}]})).status_code == 422
    assert (await owner.patch(url, json={"level": None})).json()["level"] == "medium"
    assert (await owner.patch("/api/rules/auth_failure", json={"enabled": False})).status_code == 404


async def test_a_rule_of_your_own_from_a_search_and_from_sigma(owner):
    body = {"title": "Curl as root", "query": "cmd:*curl* and user.target.name:root", "level": "low", "group_by": ["host.name"]}
    await send(owner, at("{ts} web-01 sudo: deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/curl -s https://example.com"))
    tried = (await owner.post("/api/rules/try", json=body)).json()
    assert tried["events"] == 1 and tried["alert_count"] == 1 and tried["alerts"][0]["event_ids"]
    made = (await owner.post("/api/rules", json=body)).json()
    assert made["id"] == "curl_as_root" and not made["builtin"]
    assert (await owner.post("/api/rules", json=body)).status_code == 409
    assert (await owner.post("/api/rules", json={**body, "query": "curl | top user"})).status_code == 422
    assert (await owner.post("/api/rules", json={**body, "query": ""})).status_code == 422
    sigma = ("title: Counted\nname: counted\ncorrelation:\n  type: event_count\n  rules: [curl_as_root]\n  group-by: [host.name]\n"
             "  timespan: 5m\n  condition: {gte: 2}\n")
    assert (await owner.post("/api/rules", json={"sigma": sigma})).status_code == 201
    curl = "{ts} web-01 sudo: deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/curl https://example.com/{i}"
    await send(owner, lines(curl, 3))
    assert {a["rule_id"] for a in (await owner.get("/api/alerts")).json()["alerts"]} == {"curl_as_root", "counted"}
    assert (await owner.delete("/api/rules/curl_as_root")).status_code == 409         # `counted` counts it
    assert (await owner.delete("/api/rules/counted")).status_code == 204
    assert (await owner.delete("/api/rules/curl_as_root")).status_code == 204
    assert (await owner.delete("/api/rules/auth_bruteforce")).status_code == 404
    wrong = await owner.post("/api/rules", json={"sigma": "title: x\ndetection: {a: {b: c}, condition: z}\nlogsource: {category: any}"})
    assert wrong.status_code == 422 and wrong.json()["error"] == "sigma" and "`z`" in wrong.json()["detail"]


async def test_an_analyst_works_alerts_but_does_not_change_rules_or_delete_events(owner, people):
    await people.member("ann")
    ann = await people.signed_in("ann")
    await send(ann, ATTACK)
    top = (await ann.get("/api/alerts")).json()["alerts"][0]["id"]
    assert (await ann.patch(f"/api/alerts/{top}", json={"status": "acknowledged"})).status_code == 200
    assert (await ann.post("/api/rules/try", json={"title": "abc", "query": "user:root"})).status_code == 200
    assert (await ann.patch("/api/rules/auth_bruteforce", json={"enabled": False})).status_code == 403
    assert (await ann.post("/api/rules", json={"title": "abc", "query": "user:root"})).status_code == 403
    assert (await ann.request("DELETE", "/api/events", params={"what": "all"})).status_code == 403
    assert (await owner.request("DELETE", "/api/events", params={"what": "all"})).json() == {"deleted": 13}


# -- entities and the overview -----------------------------------------------------------------------------------
async def test_risk_is_shown_with_its_arithmetic(owner):
    await send(owner, ATTACK)
    entities = (await owner.get("/api/entities")).json()
    assert entities[0]["risk"] >= 90 and {e["name"] for e in entities} == {"203.0.113.10", "web-01"}      # root is nobody in particular
    one = (await owner.get("/api/entity", params={"kind": "ip", "name": "203.0.113.10"})).json()
    assert [p["level"] for p in one["risk"]["parts"]] == ["critical", "high", "medium"]
    assert one["events"] == 13 and one["facets"]["host.name"] == [["web-01", 13]]
    ids = [a["id"] for a in one["alerts"]]
    await owner.patch("/api/alerts", json={"ids": ids, "status": "closed", "verdict": "false_positive"})
    assert (await owner.get("/api/entity", params={"kind": "ip", "name": "203.0.113.10"})).json()["risk"]["score"] == 0
    assert (await owner.get("/api/entity", params={"kind": "ip", "name": "192.0.2.1"})).status_code == 404


async def test_the_overview_adds_up(owner):
    await send(owner, ATTACK + "\n" + at(process("C:\\x\\cmd.exe", "vssadmin delete shadows /all"), 30))
    seen = (await owner.get("/api/siem/overview")).json()
    assert seen["events"] == 14 == sum(n for _, n, _ in seen["volume"])
    assert seen["alerts"] == 4 == sum(seen["active"].values()) == sum(sum(b.values()) for _, b in seen["alert_bars"])
    assert seen["active"]["critical"] == 2 and seen["techniques"]["T1490"] == 1 and seen["sources"] == 2 and seen["quiet"] == []


# -- between workspaces --------------------------------------------------------------------------------------------
async def test_one_workspace_never_sees_or_changes_anothers(owner, people):
    other = await people.workspace("Other")
    await people.member("olga", role="admin", workspace_id=other)
    olga = await people.signed_in("olga")
    await send(owner, ATTACK)
    alert = (await owner.get("/api/alerts")).json()["alerts"][0]["id"]
    event = (await owner.get("/api/search")).json()["events"][0]["id"]
    kept = (await owner.post("/api/searches", json={"name": "mine", "query": "x"})).json()["id"]
    await owner.patch("/api/rules/auth_bruteforce", json={"enabled": False})
    assert (await olga.get("/api/search")).json()["total"] == 0 and (await olga.get("/api/alerts")).json()["total"] == 0
    assert (await olga.get("/api/entities")).json() == [] and (await olga.get("/api/searches")).json() == []
    assert (await olga.get(f"/api/events/{event}")).status_code == 404 and (await olga.get(f"/api/alerts/{alert}")).status_code == 404
    assert (await olga.patch(f"/api/alerts/{alert}", json={"status": "acknowledged"})).status_code == 404
    assert (await olga.patch("/api/alerts", json={"ids": [alert], "status": "acknowledged"})).status_code == 404
    assert (await olga.post(f"/api/alerts/{alert}/case")).status_code == 404 and (await olga.delete(f"/api/searches/{kept}")).status_code == 404
    assert next(r for r in (await olga.get("/api/rules")).json() if r["id"] == "auth_bruteforce")["enabled"]
    assert (await olga.get("/api/entity", params={"kind": "ip", "name": "203.0.113.10"})).status_code == 404
    assert (await olga.request("DELETE", "/api/events", params={"what": "all"})).json() == {"deleted": 0}
    assert (await send(olga, ATTACK)).json()["alerts"] == 3                     # her own, from nothing
    assert (await owner.get("/api/search")).json()["total"] == 13
    assert PASSWORD


async def test_trying_a_slow_rule_does_not_stop_the_server(owner):
    """It used to run where every request is answered, a twentieth of a second for each event."""
    slow = "evil " + "a" * 2_000 + "!"
    await send(owner, "\n".join(f"{stamp(now_ms() / 1000 - 1_798_538_400 - 60)} web-01 app: {slow} {n}" for n in range(400)))
    rule = {"title": "Slow", "query": "evil message:/(a|a)+$|(b+)+c/", "level": "low"}
    trying = asyncio.create_task(owner.post("/api/rules/try", json=rule))
    waits = []
    while not trying.done():
        began = time.perf_counter()
        await asyncio.sleep(0.01)
        waits.append(time.perf_counter() - began)
    assert (await trying).status_code == 200
    assert max(waits) < 1, "nothing else was answered for " + str(round(max(waits), 1)) + " s"
