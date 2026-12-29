"""The demo's in-tab server answers as this one does.

The same logs and the same requests, with the clock held still. The answers are kept in
fixtures/siem_contract.json, and web/tests/siem-demo.test.mjs asks the demo the same questions.
When this fails because an answer changed on purpose: WRITE_CONTRACT=1 pytest tests/test_siem_contract.py
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.db import session_scope
from app.models import FeedEntry
from app.services import alerts, detections, logs, search

from .siem_samples import BASE, CASES, case, failed, worked

FIXTURE = Path(__file__).parent / "fixtures" / "siem_contract.json"
MINUTE, HOUR = 60_000, 3_600_000
FEEDS = {"203.0.113.10": ("feodo", "SampleBot"), "cdn.example.org": ("urlhaus", "")}


def q(path: str, **params: Any) -> str:
    return path + "?" + "&".join(f"{k}={quote(str(v))}" for k, v in params.items())


def script() -> list[list[Any]]:
    """[minutes later, method, path, body]; a list as the body is a batch of records."""
    first = [r for catch, _ in CASES.values() for _, r in catch[0]]
    again = [r for _, r in case((failed(), 6, 1), worked("root"), (failed("bob", "198.51.100.42"), 3, 5))]
    closing = {"status": "closed", "verdict": "false_positive"}
    return [
        [0, "POST", "/api/events", first[:150]], [2, "POST", "/api/events", first[150:]], [1, "POST", "/api/events?host=lab-7", again + ["free text 1", "k=v x=y"]],
        [0, "GET", "/api/siem/overview", None], [0, "GET", "/api/siem/overview?hours=168", None],
        [0, "GET", "/api/alerts", None], [0, "GET", "/api/alerts?limit=200&sort=last", None], [0, "GET", "/api/alerts?status=active&level=high&limit=5&offset=5", None],
        [0, "GET", "/api/alerts?q=WEB-0", None], [0, "GET", "/api/alerts?kind=ip&name=203.0.113.10&hours=6", None], [0, "GET", "/api/alerts?rule=auth_bruteforce", None],
        [0, "GET", "/api/alerts/1", None], [0, "GET", "/api/alerts/7", None], [0, "GET", "/api/alerts/9999", None],
        [0, "GET", "/api/entities", None], [0, "GET", "/api/entities?kind=user&limit=5", None], [0, "GET", "/api/entities?q=kaya", None],
        [0, "GET", "/api/entity?kind=ip&name=203.0.113.10", None], [0, "GET", "/api/entity?kind=host&name=WEB-01", None], [0, "GET", "/api/entity?kind=host&name=nowhere", None],
        *([0, "GET", q("/api/search", q=text, hours=48, limit=5), None] for text in (
            "", "outcome:failure", "rule:auth_* not user:root", "ip:203.0.113.0/24 category:web", "| stats count, dc(user) by src", "| rare process.name",
            "outcome:failure | stats count", "nothing.here:x | stats count, max(status)", "nothing.here:x | stats count by host", "| stats sum(network.bytes), avg(status), min(status) by host",
            "threat:*", "user:", "a | foo", "user:a.kaya@example.com", "url:/union|select/")),
        [0, "GET", "/api/search?q=user:root&limit=3&before=" + f"{BASE + 5000}.40", None],
        [0, "GET", f"/api/search?from={BASE}&to={BASE + 10_000}&limit=2", None], [0, "GET", "/api/search?from=10&to=5", None],
        [0, "GET", "/api/events/3", None], [0, "GET", "/api/events/99999", None], [0, "GET", "/api/logsources", None],
        [3, "PATCH", "/api/alerts/1", {"status": "acknowledged", "assignee_id": 1}], [4, "PATCH", "/api/alerts/1", {"status": "closed"}],
        [0, "PATCH", "/api/alerts/1", {"status": "closed", "verdict": "true_positive"}], [0, "PATCH", "/api/alerts", {"ids": [2, 3, 4], **closing}],
        [0, "PATCH", "/api/alerts", {"ids": [2, 9999], "status": "open"}], [1, "PATCH", "/api/alerts/2", {"status": "open"}], [0, "PATCH", "/api/alerts/5", {"verdict": "benign"}],
        [0, "POST", "/api/events", again], [0, "GET", "/api/alerts/1", None], [0, "GET", "/api/entity?kind=ip&name=203.0.113.10", None], [0, "GET", "/api/siem/overview?hours=1", None],
        [0, "GET", "/api/rules", None], [0, "PATCH", "/api/rules/auth_bruteforce", {"level": "low", "exceptions": [{"query": "src:198.51.100.0/24", "note": "the scanner"}]}],
        [0, "PATCH", "/api/rules/web_xss", {"enabled": False}], [0, "PATCH", "/api/rules/auth_failure", {"enabled": False}], [1, "PATCH", "/api/rules/web_xss", {"level": None}],
        [0, "POST", "/api/rules/try?hours=48", {"title": "Many paths", "query": "category:web status:404", "level": "low", "group_by": ["source.ip"]}],
        [0, "POST", "/api/rules", {"title": "Curl as root!", "query": "cmd:*curl*", "level": "high", "group_by": []}],
        [0, "POST", "/api/rules", {"title": "Curl as root!", "query": "cmd:*curl*", "level": "high", "group_by": []}],
        [0, "POST", "/api/rules", {"title": "Figures", "query": "| top user", "level": "high", "group_by": []}], [0, "POST", "/api/rules", {"title": "Everything", "query": " ", "level": "low", "group_by": []}],
        [60, "POST", "/api/events", [r.replace("T10:00", "T11:00") for _, r in case((failed("eve", "198.51.100.9"), 12, 1), (failed("eve", "192.0.2.9"), 12, 1))]],
        [0, "GET", "/api/alerts?sort=last&limit=3", None], [0, "DELETE", "/api/rules/curl_as_root", None], [0, "DELETE", "/api/rules/curl_as_root", None],
        [0, "POST", "/api/searches", {"name": "b", "query": "user:root", "hours": 48}], [0, "POST", "/api/searches", {"name": "a", "query": "user:", "hours": 48}],
        [0, "GET", "/api/searches", None], [0, "DELETE", "/api/searches/1", None], [0, "DELETE", "/api/searches/1", None],
        [0, "DELETE", "/api/events?what=all", None], [0, "GET", "/api/search", None], [0, "GET", "/api/alerts/7", None],
    ]


async def test_the_demo_is_held_to_these_answers(people, monkeypatch):
    owner = await people.set_up()
    async with session_scope() as db:
        db.add_all(FeedEntry(value=v, ioc_type="ip" if v[0].isdigit() else "domain", feed=feed, malware_family=family or None) for v, (feed, family) in FEEDS.items())
    clock = [BASE + 10 * MINUTE]
    for module in (alerts, detections, logs, search):
        monkeypatch.setattr(module, "now_ms", lambda: clock[0])
    asked = []
    for later, method, path, body in script():
        clock[0] += later * MINUTE
        sent = "\n".join(body) if isinstance(body, list) else body
        answer = await owner.request(method, path, **({"content": sent} if isinstance(sent, str) else {"json": sent} if sent is not None else {}))
        made = answer.json() if answer.content else None
        if isinstance(made, dict):
            made.pop("took_ms", None)
        asked.append([clock[0], method, path, sent, answer.status_code, made])
    text = json.dumps({"feeds": {v: {"feed": f, "family": m} for v, (f, m) in FEEDS.items()}}, ensure_ascii=True)[:-1] + ', "asked": [\n' + \
        ",\n".join(json.dumps(a, ensure_ascii=True, separators=(",", ":")) for a in asked) + "\n]}\n"
    if os.environ.get("WRITE_CONTRACT"):
        FIXTURE.write_text(text, encoding="utf-8")
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == json.loads(text)
