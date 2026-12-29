"""Every route, given what nobody should send: it may refuse, and it may not fall over.

The routes and the shape of what they take come from the OpenAPI document, so a new route is fuzzed the
day it is added. A 500 is a bug, whatever caused it. FUZZ_ROUNDS and FUZZ_SEED run it longer:

    FUZZ_ROUNDS=40 FUZZ_SEED=7 pytest -q tests/test_api_fuzz.py
"""
from __future__ import annotations

import json
import os
import random
import re
import traceback
from typing import Any
from urllib.parse import quote

import httpx
import pytest

from app.main import app
from app.platform.deps import SESSION_COOKIE, login_throttle
from app.security import limiter

from .test_siem_api import ATTACK

ROUNDS, SEED = int(os.environ.get("FUZZ_ROUNDS", "3")), int(os.environ.get("FUZZ_SEED", "1"))
TEXTS = ["", " ", "a" * 3_000, "\x00", "a\x00b", "\ud800", "💥" * 40, "\u202e", "' OR 1=1 --", "%", "_", "\\", "<img src=x onerror=alert(1)>", "../../etc/passwd",
         "-1", "0", "9" * 40, "1e309", "NaN", "null", "true", "[]", "2026-13-45T99:99:99Z", "9999-12-31T23:59:59Z", "0001-01-01T00:00:00+14:00", "/(((/", "/(a+)+$/", "user:", "((((", "| stats", "| top 0 x",
         "source.ip:999.1.1.1/99", "not", "\"", "a:b:c", "٣", "::1", "0.0.0.0/0", "title: x\ndetection: [", "&a [*a]", "=1+1", "\r\nSet-Cookie: x=1", "en-\u2028", "ı", "\ufeff"]
NUMBERS = [0, -1, 1, 2**31 - 1, 2**31, 2**63 - 1, 2**63, 2**64, 10**30, 0.5, -0.0, 1e308]
OTHER = [None, True, False, [], {}, [None], [[]], {"": ""}, ["a"] * 300, {"a": {"b": {"c": [1, {"d": None}]}}}]
SAMPLE = {"case_id": None, "alert_id": "1", "event_id": "1", "rule_id": "auth_bruteforce", "search_id": "1", "note_id": "1", "notifier_id": "1", "entry_id": "1", "token_id": "1", "user_id": "1",
          "invite_id": "1", "name": "otx", "feed": "cisa-kev", "cve_id": "CVE-2024-3400"}
SPARED = {("DELETE", "/api/session"), ("POST", "/api/setup")}        # one signs the caller out; the other is spent


def nasty(r: random.Random) -> Any:
    return r.choice(r.choice([TEXTS, TEXTS, NUMBERS, OTHER]))


def example(schema: dict[str, Any], spec: dict[str, Any], r: random.Random, depth: int = 0) -> Any:
    """A value the schema allows, except where it is not: one part in six is something else."""
    if depth and r.random() < 1 / 6:
        return nasty(r)
    if "$ref" in schema:
        return example(spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]], spec, r, depth)
    for word in ("anyOf", "oneOf", "allOf"):
        if word in schema:
            return example(r.choice(schema[word]), spec, r, depth)
    if "enum" in schema:
        return r.choice(schema["enum"])
    if "const" in schema:
        return schema["const"]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        wanted = set(schema.get("required", []))
        return {k: example(v, spec, r, depth + 1) for k, v in schema.get("properties", {}).items() if k in wanted or r.random() < 0.6}
    if kind == "array":
        return [example(schema.get("items", {}), spec, r, depth + 1) for _ in range(r.randrange(3))]
    if kind == "integer":
        return r.choice([schema.get("minimum", 1), schema.get("maximum", 5), 1, 2, 30])
    if kind == "boolean":
        return r.random() < 0.5
    if kind == "null":
        return None
    return r.choice(["high", "alice", "web-01", "203.0.113.10", "user:alice outcome:failure", "https://hooks.example.com/x", "title: x\nlogsource: {category: process}\ndetection: {a: {b: c}, condition: a}\n", r.choice(TEXTS)])


@pytest.fixture
def no_network(monkeypatch):
    async def refuse(self, request):
        raise httpx.ConnectError("no network in the tests", request=request)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", refuse)


async def test_no_route_falls_over(client, no_network):
    spec, r = app.openapi(), random.Random(SEED)
    assert (await client.post("/api/events", content=ATTACK)).status_code == 202
    case = (await client.post("/api/triage", json={"text": "203.0.113.10 and evil.example.com", "title": "x"})).json()["case_id"]
    routes = [(m.upper(), path, op) for path, item in spec["paths"].items() for m, op in item.items() if (m.upper(), path) not in SPARED]
    assert len(routes) > 80
    fell: dict[str, str] = {}
    out: list[str] = []
    last: list[str] = []
    mine = client.cookies.get(SESSION_COOKIE)
    for _ in range(ROUNDS):
        r.shuffle(routes)
        for method, path, op in routes:
            limiter._hits.clear()
            login_throttle.clear()
            client.cookies = {SESSION_COOKIE: mine}        # signing up, once a round has opened it, signs in as somebody new
            url = re.sub(r"\{(\w+)\}", lambda m: quote(str(nasty(r) if r.random() < 0.3 else SAMPLE.get(m[1]) or case).encode("utf-8", "replace"), safe="") or "x", path)
            params = {p["name"]: str(nasty(r) if r.random() < 0.5 else example(p.get("schema", {}), spec, r)).replace("\ud800", "x") for p in op.get("parameters", []) if p["in"] == "query" and r.random() < 0.7}
            how: dict[str, Any] = {}
            content = op.get("requestBody", {}).get("content", {})
            if "application/json" in content:
                body = nasty(r) if r.random() < 0.1 else example(content["application/json"]["schema"], spec, r)
                how = {"content": json.dumps(body).encode(), "headers": {"Content-Type": "application/json"}}
            elif "multipart/form-data" in content:
                how = {"files": {"file": (r.choice(["a.log", "", "x" * 300 + ".txt", "../a.csv"]), r.choice([b"", b"\xff\xfe\x00", b"203.0.113.10"]))}}
            elif method == "POST":
                how = {"content": r.choice([b"", b"\x00\xff", b"{", b'{"event": null}', b"[1, null, {}]", b'{"a":' * 500, "\n".join(TEXTS).encode("utf-8", "replace")])}
            try:
                answer = await client.request(method, url, params=params, **how)
            except Exception as exc:                       # noqa: BLE001 - whatever got out of the app is the finding
                where = traceback.extract_tb(exc.__traceback__)[-1]
                fell.setdefault(f"{method} {path}", f"{type(exc).__name__}: {str(exc)[:160]} at {where.filename.rsplit('/', 1)[-1]}:{where.lineno}; {params} {str(how)[:300]}")
                continue
            if answer.status_code == 401 and path != "/api/session" and op.get("operationId") and not out:
                client.cookies = {SESSION_COOKIE: mine}
                if (await client.get("/api/session")).json()["user"] is None:
                    out.extend(last[-3:])
            last.append(f"{method} {url} {params} {str(how)[:200]} -> {answer.status_code} {answer.text[:80]}")
            if answer.status_code >= 500:
                fell.setdefault(f"{method} {path}", f"{answer.status_code} {answer.text[:200]}; {params} {str(how)[:300]}")
            elif answer.status_code != 204 and "application/json" in answer.headers.get("content-type", ""):
                try:
                    answer.json()
                except ValueError:
                    fell.setdefault(f"{method} {path}", f"{answer.status_code} says it is JSON and is not: {answer.text[:80]!r}; {params} {str(how)[:200]}")
    client.cookies = {SESSION_COOKIE: mine}
    assert (await client.get("/api/session")).json()["user"], "a request signed the caller out, after:\n" + "\n".join(out)
    assert not fell, "\n" + "\n".join(f"* {route}: {how}" for route, how in fell.items())
