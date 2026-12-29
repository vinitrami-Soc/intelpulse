"""Every built-in rule against raw logs: what it must catch, and what it must leave alone."""
from __future__ import annotations

import pytest

from app.siem import attack
from app.siem.detect import RuleSet, run
from app.siem.pack import builtin
from app.siem.parse import known_fields, parse
from app.siem.query import fields_of

from .siem_samples import BASE, CASES

ALERTING = [rid for rid, rule in builtin().items() if not rule["silent"] and rule["kind"] != "platform"]
RULES = RuleSet(builtin().values())


def alerts_of(case):
    events = [parse(record, BASE + int(at * 1000)) for at, record in case]
    return {a["rule"] for a in run(RULES, [(e.t, e.view()) for e in events])}


def test_every_alerting_rule_has_logs_it_must_catch_and_logs_it_must_not():
    assert set(CASES) == set(ALERTING)
    assert all(catch and ignore for catch, ignore in CASES.values())


@pytest.mark.parametrize("rule", ALERTING)
def test_the_rule_catches_what_it_is_for(rule):
    for n, case in enumerate(CASES[rule][0]):
        assert rule in alerts_of(case), f"case {n}: {case[0][1]}"


@pytest.mark.parametrize("rule", ALERTING)
def test_the_rule_leaves_ordinary_things_alone(rule):
    for n, case in enumerate(CASES[rule][1]):
        assert rule not in alerts_of(case), f"case {n}: {case[0][1]}"


@pytest.mark.parametrize("rule", list(builtin().values()), ids=lambda r: r["id"])
def test_a_rule_is_complete(rule):
    assert all(t in attack.TECHNIQUES for t in rule["techniques"])
    if not rule["silent"]:
        assert len(rule["description"]) > 25
        assert rule["level"] in ("low", "informational") or rule["respond"] or rule["level"] == "medium"
    if rule["kind"] == "event":
        own = ("winlog.", "aws.", "okta.", "azure.", "k8s.", "suricata.", "fortinet.", "cef.")
        unknown = {f for f in fields_of(rule["where"]) if f != "message" and not f.startswith(own)} - known_fields()
        assert not unknown, f"no parser fills {unknown}"


def test_the_serious_rules_say_what_to_do():
    silent = [r["id"] for r in builtin().values() if r["level"] in ("critical", "high") and not r["silent"] and not r["respond"]]
    assert silent == []
