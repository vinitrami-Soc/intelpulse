"""When matches become an alert, and that batching and order do not change the answer."""
from __future__ import annotations

import random

from app.siem.detect import SAMPLE, Hit, RuleSet, Span, advance, group_of, key_of, run
from app.siem.pack import builtin

M = 60_000


def rule(kind="event_count", **extra):
    return {"id": "r", "kind": "correlation", "type": kind, "window": 300, "at_least": 3, "field": "", "fold": 3600,
            "bases": ["a"], "steps": [{"rule": "a", "need": 1}], "group_by": ["source.ip"], "level": "high", **extra}


def hits(times, base="a", value=None):
    return [Hit(int(t * M), n, frozenset({base}), value) for n, t in enumerate(times)]


def spans(r, h, before=None):
    return [(s.first // M, s.last // M, s.count) for s in advance(r, h, before)]


def test_a_count_fires_when_it_is_reached_inside_the_window():
    assert spans(rule(), hits([0, 1, 2])) == [(0, 2, 3)]
    assert spans(rule(), hits([0, 4, 8])) == []
    assert spans(rule(), hits([0, 5, 6, 7])) == [(5, 7, 3)]      # the window is open at its start


def test_what_follows_joins_the_alert_until_the_fold_window_ends():
    assert spans(rule(), hits([0, 1, 2, 30, 90])) == [(0, 90, 5)]
    assert spans(rule(), hits([0, 1, 2, 100, 101])) == [(0, 2, 3)]   # an hour later: two are not three
    assert spans(rule(), hits([0, 1, 2, 100, 101, 102])) == [(0, 2, 3), (100, 102, 3)]


def test_an_open_alert_is_joined_not_repeated():
    before = Span(0, 2 * M, 3, [90, 91, 92])
    changed = advance(rule(), hits([10]), before)
    assert changed == [before] and before.count == 4 and not before.fresh


def test_different_values_and_sums():
    many = [Hit(n * 1000, n, frozenset({"a"}), v) for n, v in enumerate(["x", "x", "y", "x", "z"])]
    (span,) = advance(rule("value_count"), many, None)
    assert span.distinct == 3 and span.count == 5
    big = [Hit(n * 1000, n, frozenset({"a"}), v) for n, v in enumerate(["400", "oops", "700"])]
    (span,) = advance(rule("value_sum", at_least=1000), big, None)
    assert span.distinct == 1100


def steps(kind, *times, need=1):
    r = rule(kind, bases=["a", "b"], steps=[{"rule": "a", "need": need}, {"rule": "b", "need": 1}])
    return spans(r, [Hit(int(t * M), n, frozenset({b})) for n, (b, t) in enumerate(times)])


def test_two_things_in_either_order_or_in_one():
    assert steps("temporal", ("b", 0), ("a", 1)) == [(0, 1, 2)]
    assert steps("temporal_ordered", ("b", 0), ("a", 1)) == []
    assert steps("temporal_ordered", ("a", 0), ("b", 1)) == [(0, 1, 2)]
    assert steps("temporal_ordered", ("a", 0), ("b", 6)) == []
    assert steps("temporal_ordered", ("a", 0), ("a", 1), ("b", 2), need=3) == []
    assert steps("temporal_ordered", ("a", 0), ("a", 1), ("a", 2), ("b", 3), need=3) == [(0, 3, 4)]


def test_batches_and_arrival_order_do_not_change_what_fires():
    """The same events, whole, one at a time, in random batches, and out of order."""
    random.seed(11)
    for kind in ("event_count", "value_count", "temporal", "temporal_ordered"):
        r = rule(kind, bases=["a", "b"], fold=600, steps=[{"rule": "a", "need": 2}, {"rule": "b", "need": 1}])
        for _ in range(150):
            events = sorted({(random.randrange(0, 40 * M, 1000), random.choice("ab"), random.choice("xyz")) for _ in range(25)})
            everything = [Hit(t, n, frozenset({b}), v) for n, (t, b, v) in enumerate(events)]
            whole = {(s.first, s.last) for s in advance(r, everything, None)}

            alerts: list[Span] = []
            seen: list[Hit] = []
            while len(seen) < len(everything):                    # in order, in random batches
                batch = everything[len(seen):len(seen) + random.randint(1, 6)]
                around = [Hit(h.t, h.id, h.bases, h.value, new=False) for h in seen] + batch
                for span in advance(r, around, alerts[-1] if alerts else None):
                    if span not in alerts:
                        alerts.append(span)
                seen += batch
            assert {(s.first, s.last) for s in alerts} == whole
            assert len(alerts) == len(whole)

            if whole:                                             # the newest first: it still fires
                late = everything[:]
                random.shuffle(late)
                fired = False
                for n, hit in enumerate(late):
                    context = sorted([Hit(h.t, h.id, h.bases, h.value, new=False) for h in late[:n]] + [hit], key=lambda h: h.t)
                    fired = fired or bool(advance(r, context, None))
                assert fired


def test_an_alert_keeps_the_first_events_and_the_latest():
    span = Span(0, 0, 0)
    span.keep(range(100))
    assert len(span.ids) == SAMPLE and span.ids[:5] == [0, 1, 2, 3, 4] and span.ids[-1] == 99


def test_groups_ignore_case_and_need_every_field_only_for_a_correlation():
    r = rule(group_by=["source.ip", "user.name"])
    assert group_of(r, {"source.ip": "1"}) is None
    assert group_of({**r, "kind": "event"}, {"source.ip": "1"}) == {"source.ip": "1"}
    assert key_of({"user.name": "Bob"}) == key_of({"user.name": "bob"})


def test_tuning_turns_rules_off_and_makes_exceptions():
    from app.siem.query import parse
    failure = {"event.category": "authentication", "event.action": "logon", "event.outcome": "failure",
               "source.ip": "203.0.113.1", "host.name": "h", "user.name": "u"}
    events = [(n * 1000, failure) for n in range(12)]

    def ids(**change):
        rules = {k: dict(v) for k, v in builtin().items()}
        rules["auth_bruteforce"].update(change)
        return [a["rule"] for a in run(RuleSet(rules.values()), events)]

    assert ids() == ["auth_bruteforce"]
    assert ids(enabled=False) == []
    assert ids(exceptions=[{"where": parse("source.ip:203.0.113.0/24")["where"]}]) == []
    assert ids(exceptions=[{"where": parse("user:someone-else")["where"]}]) == ["auth_bruteforce"]


def test_a_base_rule_that_is_off_still_feeds_a_correlation_that_is_on():
    rules = {k: dict(v) for k, v in builtin().items()}
    rules["admin_group_member_added"]["enabled"] = False
    made = RuleSet(rules.values())
    assert "admin_group_member_added" in made.tests and "admin_group_member_added" not in made.alerting
