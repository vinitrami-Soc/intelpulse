"""Running the rules: which ones an event matches, and when matches become one alert.

An **event rule** fires on an event. A **correlation** looks at the matches of its base rules that
share a group (the same source address, say) and fires when some window holds enough of them. A match
that follows inside the fold window joins the alert that is already there.

None of that depends on how events were batched, or on the order they arrived in: a match is looked at
with everything around it, before and after. `advance` is the whole of it, over plain values; the
server hands it rows from the database, the browser the same from memory (siem-engine.js).
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from .query import Event, Node, Test, compile_test, fold, number, simplify

Rule = dict[str, Any]
SAMPLE = 20           # events an alert keeps a link to: the first ones, then the latest


@dataclass(frozen=True)
class Hit:
    """One event that matched a base rule of a correlation, or an event rule."""

    t: int
    id: Any
    bases: frozenset[str] = frozenset()
    value: str | None = None       # of the field a value_count or value_sum looks at
    new: bool = True               # arrived in this batch; the others are there for context


@dataclass
class Span:
    """An alert's extent: when, how many, which events."""

    first: int
    last: int
    count: int
    ids: list[Any] = field(default_factory=list)
    distinct: int = 0              # different values (value_count), or the sum (value_sum)
    fresh: bool = True             # a new alert, not one that was already open

    def join(self, hit: Hit) -> None:
        self.first, self.last, self.count = min(self.first, hit.t), max(self.last, hit.t), self.count + 1
        self.keep([hit.id])

    def keep(self, ids: Iterable[Any]) -> None:
        for new in ids:
            if new not in self.ids:
                if len(self.ids) >= SAMPLE:
                    del self.ids[5]      # the first five stay; after them, the latest
                self.ids.append(new)


# -- which rules an event matches -------------------------------------------------------------
_GUARDS = ("event.action", "event.code", "event.dataset", "event.category")


def guard(where: Node) -> tuple[str, frozenset[str]] | None:
    """A field every match must have, and the values it may have: how rules are looked up."""
    parts = where.get("and", [where])
    for name in _GUARDS:
        for part in parts:
            if part.get("f") == name and ("eq" in part or "in" in part):
                return name, frozenset(fold(v) for v in part.get("in", [part.get("eq")]))
    return None


class RuleSet:
    """The rules of one workspace, compiled: built in and its own, tuned."""

    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules: dict[str, Rule] = {r["id"]: r for r in rules}
        self.enabled = {rid: r for rid, r in self.rules.items() if r.get("enabled", True)}
        # an event rule runs if it alerts, or if a correlation that is on counts it
        needed = {b for r in self.enabled.values() if r["kind"] == "correlation" for b in r["bases"]}
        self.tests: dict[str, Test] = {}
        self.alerting: set[str] = set()
        self._index: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._always: list[str] = []
        for rid, rule in self.rules.items():
            if rule["kind"] != "event":
                continue
            alerts = rid in self.enabled and not rule["silent"]
            if not alerts and rid not in needed:
                continue
            if alerts:
                self.alerting.add(rid)
            self.tests[rid] = compile_test(self.where(rid))
            found = guard(rule["where"])
            if found is None:
                self._always.append(rid)
            else:
                for value in found[1]:
                    self._index[found[0], value].append(rid)
        self.correlations = [r for r in self.enabled.values() if r["kind"] == "correlation"]
        self._exceptions = {r["id"]: compile_test(e) for r in self.correlations if (e := _exceptions(r))}

    def where(self, rid: str) -> Node:
        """An event rule's test, less its exceptions."""
        rule = self.rules[rid]
        excepted = _exceptions(rule)
        return simplify({"and": [rule["where"], {"not": excepted}]}) if excepted else rule["where"]

    def excepted(self, rule: Rule, event: Event) -> bool:
        test = self._exceptions.get(rule["id"])
        return bool(test and test(event))

    def match(self, event: Event) -> list[str]:
        """The event rules this event matches, in the order the rules are listed."""
        candidates = list(self._always)
        for name in _GUARDS:
            value = event.get(name)
            if value is not None:
                candidates += self._index.get((name, fold(value)), ())
        return [rid for rid in candidates if self.tests[rid](event)]


def _exceptions(rule: Rule) -> Node | None:
    nodes = [e["where"] for e in rule.get("exceptions") or []]
    return simplify({"or": nodes}) if nodes else None


def group_of(rule: Rule, event: Event) -> dict[str, str] | None:
    """The values an alert is about. A correlation needs all of its fields; an event rule takes
    those there are."""
    values = {name: event[name] for name in rule["group_by"] if name in event}
    if rule["kind"] == "correlation" and len(values) < len(rule["group_by"]):
        return None
    return values


def key_of(group: dict[str, str]) -> str:
    return "\n".join(f"{name}={fold(value)}" for name, value in sorted(group.items()))[:500]


# Accounts every machine has, or that a guesser tries first. `root` on two servers is not one person:
# joining them would tie unrelated attacks together. The host in the same event carries the risk.
SHARED = frozenset({"root", "admin", "administrator", "system", "guest", "test", "user", "ubuntu", "oracle", "postgres", "pi", "nobody",
                    "anonymous", "anonymous logon", "local service", "network service", "www-data", "daemon", "ec2-user"})


ENTITY_FIELDS = (("host.name", "host"), ("user.name", "user"), ("user.target.name", "user"), ("source.ip", "ip"), ("destination.ip", "ip"))


def entities_of(event: Event) -> list[dict[str, str]]:
    """The hosts, people and addresses an event names, each once."""
    found: list[dict[str, str]] = []
    for name, kind in ENTITY_FIELDS:
        value = event.get(name)
        if kind == "user" and value and (fold(value) in SHARED or value.endswith("$")):
            continue
        if value and {"kind": kind, "name": value} not in found:
            found.append({"kind": kind, "name": value})
    return found


# -- when matches become an alert -----------------------------------------------------------------
def windows(rule: Rule, hits: Sequence[Hit]) -> list[tuple[int, int] | None]:
    """For each hit as the end of a window: (index of the window's first hit, the figure reached),
    when the hits in the rule's window up to it are enough; else None. One pass, whatever the type."""
    span, need, kind = rule["window"] * 1000, rule["at_least"], rule["type"]
    out: list[tuple[int, int] | None] = [None] * len(hits)
    left = 0
    if kind in ("event_count", "value_count", "value_sum"):
        seen: dict[str, int] = {}
        total = 0.0
        for i, hit in enumerate(hits):
            if kind == "value_count":
                seen[hit.value or ""] = seen.get(hit.value or "", 0) + 1
            elif kind == "value_sum":
                total += number(hit.value) or 0
            while hits[left].t <= hit.t - span:
                gone = hits[left]
                if kind == "value_count":
                    seen[gone.value or ""] -= 1
                    if not seen[gone.value or ""]:
                        del seen[gone.value or ""]
                elif kind == "value_sum":
                    total -= number(gone.value) or 0
                left += 1
            reached = {"event_count": i - left + 1, "value_count": len(seen), "value_sum": int(total)}[kind]
            if reached >= need:
                out[i] = left, reached
        return out

    steps = rule["steps"]
    recent = [deque(maxlen=s["need"]) for s in steps]        # the latest `need` hits of each step
    start: list[int | None] = [None] * len(steps)            # ordered: where the best chain so far began
    for i, hit in enumerate(hits):
        for n in range(len(steps) - 1, -1, -1):              # last step first, so one hit is one step
            if steps[n]["rule"] not in hit.bases:
                continue
            recent[n].append(i)
            if kind == "temporal_ordered":
                if n == 0:
                    start[0] = recent[0][0] if len(recent[0]) == steps[0]["need"] else start[0]
                elif start[n - 1] is not None:
                    start[n] = start[n - 1]
        if kind == "temporal":
            first = min(r[0] for r in recent) if all(len(r) == s["need"] for r, s in zip(recent, steps, strict=True)) else None
        else:
            first = start[-1] if steps[-1]["rule"] in hit.bases else None
        while hits[left].t <= hit.t - span:
            left += 1
        if first is not None and first >= left:
            out[i] = left, len(steps)            # the alert holds all of the window, not only the steps
    return out


def advance(rule: Rule, hits: Sequence[Hit], open_span: Span | None) -> list[Span]:
    """What the new hits of one group do: join the open alert, or make one. `hits` are in time order,
    with the older ones around them. Returns the spans that are new or have changed."""
    repeat = rule["fold"] * 1000
    current, changed = open_span, []
    if current is not None:
        current.fresh = False
    correlated = rule["kind"] == "correlation"
    ends = windows(rule, hits) if correlated else []
    following: list[int | None] = []                         # the first end at or after each hit
    if correlated:
        nearest = None
        for i in range(len(hits) - 1, -1, -1):
            nearest = i if ends[i] is not None else nearest
            following.append(nearest)
        following.reverse()
    counted: set[Any] = set()
    for i, hit in enumerate(hits):
        if not hit.new or hit.id in counted:
            continue
        if current is not None and current.first - repeat <= hit.t <= current.last + repeat:
            current.join(hit)
        elif not correlated:
            current = Span(hit.t, hit.t, 1, [hit.id])
        else:
            end = following[i]
            if end is None or hits[end].t >= hit.t + rule["window"] * 1000 or ends[end][0] > i:
                continue
            first, reached = ends[end]
            inside = hits[first:end + 1]
            current = Span(inside[0].t, inside[-1].t, len(inside), distinct=reached)
            current.keep(h.id for h in inside)
            counted.update(h.id for h in inside)
        if not changed or changed[-1] is not current:
            changed.append(current)
    return changed


# -- a whole log at once, in memory: rule tests, and trying a rule before it is saved --------------
def run(rules: RuleSet, events: Sequence[tuple[int, Event]]) -> list[dict[str, Any]]:
    """The alerts these events (time, fields) make, oldest first."""
    order = sorted(range(len(events)), key=lambda i: events[i][0])
    matched = {i: rules.match(events[i][1]) for i in order}
    alerts = []

    def collect(rule: Rule, pick) -> None:
        groups: dict[str, tuple[dict[str, str], list[Hit]]] = {}
        for i in order:
            hit = pick(i)
            group = group_of(rule, events[i][1]) if hit else None
            if hit and group is not None and not rules.excepted(rule, events[i][1]):
                groups.setdefault(key_of(group), (group, []))[1].append(hit)
        for key, (group, hits) in groups.items():
            for span in advance(rule, hits, None):
                alerts.append({"rule": rule["id"], "level": rule["level"], "key": key, "group": group,
                               "first": span.first, "last": span.last, "count": span.count,
                               "distinct": span.distinct, "ids": span.ids})

    for rid in rules.alerting:
        collect(rules.rules[rid], lambda i, rid=rid: Hit(events[i][0], i) if rid in matched[i] else None)
    for rule in rules.correlations:
        def pick(i: int, rule: Rule = rule) -> Hit | None:
            bases = frozenset(rule["bases"]) & frozenset(matched[i])
            value = events[i][1].get(rule["field"]) if rule["field"] else None
            if not bases or (rule["field"] and value is None):
                return None
            return Hit(events[i][0], i, bases, fold(value) if value is not None else None)
        collect(rule, pick)
    return sorted(alerts, key=lambda a: (a["first"], a["rule"], a["key"]))
