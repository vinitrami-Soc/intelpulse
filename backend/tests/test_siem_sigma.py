"""Reading Sigma: every modifier and condition we take, and a clear refusal of the rest."""
from __future__ import annotations

import base64

import pytest

from app.siem.query import compile_test
from app.siem.sigma import SigmaError, from_query, load, span


def rule(detection: str, source: str = "{category: any}", extra: str = "") -> str:
    return f"title: A rule\nlogsource: {source}\ndetection:\n{detection}\n{extra}"


def catches(text: str, **event: str) -> bool:
    fields = {k.replace("__", "."): v for k, v in event.items()}
    return compile_test(load(text)[0]["where"])({"message": "", **fields})


@pytest.mark.parametrize(("body", "yes", "no"), [
    ("x: abc", "ABC", "abcd"), ("x: 'a*c'", "abbc", "ab"), (r"x: 'a\*c'", "a*c", "abc"), (r"x: 'C:\Win\x'", r"C:\Win\x", "C:Winx"),
    (r"x: '\\\\host\*'", r"\\host*", "host"), ("x|contains: b", "abc", "ac"), ("x|startswith: ab", "abc", "cab"),
    ("x|endswith: bc", "abc", "bca"), ("x|contains|all: [a, c]", "cba", "ab"), ("x: [one, two]", "two", "three"),
    ("x|re: '^a.c$'", "abc", "abcd"), ("x|re: '(?i)ABC'", "abc", "ab"), ("x|cidr: 10.0.0.0/8", "10.1.1.1", "11.1.1.1"),
    ("x|gte: 5", "5", "4"), ("x|lt: 5", "4", "5"), ("x|exists: true", "", None), ("x: null", None, "y"),
    ("x|windash|contains: ' -enc'", "p /enc", "p enc"), ("x: 5", "5", "50"),
    ("x|base64offset|contains: 'IEX('", base64.b64encode(b"ab;IEX(New").decode(), base64.b64encode(b"nothing here").decode()),
    ("x|wide|base64offset|contains: whoami", base64.b64encode("run whoami".encode("utf-16-le")).decode(), "whoami"),
])
def test_modifiers(body, yes, no):
    text = rule(f"  s:\n    {body}\n  condition: s")
    assert catches(text, **({} if yes is None else {"x": yes}))
    assert not catches(text, **({} if no is None else {"x": no}))


@pytest.mark.parametrize(("condition", "on", "expected"), [
    ("a and b", "ab", True), ("a and b", "a", False), ("a or b", "b", True), ("a and not b", "a", True), ("a and not b", "ab", False),
    ("not a", "b", True), ("1 of them", "c", True), ("all of them", "ab", False), ("all of them", "abc", True),
    ("a or b and c", "a", True), ("(a or b) and c", "a", False), ("1 of x*", "", False), ("any of them", "b", True),
])
def test_conditions(condition, on, expected):
    names = "\n".join(f"  {n}: {{{n}: y}}" for n in "abc") + ("\n  x1: {q: y}" if "x*" in condition else "")
    assert catches(rule(f"{names}\n  condition: {condition}"), **dict.fromkeys(on, "y")) is expected


def test_a_list_of_words_is_searched_for_in_the_line():
    text = rule("  k: [mimikatz, 'a b']\n  condition: k")
    where = compile_test(load(text)[0]["where"])
    assert where({"message": "ran MIMIKATZ now"}) and where({"message": "x a b x"}) and not where({"message": "ab"})


def test_windows_names_become_ours_and_the_rest_keep_their_prefix():
    where = load(rule("  s: {Image|endswith: '\\x.exe', IntegrityLevel: High}\n  condition: s",
                      "{product: windows, category: process_creation}"))[0]["where"]
    assert {"f": "process.executable", "like": "*\\\\x.exe"} in where["and"]
    assert {"f": "winlog.IntegrityLevel", "eq": "High"} in where["and"]


@pytest.mark.parametrize(("text", "why"), [
    ("", "no rule here"), ("- a", "YAML map"), ("title: [", "not valid YAML"), ("title: x", "needs `detection`"),
    ("logsource: {category: any}\ndetection: {a: {b: c}, condition: a}", "needs a `title`"),
    (rule("  a: {b: c}"), "needs a `condition`"), (rule("  a: {b: c}\n  condition: z"), "`z`"),
    (rule("  a: {b: c}\n  condition: a and"), "missing in the condition"), (rule("  a: {b: c}\n  condition: (a"), "never closed"),
    (rule("  a: {b: c}\n  condition: a | count() > 5"), "write a Sigma correlation"), (rule("  a: {}\n  condition: a"), "is empty"),
    (rule("  a: {b|expand: '%x%'}\n  condition: a"), "`expand` is not supported"), (rule("  a: {b|re: '(?<=x)y'}\n  condition: a"), "plain and (?:…)"),
    (rule("  a: {b|cidr: nope}\n  condition: a"), "not a network"), (rule("  a: {b|gt: x}\n  condition: a"), "compares with a number"),
    (rule("  a: {b: c}\n  condition: a", "{product: solaris}"), "solaris"), (rule("  a: {b: c}\n  condition: a", extra="level: urgent"), "`level` is one of"),
    (rule("  a: &x {b: c}\n  c: *x\n  condition: a"), "aliases"), (rule("  a: {b: {c: d}}\n  condition: a"), "nested value"),
    ("title: x\nname: 'a b'\nlogsource: {category: any}\ndetection: {a: {b: c}, condition: a}", "`name` holds"),
])
def test_refuses_and_says_why(text, why):
    with pytest.raises(SigmaError) as wrong:
        load(text)
    assert why in str(wrong.value)


def correlation(body: str) -> str:
    base = "title: B\nname: base\nlogsource: {category: any}\ndetection: {a: {b: c}, condition: a}\n---\n"
    return base + f"title: C\nname: corr\ncorrelation: {{rules: [base], group-by: [user.name], timespan: 5m, {body}}}\n"


def test_correlations():
    base, corr = load(correlation("type: value_count, condition: {gt: 4, field: host.name}"))
    assert corr["at_least"] == 5 and corr["window"] == 300 and corr["field"] == "host.name" and corr["bases"] == [base["id"]]
    for body, why in [("type: median", "a correlation is one of"), ("type: event_count, condition: {lte: 5}", "`gte` or `gt`"),
                      ("type: event_count, condition: {gte: 0}", "above 0"), ("type: event_count, condition: {gte: true}", "whole one"),
                      ("type: value_count, condition: {gte: 5}", "needs the `field`"), ("type: temporal", "at least two rules"),
                      ("type: event_count, condition: {gte: 5}, timespan: 9w", "not a time span")]:
        with pytest.raises(SigmaError) as wrong:
            load(correlation(body))
        assert why in str(wrong.value)
    with pytest.raises(SigmaError, match="there is no such rule"):
        load(correlation("type: event_count, condition: {gte: 5}").replace("[base]", "[other]"))


def test_spans():
    assert [span(s) for s in ("30s", "5m", "1h", "7d")] == [30, 300, 3600, 604800]
    for wrong in ("0m", "8d", "5", "m", "-5m", None):
        with pytest.raises(SigmaError):
            span(wrong)


def test_a_search_becomes_a_rule():
    made = from_query("Curl on servers", {"f": "process.name", "eq": "curl"}, level="low", group_by=["host.name"], slug="curl")
    assert made["kind"] == "event" and made["group_by"] == ["host.name"] and made["where"] == {"f": "process.name", "eq": "curl"}


def test_text_from_a_rule_is_one_line():
    made = load("title: \"a\\nb\\u202ec\"\nlogsource: {category: any}\ndetection: {a: {b: c}, condition: a}")[0]
    assert made["title"] == "a b c"
