"""The query language: what it accepts, what it says when it does not, and what matches."""
from __future__ import annotations

import time

import pytest

from app.siem.query import (
    REGEX_BATCH,
    QueryError,
    compile_test,
    fields_of,
    like_test,
    parse,
    patience,
    regex_found,
    simplify,
)

EVENT = {
    "source.ip": "203.0.113.10", "destination.ip": "10.0.0.5", "destination.port": "443", "user.name": "Alice",
    "host.name": "DC-01", "process.command_line": r"C:\Windows\System32\cmd.exe /c whoami", "event.outcome": "failure",
    "http.response.status_code": "503", "file.name": "a*b.txt", "ipv6": "2001:db8::1",
    "message": 'Dec 29 10:00:00 dc-01 "Failed password" for Alice from 203.0.113.10: 100% done',
}


def found(query: str, event: dict[str, str] = EVENT) -> bool:
    tree = parse(query)["where"]
    answers = {compile_test(tree)(event), compile_test(simplify(tree))(event)}
    assert len(answers) == 1, "simplify changed the meaning"
    return answers.pop()


@pytest.mark.parametrize("query", [
    "", "user:alice", "user:ALICE", "user.name = alice", "user:(bob or alice)", "user:(bob, alice)", "user: alice",
    "host:dc-*", "host:DC-0?", "ip:203.0.113.10", "ip:10.0.0.5", "source.ip:203.0.113.0/24", "ip:10.0.0.0/8",
    "status>=500", "status:>500", "status<600 and status>502", "port:443", "failed password", '"failed password"',
    "fail*alice", "100%", r"cmd:*\system32\cmd.exe*", r'cmd:"C:\Windows\System32\cmd.exe /c whoami"', "cmd:/whoami$/",
    r"cmd:/system32\\cmd\.exe/", "not user:bob", "user!=bob", "user != bob", "status >= 500", "status = 503", "not nothing.here:x", "user:* and not nothing:*",
    "user:bob or user:alice and host:dc-01", "(user:bob or user:alice) host:dc-01", "outcome:failure NOT user:bob",
    r'file.name:"a*b.txt"', "file.name:a*", "ipv6:2001:db8::/32", "ipv6:2001:db8::1", "http://nowhere or alice",
    "10:00:00", "user:alice|top 5 host",
])
def test_matches(query):
    assert found(query)


@pytest.mark.parametrize("query", [
    "user:bob", "user:ali", "host:dc-???", "source.ip:198.51.100.0/24", "status>503", "status:50", "nothing.here:x",
    "nothing:*", "not user:alice", '"password failed"', "user:bob and host:dc-01", 'file.name:"a?b.txt"',
    "user:alice and not host:dc-*", "user.name>5", "user.name:10.0.0.0/8", "http://nowhere", "cmd:/^whoami/",
])
def test_does_not_match(query):
    assert not found(query)


@pytest.mark.parametrize(("query", "message", "at"), [
    ("user:", "`user:` needs a value", 0), ("(a or b", "this bracket is never closed", 0),
    ("a or", "something is missing here", 4), ("and a", "`and` needs something before it", 0),
    ('"abc', "this quote is never closed", 0), ("a)", "this does not belong here", 1), ("a | foo", "after `|` comes", 4),
    ("status>x", "`status>` needs a number", 7), ("ip:300.1.1.1/8", "is not a network", 3),
    ("a | stats dc", "`dc` needs a field", 10), ("a | top 5", "`top` needs a field", 8), ("a|top 3 b|top 3 c", "only one `|`", 9),
    ("x:/(?<=a)b/", "only plain and (?:…) groups", 2), (r"x:/(a)\1/", "back-references", 2), ("x:/a(/", "not valid", 2),
    ("user:()", "needs values inside", 5), ("a | stats count by b,c,d,e,f", "at most 4 fields", 28),
])
def test_says_what_is_wrong_and_where(query, message, at):
    with pytest.raises(QueryError) as wrong:
        parse(query)
    assert message in str(wrong.value)
    assert wrong.value.at == at


def test_limits():
    for query in ("a " * 2_500, "(" * 60 + "a" + ")" * 60, " or ".join("a" * 1 for _ in range(500)), "not " * 60 + "a"):
        with pytest.raises(QueryError):
            parse(query)


def test_figures():
    assert parse("x | stats count, dc(user) by src, host")["stats"] == {
        "aggs": [{"fn": "count"}, {"fn": "dc", "field": "user.name"}], "by": ["source.ip", "host.name"],
        "order": "desc", "limit": 100}
    assert parse("| top 3 user")["stats"]["limit"] == 3
    assert parse("| rare process.name")["stats"]["order"] == "asc"


def test_simplify_joins_equal_tests_into_one():
    assert simplify(parse("a.b:(x or y or z)")["where"]) == {"f": "a.b", "in": ["x", "y", "z"]}
    assert simplify({"and": [{"all": True}, {"all": True}]}) == {"all": True}
    assert fields_of(parse("user:x and hello")["where"]) == {"user.name", "user.target.name", "user.email", "user.target.email", "message"}


@pytest.mark.parametrize(("pattern", "value", "match"), [
    ("a*c", "abc", True), ("a*c", "ac", True), ("a*c", "abd", False), ("a?c", "abc", True), ("a?c", "ac", False),
    (r"a\*c", "a*c", True), (r"a\*c", "abc", False), (r"a\\*", "a\\bc", True), ("*", "", True), ("**", "x", True),
    ("a.c", "abc", False), ("*b*d*", "abcd", True), ("line*two", "line\ntwo", True),
])
def test_wildcards(pattern, value, match):
    assert like_test(pattern)(value) is match


def test_a_hostile_pattern_cannot_stop_the_intake():
    evil = {"message": "", "x": "a" * 4_000 + "!"}
    started = time.process_time()          # our own work: another process on the machine is not a slow pattern
    assert not found("x:/(a+)+$/", evil)
    assert not found("x:/(a|aa)+$/", evil)
    assert not found("x:" + "*a" * 30 + "b", evil)
    assert time.process_time() - started < 1.5


def test_a_slow_expression_runs_out_of_patience():
    """Ten thousand events and a pattern that takes its whole time on each would be eight minutes."""
    slow, line = "(a|a)+$|(b+)+c", "a" * 2_000 + "!"
    began = time.perf_counter()
    with patience() as spent:
        for _ in range(10_000):
            regex_found(slow, line)
        assert regex_found("fail.d", "Failed password")          # the others go on
    assert REGEX_BATCH <= spent[slow] < 3 * REGEX_BATCH and time.perf_counter() - began < 6
    assert regex_found(slow, "aaa")                              # and so does it, next time
