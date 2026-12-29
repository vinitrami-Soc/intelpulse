"""From a raw line to an event: the sources, the readers, times, and hostile input."""
from __future__ import annotations

import json
import random
import string

import pytest

from app.siem.events import MAX_FIELDS, MAX_LINE, MAX_VALUE, clean_ip, parse_time
from app.siem.parse import parse, sources

NOW = 1_798_538_400_000   # 2026-12-29T10:00:00Z
HOUR = 3_600_000


@pytest.mark.parametrize(("text", "at"), [
    ("2026-12-29T10:00:00Z", NOW), ("2026-12-29 10:00:00", NOW), ("2026-12-29T10:00:00.250Z", NOW + 250),
    ("2026-12-29T15:30:00+05:30", NOW), ("2026-12-29T05:00:00.1234567-0500", NOW + 123), ("1798538400", NOW),
    ("1798538400.5", NOW + 500), ("1798538400123", NOW + 123), ("1798538400123456789", NOW + 123),
    ("29/Dec/2026:10:00:00 +0000", NOW), ("29/Dec/2026:15:30:00 +0530", NOW), ("Dec 29 10:00:00", NOW),
    ("Dec  9 10:00:00", NOW - 20 * 24 * HOUR), ("Jan  2 10:00:00", NOW - 361 * 24 * HOUR), ("Dec 30 09:00:00", NOW + 23 * HOUR),
    ("audit(1798538400.123:99):", NOW + 123), ("yesterday", None), ("", None), ("2026-13-01T00:00:00Z", None), ("99:99", None),
])
def test_times(text, at):
    assert parse_time(text, NOW) == at


@pytest.mark.parametrize(("text", "ip"), [
    ("203.0.113.10", ("203.0.113.10", "")), ("203.0.113.10:4431", ("203.0.113.10", "4431")), ("::ffff:203.0.113.10", ("203.0.113.10", "")),
    ("[2001:DB8::1]:443", ("2001:db8::1", "443")), ("2001:0db8:0:0::1", ("2001:db8::1", "")), ("300.1.1.1", ("", "")),
    ("01.2.3.4", ("", "")), ("web-01", ("", "")), ("::", ("::", "")), (":::", ("", "")),
])
def test_addresses(text, ip):
    assert clean_ip(text) == ip


def test_one_person_has_one_name_in_every_source():
    okta = parse(json.dumps({"eventType": "user.session.start", "published": "2026-12-29T10:00:00Z", "outcome": {"result": "SUCCESS"},
                             "actor": {"alternateId": "a.kaya@example.com"}}), NOW).fields
    windows = parse(json.dumps({"EventID": 4624, "Channel": "Security", "TargetUserName": r"CORP\a.kaya"}), NOW).fields
    assert okta["user.name"] == windows["user.name"] == "a.kaya"
    assert (okta["user.email"], okta["user.domain"], windows["user.domain"]) == ("a.kaya@example.com", "example.com", "CORP")
    odd = parse(json.dumps({"EventID": 4624, "Channel": "Security", "TargetUserName": "svc@host"}), NOW).fields
    assert odd["user.name"] == "svc@host" and "user.email" not in odd


# one line of each source: its dataset, and the fields an analyst would search for
LINES = [
    ("Dec 29 10:00:00 web-01 sshd[4122]: Failed password for invalid user admin from 203.0.113.10 port 44321 ssh2",
     "linux.sshd", {"user.name": "admin", "source.ip": "203.0.113.10", "event.outcome": "failure", "host.name": "web-01"}),
    ("<86>1 2026-12-29T10:00:00Z web-01 sshd 4122 - - Accepted publickey for deploy from 203.0.113.10 port 22 ssh2",
     "linux.sshd", {"user.name": "deploy", "event.outcome": "success", "process.pid": "4122"}),
    ("Dec 29 10:00:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.10 DST=10.0.0.4 PROTO=TCP SPT=4 DPT=445",
     "firewall.iptables", {"destination.port": "445", "event.outcome": "failure", "network.direction": "inbound"}),
    ('203.0.113.9 - bob [29/Dec/2026:10:00:00 +0000] "GET /a.php?id=1 HTTP/1.1" 404 512 "-" "curl/8"',
     "web.access", {"url.path": "/a.php", "url.query": "id=1", "user.name": "bob", "event.outcome": "failure"}),
    ("%ASA-4-106023: Deny tcp src outside:203.0.113.5/4444 dst inside:10.0.0.9/22 by access-group \"x\"",
     "cisco.asa", {"source.ip": "203.0.113.5", "destination.port": "22", "event.code": "106023"}),
    ('date=2026-12-29 time=10:00:00 devname="FG 1" srcip=10.1.1.5 dstip=203.0.113.9 dstport=443 action="deny"',
     "fortinet.fortigate", {"host.name": "FG 1", "event.outcome": "failure", "network.direction": "outbound"}),
    (r"CEF:0|Pal\|o|PAN|1|42|SQL Injection|8|src=203.0.113.4 dst=10.0.0.5 msg=a b\=c act=blocked request=https://x.example.com/a?b=1",
     "cef", {"observer.vendor": "Pal|o", "rule.name": "SQL Injection", "cef.msg": "a b=c", "url.domain": "x.example.com",
             "event.outcome": "failure"}),
    ("LEEF:2.0|V|P|1|login|^|src=203.0.113.4^usrName=bob^devTime=2026-12-29T10:00:00Z",
     "leef", {"source.ip": "203.0.113.4", "user.name": "bob", "event.code": "login"}),
    ('type=EXECVE msg=audit(1798538400.123:99): argc=3 a0="curl" a1="-o" a2="http://x.example/a"',
     "linux.auditd", {"process.command_line": "curl -o http://x.example/a"}),
    (json.dumps({"EventID": 4720, "Channel": "Security", "Computer": "dc-01", "TargetUserName": "new", "SubjectUserName": r"CORP\boss"}),
     "windows.security", {"user.name": "boss", "user.domain": "CORP", "user.target.name": "new", "event.action": "user_created"}),
    (json.dumps({"Event": {"System": {"EventID": {"#text": 1}, "Computer": "ws", "Channel": "Microsoft-Windows-Sysmon/Operational"},
                           "EventData": {"Data": [{"@Name": "Image", "#text": r"C:\x\cmd.exe"}, {"@Name": "Hashes", "#text": "MD5=" + "a" * 32}]}}}),
     "windows.sysmon", {"process.name": "cmd.exe", "file.hash.md5": "a" * 32, "event.action": "process_start"}),
    (json.dumps({"log": "Dec 29 10:00:00 web-01 sshd[1]: Accepted password for a from 203.0.113.1 port 2 ssh2", "stream": "x"}),
     "linux.sshd", {"user.name": "a"}),
    (json.dumps({"@timestamp": "2026-12-29T10:00:00Z", "event": {"action": "x"}, "host": {"name": "h"}}), "json", {"event.action": "x", "host.name": "h"}),
    (json.dumps({"src_ip": "203.0.113.1", "username": "bob", "level": "warn", "deep": {"list": [1, 2.0, True, None, "x"]}}),
     "json", {"source.ip": "203.0.113.1", "user.name": "bob", "deep.list": "1 2 true x"}),
    ("something nobody has a parser for, key=value", "generic", {"kv.key": "value"}),
    ("Dec 29 10:00:00 nas01 backupd: job 7 finished", "syslog", {"host.name": "nas01", "process.name": "backupd"}),
]


@pytest.mark.parametrize(("line", "dataset", "fields"), LINES, ids=[d for _, d, _ in LINES])
def test_sources(line, dataset, fields):
    event = parse(line, NOW)
    assert event.fields["event.dataset"] == dataset
    assert {k: event.fields.get(k) for k in fields} == fields
    assert event.message


def test_every_source_has_a_name():
    assert len(sources()) >= 18 and all(s["name"] for s in sources())


def test_nothing_is_lost_and_everything_is_bounded():
    event = parse("x" * 50_000, NOW)
    assert len(event.message) == MAX_LINE
    wide = parse({f"field{i}": "v" * 20_000 for i in range(900)} | {"src_ip": "203.0.113.1"}, NOW)
    assert len(wide.fields) <= MAX_FIELDS + 1 and wide.fields["event.truncated"] == "fields"
    assert wide.fields["source.ip"] == "203.0.113.1"      # what is searched for is never what is cut
    assert max(map(len, wide.fields.values())) <= MAX_VALUE
    deep: dict = {}
    for _ in range(300):
        deep = {"a": deep}
    assert parse(deep, NOW).fields["event.dataset"] == "json"
    assert parse("[" * 100_000, NOW).fields["event.dataset"] == "generic"
    assert parse('{"a":' * 50_000, NOW).fields["event.dataset"] == "generic"


def test_a_clock_that_is_ahead_does_not_hide_an_event():
    event = parse({"@timestamp": "2031-01-01T00:00:00Z", "host": "h"}, NOW)
    assert event.t == NOW and event.fields["event.clock"] == "ahead"


def test_garbage_never_raises():
    random.seed(7)
    alphabet = string.printable + "éß\u202e\u0000|=\"\\{}[]:"
    for line, _, _ in LINES:
        for _ in range(60):
            text = list(line)
            for _ in range(random.randint(1, 12)):
                at = random.randrange(len(text))
                text[at:at + random.randint(0, 3)] = random.choices(alphabet, k=random.randint(0, 3))
            event = parse("".join(text), NOW)
            assert all(isinstance(k, str) and isinstance(v, str) for k, v in event.fields.items())
            assert event.t <= NOW + 24 * HOUR
