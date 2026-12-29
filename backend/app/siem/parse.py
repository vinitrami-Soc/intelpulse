"""Which source a record came from, and its fields: an interpreter for `content/parsers.yml`.

    parse(record, received) -> Event

`record` is a raw line or a decoded JSON object. Nothing is refused: what no parser recognises is kept
as `generic` with whatever its syslog header or its key=value pairs say.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .events import MAX_LINE, MAX_VALUE, SPACE, Event, flatten, loads, normalise, parse_time, storable
from .query import Test, compile_test, fold, simplify
from .query import parse as parse_query

CONTENT = Path(__file__).resolve().parent / "content"
_PAIR = re.compile(r'([A-Za-z_][A-Za-z0-9_.-]*)=("(?:[^"\\]|\\.)*"|\S*)', re.ASCII)
_BSD_TIME = r"[A-Z][a-z]{2} +[0-9]{1,2} (?:[0-9]{4} )?[0-9][0-9]:[0-9][0-9]:[0-9][0-9]"
_ISO_TIME = r"[0-9]{4}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](?:[.,][0-9]+)?(?:Z|[+-][0-9][0-9]:?[0-9][0-9])?"
_SYSLOG = re.compile(rf"(?:<[0-9]{{1,3}}>)?({_BSD_TIME}|{_ISO_TIME})\s+([A-Za-z0-9_.:-]+)\s+(.*)\Z", re.DOTALL | re.ASCII)
_RFC5424 = re.compile(r"<[0-9]{1,3}>1 (\S+) (\S+) (\S+) (\S+) \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+)\s?(.*)\Z", re.DOTALL | re.ASCII)
_TAG = re.compile(r"([A-Za-z0-9_./-]{1,64})(?:\[([0-9]+)\])?:\s*(.*)\Z", re.DOTALL | re.ASCII)
# where agents put the line itself: Docker, Fluent Bit, journald, Vector, Splunk
_CARRIED = ("message", "log", "MESSAGE", "_raw", "line")


def js_regex(pattern: str) -> re.Pattern[str]:
    """JavaScript's (?<name>…) for Python, so parsers.yml is written once."""
    return re.compile(re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", pattern), re.ASCII)


@lru_cache(maxsize=1)
def definitions() -> dict[str, list[dict[str, Any]]]:
    return yaml.safe_load((CONTENT / "parsers.yml").read_text(encoding="utf-8"))


class Parser:
    """One entry of parsers.yml, ready to run."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.id: str = spec["id"]
        self.name: str = spec["name"]
        self.programs = frozenset(spec.get("program") or ())
        self.contains: str = spec.get("contains", "")
        self.patterns = [(js_regex(p["re"]), p.get("set") or {}) for p in spec.get("patterns") or ()]
        self.pairs: bool = spec.get("pairs", False)
        self.reader: str = spec.get("reader", "")
        self.when = tuple(spec.get("when") or ())
        self.when_any = tuple(spec.get("when_any") or ())
        self.prefix: str = spec.get("prefix", "")
        self.lift = tuple(spec.get("lift") or ())
        self.time = tuple(spec.get("time") or ())
        self.fields: dict[str, list[str]] = spec.get("fields") or {}
        self.joined: dict[str, str] = spec.get("joined") or {}
        self.set: dict[str, str] = spec.get("set") or {}
        codes = dict(spec.get("codes") or {})
        self.by: str = codes.pop("by", "")
        self.codes: dict[str, dict[str, str]] = codes
        self.rules: list[tuple[Test, dict[str, str]]] = [
            (compile_test(simplify(parse_query(r["if"])["where"])), r["set"]) for r in spec.get("if") or ()]

    def finish(self, own: dict[str, str], message: str) -> dict[str, str]:
        """The record's own names, with the event's fields worked out from them."""
        out = own
        for target, names in self.fields.items():
            for name in names:
                value = own.get(name)
                if value is not None and value.strip(SPACE) not in ("", "-"):
                    out[target] = value
                    break
        for target, stem in self.joined.items():
            parts, n = [], 0
            while (value := own.get(f"{stem}{n}")) is not None:
                parts.append(value)
                n += 1
            if parts:
                out[target] = " ".join(parts)
        out.setdefault("event.dataset", self.id)
        for name, value in self.set.items():
            out.setdefault(name, value)
        if self.by:
            _put(out, self.codes.get(out.get(self.by, ""), {}))
        if self.rules:
            seen = {**out, "message": message}
            for test, values in self.rules:
                if test(seen):
                    _put(out, values)
                    seen.update(out)
        return out


def _put(out: dict[str, str], values: dict[str, str]) -> None:
    """Fixed values, or another field's where the value starts with $ (when that field is there)."""
    for name, value in {n: out.get(v[1:]) if v.startswith("$") else v for n, v in values.items()}.items():
        if value is not None:
            out[name] = value


def _time_text(fields: dict[str, str], name: str) -> str:
    """A field, or two joined (`date+time`) where a source splits them."""
    return " ".join(fields.get(part, "") for part in name.split("+")).strip(SPACE)


@lru_cache(maxsize=1)
def parsers() -> tuple[list[Parser], list[Parser]]:
    spec = definitions()
    return [Parser(s) for s in spec["line"]], [Parser(s) for s in spec["json"]]


# -- readers --------------------------------------------------------------------------------
def pairs(text: str) -> dict[str, str]:
    """key=value and key="a value"; the first of a repeated key is kept."""
    found: dict[str, str] = {}
    for key, value in _PAIR.findall(text):
        if value.startswith('"') and value.endswith('"') and len(value) > 1:
            value = re.sub(r"\\(.)", r"\1", value[1:-1])
        found.setdefault(key, value)
    return found


def _bars(text: str, count: int) -> list[str] | None:
    """The first `count` fields of a |-separated header, where \\| is a bar, and the rest."""
    fields, current, i = [], "", 0
    while i < len(text) and len(fields) < count:
        if text[i] == "\\" and text[i + 1:i + 2] in ("|", "\\"):
            current += text[i + 1]
            i += 2
            continue
        if text[i] == "|":
            fields.append(current)
            current = ""
        else:
            current += text[i]
        i += 1
    return [*fields, text[i:]] if len(fields) == count else None


def read_cef(text: str) -> dict[str, str] | None:
    header = _bars(text[text.index("CEF:"):], 7)
    if header is None:
        return None
    _, vendor, product, version, signature, name, severity, extension = header
    found = {"vendor": vendor, "product": product, "version": version, "signature": signature,
             "name": name, "severity": severity}
    # a value runs to the next " key=", so it may hold spaces; \= is an equals sign inside one
    marks = list(re.finditer(r"(?:^|\s)([A-Za-z0-9_.]+)=", extension, re.ASCII))
    for n, mark in enumerate(marks):
        end = marks[n + 1].start() if n + 1 < len(marks) else len(extension)
        value = extension[mark.end():end].strip(SPACE)
        found.setdefault(mark[1], re.sub(r"\\(.)", lambda m: "\n" if m[1] == "n" else m[1], value))
    return found


def read_leef(text: str) -> dict[str, str] | None:
    body = text[text.index("LEEF:"):]
    two = body.startswith("LEEF:2")
    header = _bars(body, 6 if two else 5)
    if header is None:
        return None
    found = {"vendor": header[1], "product": header[2], "version": header[3], "event_id": header[4]}
    mark = header[5] if two and header[5] else "\t"
    if m := re.match(r"(?:0x|x)([0-9A-Fa-f]{1,4})\Z", mark):
        mark = chr(int(m[1], 16))
    for part in header[-1].split(mark):
        key, sign, value = part.partition("=")
        if sign and key.strip(SPACE):
            found.setdefault(re.sub(r"[^A-Za-z0-9_.-]", "_", key.strip(SPACE)), value.strip(SPACE))
    return found


READERS = {"cef": read_cef, "leef": read_leef}


def _line(parser: Parser, program: str, text: str) -> dict[str, str] | None:
    """The fields this parser reads out of the line, or None when it is not its line."""
    if parser.programs and program not in parser.programs:
        return None
    if parser.contains and parser.contains not in text:
        return None
    if parser.reader:
        found = READERS[parser.reader](text)
        return None if found is None else parser.finish({f"{parser.prefix}.{k}": v for k, v in found.items()}, text)
    if parser.pairs:
        return parser.finish({f"{parser.prefix}.{k}": v for k, v in pairs(text).items()}, text)
    for pattern, values in parser.patterns:
        if m := pattern.search(text):
            own = {name.replace("__", "."): value for name, value in m.groupdict().items() if value}
            return parser.finish({**own, **values}, text)
    return parser.finish({}, text) if parser.programs else None


def _from_line(raw: str, received: int) -> Event:
    raw = raw.strip("\r\n\x00 ")[:MAX_LINE]
    at: int | None = None
    host = program = pid = ""
    text = raw
    if m := _RFC5424.match(raw):
        at = parse_time(m[1], received)
        host, program, pid, text = (("" if v == "-" else v) for v in (m[2], m[3], m[4], m[5]))
    elif m := _SYSLOG.match(raw):
        at, host, text = parse_time(m[1], received), m[2], m[3]
        if tag := _TAG.match(text):
            program, pid, text = tag[1], tag[2] or "", tag[3]
        elif text.startswith(": "):
            text = text[2:]
    program = fold(program.rsplit("/", 1)[-1])

    fields: dict[str, str] | None = None
    if text.startswith("{") and (data := loads(text)) is not None:
        inner = _from_json(data, received, raw)
        fields, at = inner.fields, inner.t if inner.t != received else at
    else:
        for parser in parsers()[0]:
            fields = _line(parser, program, text)
            if fields is not None:
                if named := fields.pop("time", None):
                    at = parse_time(named, received) or at
                at = _time_of(parser, fields, received) or at
                program = "" if parser.reader else program
                break
    if fields is None:
        fields = {"event.dataset": "syslog" if program or host else "generic", "event.category": "host"}
        for key, value in list(pairs(text).items())[:50]:
            fields[f"kv.{key}"] = value
    for name, value in (("host.name", host), ("process.name", program), ("process.pid", pid)):
        if value:
            fields.setdefault(name, value)
    return Event(received if at is None else at, normalise(fields), raw)


def _named_values(node: Any) -> Any:
    """Windows event data as [{"@Name": "Image", "#text": "…"}], as XML converters write it."""
    if isinstance(node, dict) and isinstance(node.get("Data"), list):
        node = node["Data"]
    if not isinstance(node, list):
        return node
    found = {}
    for item in node:
        if isinstance(item, dict):
            name = next((item[k] for k in ("@Name", "Name", "_Name") if k in item), None)
            if name:
                found[str(name)] = next((item[k] for k in ("#text", "Value", "_text", "text", "content") if k in item), None)
    return found or node


def _at(data: dict[str, Any], path: str) -> Any:
    """The value at a dotted path: a literal key with dots in it, or nested objects."""
    if path in data:
        return data[path]
    node: Any = data
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _from_json(data: dict[str, Any], received: int, raw: str) -> Event:
    for parser in parsers()[1]:
        if parser.when and not all(_at(data, name) is not None for name in parser.when):
            continue
        if parser.when_any and not any(_at(data, name) is not None for name in parser.when_any):
            continue
        if not parser.when and not parser.when_any:   # the last one, which takes anything
            carried = next((data[k] for k in _CARRIED if isinstance(data.get(k), str) and data[k].strip(SPACE)), None)
            if carried is not None:
                inner = _from_line(carried, received)
                if inner.fields.get("event.dataset") not in ("generic", "syslog"):
                    outer = parser.finish(flatten({k: v for k, v in data.items() if k not in _CARRIED}), raw)
                    if inner.t == received:
                        inner.t = _time_of(parser, outer, received) or received
                    if "host.name" in outer:
                        inner.fields.setdefault("host.name", outer["host.name"])
                    return inner
        own: dict[str, str] = {}
        for path in parser.lift:
            lifted = _named_values(_at(data, path))
            if isinstance(lifted, dict):
                for name, value in flatten(lifted, parser.prefix).items():
                    own.setdefault(name, value)
        for name, value in flatten(data, parser.prefix).items():
            own.setdefault(name, value)
        fields = parser.finish(own, raw)
        at = _time_of(parser, fields, received)
        return Event(received if at is None else at, normalise(fields), raw[:MAX_LINE])
    raise AssertionError("parsers.yml ends with a parser that takes any JSON")


def _time_of(parser: Parser, fields: dict[str, str], received: int) -> int | None:
    for name in parser.time:
        text = _time_text(fields, name)
        if text and (at := parse_time(text, received)) is not None:
            return at
    return None


def parse(record: str | dict[str, Any], received: int, *, host: str = "") -> Event:
    """One event from one record. `received` is when it arrived, in epoch milliseconds."""
    if isinstance(record, dict):
        event = _from_json(record, received, json.dumps(record, ensure_ascii=False, separators=(",", ":")))
    else:
        text = record.strip(SPACE)
        data = loads(text) if text.startswith("{") else None
        event = _from_line(record, received) if data is None else _from_json(data, received, text)
    if host:
        event.fields.setdefault("host.name", storable(host)[:MAX_VALUE])
    event.message = storable(event.message)
    if event.t > received + 86_400_000:   # a clock that is wrong must not hide the event in the future
        event.t = received
        event.fields["event.clock"] = "ahead"
    return event


@lru_cache(maxsize=1)
def known_fields() -> frozenset[str]:
    """Every field name an event can have that is not a source's own: what a rule may use anywhere."""
    names = {"event.dataset", "event.truncated", "event.clock", "network.direction", "threat.indicator", "threat.feed",
             "threat.family", "detection.rules", "file.name", "process.name", "process.parent.name", "url.path",
             "url.query", "url.domain", "dns.question.registered_domain", "dns.question.subdomain", "destination.domain",
             "source.domain", "user.domain", "user.email", "user.target.domain", "user.target.email", "file.hash.md5", "file.hash.sha1", "file.hash.sha256"}
    for parser in (p for group in parsers() for p in group):
        for values in (dict.fromkeys(parser.fields, ""), parser.joined, parser.set, *parser.codes.values(),
                       *(v for _, v in parser.rules), *(v for _, v in parser.patterns)):
            names.update(values)
        for pattern, _ in parser.patterns:
            names.update(n.replace("__", ".") for n in pattern.groupindex if n != "time")
    return frozenset(names - {"hashes"})


def sources() -> list[dict[str, str]]:
    """The formats read, for the console and the docs."""
    line, objects = parsers()
    return [{"id": p.id, "name": p.name} for p in [*line, *objects]]
