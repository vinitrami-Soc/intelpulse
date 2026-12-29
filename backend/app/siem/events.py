"""One event: a flat map of field names (ECS where ECS has one) to text, a time, and the raw line.

Everything is text, so SQLite, Postgres, Python and the browser compare it alike. This module turns
values from any source into that shape; `parse.py` decides which source a line came from. The
browser's copy of both is `web/assets/siem-engine.js`, held to the same output by
`backend/tests/fixtures/siem_events.json`.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from calendar import timegm
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from .query import fold

MAX_LINE = 8_192          # a longer raw line is cut
MAX_FIELDS = 200
MAX_VALUE = 8_192         # long enough for a PowerShell script block
MAX_KEY = 120
MAX_NESTING = 8
DAY_MS = 86_400_000
SPACE = " \t\r\n\x0b\x0c"        # what counts as blank, in every engine: str.strip() alone takes more

MONTHS = {m: n for n, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_ISO = re.compile(r"([0-9]{4})-([0-9][0-9])-([0-9][0-9])[T ]([0-9][0-9]):([0-9][0-9]):([0-9][0-9])(?:[.,]([0-9]{1,9}))? ?(Z|[+-][0-9][0-9]:?[0-9][0-9])?")
_CLF = re.compile(r"([0-9][0-9])/([A-Za-z]{3})/([0-9]{4}):([0-9][0-9]):([0-9][0-9]):([0-9][0-9]) ([+-][0-9]{4})")
_BSD = re.compile(r"([A-Z][a-z]{2}) +([0-9]{1,2}) (?:([0-9]{4}) )?([0-9][0-9]):([0-9][0-9]):([0-9][0-9])")
_EPOCH = re.compile(r"[0-9]{10}(?:\.[0-9]{1,9})?\Z|[0-9]{13}\Z|[0-9]{16}\Z|[0-9]{19}\Z")
_KEY = re.compile(r"[^A-Za-z0-9_@.-]")


@dataclass
class Event:
    t: int                                             # when it happened: epoch milliseconds, UTC
    fields: dict[str, str] = field(default_factory=dict)
    message: str = ""                                  # the raw line, at most MAX_LINE

    def view(self) -> dict[str, str]:
        """What a query sees: the fields, and the raw line under `message`."""
        return {**self.fields, "message": self.message}


# -- time -----------------------------------------------------------------------------
def _offset(zone: str | None) -> int:
    if not zone or zone == "Z":
        return 0
    minutes = int(zone[1:3]) * 60 + int(zone[-2:])
    return -minutes if zone[0] == "-" else minutes


def _ms(year: int, month: int, day: int, hour: int, minute: int, second: int) -> int | None:
    if not (1970 <= year <= 2200 and 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 61):
        return None
    return timegm((year, month, day, hour, minute, second)) * 1000


def parse_time(text: str, received: int) -> int | None:
    """Epoch milliseconds from the ways logs write a time; None when it is none of them.

    A time without a zone is read as UTC. A syslog time has no year either: it is the latest one
    that is not more than a day after the line arrived.
    """
    text = text.strip(SPACE)
    if text.startswith("audit("):   # Linux audit: audit(1766973600.123:99)
        text = text[6:].split(":")[0]
    if _EPOCH.match(text):
        whole, _, fraction = text.partition(".")
        if len(whole) == 10:
            return int(whole) * 1000 + int((fraction + "000")[:3])
        return int(whole[:13])
    if m := _ISO.match(text):
        at = _ms(*(int(m[n]) for n in range(1, 7)))
        return None if at is None else at + int(((m[7] or "") + "000")[:3]) - _offset(m[8]) * 60_000
    if m := _CLF.match(text):
        month = MONTHS.get(fold(m[2]))
        at = _ms(int(m[3]), month, int(m[1]), int(m[4]), int(m[5]), int(m[6])) if month else None
        return None if at is None else at - _offset(m[7]) * 60_000
    if m := _BSD.match(text):
        month = MONTHS.get(fold(m[1]))
        if month is None:
            return None
        clock = int(m[2]), int(m[4]), int(m[5]), int(m[6])
        if m[3]:
            return _ms(int(m[3]), month, *clock)
        year = 1970 + int(received // 31_556_952_000)
        for candidate in (year + 1, year, year - 1):
            at = _ms(candidate, month, *clock)
            if at is not None and at <= received + DAY_MS:
                return at
    return None


# -- values ---------------------------------------------------------------------------
def to_text(value: Any) -> str | None:
    """A JSON scalar the way JavaScript would write it; None for null and anything nested."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if value is True or value is False:
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _float_text(value)
    return None


def _float_text(value: float) -> str:
    """JavaScript's Number to string (ECMA-262, 6.1.6.1.20): the same digits as Python, other limits."""
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if value == 0:
        return "0"
    sign, numerals, exponent = Decimal(repr(value)).as_tuple()
    digits = "".join(map(str, numerals)).rstrip("0")
    point = len(numerals) + int(exponent)
    if 0 < point <= 21:
        text = digits.ljust(point, "0") if len(digits) <= point else f"{digits[:point]}.{digits[point:]}"
    elif -6 < point <= 0:
        text = "0." + "0" * -point + digits
    else:
        text = digits[0] + ("." + digits[1:] if len(digits) > 1 else "") + f"e{point - 1:+d}"
    return "-" + text if sign else text


def flatten(data: dict[str, Any], prefix: str = "") -> dict[str, str]:
    """Nested JSON as `a.b.c: text`. A list's values share its name, joined by spaces."""
    found: dict[str, list[str]] = {}

    def walk(node: Any, path: str, depth: int) -> None:
        if isinstance(node, dict):
            if depth >= MAX_NESTING:
                return
            for key, child in node.items():
                name = _KEY.sub("_", str(key).replace(" ", ""))   # Defender writes "New Value"
                walk(child, f"{path}.{name}" if path else name, depth + 1)
        elif isinstance(node, list):
            for child in node[:50]:
                walk(child, path, depth)
        else:
            text = to_text(node)
            if text is not None and path:
                found.setdefault(path[:MAX_KEY], []).append(text)

    walk(data, prefix, 0)
    return {name: " ".join(dict.fromkeys(values)) for name, values in found.items()}


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")      # Python takes NaN and Infinity, and nothing else does


def loads(text: str) -> dict[str, Any] | None:
    """A JSON object, or None. Depth is bounded, so a hostile one cannot exhaust the stack."""
    if len(re.findall(r"[\[{]", text)) > 5_000:
        return None
    try:
        data = json.loads(text, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def clean_ip(text: str) -> tuple[str, str]:
    """(address, port) out of what logs call an address; ("", "") when there is none in it."""
    text = text.strip(SPACE).strip("[]")
    port = ""
    if m := re.match(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f:.]+\]):([0-9]{1,5})\Z", text):
        text, port = m[1].rstrip("]"), m[2]
    if m := re.match(r"::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\Z", text, re.IGNORECASE):
        text = m[1]
    if re.match(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z", text):
        return (text, port) if all(int(n) < 256 and str(int(n)) == n for n in text.split(".")) else ("", "")
    if ":" not in text or not re.match(r"[0-9A-Fa-f:.]{2,45}\Z", text):
        return "", ""
    try:
        return ipaddress.IPv6Address(text).compressed, port
    except ValueError:
        return "", ""


_PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10")]


def is_private(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == net.version and address in net for net in _PRIVATE)


def basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1]


# -- what every event gets, whatever it came from -------------------------------------------
_IPS = (("source.ip", "source.port"), ("destination.ip", "destination.port"))
_EMPTY = frozenset({"", "-", "N/A", "n/a", "(null)", "null", "None", "unknown", "<unknown>"})
_HASH = {32: "md5", 40: "sha1", 64: "sha256"}


_EMAIL = re.compile(r"([A-Za-z0-9_][A-Za-z0-9_.+-]*)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\Z")
_UNSTORABLE = re.compile("[\0\ud800-\udfff]")


def storable(text: str) -> str:
    """Without NUL and halves of characters: JSON can carry both and no database takes either, and
    one such field must not cost the batch it came in."""
    return _UNSTORABLE.sub("\ufffd", text)


def normalise(fields: dict[str, str]) -> dict[str, str]:
    """The derived fields and the clean-up the detections rely on, in place."""
    for name, value in fields.items():
        fields[name] = storable(value)
    for name in [n for n, v in fields.items() if v.strip(SPACE) in _EMPTY]:
        del fields[name]
    for ip_field, port_field in _IPS:
        if ip_field in fields:
            ip, port = clean_ip(fields[ip_field])
            if ip:
                fields[ip_field] = ip
                if port:
                    fields.setdefault(port_field, port)
            else:
                name = fields.pop(ip_field).strip(SPACE)
                if re.match(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z", name):   # a name where an address was expected
                    fields.setdefault(ip_field.replace(".ip", ".domain"), name)

    for user_field in ("user.name", "user.target.name"):
        user = fields.get(user_field, "")
        if "\\" in user:
            domain, _, name = user.rpartition("\\")
            if name:
                fields[user_field] = name
                if domain:
                    fields.setdefault(user_field.replace(".name", ".domain"), domain)
        elif m := _EMAIL.match(user):
            # Okta says alice@example.com and Windows says alice: one person, so one name. The
            # address stays beside it, and `user:` in a search looks at both.
            fields.setdefault(user_field.replace(".name", ".email"), user)
            fields.setdefault(user_field.replace(".name", ".domain"), m[2])
            fields[user_field] = m[1]

    for process in ("process", "process.parent"):
        path = fields.get(f"{process}.executable")
        if path:
            fields.setdefault(f"{process}.name", basename(path))
    if "file.path" in fields:
        fields.setdefault("file.name", basename(fields["file.path"]))

    if "hashes" in fields:   # Sysmon: SHA256=…,MD5=…
        for part in re.split(r"[, \t\r\n]+", fields.pop("hashes")):
            kind, _, value = part.rpartition("=")
            if re.match(r"[0-9A-Fa-f]+\Z", value) and len(value) in _HASH and fold(kind) != "imphash":
                fields.setdefault(f"file.hash.{_HASH[len(value)]}", fold(value))

    url = fields.get("url.full")
    if url and (m := re.match(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^/@\s]*@)?(\[[^\]]+\]|[^/:?#\s]+)(?::([0-9]+))?([^?#\s]*)(?:\?([^#\s]*))?", url, re.ASCII)):
        fields.setdefault("url.domain", fold(m[1].strip("[]")))
        fields.setdefault("url.path", m[3] or "/")
        if m[4]:
            fields.setdefault("url.query", m[4])
    original = fields.get("url.original")
    if original and original.startswith("/"):
        path, _, query = original.partition("?")
        fields.setdefault("url.path", path)
        if query:
            fields.setdefault("url.query", query)

    name = fields.get("dns.question.name")
    if name:
        name = fold(name.rstrip(".")) or "."
        fields["dns.question.name"] = name
        labels = name.split(".")
        if len(labels) > 1 and not clean_ip(name)[0]:
            fields.setdefault("dns.question.registered_domain", ".".join(labels[-2:]))
            if len(labels) > 2:
                fields.setdefault("dns.question.subdomain", ".".join(labels[:-2]))

    status = fields.get("http.response.status_code", "")
    if re.match(r"[0-9]{3}\Z", status):
        fields.setdefault("event.outcome", "failure" if status >= "400" else "success")

    source, target = fields.get("source.ip"), fields.get("destination.ip")
    if source and target:
        inside = is_private(source), is_private(target)
        fields.setdefault("network.direction", {
            (True, True): "internal", (False, True): "inbound", (True, False): "outbound"}.get(inside, "external"))

    # the fields the console leads with are never what is cut
    if len(fields) > MAX_FIELDS:
        keep = [n for n in fields if n.split(".")[0] in LEADING][:MAX_FIELDS]
        keep += [n for n in fields if n not in set(keep)][:MAX_FIELDS - len(keep)]
        for name in fields.keys() - set(keep):
            del fields[name]
        fields["event.truncated"] = "fields"
    for name, value in fields.items():
        if len(value) > MAX_VALUE:
            fields[name] = value[:MAX_VALUE]
    return fields


LEADING = frozenset({"event", "host", "user", "source", "destination", "process", "file", "network", "url", "http",
                     "dns", "user_agent", "threat", "rule", "cloud", "registry", "service"})
