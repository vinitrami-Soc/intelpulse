"""Sigma rules, read into the same tree a search becomes.

Sigma (https://sigmahq.io) is how the industry shares detections, so the built-in pack is written in
it and a community rule can be pasted in. This module reads one or more YAML documents and returns
compiled rules: plain data, so the browser runs the very same ones. What it does not support, it
refuses by name; a rule is never loaded meaning something else.

Beyond the standard, `intelpulse:` in a rule may say:

    group_by: [host.name, user.name]     what one alert is about (default below)
    fold: 1h                             repeats inside this window join the open alert
    respond: ["…"]                       what to do about it, in order
"""
from __future__ import annotations

import base64
import re
from typing import Any

import yaml

from . import attack
from .parse import known_fields
from .query import MAX_DEPTH, Node, QueryError, check_regex, literal, network, number, simplify

LEVELS = ("informational", "low", "medium", "high", "critical")
CORRELATIONS = ("event_count", "value_count", "value_sum", "temporal", "temporal_ordered")
MAX_RULE = 64_000
SPANS = {"s": 1, "m": 60, "h": 3_600, "d": 86_400}
MAX_SPAN = 7 * 86_400

# Sigma's names for what a process, a file or a request is -> ours.
_PROCESS = {
    "Image": "process.executable", "OriginalFileName": "winlog.OriginalFileName",
    "CommandLine": "process.command_line", "CurrentDirectory": "process.working_directory",
    "ParentImage": "process.parent.executable", "ParentCommandLine": "process.parent.command_line",
    "User": "user.name", "ProcessId": "process.pid", "TargetImage": "process.target.executable",
    "SourceImage": "process.executable", "GrantedAccess": "process.granted_access",
    "TargetFilename": "file.path", "TargetObject": "registry.path", "Details": "registry.value",
    "QueryName": "dns.question.name", "DestinationIp": "destination.ip", "DestinationPort": "destination.port",
    "DestinationHostname": "destination.domain", "SourceIp": "source.ip", "SourcePort": "source.port",
    "EventID": "event.code", "Provider_Name": "winlog.provider_name", "Channel": "winlog.channel",
    "Computer": "host.name", "ComputerName": "host.name", "md5": "file.hash.md5", "sha1": "file.hash.sha1",
    "sha256": "file.hash.sha256",
}
_WEB = {
    "c-ip": "source.ip", "cs-method": "http.request.method", "cs-uri": "url.original", "c-uri": "url.original",
    "cs-uri-stem": "url.path", "cs-uri-query": "url.query", "c-uri-query": "url.query", "cs-host": "url.domain",
    "r-dns": "url.domain", "cs-user-agent": "user_agent.original", "c-useragent": "user_agent.original",
    "cs-referer": "http.request.referrer", "sc-status": "http.response.status_code", "cs-username": "user.name",
    "c-uri-extension": "url.extension",
}
_NETWORK = {
    "src_ip": "source.ip", "dst_ip": "destination.ip", "src_port": "source.port", "dst_port": "destination.port",
    "action": "event.outcome", "query": "dns.question.name", "record_type": "dns.question.type",
}
# (product, category or service) -> the events it means, and the prefix its unmapped fields keep
_SOURCES: dict[tuple[str, str], tuple[dict[str, Any], str]] = {
    ("windows", "process_creation"): ({"event.action": "process_start", "host.os.type": "windows"}, "winlog"),
    ("windows", "network_connection"): ({"event.action": "connection", "event.dataset": "windows.sysmon"}, "winlog"),
    ("windows", "dns_query"): ({"event.action": "dns_query", "event.dataset": "windows.sysmon"}, "winlog"),
    ("windows", "process_access"): ({"event.action": "process_access"}, "winlog"),
    ("windows", "create_remote_thread"): ({"event.action": "remote_thread"}, "winlog"),
    ("windows", "image_load"): ({"event.action": "image_loaded"}, "winlog"),
    ("windows", "file_event"): ({"event.action": "file_create"}, "winlog"),
    ("windows", "file_delete"): ({"event.action": "file_delete"}, "winlog"),
    ("windows", "registry_set"): ({"event.action": "registry_set"}, "winlog"),
    ("windows", "registry_event"): ({"event.action": "registry_set"}, "winlog"),
    ("windows", "registry_add"): ({"event.action": "registry_set"}, "winlog"),
    ("windows", "ps_script"): ({"event.dataset": "windows.powershell", "event.code": "4104"}, "winlog"),
    ("windows", "ps_module"): ({"event.dataset": "windows.powershell", "event.code": "4103"}, "winlog"),
    ("windows", "security"): ({"event.dataset": "windows.security"}, "winlog"),
    ("windows", "system"): ({"event.dataset": "windows.system"}, "winlog"),
    ("windows", "sysmon"): ({"event.dataset": "windows.sysmon"}, "winlog"),
    ("windows", "powershell"): ({"event.dataset": "windows.powershell"}, "winlog"),
    ("windows", "windefend"): ({"event.dataset": "windows.defender"}, "winlog"),
    ("windows", ""): ({"host.os.type": "windows"}, "winlog"),
    ("linux", "process_creation"): ({"event.action": "process_start", "host.os.type": "linux"}, ""),
    ("linux", "sshd"): ({"event.dataset": "linux.sshd"}, ""),
    ("linux", "sudo"): ({"event.dataset": "linux.sudo"}, ""),
    ("linux", "cron"): ({"event.dataset": "linux.cron"}, ""),
    ("linux", "auth"): ({"host.os.type": "linux", "event.category": "authentication"}, ""),
    ("linux", "auditd"): ({"event.dataset": "linux.auditd"}, "auditd"),
    ("linux", ""): ({"host.os.type": "linux"}, ""),
    ("", "webserver"): ({"event.category": "web"}, ""),
    ("", "proxy"): ({"event.category": "web"}, ""),
    ("", "firewall"): ({"event.category": "network"}, ""),
    ("", "dns"): ({"event.category": "dns"}, ""),
    ("aws", "cloudtrail"): ({"event.dataset": "aws.cloudtrail"}, "aws"),
    ("okta", "okta"): ({"event.dataset": "okta.system"}, "okta"),
    ("azure", "signinlogs"): ({"event.dataset": "azure.signin"}, "azure"),
    ("azure", "auditlogs"): ({"event.dataset": "azure.audit"}, "azure"),
    ("kubernetes", "audit"): ({"event.dataset": "kubernetes.audit"}, "k8s"),
    ("suricata", ""): ({"event.dataset": "suricata.eve"}, "suricata"),
    ("zeek", ""): ({"event.dataset": "zeek"}, "zeek"),
}
# The built-in pack writes its own field names, and says so with one of these categories.
_OWN = frozenset({"authentication", "process", "network", "web", "dns", "iam", "cloud", "configuration", "file",
                  "registry", "malware", "intrusion_detection", "any"})


class SigmaError(ValueError):
    """Why a rule cannot be loaded, in words an analyst can act on."""


def span(text: Any) -> int:
    """`5m` as seconds."""
    m = re.fullmatch(r"(\d{1,6})\s*([smhd])", str(text).strip().lower())
    if not m or not 0 < int(m[1]) * SPANS[m[2]] <= MAX_SPAN:
        raise SigmaError(f"`{text}` is not a time span: write 30s, 5m, 1h or up to 7d")
    return int(m[1]) * SPANS[m[2]]


def _pattern(value: str) -> str:
    r"""A Sigma string as our pattern: * and ? are wildcards, \*, \? and \\ are themselves, any other \ is a \."""
    out, i = "", 0
    while i < len(value):
        if value[i] == "\\":
            if value[i + 1:i + 2] in ("*", "?", "\\"):
                out += "\\" + value[i + 1]
                i += 2
                continue
            out += "\\\\"
        else:
            out += value[i]
        i += 1
    return out


def _is_plain(pattern: str) -> bool:
    return not re.search(r"(?<!\\)(?:\\\\)*[*?]", pattern)


def _unescape(pattern: str) -> str:
    return re.sub(r"\\(.)", r"\1", pattern)


def _dashes(value: str) -> list[str]:
    """`windash`: Windows tools take /flag and -flag alike."""
    return list(dict.fromkeys([value, re.sub(r"(^|\s)-(?=\w)", r"\1/", value), re.sub(r"(^|\s)/(?=\w)", r"\1-", value)]))


def _offsets(raw: bytes) -> list[str]:
    """`base64offset`: the three ways the text can sit inside longer base64."""
    out = []
    for n in range(3):
        encoded = base64.b64encode(b"\0" * n + raw).decode()
        start = (0, 2, 3)[n]
        end = (None, -3, -2)[(len(raw) + n) % 3]
        out.append(encoded[start:end])
    return out


class _Rule:
    def __init__(self, doc: dict[str, Any]) -> None:
        self.doc = doc
        if not isinstance(doc.get("detection"), dict):
            raise SigmaError("a rule needs `detection`")
        source = doc.get("logsource")
        if not source:
            raise SigmaError("a rule needs `logsource`: which events it reads")
        if not isinstance(source, dict):
            raise SigmaError("`logsource` has to be a map: category, product, service")
        self.category = str(source.get("category") or "").lower()
        self.product = str(source.get("product") or "").lower()
        self.service = str(source.get("service") or "").lower()
        self.base: Node = {"all": True}
        self.prefix = ""
        self.names: dict[str, str] = {}
        if self.category in _OWN and not self.product and not self.service:
            if self.category != "any":
                self.base = {"f": "event.category", "eq": self.category}
            return
        found = None
        for product, kind in ((self.product, self.category), (self.product, self.service), ("", self.category),
                              (self.product, "")):
            if (product, kind) in _SOURCES and (product or kind):
                found = _SOURCES[product, kind]
                break
        if found is None:
            described = "/".join(filter(None, (self.product, self.category, self.service))) or "nothing"
            raise SigmaError(f"no events here come from this log source: {described}")
        where, self.prefix = found
        self.base = {"and": [{"f": f, "eq": v} for f, v in where.items()]}
        if self.category in ("webserver", "proxy"):
            self.names = _WEB
        elif self.category in ("firewall", "dns"):
            self.names = _NETWORK
        else:
            self.names = dict(_PROCESS)
            if self.prefix == "winlog":
                del self.names["User"]   # rules look for the domain in it (NT AUTHORITY\\…): the raw name has it

    def field(self, name: str) -> str:
        if name in self.names:
            return self.names[name]
        if not self.prefix or name.startswith(self.prefix + ".") or name in known_fields():
            return name
        return f"{self.prefix}.{name}"

    # -- one `field|modifiers: value`
    def test(self, key: str, value: Any) -> Node:
        name, *modifiers = str(key).split("|")
        field = "message" if name == "message" else self.field(name) if name else ""
        every = "all" in modifiers
        modifiers = [m for m in modifiers if m not in ("all", "cased")]
        values = value if isinstance(value, list) else [value]
        if not values:
            raise SigmaError(f"`{key}` has no values")
        nodes = [self.one(field, modifiers, v, key) for v in values]
        return nodes[0] if len(nodes) == 1 else {"and" if every else "or": nodes}

    def one(self, field: str, modifiers: list[str], value: Any, key: str) -> Node:
        if isinstance(value, dict | list):
            raise SigmaError(f"`{key}` holds a nested value; a rule tests text and numbers")
        if "exists" in modifiers:
            node: Node = {"f": field, "exists": True}
            return node if value in (True, "true", "yes") else {"not": node}
        if value is None:
            return {"not": {"f": field, "exists": True}}
        text = "true" if value is True else "false" if value is False else str(value)
        variants, wrap, compare = [text], "", ""
        for modifier in modifiers:
            if modifier in ("contains", "startswith", "endswith"):
                wrap = modifier
            elif modifier in ("gt", "gte", "lt", "lte"):
                compare = modifier
            elif modifier == "re":
                try:
                    return {"f": field, "re": check_regex(text)}
                except QueryError as exc:
                    raise SigmaError(f"`{key}`: {exc}") from exc
            elif modifier == "cidr":
                if network(text) is None:
                    raise SigmaError(f"`{key}`: {text} is not a network")
                return {"f": field, "cidr": text}
            elif modifier == "windash":
                variants = [d for v in variants for d in _dashes(v)]
            elif modifier in ("wide", "utf16le", "utf16"):
                variants = [v.encode("utf-16-le").decode("latin-1") for v in variants]
            elif modifier == "base64":
                variants = [base64.b64encode(v.encode("latin-1", "replace")).decode() for v in variants]
            elif modifier == "base64offset":
                variants = [o for v in variants for o in _offsets(v.encode("latin-1", "replace"))]
            else:
                raise SigmaError(f"`{key}`: the modifier `{modifier}` is not supported")
        if compare:
            wanted = number(text)
            if wanted is None:
                raise SigmaError(f"`{key}` compares with a number, not `{text}`")
            return {"f": field, compare: wanted}
        nodes = [self.like(field, _pattern(v), wrap) for v in variants]
        return nodes[0] if len(nodes) == 1 else {"or": nodes}

    @staticmethod
    def like(field: str, pattern: str, wrap: str) -> Node:
        if not field:   # a keyword: anywhere in the raw line
            return {"text": f"*{pattern}*"}
        if wrap in ("contains", "endswith"):
            pattern = "*" + pattern
        if wrap in ("contains", "startswith"):
            pattern += "*"
        return {"f": field, "eq": _unescape(pattern)} if _is_plain(pattern) else {"f": field, "like": pattern}

    def selection(self, name: str, body: Any) -> Node:
        """A map is `and`; a list is `or`, of maps or of keywords."""
        if isinstance(body, dict):
            if not body:
                raise SigmaError(f"`{name}` is empty")
            return {"and": [self.keywords(k, v) if str(k).startswith("|") else self.test(k, v) for k, v in body.items()]}
        if isinstance(body, list) and body:
            return {"or": [self.selection(name, item) if isinstance(item, dict) else self.one("", [], item, name)
                           for item in body]}
        if isinstance(body, str | int):
            return self.one("", [], body, name)
        raise SigmaError(f"`{name}` is empty")

    def keywords(self, key: str, value: Any) -> Node:
        """`'|all': [a, b]` and `'|re': …`: tests of the raw line."""
        if "re" in key.split("|"):
            return self.test("|".join(["message", *key.split("|")[1:]]), value)
        values = value if isinstance(value, list) else [value]
        return {"and" if "all" in key else "or": [self.one("", [], v, key) for v in values]}

    def where(self) -> Node:
        detection = self.doc["detection"]
        condition = detection.get("condition")
        if not isinstance(condition, str) or not condition.strip():
            raise SigmaError("`detection` needs a `condition`")
        if "|" in condition:
            raise SigmaError("aggregation in a condition (| count …) is the old form: write a Sigma correlation")
        if "timeframe" in detection:
            raise SigmaError("`timeframe` is the old form: write a Sigma correlation")
        named = {k: self.selection(k, v) for k, v in detection.items() if k != "condition"}
        return simplify({"and": [self.base, _condition(condition, named)]})


def _condition(text: str, named: dict[str, Node]) -> Node:
    """`selection and not 1 of filter_*`"""
    tokens = re.findall(r"\(|\)|[^\s()]+", text)
    at = 0

    def peek() -> str:
        return tokens[at].lower() if at < len(tokens) else ""

    def matching(pattern: str) -> list[Node]:
        if pattern == "them":
            found = [n for k, n in named.items() if not k.startswith("_")]
        else:
            test = re.compile(".*".join(map(re.escape, pattern.split("*"))))
            found = [n for k, n in named.items() if test.fullmatch(k)]
        if not found:
            raise SigmaError(f"the condition names `{pattern}`, and nothing in `detection` is called that")
        return found

    def any_of(depth: int) -> Node:
        nonlocal at
        nodes = [all_of(depth)]
        while peek() == "or":
            at += 1
            nodes.append(all_of(depth))
        return nodes[0] if len(nodes) == 1 else {"or": nodes}

    def all_of(depth: int) -> Node:
        nonlocal at
        nodes = [unary(depth)]
        while peek() == "and":
            at += 1
            nodes.append(unary(depth))
        return nodes[0] if len(nodes) == 1 else {"and": nodes}

    def unary(depth: int) -> Node:
        nonlocal at
        if depth > MAX_DEPTH:
            raise SigmaError("the condition has too many brackets inside one another")
        token = peek()
        if token == "not":
            at += 1
            return {"not": unary(depth + 1)}
        if token == "(":
            at += 1
            node = any_of(depth + 1)
            if peek() != ")":
                raise SigmaError("a bracket in the condition is never closed")
            at += 1
            return node
        if token in ("", ")", "and", "or", "of"):
            raise SigmaError("something is missing in the condition")
        if at + 2 < len(tokens) + 0 and tokens[at + 1].lower() == "of" and (token.isdigit() or token in ("all", "any")):
            nodes = matching(tokens[at + 2])
            at += 3
            if token == "all" or (token.isdigit() and int(token) >= len(nodes) > 1):
                return {"and": nodes}
            if token not in ("1", "any"):
                raise SigmaError(f"`{token} of` is not supported: use `1 of` or `all of`")
            return {"or": nodes}
        name = tokens[at]
        at += 1
        return matching(name)[0]

    tree = any_of(0)
    if at < len(tokens):
        raise SigmaError(f"`{tokens[at]}` does not belong in the condition")
    return tree


# -- a document as a compiled rule ---------------------------------------------------------
DEFAULT_GROUP = ("host.name", "user.name", "source.ip")
_LINE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+")


def _text(value: Any, limit: int) -> str:
    return _LINE.sub(" ", str(value or "")).strip()[:limit]


def _texts(value: Any, limit: int, most: int) -> list[str]:
    items = value if isinstance(value, list) else [value] if value else []
    return [t for t in (_text(v, limit) for v in items[:most]) if t]


def _names(value: Any, what: str) -> list[str]:
    names = value if isinstance(value, list) else [value] if value else []
    for name in names:
        if not re.fullmatch(r"[A-Za-z_@][A-Za-z0-9_.@-]{0,119}", str(name)):
            raise SigmaError(f"`{what}` names a field that cannot be one: {_text(name, 40)}")
    if len(names) > 5:
        raise SigmaError(f"`{what}` takes at most 5 fields")
    return [str(n) for n in names]


def _common(doc: dict[str, Any], default_fold: int) -> dict[str, Any]:
    title = _text(doc.get("title"), 200)
    if not title:
        raise SigmaError("a rule needs a `title`")
    level = str(doc.get("level") or "medium").lower()
    if level not in LEVELS:
        raise SigmaError(f"`level` is one of {', '.join(LEVELS)}")
    own = doc.get("intelpulse") or {}
    if not isinstance(own, dict):
        raise SigmaError("`intelpulse` has to be a map")
    tags = [str(t).lower() for t in doc.get("tags") or [] if isinstance(t, str)][:30]
    techniques = [attack.resolve(m[1].upper()) for t in tags if (m := re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t))]
    slug = str(doc.get("name") or re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_"))[:80]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", slug):
        raise SigmaError("`name` holds letters, digits, - and _ only")
    return {
        "id": slug,
        "title": title,
        "description": _text(doc.get("description"), 1_000),
        "level": level,
        "techniques": list(dict.fromkeys(techniques)),
        "falsepositives": _texts(doc.get("falsepositives"), 200, 10),
        "references": [r for r in _texts(doc.get("references"), 300, 10) if r.startswith("https://")],
        "author": _text(doc.get("author"), 120),
        "group_by": _names(own.get("group_by"), "group_by"),
        "fold": span(own["fold"]) if own.get("fold") else default_fold,
        "respond": _texts(own.get("respond"), 300, 8),
    }


def compile_event_rule(doc: dict[str, Any]) -> dict[str, Any]:
    rule = _common(doc, 3_600)
    reader = _Rule(doc)
    rule["kind"] = "event"
    rule["where"] = reader.where()
    rule["group_by"] = [reader.field(n) if n in reader.names else n for n in rule["group_by"]] or list(DEFAULT_GROUP)
    rule["source"] = "/".join(filter(None, (reader.product, reader.category, reader.service)))
    # `silent: true` is a building block: a correlation counts it, and it makes no alert of its own
    rule["silent"] = bool((doc.get("intelpulse") or {}).get("silent"))
    return rule


def compile_correlation(doc: dict[str, Any], known: dict[str, dict[str, Any]]) -> dict[str, Any]:
    body = doc["correlation"]
    if not isinstance(body, dict):
        raise SigmaError("`correlation` has to be a map")
    kind = str(body.get("type") or "")
    if kind not in CORRELATIONS:
        raise SigmaError(f"a correlation is one of {', '.join(CORRELATIONS)}")
    window = span(body.get("timespan"))
    rule = _common(doc, max(window, 3_600))
    names = body.get("rules")
    names = [names] if isinstance(names, str) else names
    if not isinstance(names, list) or not names or len(names) > 10:
        raise SigmaError("`rules` lists the 1 to 10 rules a correlation counts")
    bases = []
    for name in names:
        base = known.get(str(name))
        if base is None:
            raise SigmaError(f"the correlation counts `{_text(name, 60)}`, and there is no such rule")
        if base["kind"] == "correlation" and (base["type"] != "event_count" or not kind.startswith("temporal")):
            raise SigmaError("only a temporal correlation can build on another, and only on an event_count")
        if base["kind"] == "correlation" and kind == "temporal_ordered" and bases:
            raise SigmaError("in a temporal_ordered correlation only the first step can be a count")
        bases.append(base)
    group_by = _names(body.get("group-by"), "group-by")
    if not group_by:
        raise SigmaError("a correlation needs `group-by`: whose events are counted together")
    condition = body.get("condition") or {}
    if not isinstance(condition, dict):
        raise SigmaError("a correlation's `condition` is a map, such as gte: 10")
    at_least, field = 1, ""
    if kind.startswith("temporal"):
        if len(bases) < 2:
            raise SigmaError("a temporal correlation needs at least two rules")
    else:
        wanted = {k: v for k, v in condition.items() if k != "field"}
        if set(wanted) - {"gte", "gt"} or len(wanted) != 1:
            raise SigmaError("a correlation counts with `gte` or `gt`")
        (op, count), = wanted.items()
        if isinstance(count, bool) or not isinstance(count, int) or not 0 < count <= 10**12:
            raise SigmaError("the number a correlation counts to is a whole one, above 0")
        at_least = count + (op == "gt")
        if kind != "event_count":
            names_field = _names(condition.get("field"), "field")
            if len(names_field) != 1:
                raise SigmaError(f"`{kind}` needs the `field` whose values it looks at")
            field = names_field[0]
    rule.update({
        "kind": "correlation", "type": kind, "window": window, "at_least": at_least, "field": field,
        # each step: the event rule to count, and how many of it make the step
        "steps": [{"rule": b["bases"][0] if b["kind"] == "correlation" else b["id"],
                   "need": b["at_least"] if b["kind"] == "correlation" else 1} for b in bases],
        "bases": list(dict.fromkeys(b["bases"][0] if b["kind"] == "correlation" else b["id"] for b in bases)),
        "group_by": group_by, "silent": False,
        "source": bases[0]["source"],
    })
    if not rule["techniques"]:
        rule["techniques"] = list(dict.fromkeys(t for b in bases for t in b["techniques"]))
    return rule


class _Loader(yaml.SafeLoader):
    """Plain YAML without aliases: a few lines of them can stand for gigabytes."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise SigmaError("YAML aliases (*name) are not supported")
        return super().compose_node(parent, index)


def load(text: str, known: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Every rule in the YAML, compiled. Raises SigmaError with the reason one cannot be."""
    if len(text) > MAX_RULE * (1 if known is not None else 10):
        raise SigmaError(f"a rule is at most {MAX_RULE:,} characters")
    try:
        docs = [d for d in yaml.load_all(text, Loader=_Loader) if d is not None]
    except SigmaError:
        raise
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        where = getattr(exc, "problem_mark", None)
        raise SigmaError(f"this is not valid YAML{f' (line {where.line + 1})' if where else ''}") from exc
    if not docs:
        raise SigmaError("there is no rule here")
    rules: list[dict[str, Any]] = []
    everything = dict(known or {})
    for doc in docs:
        if not isinstance(doc, dict):
            raise SigmaError("a rule is a YAML map")
        rule = compile_correlation(doc, everything) if "correlation" in doc else compile_event_rule(doc)
        everything[rule["id"]] = rule
        rules.append(rule)
    return rules


def from_query(title: str, where: Node, *, level: str, group_by: list[str], slug: str) -> dict[str, Any]:
    """A search saved as a detection."""
    rule = _common({"title": title, "level": level, "name": slug, "intelpulse": {"group_by": group_by}}, 3_600)
    return {**rule, "group_by": rule["group_by"] or list(DEFAULT_GROUP), "kind": "event", "where": simplify(where),
            "source": "search", "silent": False}


def exact(value: str) -> str:
    """A value as a query writes it, quoted so nothing in it is a wildcard."""
    return '"' + value.replace('"', '\\"') + '"'


__all__ = ["LEVELS", "SigmaError", "exact", "from_query", "literal", "load", "span"]
