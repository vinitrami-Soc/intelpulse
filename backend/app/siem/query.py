"""The query language: text in, one expression tree out, and a fast test of an event against it.

Search, detection rules, exceptions and saved searches all become the same tree, so there is one
meaning of "matches" in the product. `web/assets/siem-engine.js` is the same language in the browser;
`backend/tests/fixtures/siem_queries.json` holds both to the same answers, errors included.

    source.ip:203.0.113.0/24 and event.outcome:failure
    user:(alice or bob) and not host:dc-*
    cmd:*-enc* "http" status>=500
    event.action:logon | stats count, dc(user.name) by source.ip
    | top 10 host.name        | rare 5 process.name

Terms side by side mean `and`. A bare word may hold the wildcards * and ?; a quoted one is literal.

The tree is plain data, so a compiled rule can travel to the browser as JSON:

    {"and": [n, …]} {"or": [n, …]} {"not": n}      combine
    {"f": field, "eq": "text"}                      equal, ignoring ASCII case
    {"f": field, "in": ["text", …]}                 equal to any
    {"f": field, "like": "patt*rn"}                 * and ? are wildcards, \\ makes the next one literal
    {"f": field, "re": "regex"}                     found anywhere, ignoring case, within a time limit
    {"f": field, "cidr": "10.0.0.0/8"}              an address in a network
    {"f": field, "gt"|"gte"|"lt"|"lte": 5}          as a number
    {"f": field, "exists": true}                    present
    {"text": "patt*rn"}                             `like`, over the raw line
    {"all": true}                                   everything

A field that is missing matches nothing, so `not` of it is true.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from functools import lru_cache
from typing import Any

import regex

Node = dict[str, Any]
Event = dict[str, str]        # flat field names to text; the raw line is under "message"
Test = Callable[[Event], bool]

MAX_QUERY = 4_000
MAX_DEPTH = 40
MAX_TERMS = 400
MAX_ROWS = 1_000
REGEX_SECONDS = 0.05
REGEX_INPUT = 4_096

# What an analyst types -> the fields it means.
ALIASES: dict[str, tuple[str, ...]] = {
    "ip": ("source.ip", "destination.ip"),
    "src": ("source.ip",), "src_ip": ("source.ip",), "source": ("source.ip",),
    "dst": ("destination.ip",), "dst_ip": ("destination.ip",), "dest": ("destination.ip",),
    "sport": ("source.port",), "port": ("destination.port",), "dport": ("destination.port",),
    "user": ("user.name", "user.target.name"),
    "host": ("host.name",),
    "proc": ("process.name",), "process": ("process.name",),
    "parent": ("process.parent.name",),
    "cmd": ("process.command_line",), "cmdline": ("process.command_line",),
    "file": ("file.path", "file.name"),
    "hash": ("file.hash.sha256", "file.hash.sha1", "file.hash.md5"),
    "domain": ("dns.question.name", "url.domain", "destination.domain"),
    "url": ("url.full", "url.original"),
    "status": ("http.response.status_code",),
    "ua": ("user_agent.original",),
    "dataset": ("event.dataset",), "category": ("event.category",), "action": ("event.action",),
    "outcome": ("event.outcome",), "code": ("event.code",),
    "rule": ("detection.rules",), "threat": ("threat.indicator",),
}
FIELD = re.compile(r"[A-Za-z_@][A-Za-z0-9_.@-]*")
NUMBER = re.compile(r"-?[0-9]{1,15}(\.[0-9]{1,6})?\Z")
CIDR = re.compile(r"[0-9A-Fa-f:.]+/[0-9]{1,3}\Z")
SIGN = re.compile(r"(:)|[ \t]*(>=|<=|!=|=|>|<)")      # `status >= 500`, but a colon belongs to its field
WORD_END = frozenset(" \t\r\n()\"|")
KEYWORDS = frozenset({"and", "or", "not"})


class QueryError(ValueError):
    """What is wrong with a query, in words, and where."""

    def __init__(self, message: str, at: int = 0) -> None:
        super().__init__(message)
        self.at = at


# -- text, compared the same way everywhere ---------------------------------------------
_FOLD = {upper: upper + 32 for upper in range(ord("A"), ord("Z") + 1)}


def fold(text: str) -> str:
    """ASCII lower case only: SQLite, Postgres, Python and JavaScript agree on nothing wider."""
    return text.lower() if text.isascii() else text.translate(_FOLD)


def literal(text: str) -> str:
    """Text as a `like` pattern that matches only itself."""
    return re.sub(r"([\\*?])", r"\\\1", text)


def from_word(word: str) -> str:
    """A bare word as a `like` pattern: * and ? are wildcards, a backslash is a backslash."""
    return word.replace("\\", "\\\\")


def pattern_parts(pattern: str) -> list[str | None]:
    """A `like` pattern in pieces: literal text, "*" as None, and "?" as an empty string."""
    parts: list[str | None] = []
    text, i = "", 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "\\*?":
            text += pattern[i + 1]
            i += 2
            continue
        if char in "*?":
            if text:
                parts.append(text)
            text = ""
            if char == "?":
                parts.append("")
            elif not parts or parts[-1] is not None:
                parts.append(None)
        else:
            text += char
        i += 1
    if text:
        parts.append(text)
    return parts


@lru_cache(maxsize=4096)
def like_test(pattern: str) -> Callable[[str], bool]:
    """Does a value match the pattern? Each piece between two * is looked for once, left to right:
    a regular expression would try every way to split the value, and `*a*a*a…b` would never end."""
    parts = pattern_parts(fold(pattern))
    pieces: list[list[str]] = [[]]
    for part in parts:
        if part is None:
            pieces.append([])
        else:
            pieces[-1].append(part)
    if len(pieces) == 1 and "" not in pieces[0]:
        whole = "".join(pieces[0])
        return lambda value: fold(value) == whole
    if len(pieces) == 3 and not pieces[0] and not pieces[2] and "" not in pieces[1]:
        inside = "".join(pieces[1])
        return lambda value: inside in fold(value)

    finders = [_finder(piece) for piece in pieces]
    sizes = [sum(len(p) or 1 for p in piece) for piece in pieces]

    def matches(value: str) -> bool:
        text = fold(value)
        if len(pieces) == 1:
            return len(text) == sizes[0] and finders[0](text, 0) == 0
        end = len(text) - sizes[-1]                       # the last piece has to end the value
        if end < sizes[0] or finders[0](text, 0) != 0 or finders[-1](text, end) != end:
            return False
        at = sizes[0]
        for find, size in zip(finders[1:-1], sizes[1:-1], strict=True):
            at = find(text, at)
            if at < 0:
                return False
            at += size
        return at <= end

    return matches


def _finder(piece: list[str]) -> Callable[[str, int], int]:
    """Where a piece without * first occurs at or after a position; -1 when it does not."""
    if "" not in piece:
        text = "".join(piece)
        return lambda value, start: value.find(text, start)
    found = re.compile("".join("." if p == "" else re.escape(p) for p in piece), re.DOTALL)
    return lambda value, start: m.start() if (m := found.search(value, start)) else -1


def check_regex(pattern: str, at: int = 0) -> str:
    """Only what the browser, Postgres and Python read alike, and nothing that can run away."""
    pattern = pattern.removeprefix("(?i)")   # case is always ignored
    if len(pattern) > 500:
        raise QueryError("a regular expression is at most 500 characters", at)
    if re.search(r"\(\?(?!:)", pattern):
        raise QueryError("only plain and (?:…) groups work in a regular expression", at)
    if re.search(r"(?<!\\)(?:\\\\)*\\[1-9]", pattern):
        raise QueryError("back-references do not work in a regular expression", at)
    if re.search(r"[*+?}]\+", pattern):
        raise QueryError("possessive repeats do not work in a regular expression", at)
    try:
        regex.compile(pattern)
    except regex.error as exc:
        raise QueryError("the regular expression is not valid", at) from exc
    return pattern


@lru_cache(maxsize=1024)
def _regex(pattern: str) -> regex.Pattern:
    return regex.compile(pattern, regex.IGNORECASE | regex.ASCII)


def regex_found(pattern: str, value: str) -> bool:
    """Found in the value; False when it takes too long, so one bad rule cannot stop the intake."""
    try:
        return _regex(pattern).search(value[:REGEX_INPUT], timeout=REGEX_SECONDS) is not None
    except TimeoutError:
        return False


@lru_cache(maxsize=1024)
def network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


@lru_cache(maxsize=65_536)
def address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def number(text: str | None) -> float | None:
    return float(text) if text is not None and NUMBER.match(text) else None


# -- reading a query -------------------------------------------------------------------
class _Reader:
    def __init__(self, text: str) -> None:
        self.text, self.i, self.depth, self.terms = text, 0, 0, 0

    def space(self) -> None:
        while self.i < len(self.text) and self.text[self.i] in " \t\r\n":
            self.i += 1

    def peek(self) -> str:
        self.space()
        return self.text[self.i] if self.i < len(self.text) else ""

    def keyword(self) -> str:
        """The keyword that starts here, or ""."""
        self.space()
        match = re.compile(r"(and|or|not)(?=[ \t\r\n(\"]|$)", re.IGNORECASE).match(self.text, self.i)
        return match[1].lower() if match else ""

    def word(self, *, listed: bool = False) -> str:
        """Up to a space, a bracket, a quote or a bar; inside `field:(…)`, up to a comma too."""
        start = self.i
        while self.i < len(self.text) and self.text[self.i] not in WORD_END \
                and not (listed and self.text[self.i] == ","):
            self.i += 1
        return self.text[start:self.i]

    def quoted(self) -> str:
        start = self.i
        self.i += 1
        out = ""
        while self.i < len(self.text):
            char = self.text[self.i]
            if char == "\\" and self.text[self.i + 1:self.i + 2] == '"':
                out += '"'
                self.i += 2
                continue
            self.i += 1
            if char == '"':
                return out
            out += char
        raise QueryError('this quote is never closed', start)

    # or := and ("or" and)*
    def any_of(self) -> Node:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise QueryError("too many brackets inside one another", self.i)
        nodes = [self.all_of()]
        while self.keyword() == "or":
            self.i += 2
            nodes.append(self.all_of())
        self.depth -= 1
        return nodes[0] if len(nodes) == 1 else {"or": nodes}

    # and := unary ("and"? unary)*
    def all_of(self) -> Node:
        nodes = [self.unary()]
        while True:
            keyword = self.keyword()
            if keyword == "and":
                self.i += 3
            elif keyword == "or" or self.peek() in ("", ")", "|"):
                break
            nodes.append(self.unary())
        return nodes[0] if len(nodes) == 1 else {"and": nodes}

    def unary(self) -> Node:
        keyword = self.keyword()
        if keyword == "not":
            self.i += 3
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise QueryError("too many brackets inside one another", self.i)
            node = {"not": self.unary()}
            self.depth -= 1
            return node
        if keyword:
            raise QueryError(f"`{keyword}` needs something before it", self.i)
        char = self.peek()
        if char == "(":
            start = self.i
            self.i += 1
            node = self.any_of()
            if self.peek() != ")":
                raise QueryError("this bracket is never closed", start)
            self.i += 1
            return node
        if char in ("", ")", "|"):
            raise QueryError("something is missing here", self.i)
        return self.term()

    def term(self) -> Node:
        self.terms += 1
        if self.terms > MAX_TERMS:
            raise QueryError(f"a query has at most {MAX_TERMS} terms", self.i)
        if self.text[self.i] == '"':
            return {"text": "*" + literal(self.quoted()) + "*"}
        name = FIELD.match(self.text, self.i)
        if name:
            after = self.text[name.end():name.end() + 2]
            found = SIGN.match(self.text, name.end())
            sign = (found[1] or found[2]) if found else ""
            # http://… and fe80::1 are text with a colon in it, not a field with a value
            if after == "::" or self.text.startswith("://", name.end()):
                sign = ""
            if sign:
                start = self.i
                self.i = found.end()
                return self.value(name[0], sign, start)
        return {"text": "*" + from_word(self.word()) + "*"}

    def value(self, name: str, sign: str, start: int) -> Node:
        if sign == "!=":
            return {"not": self.value(name, ":", start)}
        if sign in (":", "=") and self.text[self.i:self.i + 1] in ("<", ">"):
            sign = next(s for s in (">=", "<=", ">", "<") if self.text.startswith(s, self.i))
            self.i += len(sign)
        if sign not in (":", "="):
            self.space()
            at = self.i
            word = self.word()
            wanted = number(word)
            if wanted is None:
                raise QueryError(f"`{name}{sign}` needs a number", at)
            op = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}[sign]
            return _fields(name, lambda f: {"f": f, op: wanted})
        self.space()   # `field: value` is how people write it
        char = self.peek()
        if char == "(":
            opened = self.i
            self.i += 1
            nodes = []
            while True:
                if self.peek() in ("", ")", "|"):
                    raise QueryError(f"`{name}:(…)` needs values inside", opened)
                nodes.append(self.one(name, listed=True))
                if self.keyword() == "or":
                    self.i += 2
                elif self.peek() == ",":
                    self.i += 1
                elif self.peek() == ")":
                    self.i += 1
                    return nodes[0] if len(nodes) == 1 else {"or": nodes}
                elif self.peek() == "":
                    raise QueryError("this bracket is never closed", opened)
                elif self.keyword():
                    raise QueryError("separate the values with `or`", self.i)
        if char in ("", ")", "|"):
            raise QueryError(f"`{name}:` needs a value", start)
        return self.one(name)

    def one(self, name: str, *, listed: bool = False) -> Node:
        self.terms += 1
        if self.terms > MAX_TERMS:
            raise QueryError(f"a query has at most {MAX_TERMS} terms", self.i)
        if self.text[self.i] == '"':
            wanted = self.quoted()
            return _fields(name, lambda f: {"f": f, "eq": wanted})
        if self.text[self.i] == "/":
            end = re.compile(r"/((?:[^/\\]|\\.)+)/(?=[ \t\r\n()|,]|$)").match(self.text, self.i)
            if end:
                at, self.i = self.i, end.end()
                pattern = check_regex(end[1].replace("\\/", "/"), at)
                return _fields(name, lambda f: {"f": f, "re": pattern})
        at = self.i
        word = self.word(listed=listed)
        if not word:
            raise QueryError(f"`{name}:` needs a value", at)
        if word == "*":
            return _fields(name, lambda f: {"f": f, "exists": True})
        if CIDR.match(word):
            if network(word) is None:
                raise QueryError(f"`{word}` is not a network", at)
            return _fields(name, lambda f: {"f": f, "cidr": word})
        if "*" in word or "?" in word:
            return _fields(name, lambda f: {"f": f, "like": from_word(word)})
        return _fields(name, lambda f: {"f": f, "eq": word})

    # | stats count, dc(field) by a, b     | top 10 field     | rare field
    def pipe(self) -> Node:
        self.i += 1
        self.space()
        at = self.i
        verb = re.compile(r"[a-z]+", re.IGNORECASE).match(self.text, self.i)
        name = verb[0].lower() if verb else ""
        if verb:
            self.i = verb.end()
        if name in ("top", "rare"):
            self.space()
            limit = re.compile(r"[0-9]{1,6}(?=[ \t\r\n])").match(self.text, self.i)
            if limit:
                self.i = limit.end()
            by = self.names(f"`{name}` needs a field")
            return {"aggs": [{"fn": "count"}], "by": by, "order": "asc" if name == "rare" else "desc",
                    "limit": max(1, min(int(limit[0]), MAX_ROWS)) if limit else 10}
        if name != "stats":
            raise QueryError("after `|` comes `stats`, `top` or `rare`", at)
        aggs = []
        while True:
            self.space()
            agg = re.compile(r"(count|dc|sum|min|max|avg)\b(?:\([ \t]*([A-Za-z_@][A-Za-z0-9_.@-]*)?[ \t]*\))?",
                             re.IGNORECASE | re.ASCII).match(self.text, self.i)
            if not agg:
                raise QueryError("`stats` takes count, dc(field), sum(field), min(field), max(field) or avg(field)",
                                 self.i)
            fn, field = agg[1].lower(), agg[2]
            if fn != "count" and not field:
                raise QueryError(f"`{fn}` needs a field: {fn}(field)", self.i)
            self.i = agg.end()
            aggs.append({"fn": fn, "field": one_field(field)} if fn != "count" else {"fn": "count"})
            if self.peek() != ",":
                break
            self.i += 1
        if len(aggs) > 4:
            raise QueryError("`stats` takes at most 4 figures", at)
        by = []
        self.space()
        if re.compile(r"by[ \t\r\n]", re.IGNORECASE).match(self.text, self.i):
            self.i += 2
            by = self.names("`by` needs a field")
        return {"aggs": aggs, "by": by, "order": "desc", "limit": 100}

    def names(self, missing: str) -> list[str]:
        found: list[str] = []
        while True:
            self.space()
            name = FIELD.match(self.text, self.i)
            if not name:
                raise QueryError(missing, self.i)
            self.i = name.end()
            found.append(one_field(name[0]))
            if self.peek() != ",":
                break
            self.i += 1
        if len(found) > 4:
            raise QueryError("at most 4 fields to group by", self.i)
        return found


def one_field(name: str) -> str:
    """The one field a short name stands for where only one can: `ip` groups by the source."""
    return ALIASES.get(name.lower(), (name,))[0]


def _fields(name: str, leaf: Callable[[str], Node]) -> Node:
    fields = ALIASES.get(name.lower(), (name,))
    return leaf(fields[0]) if len(fields) == 1 else {"or": [leaf(f) for f in fields]}


def parse(text: str) -> dict[str, Any]:
    """A query as {"where": tree, "stats": …or None}. An empty one matches everything."""
    if len(text) > MAX_QUERY:
        raise QueryError(f"a query is at most {MAX_QUERY:,} characters")
    reader = _Reader(text)
    where: Node = {"all": True} if reader.peek() in ("", "|") else reader.any_of()
    stats = reader.pipe() if reader.peek() == "|" else None
    if reader.peek():
        raise QueryError("only one `|` in a query" if reader.peek() == "|" else "this does not belong here", reader.i)
    return {"where": where, "stats": stats}


# -- testing an event --------------------------------------------------------------------
_COMPARE: dict[str, Callable[[float, float], bool]] = {
    "gt": lambda a, b: a > b, "gte": lambda a, b: a >= b, "lt": lambda a, b: a < b, "lte": lambda a, b: a <= b,
}


def compile_test(node: Node) -> Test:
    """The tree as one function of an event."""
    if "and" in node:
        tests = [compile_test(n) for n in node["and"]]
        return lambda event: all(test(event) for test in tests)
    if "or" in node:
        tests = [compile_test(n) for n in node["or"]]
        return lambda event: any(test(event) for test in tests)
    if "not" in node:
        inner = compile_test(node["not"])
        return lambda event: not inner(event)
    if "all" in node:
        return lambda event: True
    if "text" in node:
        found = like_test(node["text"])
        return lambda event: found(event.get("message", ""))
    field = node["f"]
    if "eq" in node:
        wanted = fold(node["eq"])
        return lambda event: (value := event.get(field)) is not None and fold(value) == wanted
    if "in" in node:
        options = frozenset(fold(v) for v in node["in"])
        return lambda event: (value := event.get(field)) is not None and fold(value) in options
    if "like" in node:
        matches = like_test(node["like"])
        return lambda event: (value := event.get(field)) is not None and matches(value)
    if "re" in node:
        pattern = node["re"]
        return lambda event: (value := event.get(field)) is not None and regex_found(pattern, value)
    if "cidr" in node:
        net = network(node["cidr"])
        def inside(event: Event) -> bool:
            ip = address(event.get(field, ""))
            return ip is not None and net is not None and ip.version == net.version and ip in net
        return inside
    if "exists" in node:
        return lambda event: field in event
    for op, compare in _COMPARE.items():
        if op in node:
            limit = float(node[op])
            return lambda event: (value := number(event.get(field))) is not None and compare(value, limit)
    raise QueryError(f"unknown test: {sorted(node)}")


def simplify(node: Node) -> Node:
    """The same meaning in fewer steps: nested ands and ors flattened, equal tests on a field joined."""
    if "not" in node:
        return {"not": simplify(node["not"])}
    for op in ("and", "or"):
        if op not in node:
            continue
        flat: list[Node] = []
        for child in map(simplify, node[op]):
            flat.extend(child.get(op, [child]))
        if op == "and":
            flat = [n for n in flat if "all" not in n] or [{"all": True}]
        else:
            if any("all" in n for n in flat):
                return {"all": True}
            same: dict[str, list[str]] = {}
            rest: list[Node] = []
            for n in flat:
                if "eq" in n:
                    same.setdefault(n["f"], []).append(n["eq"])
                elif "in" in n:
                    same.setdefault(n["f"], []).extend(n["in"])
                else:
                    rest.append(n)
            flat = [{"f": f, "eq": v[0]} if len(v) == 1 else {"f": f, "in": list(dict.fromkeys(v))}
                    for f, v in same.items()] + rest
        return flat[0] if len(flat) == 1 else {op: flat}
    return node


def fields_of(node: Node) -> set[str]:
    """Every field the tree reads."""
    if "f" in node:
        return {node["f"]}
    if "text" in node:
        return {"message"}
    children = node.get("and") or node.get("or") or ([node["not"]] if "not" in node else [])
    return set().union(*(fields_of(n) for n in children)) if children else set()
