"""The query tree as SQL, for the events table, on SQLite and Postgres.

Values are always bound, never written into the statement. A test gives the answer `compile_test`
gives in memory, NULLs included: a missing field matches nothing, and `not` of that is true.
`tests/test_siem_store.py` runs the same queries both ways and compares.

SQLite gets four small functions (`install`), so an address range, a number and a time-limited
regular expression mean there what they mean in Python.
"""
from __future__ import annotations

import re
from typing import Any

from sqlalchemy import Float, and_, case, cast, false, func, not_, or_, text, true
from sqlalchemy.dialects.postgresql import CIDR, INET
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import ColumnElement

from ..models import LogEvent
from ..platform.errors import ApiError
from .query import Node, QueryError, address, fold, network, number, pattern_parts, regex_found, regex_source

# fields with a column of their own, already lower-cased and indexed
COLUMNS = {
    "event.dataset": LogEvent.dataset, "event.category": LogEvent.category, "event.action": LogEvent.action,
    "event.outcome": LogEvent.outcome, "host.name": LogEvent.host, "user.name": LogEvent.user,
    "source.ip": LogEvent.src_ip, "destination.ip": LogEvent.dst_ip,
}
SECONDS = 15                # a search that takes longer is stopped
SIZES = {name: column.type.length for name, column in COLUMNS.items()}
_IP = frozenset({"source.ip", "destination.ip"})
_NAME = re.compile(r"[A-Za-z_@][A-Za-z0-9_.@-]{0,119}")
_NUMBER = r"^-?[0-9]{1,15}(\.[0-9]{1,6})?$"
_OCTET = r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = rf"^{_OCTET}(\.{_OCTET}){{3}}$"


def install(connection: Any) -> None:
    """The functions SQLite lacks."""
    def ip_in(value: str | None, net: str) -> bool:
        ip, wanted = address(value or ""), network(net)
        return ip is not None and wanted is not None and ip.version == wanted.version and ip in wanted

    connection.create_function("ip_in", 2, ip_in, deterministic=True)
    connection.create_function("as_number", 1, lambda v: number(v if v is None else str(v)), deterministic=True)
    connection.create_function("re_found", 2, lambda p, v: v is not None and regex_found(p, str(v)))


def value_of(field: str) -> ColumnElement:
    """A field's text as it was written."""
    if field == "message":
        return LogEvent.message
    if field == "detection.rules":
        return LogEvent.rules
    if not _NAME.fullmatch(field):
        raise QueryError(f"`{field[:40]}` cannot be a field")
    return LogEvent.fields[field].as_string()


def folded(field: str, dialect: str) -> ColumnElement:
    """A field's text in ASCII lower case, the way `query.fold` does it."""
    if field in COLUMNS:
        return COLUMNS[field]
    value = value_of(field)
    # Postgres lower() follows the database's locale; under "C" it is ASCII, as SQLite's always is
    return func.lower(value.collate("C") if dialect == "postgresql" else value)


def like(value: ColumnElement, pattern: str) -> ColumnElement:
    escaped = "".join(
        "%" if part is None else "_" if part == "" else re.sub(r"([\\%_])", r"\\\1", part)
        for part in pattern_parts(fold(pattern)))
    return value.like(escaped, escape="\\")


def where(node: Node, dialect: str) -> ColumnElement[bool]:
    if "and" in node:
        return and_(true(), *(where(n, dialect) for n in node["and"]))
    if "or" in node:
        return or_(false(), *(where(n, dialect) for n in node["or"]))
    if "not" in node:
        return not_(func.coalesce(where(node["not"], dialect), false()))
    if "all" in node:
        return true()
    if "text" in node:
        return like(folded("message", dialect), node["text"])
    field = node["f"]
    postgres = dialect == "postgresql"
    if "exists" in node:
        # an event with no dataset has "", so ask the fields themselves
        return LogEvent.rules != "" if field == "detection.rules" else value_of(field).is_not(None)
    if "eq" in node or "in" in node:
        wanted = [fold(v) for v in node.get("in", [node.get("eq")])]
        if field == "detection.rules":
            return or_(false(), *(LogEvent.rules.contains(f" {v} ", autoescape=True) for v in wanted))
        if field in COLUMNS and any(len(v) >= SIZES[field] for v in wanted):   # the column holds a cut copy
            value = value_of(field)
            column = func.lower(value.collate("C") if postgres else value)
        else:
            column = folded(field, dialect)
        return column == wanted[0] if len(wanted) == 1 else column.in_(wanted)
    if "like" in node:
        if field == "detection.rules":      # several ids in one column, each with a space on both sides
            return like(LogEvent.rules, f"* {node['like']} *")
        return like(folded(field, dialect), node["like"])
    if "re" in node:
        if postgres:
            return func.left(value_of(field), 4_096).op("~")(regex_source(node["re"]))
        return func.re_found(node["re"], value_of(field)) == 1
    if "cidr" in node:
        net = network(node["cidr"])
        # an address in 203.0.113.0/24 starts with "203.0.113.": an index finds those, and only they are worked out
        near = true()
        if net is not None and net.version == 4 and net.prefixlen >= 8:
            octets = str(net.network_address).split(".")[:net.prefixlen // 8]
            near = like(folded(field, dialect), ".".join(octets) + (".*" if len(octets) < 4 else ""))
        if not postgres:
            return and_(near, func.ip_in(value_of(field), node["cidr"]) == 1)
        if net is not None and net.version == 6:
            if field not in _IP:
                raise QueryError("an IPv6 network can be searched for in source.ip and destination.ip only")
            shape = COLUMNS[field].contains(":")
        else:
            shape = value_of(field).op("~")(_IPV4)
        # case, because Postgres may otherwise cast before it checks
        return and_(near, case((shape, cast(value_of(field), INET).op("<<=", is_comparison=True)(cast(node["cidr"], CIDR))), else_=false()))
    for op, compare in (("gt", "__gt__"), ("gte", "__ge__"), ("lt", "__lt__"), ("lte", "__le__")):
        if op in node:
            return getattr(as_number(field, dialect), compare)(float(node[op]))
    raise QueryError(f"unknown test: {sorted(node)}")


def as_number(field: str, dialect: str) -> ColumnElement:
    """A field as a number, NULL when it is not one."""
    value = value_of(field)
    if dialect != "postgresql":
        return func.as_number(value)
    return case((value.op("~")(_NUMBER), cast(value, Float)), else_=None)


async def bounded(db: AsyncSession, statement) -> Any:
    """Run a search under a time limit, and say so in words when it runs out."""
    if db.bind.dialect.name == "postgresql":
        await db.execute(text(f"SET LOCAL statement_timeout = {SECONDS * 1000}"))
    try:
        return await db.execute(statement)
    except DBAPIError as exc:
        if "statement timeout" in str(exc.orig) or "canceling" in str(exc.orig):
            raise ApiError(422, "slow", f"this search took more than {SECONDS} seconds: "
                                        "make the time range shorter, or start with a host, a user or an address") from exc
        raise
