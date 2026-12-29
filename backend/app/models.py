"""SQLAlchemy models: workspaces and accounts, investigation history, analyst lists,
offline datasets.

Every row a workspace owns carries `workspace_id`; the offline feeds are shared
by every workspace. The schema itself is owned by the migrations in
`app/migrations`, which a test keeps equal to these models."""
from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


# The organization a 1.x database's rows moved to (migration 0002).
DEFAULT_WORKSPACE_ID = 1
DEFAULT_WORKSPACE_NAME = "Default organization"
# Settings and audit records of the server itself, not of any workspace.
SERVER = 0


class Workspace(Base):
    """An organization or one person: everything they triage is theirs alone."""

    __tablename__ = "workspaces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(20), default="organization")  # organization|individual
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    """A member of exactly one workspace, as its admin or an analyst."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120), default="")
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    email_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="analyst")  # admin|analyst
    owner: Mapped[bool] = mapped_column(Boolean, default=False)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LoginSession(Base):
    """A signed-in browser. The id is the SHA-256 of the cookie, never the cookie."""

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApiToken(Base):
    """A workspace's token for scripts and integrations; only its SHA-256 is kept."""

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(64))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    scope: Mapped[str] = mapped_column(String(16))  # read|triage|ingest
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Setting(Base):
    """One setting of a workspace, or of the server (workspace SERVER). A secret is
    kept only sealed, in `sealed`; anything else is plain JSON in `value`."""

    __tablename__ = "settings"
    __table_args__ = (UniqueConstraint("workspace_id", "key", name="uq_setting_workspace_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(Integer, index=True)
    key: Mapped[str] = mapped_column(String(64))
    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(JSON, nullable=True)
    sealed: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Case(Base):
    """One triage run — the unit an analyst attaches to a ticket."""

    __tablename__ = "cases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(200), default="Untitled triage")
    source: Mapped[str] = mapped_column(String(40), default="manual")  # manual|paste|upload|api
    analyst: Mapped[str | None] = mapped_column(String(120), nullable=True)
    verdict: Mapped[str] = mapped_column(String(20), default="informational")
    max_score: Mapped[int] = mapped_column(Integer, default=0)
    indicator_count: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # the workflow (spec 8.3): new -> in_progress -> closed, with a reason; reopening clears it
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    assignee_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL", name="fk_cases_assignee_id"), nullable=True, index=True
    )
    closed_reason: Mapped[str | None] = mapped_column(String(20), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # tier 1 (spec 6.3) lives sealed in case_inputs; this says when it was deleted, if it was
    input_deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # an admin's hold keeps tier 1 past the retention days (spec 6.5)
    held: Mapped[bool] = mapped_column(Boolean, default=False)
    # how soon it needs someone: the verdict of its indicators, or the severity of what opened it when
    # that is higher. An alert nobody's feed has heard of is no less urgent for it.
    priority: Mapped[str] = mapped_column(String(20), default="informational")

    indicators: Mapped[list[IndicatorResult]] = relationship(
        back_populates="case", cascade="all, delete-orphan", lazy="selectin"
    )


class PushedAlert(Base):
    """An alert a SIEM pushed to /api/alerts, kept beside the case its triage produced.

    A table of its own rather than columns on `cases`, from before the schema had
    migrations; it stays one, since a case made by hand has no alert.
    """

    __tablename__ = "pushed_alerts"
    # The sender's own id makes a retried push the same alert, not a second case,
    # within one workspace: two workspaces may receive alerts with the same ids.
    __table_args__ = (
        UniqueConstraint("workspace_id", "source", "alert_id", name="uq_pushed_alert_source_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), unique=True, index=True)
    source: Mapped[str] = mapped_column(String(40))
    alert_id: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(20))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IndicatorResult(Base):
    """Per-indicator verdict plus the full provider payload that produced it."""

    __tablename__ = "indicator_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    value: Mapped[str] = mapped_column(String(2048), index=True)
    ioc_type: Mapped[str] = mapped_column(String(16))
    score: Mapped[int] = mapped_column(Integer, default=0)
    verdict: Mapped[str] = mapped_column(String(20), default="informational")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    malware_families: Mapped[list] = mapped_column(JSON, default=list)
    attack_ids: Mapped[list] = mapped_column(JSON, default=list)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    case: Mapped[Case] = relationship(back_populates="indicators")


class ListEntry(Base):
    """Analyst-maintained allowlist / blocklist — overrides vendor opinion."""

    __tablename__ = "list_entries"
    __table_args__ = (UniqueConstraint("workspace_id", "value", "list_type", name="uq_list_value_type"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    ioc_type: Mapped[str] = mapped_column(String(16), default="ip")
    list_type: Mapped[str] = mapped_column(String(16), default="allow")  # allow|block
    reason: Mapped[str] = mapped_column(String(500), default="")
    created_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FeedEntry(Base):
    """Offline feed rows (Feodo Tracker, FireHOL, ThreatFox daily dump)."""

    __tablename__ = "feed_entries"
    __table_args__ = (
        UniqueConstraint("value", "feed", name="uq_feed_value"),
        Index("ix_feed_entries_value_feed", "value", "feed"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    ioc_type: Mapped[str] = mapped_column(String(16), default="ip")
    feed: Mapped[str] = mapped_column(String(64))
    malware_family: Mapped[str | None] = mapped_column(String(120), nullable=True)
    confidence: Mapped[int] = mapped_column(Integer, default=75)
    first_seen: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_seen: Mapped[str | None] = mapped_column(String(40), nullable=True)
    extra: Mapped[dict] = mapped_column(JSON, default=dict)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FeedRun(Base):
    """Bookkeeping for offline dataset refreshes (shown on the UI status bar)."""

    __tablename__ = "feed_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    feed: Mapped[str] = mapped_column(String(64), index=True)
    rows: Mapped[int] = mapped_column(Integer, default=0)
    ok: Mapped[bool] = mapped_column(Boolean, default=True)
    detail: Mapped[str] = mapped_column(String(500), default="")
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CveRecord(Base):
    """Offline slice of the NVD CVE feed used for vulnerability correlation."""

    __tablename__ = "cve_records"

    cve_id: Mapped[str] = mapped_column(String(24), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(120), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    published: Mapped[str | None] = mapped_column(String(40), nullable=True)
    known_exploited: Mapped[bool] = mapped_column(Boolean, default=False)
    references: Mapped[list] = mapped_column(JSON, default=list)


class AuditLog(Base):
    """Append-only trail: who triaged what, and what the platform decided.

    A hash chain: each record's `hash` covers its own fields and the hash of the
    record before it, and `AuditHead` keeps the newest hash and the count, so an
    edited, removed, reordered or cut-off record is found by `audit.verify()`.
    Written only through `app.platform.audit.record()`. `workspace_id` has no
    foreign key on purpose: a workspace's trail outlives the workspace.
    """

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(120), default="anonymous")
    target: Mapped[str | None] = mapped_column(String(512), nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class CaseTicket(Base):
    """An issue raised for a case in Jira or ServiceNow: the SOC tickets view lists these."""

    __tablename__ = "case_tickets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    sink: Mapped[str] = mapped_column(String(20))
    key: Mapped[str] = mapped_column(String(120))
    url: Mapped[str] = mapped_column(String(500))
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditHead(Base):
    """One row: the newest audit record's hash and how many records there are."""

    __tablename__ = "audit_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hash: Mapped[str] = mapped_column(String(64))
    count: Mapped[int] = mapped_column(Integer, default=0)


class Invite(Base):
    """A one-use link into a workspace, for a role. Only the SHA-256 of its token is kept."""

    __tablename__ = "invites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(20), default="analyst")
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL", name="fk_invites_created_by"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL", name="fk_invites_used_by"), nullable=True
    )


class EmailToken(Base):
    """A link sent by email: to confirm an address, or to reset a password. Only its SHA-256 is kept."""

    __tablename__ = "email_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(16))  # confirm | reset
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(254), default="")  # the address a confirmation confirms
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CaseInput(Base):
    """A case's tier 1 (spec 6.3): the paste, or a pushed alert's description and evidence text,
    sealed with the server's key and bound to its case. `sha256` names it once it is gone."""

    __tablename__ = "case_inputs"

    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    sealed: Mapped[bytes] = mapped_column(LargeBinary)
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# -- the SIEM ---------------------------------------------------------------------------
# Times in these tables are epoch milliseconds, UTC: what the engine, the queries and the browser
# compare, with no time zone for a database to get wrong.
BigId = BigInteger().with_variant(Integer, "sqlite")      # only INTEGER counts up by itself there
Json = JSON().with_variant(JSONB(), "postgresql")


class LogEvent(Base):
    """One event: the raw line, its fields, and the few of them searches start from.

    The columns are the fields of the same meaning, lower-cased, so an index answers an equality.
    `rules` holds the ids of the rules it matched, each between spaces, so a correlation finds the
    matches before it without testing anything again.
    """

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_workspace_t", "workspace_id", "t"),
        Index("ix_events_workspace_host", "workspace_id", "host", "t"),
        Index("ix_events_workspace_user", "workspace_id", "user", "t"),
        Index("ix_events_workspace_src", "workspace_id", "src_ip", "t"),
        Index("ix_events_workspace_dst", "workspace_id", "dst_ip", "t"),
    )

    id: Mapped[int] = mapped_column(BigId, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    t: Mapped[int] = mapped_column(BigInteger)
    received: Mapped[int] = mapped_column(BigInteger)
    dataset: Mapped[str] = mapped_column(String(64), default="")
    category: Mapped[str] = mapped_column(String(32), default="")
    action: Mapped[str] = mapped_column(String(64), default="")
    outcome: Mapped[str] = mapped_column(String(16), default="")
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    user: Mapped[str | None] = mapped_column(String(255), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    rules: Mapped[str] = mapped_column(Text, default="")
    fields: Mapped[dict] = mapped_column(Json, default=dict)
    message: Mapped[str] = mapped_column(Text, default="")
    sample: Mapped[bool] = mapped_column(Boolean, default=False)   # from the sample data, removable in one go


class Alert(Base):
    """What a detection found: one for each rule and group, with its repeats folded in."""

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_workspace_status", "workspace_id", "status", "last"),
        Index("ix_alerts_workspace_last", "workspace_id", "last"),
        Index("ix_alerts_group", "workspace_id", "rule_id", "key", "last"),
    )

    id: Mapped[int] = mapped_column(BigId, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    rule_id: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(200))
    level: Mapped[str] = mapped_column(String(16))
    techniques: Mapped[list] = mapped_column(Json, default=list)
    key: Mapped[str] = mapped_column(String(64))                    # SHA-256 of the group
    group: Mapped[dict] = mapped_column(Json, default=dict)
    first: Mapped[int] = mapped_column(BigInteger)
    last: Mapped[int] = mapped_column(BigInteger)
    count: Mapped[int] = mapped_column(Integer, default=1)
    distinct: Mapped[int] = mapped_column(BigInteger, default=0)
    event_ids: Mapped[list] = mapped_column(Json, default=list)
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | acknowledged | closed
    verdict: Mapped[str | None] = mapped_column(String(20), nullable=True)
    assignee_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL", name="fk_alerts_assignee_id"), nullable=True)
    case_id: Mapped[str | None] = mapped_column(
        ForeignKey("cases.id", ondelete="SET NULL", name="fk_alerts_case_id"), nullable=True, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger)
    acknowledged_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    closed_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    sample: Mapped[bool] = mapped_column(Boolean, default=False)


class AlertEntity(Base):
    """A host, a person or an address an alert named."""

    __tablename__ = "alert_entities"
    __table_args__ = (Index("ix_alert_entities_name", "workspace_id", "kind", "name"),)

    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), primary_key=True)        # host | user | ip
    name: Mapped[str] = mapped_column(String(255), primary_key=True)      # lower-cased
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"))
    shown: Mapped[str] = mapped_column(String(255))                       # as the event spelled it


class DetectionRule(Base):
    """A workspace's own rule, or how it has tuned a built-in one (then `source` is null)."""

    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("workspace_id", "rule_id", name="uq_detection_rule"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    rule_id: Mapped[str] = mapped_column(String(80))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    exceptions: Mapped[list] = mapped_column(Json, default=list)          # [{query, note, by, at}]
    source: Mapped[dict | None] = mapped_column(Json, nullable=True)      # {sigma} or {query, title, level, group_by}
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL", name="fk_detection_rules_created_by"), nullable=True)
    updated_at: Mapped[int] = mapped_column(BigInteger)


class SavedSearch(Base):
    """A search someone gave a name, for the whole workspace."""

    __tablename__ = "saved_searches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    query: Mapped[str] = mapped_column(Text)
    hours: Mapped[int] = mapped_column(Integer, default=24)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL", name="fk_saved_searches_created_by"), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger)


class LogSource(Base):
    """Who sends what: one row for each kind of log and each token, or person, that sent it."""

    __tablename__ = "log_sources"
    __table_args__ = (UniqueConstraint("workspace_id", "dataset", "sender", name="uq_log_source"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    dataset: Mapped[str] = mapped_column(String(64))
    sender: Mapped[str] = mapped_column(String(120))
    events: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    first_seen: Mapped[int] = mapped_column(BigInteger)
    last_seen: Mapped[int] = mapped_column(BigInteger)


class LogUsage(Base):
    """Events and bytes taken in on a day (UTC), for the daily budget and the volume chart."""

    __tablename__ = "log_usage"

    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[int] = mapped_column(Integer, primary_key=True)           # days since 1970
    events: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)


class CaseNote(Base):
    """What someone wrote on a case. Sealed, as the case's input is."""

    __tablename__ = "case_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL", name="fk_case_notes_author_id"), nullable=True)
    sealed: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Notifier(Base):
    """Where a workspace wants to be told: a Slack, Teams or Discord channel, a webhook, or email."""

    __tablename__ = "notifiers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))            # slack|teams|discord|webhook|email
    name: Mapped[str] = mapped_column(String(120))
    sealed: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)     # its address: whoever has it can post there
    min_level: Mapped[str] = mapped_column(String(16), default="high")
    cases: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_ok: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Notice(Base):
    """One message to send, kept until it is sent or given up on, so a restart loses none."""

    __tablename__ = "notices"

    id: Mapped[int] = mapped_column(BigId, primary_key=True, autoincrement=True)
    notifier_id: Mapped[int] = mapped_column(ForeignKey("notifiers.id", ondelete="CASCADE"), index=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    about: Mapped[dict] = mapped_column(Json)                # {"alerts": [ids]} or {"case": id}
    created_at: Mapped[int] = mapped_column(BigInteger)
    due_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)    # None: sent, or given up
    tries: Mapped[int] = mapped_column(Integer, default=0)
    sent_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
