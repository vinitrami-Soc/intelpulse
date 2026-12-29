"""A case as a STIX 2.1 bundle, for a threat-intelligence platform such as MISP or OpenCTI.

The indicators with how sure we are, the malware families and ATT&CK techniques they point at, the
vulnerabilities named, and one grouping that holds it together. The same case gives the same ids every
time, so importing it twice updates it.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from ..models import Case, IndicatorResult
from ..siem import attack

SPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/vinitrami-Soc/intelpulse")
HASHES = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'", 128: "'SHA-512'"}      # a name with a hyphen is quoted
TYPES = {"critical": "malicious-activity", "high": "malicious-activity", "medium": "anomalous-activity", "low": "anomalous-activity"}


def _id(kind: str, *parts: object) -> str:
    return f"{kind}--{uuid.uuid5(SPACE, '|'.join([kind, *map(str, parts)]))}"


def _time(at: datetime | None) -> str:
    at = at or datetime.now(UTC)
    at = at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03d}Z"


def pattern(ioc_type: str, value: str) -> str | None:
    """What matches the indicator, in STIX's own pattern language; None when it has no word for it."""
    text = value.replace("\\", "\\\\").replace("'", "\\'")
    if ioc_type == "ip":
        return f"[{'ipv6-addr' if ':' in value else 'ipv4-addr'}:value = '{text}']"
    if ioc_type in ("domain", "url", "email"):
        return f"[{ {'domain': 'domain-name', 'url': 'url', 'email': 'email-addr'}[ioc_type] }:value = '{text}']"
    if ioc_type == "hash" and len(value) in HASHES:
        return f"[file:hashes.{HASHES[len(value)]} = '{text}']"
    return None


def bundle(case: Case, rows: list[IndicatorResult], techniques: list[str], *, workspace: str) -> dict[str, Any]:
    created = _time(case.created_at)
    author = _id("identity", case.workspace_id)
    objects: dict[str, dict[str, Any]] = {}

    def add(kind: str, *key: object, **fields: Any) -> str:
        made = _id(kind, case.workspace_id, *key)
        objects.setdefault(made, {"type": kind, "spec_version": "2.1", "id": made, "created_by_ref": author, "created": created, "modified": created, **fields})
        return made

    def link(source: str, relationship: str, target: str) -> None:
        add("relationship", source, relationship, target, relationship_type=relationship, source_ref=source, target_ref=target)

    def technique(tid: str) -> str:
        t = attack.describe(tid)
        return add("attack-pattern", t["id"], name=t["name"], external_references=[{"source_name": "mitre-attack", "external_id": t["id"], "url": t["url"]}],
                   kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": p.lower().replace(" ", "-")} for p in t["tactics"]] or None)

    for tid in techniques:
        technique(tid)
    for row in rows:
        payload = row.payload or {}
        if row.ioc_type == "cve":
            add("vulnerability", row.value.upper(), name=row.value.upper(), external_references=[{"source_name": "cve", "external_id": row.value.upper()}])
            continue
        matched = pattern(row.ioc_type, row.value)
        if matched is None:
            continue
        indicator = add("indicator", row.ioc_type, row.value, name=row.value, pattern=matched, pattern_type="stix", valid_from=created,
                        indicator_types=[TYPES.get(row.verdict, "unknown")], confidence=max(0, min(100, int((row.confidence or 0) * 100 + 0.5))),
                        description=f"Verdict {row.verdict}, score {row.score} of 100.", labels=sorted({str(t)[:60] for t in payload.get("tags", []) if t}) or None)
        for family in sorted({str(f) for f in row.malware_families or [] if f}):
            link(indicator, "indicates", add("malware", family.lower(), name=family, is_family=True))
        for t in payload.get("attack_techniques", []):
            if isinstance(t, dict) and t.get("id"):
                link(indicator, "indicates", technique(str(t["id"])))
    held = list(objects)
    everything = [{"type": "identity", "spec_version": "2.1", "id": author, "created": created, "modified": created, "name": workspace, "identity_class": "organization"},
                  *objects.values()]
    if held:
        everything.append({"type": "grouping", "spec_version": "2.1", "id": _id("grouping", case.id), "created_by_ref": author, "created": created, "modified": created,
                           "name": case.title, "description": f"IntelPulse case {case.id}: priority {case.priority}, verdict {case.verdict}, score {case.max_score} of 100.",
                           "context": "suspicious-activity", "object_refs": held})
    return {"type": "bundle", "id": _id("bundle", case.id), "objects": [{k: v for k, v in o.items() if v is not None} for o in everything]}
