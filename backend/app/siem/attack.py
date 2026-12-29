"""MITRE ATT&CK, Enterprise: the one table of tactics and techniques the platform knows.

`content/attack.json` is generated from MITRE's release by `scripts/build_attack.py`. An id MITRE has
revoked resolves to the technique that replaced it, because feeds and older rules still send it.
"""
from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

CONTENT = Path(__file__).resolve().parent / "content"
_DATA = json.loads((CONTENT / "attack.json").read_text(encoding="utf-8"))

VERSION: str = _DATA["version"]
# in the order an intrusion runs through them
TACTICS: tuple[str, ...] = tuple(name for _, name in _DATA["tactics"])
TECHNIQUES: dict[str, tuple[str, tuple[int, ...]]] = {
    tid: (name, tuple(tactics)) for tid, (name, tactics) in _DATA["techniques"].items()
}
REVOKED: dict[str, str] = _DATA["revoked"]


def resolve(tid: str) -> str:
    """The technique's current id: itself, or what replaced it."""
    return REVOKED.get(tid, tid)


def describe(tid: str) -> dict[str, Any]:
    """Name, tactics and MITRE's page. An id MITRE does not know keeps its place, and says so."""
    tid = resolve(tid)
    name, phases = TECHNIQUES.get(tid, ("Unmapped technique", ()))
    tactics = [TACTICS[n] for n in phases]
    return {
        "id": tid,
        "name": name,
        "tactic": tactics[0] if tactics else "Unknown",   # the earliest it serves
        "tactics": tactics,
        "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
    }


def describe_all(tids: Iterable[str]) -> list[dict[str, Any]]:
    """Each technique once, in the order first named."""
    return [describe(tid) for tid in dict.fromkeys(resolve(t) for t in tids)]
