"""The built-in detections: every rule in content/rules, compiled once."""
from __future__ import annotations

from functools import lru_cache
from typing import Any

from .attack import CONTENT
from .sigma import load

# What the platform notices by itself, not from an event. Tuned like any other rule.
SOURCE_QUIET = {
    "id": "log_source_quiet", "title": "A log source went quiet", "kind": "platform", "level": "medium", "silent": False,
    "description": "A source that had been sending logs has sent nothing for a day. Either it is broken, or someone made it "
                   "stop, and no other detection can see what it no longer sends.",
    "techniques": ["T1685"], "falsepositives": ["A machine that was retired; delete its source"], "references": [], "author": "",
    "group_by": ["event.dataset", "log.sender"], "fold": 7 * 86_400, "source": "platform",
    "respond": ["Check the sender: is the agent running, and is its token still valid?",
                "If it was stopped, find out by whom, and look at the host's last hour of logs."],
}


@lru_cache(maxsize=1)
def builtin() -> dict[str, dict[str, Any]]:
    """By id, in the order they are written. A rule that cannot be compiled stops the server: it is ours."""
    text = "\n---\n".join(path.read_text(encoding="utf-8") for path in sorted((CONTENT / "rules").glob("*.yml")))
    rules = load(text)
    by_id = {rule["id"]: {**rule, "builtin": True} for rule in rules}
    if len(by_id) != len(rules):
        raise ValueError("two built-in rules share a name")
    return by_id | {SOURCE_QUIET["id"]: {**SOURCE_QUIET, "builtin": True}}
