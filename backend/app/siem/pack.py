"""The built-in detections: every rule in content/rules, compiled once."""
from __future__ import annotations

from functools import lru_cache
from typing import Any

from .attack import CONTENT
from .sigma import load


@lru_cache(maxsize=1)
def builtin() -> dict[str, dict[str, Any]]:
    """By id, in the order they are written. A rule that cannot be compiled stops the server: it is ours."""
    text = "\n---\n".join(path.read_text(encoding="utf-8") for path in sorted((CONTENT / "rules").glob("*.yml")))
    rules = load(text)
    by_id = {rule["id"]: {**rule, "builtin": True} for rule in rules}
    if len(by_id) != len(rules):
        raise ValueError("two built-in rules share a name")
    return by_id
