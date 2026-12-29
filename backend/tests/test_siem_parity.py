"""The browser's engine is tested against this file, so the file has to be what the server answers."""
from __future__ import annotations

import runpy
from pathlib import Path

BUILDER = Path(__file__).resolve().parents[2] / "scripts" / "build_siem_fixtures.py"


def test_the_answers_the_browser_is_held_to_are_the_servers():
    """When this fails: python scripts/build_siem_fixtures.py, then node --test web/tests/siem.test.mjs"""
    builder = runpy.run_path(str(BUILDER))
    assert builder["FIXTURE"].read_text(encoding="utf-8") == builder["text_of"](builder["fixture"]())
