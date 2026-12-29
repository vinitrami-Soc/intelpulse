"""The content both engines read, and the browser's copy of it."""
from __future__ import annotations

from pathlib import Path

from app.siem import content

WEB = Path(__file__).resolve().parents[2] / "web"


def test_the_browser_has_the_servers_content():
    """The demo has no server to ask. When this fails: python scripts/build_content.py"""
    assert (WEB / "assets" / "siem-content.js").read_text(encoding="utf-8") == content.browser_bundle()


def test_the_bundle_cannot_close_its_own_script():
    assert "</" not in content.browser_bundle().replace("<\\/", "")
