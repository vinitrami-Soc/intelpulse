#!/usr/bin/env python3
"""Write web/assets/siem-content.js: the server's detection content, for the engine in the browser.

    backend/.venv/bin/python scripts/build_content.py            write it
    backend/.venv/bin/python scripts/build_content.py --check    change nothing; exit 1 if it is stale

The content lives once, in backend/app/siem/content. The demo has no server to ask, so it carries a
copy, and backend/tests/test_siem_content.py fails when the copy is behind.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "web" / "assets" / "siem-content.js"
sys.path.insert(0, str(ROOT / "backend"))

from app.siem import content  # noqa: E402


def main() -> int:
    text = content.browser_bundle()
    if "--check" in sys.argv:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("siem-content.js is up to date" if same else "siem-content.js is stale: run scripts/build_content.py")
        return 0 if same else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(text.encode()):,} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
