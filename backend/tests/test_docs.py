"""The documents say what the code does: counts, limits, examples, links and pictures."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app.config import settings
from app.platform.server_settings import EVENTS_DEFAULT
from app.routers import siem
from app.services import logs, notify
from app.siem import query, sigma
from app.siem.pack import builtin
from app.siem.parse import parse

ROOT = Path(__file__).resolve().parents[2]
DOCS = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").glob("*.md")), ROOT / "docs/readme/README.md"]
PAGES = sorted((ROOT / "web").glob("*.html"))
SIEM = (ROOT / "docs/SIEM.md").read_text(encoding="utf-8")


def fenced(text: str, language: str = "") -> list[str]:
    return [body for name, body in re.findall(r"^```(\w*)\n(.*?)^```$", text, re.M | re.S) if name == language]


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    words = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).replace("`", "").strip().lower()
    return re.sub(r"[^\w\- ]", "", words).replace(" ", "-")


@pytest.mark.parametrize("path", DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_every_link_and_picture_is_there(path: Path):
    text = re.sub(r"^```.*?^```$", "", path.read_text(encoding="utf-8"), flags=re.M | re.S)
    targets = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'(?:src|href)="([^"]+)"', text)
    missing = []
    for target in targets:
        if re.match(r"[a-z]+:", target):
            continue
        name, _, anchor = target.partition("#")
        file = (path.parent / name).resolve() if name else path
        if not file.exists():
            missing.append(target)
        elif anchor and file.suffix == ".md":
            headings = {slug(h) for h in re.findall(r"^#+ (.+)$", file.read_text(encoding="utf-8"), re.M)}
            if anchor not in headings:
                missing.append(target)
    assert not missing


@pytest.mark.parametrize("path", PAGES, ids=lambda p: p.name)
def test_the_pages_link_to_files_that_exist(path: Path):
    named = re.findall(r"github\.com/vinitrami-Soc/intelpulse/blob/main/([^\"#]+)", path.read_text(encoding="utf-8"))
    assert [n for n in named if not (ROOT / n).exists()] == []


def test_the_counts_are_the_engines():
    rules = [r for r in builtin().values() if not r["silent"] and r["kind"] != "platform"]
    correlations = [r for r in rules if r["kind"] == "correlation"]
    techniques = {t for r in rules for t in r["techniques"]}
    formats = len(json.loads(re.search(r'"formats":(\[.*?\])', (ROOT / "web/assets/siem-content.js").read_text(encoding="utf-8"))[1]))
    for name in ("README.md", "docs/SIEM.md", "docs/readme/art.html", "web/product.html"):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        text = re.sub(r"</?(?:b|strong|span)[^>]*>", " ", text)
        for count, noun in ((len(rules), r"detections"), (len(techniques), r"ATT&(?:amp;)?CK techniques"), (formats, r"(?:kinds of log|formats|are recognised)")):
            said = {int(n) for n in re.findall(rf"(\d+)\s+(?:built in\s+)?{noun}", text)}
            assert said <= {count}, (name, noun, said, count)
    assert f"{len(rules)} detections are built in, covering {len(techniques)} ATT&CK techniques" in " ".join(SIEM.split())
    assert f"{len(rules) - len(correlations)} of them look at one event; the other {len(correlations)} look at several" in " ".join(SIEM.split())
    assert f"{formats} are recognised" in " ".join(SIEM.split())


def test_the_limits_are_the_codes():
    text = " ".join(SIEM.split())
    assert f"{settings.max_ingest_bytes // 2**20} MB as sent, {siem.MAX_UNPACKED // 2**20} MB unpacked, {logs.MAX_BATCH:,} events" in text
    assert f"{EVENTS_DEFAULT:,} events" in text
    assert f"{query.MAX_QUERY:,} characters; a regular expression gets {int(query.REGEX_SECONDS * 1000)} ms" in text
    assert f"looks back at most {sigma.MAX_SPAN // 86400} days" in text
    assert f"at most {notify.AN_HOUR} an hour" in text


def test_the_example_rule_loads_and_does_what_it_says():
    [source] = fenced(SIEM, "yaml")
    [rule] = sigma.load(source)
    assert rule["group_by"] == ["user.name", "source.ip"] and rule["fold"] == 3600 and rule["techniques"] == ["T1078"]
    test = query.compile_test(rule["where"])
    line = "Dec 29 10:00:00 web-01 sshd[1]: Accepted password for svc_backup from {} port 50022 ssh2"
    assert test(parse(line.format("10.20.9.9"), 1).fields)
    assert not test(parse(line.format("10.20.4.15"), 1).fields)


def test_the_example_queries_parse():
    examples = next(block for block in fenced(SIEM) if "stats count" in block).splitlines()
    help_page = re.findall(r'data-label="Query"><code>(.*?)</code>', (ROOT / "web/help.html").read_text(encoding="utf-8"))
    assert len(examples) == 5 and len(help_page) == 5
    for text in examples + [h.replace("&gt;", ">") for h in help_page]:
        query.parse(text)


def test_no_dashes_as_punctuation():
    found = [(p.name, line) for p in [*DOCS, *PAGES] for line in p.read_text(encoding="utf-8").splitlines() if re.search("[\u2013\u2014]", line)]
    assert found == []
