"""The browser writes the same report as the server (web/assets/engine.js, toMarkdown).

web/tests/engine.test.mjs reads the file this writes and compares its own. WRITE_CONTRACT=1 writes it again."""
from __future__ import annotations

import json
import os
from pathlib import Path

from app.ioc import Indicator
from app.reporting import to_markdown
from app.scoring import Contribution, IndicatorVerdict
from app.services.triage import TriageOutcome

FIXTURE = Path(__file__).parent / "fixtures" / "reports.json"
BAD = IndicatorVerdict(
    Indicator("185.220.101.34", "ip"), 95, "critical", 0.9,
    [Contribution("threatfox", 1.0, 1.2, 1.2, 0.95, "listed as active botnet_cc infrastructure"), Contribution("otx", 0.4, 0.9, 0.36, 0.7, "2 pulses <b>|"),
     Contribution("urlhaus", 0.0, 1.1, 0.0, 0.95, "not listed")],
    ["seen by GreyNoise"], ["ssh", "brute-force"], ["Zeta [x](http://evil.example)"], [{"id": "T1110", "name": "Brute Force"}], 5, 4)
QUIET = IndicatorVerdict(Indicator("intranet.example.org", "domain"), 0, "informational", 0.4, [], [], [], [], [], 5, 2)
HASH = IndicatorVerdict(Indicator("d" * 64, "hash"), 55, "medium", 0.6, [Contribution("otx", 0.6, 0.9, 0.54, 0.7, "1 pulse")], [], [], ["Alpha"], [], 3, 3)
ALERT = {"source": "edr <script>", "alert_id": "A-1|2", "severity": "critical", "title": "x", "description": "Someone\nread `lsass` at http://evil.example/x",
         "entities": [{"kind": "host", "name": "LON-WS-0442"}, {"kind": "user", "name": "j.okafor"}], "attack_techniques": ["T1003.001"],
         "first_seen": "2026-12-29T09:00:00Z", "last_seen": "2026-12-29T09:05:00.500+01:00",
         "evidence": [{"time": "2026-12-29T09:00:00Z", "label": "windows.sysmon", "text": "{\"a\": \"b|c\"}"}, {"time": "", "label": "note", "text": "x" * 500}]}
CASES = {
    "nothing pushed": ([BAD, HASH, QUIET], "critical", 95, None), "nothing found": ([], "informational", 0, None), "only quiet": ([QUIET], "informational", 0, None),
    "critical alert, quiet indicators": ([QUIET], "informational", 0, ALERT), "critical alert, no indicators": ([], "informational", 0, ALERT),
    "critical alert, bad indicator": ([BAD, HASH], "critical", 95, ALERT), "medium alert, bad indicator": ([BAD], "critical", 95, {**ALERT, "severity": "medium"}),
    "high alert": ([HASH], "medium", 55, {**ALERT, "severity": "high"}), "low alert": ([QUIET], "informational", 0, {**ALERT, "severity": "low", "entities": [], "evidence": [], "description": ""}),
    "deleted input": ([QUIET], "informational", 0, {**ALERT, "input_deleted_at": "2026-12-01"}), "many lines": ([], "informational", 0, {**ALERT, "evidence": [{"time": "", "label": "l", "text": str(n)} for n in range(53)]}),
}


def test_the_browser_writes_the_same_report():
    made = []
    for name, (verdicts, level, score, alert) in CASES.items():
        outcome = TriageOutcome("36e3375c-69a9-47db-a9c5-30fc0b51f608", "It's <b>odd</b>", level, score, 12, verdicts, {})
        result = {k: v for k, v in outcome.as_dict().items() if k not in ("graph", "summary")} | ({"alert": alert} if alert else {})
        lines = to_markdown(outcome.case_id, outcome.title, verdicts, level, score, duration_ms=12, alert=alert).split("\n")
        made.append({"name": name, "result": result, "markdown": [line for line in lines if not line.startswith("| Generated |")]})
    if os.environ.get("WRITE_CONTRACT"):
        FIXTURE.write_text(json.dumps(made, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    assert json.loads(FIXTURE.read_text(encoding="utf-8")) == json.loads(json.dumps(made))
