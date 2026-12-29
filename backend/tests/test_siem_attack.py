"""The ATT&CK table: MITRE's current names, and old ids that still resolve."""
from __future__ import annotations

from app.services.views import narrative
from app.siem import attack


def test_the_tactics_are_the_current_matrix_in_order():
    assert attack.TACTICS[0] == "Reconnaissance" and attack.TACTICS[-1] == "Impact"
    assert "Stealth" in attack.TACTICS and "Defense Impairment" in attack.TACTICS
    assert "Defense Evasion" not in attack.TACTICS   # split in two by release 19


def test_a_revoked_id_resolves_to_what_replaced_it():
    old = attack.describe("T1562.002")   # Disable Windows Event Logging, until release 19
    assert old["id"] == "T1685.001"
    assert old["tactic"] == "Defense Impairment"
    assert set(attack.REVOKED.values()) <= set(attack.TECHNIQUES)
    assert not set(attack.REVOKED) & set(attack.TECHNIQUES)


def test_a_technique_lists_every_tactic_it_serves():
    account = attack.describe("T1078")
    assert account["tactic"] == "Initial Access"
    assert account["tactics"] == ["Initial Access", "Persistence", "Privilege Escalation", "Stealth"]


def test_the_old_and_the_new_id_are_one_technique():
    assert [t["id"] for t in attack.describe_all(["T1070.001", "T1685.005", "T1110"])] == ["T1685.005", "T1110"]


def test_an_id_mitre_does_not_know_keeps_its_place():
    assert attack.describe("T9999") == {
        "id": "T9999", "name": "Unmapped technique", "tactic": "Unknown", "tactics": [],
        "url": "https://attack.mitre.org/techniques/T9999/"}


def test_a_narrative_finds_the_evidence_of_a_revoked_id():
    rows = [{"value": "203.0.113.10", "type": "ip", "verdict": "high", "score": 80, "attack_ids": ["T1562.002"],
             "payload": {"sources": [{"label": "OTX", "attack_ids": ["T1562.002"]}]}}]
    steps = narrative(rows, ["T1562.002"])
    assert [s["tactic"] for s in steps] == ["Defense Impairment"]
    technique = steps[0]["techniques"][0]
    assert technique["id"] == "T1685.001" and technique["from_alert"]
    assert technique["evidence"][0]["named_by"] == ["OTX"]
