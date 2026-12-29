#!/usr/bin/env python3
"""Write backend/app/siem/content/attack.json from MITRE's Enterprise ATT&CK release.

    python scripts/build_attack.py                 download the newest release (55 MB)
    python scripts/build_attack.py BUNDLE.json     read a copy already on disk
    python scripts/build_attack.py --check [...]   change nothing; exit 1 if the file is out of date

Then run scripts/build_content.py, which hands the same table to the browser. MITRE renames, moves
and revokes techniques twice a year (release 19 split Defense Evasion into Stealth and Defense
Impairment), so the table is generated, never edited: both engines, the rule pack and the coverage
view read this one file. A revoked technique keeps an entry naming its replacement, because threat
feeds and older rules still send the old id.
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "backend" / "app" / "siem" / "content" / "attack.json"
BUNDLE = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
          "enterprise-attack/enterprise-attack.json")


def attack_id(item: dict) -> str:
    return next((r["external_id"] for r in item.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), "")


def table(objects: list[dict]) -> dict:
    by_ref = {o["id"]: o for o in objects}
    release = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactics = [by_ref[ref] for ref in matrix["tactic_refs"]]
    order = {t["x_mitre_shortname"]: n for n, t in enumerate(tactics)}

    patterns = [o for o in objects if o["type"] == "attack-pattern"]
    live = {attack_id(o): o for o in patterns if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    techniques = {}
    for tid in sorted(live):
        name = live[tid]["name"]
        if "." in tid and tid.split(".")[0] in live:
            name = f"{live[tid.split('.')[0]]['name']}: {name}"
        phases = sorted({order[p["phase_name"]] for p in live[tid]["kill_chain_phases"] if p["phase_name"] in order})
        techniques[tid] = [name, phases]

    revoked = {}
    for link in objects:
        if link["type"] == "relationship" and link["relationship_type"] == "revoked-by":
            old, new = (attack_id(by_ref.get(link[side], {})) for side in ("source_ref", "target_ref"))
            if old.startswith("T") and new.startswith("T"):
                revoked[old] = new
    # follow a chain to a technique that still exists
    for old in list(revoked):
        seen, new = {old}, revoked[old]
        while new in revoked and new not in seen:
            seen.add(new)
            new = revoked[new]
        if new in techniques and old not in techniques:
            revoked[old] = new
        else:
            del revoked[old]
    return {"version": release, "tactics": [[attack_id(t), t["name"]] for t in tactics],
            "techniques": techniques, "revoked": dict(sorted(revoked.items()))}


def render(data: dict) -> str:
    """One technique a line, so a new release reads as a diff."""
    rows = lambda items: ",\n".join(f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in items)  # noqa: E731
    return (f'{{"version": {json.dumps(data["version"])},\n"tactics": {json.dumps(data["tactics"])},\n'
            f'"techniques": {{\n{rows(data["techniques"].items())}\n}},\n'
            f'"revoked": {{\n{rows(data["revoked"].items())}\n}}}}\n')


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--check"]
    if args:
        raw = Path(args[0]).read_bytes()
    else:
        with urllib.request.urlopen(BUNDLE, timeout=300) as response:
            raw = response.read()
    data = table(json.loads(raw)["objects"])
    text = render(data)
    if "--check" in sys.argv:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print(f"attack.json {'matches' if same else 'is out of date with'} Enterprise ATT&CK {data['version']}")
        return 0 if same else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.name}: Enterprise ATT&CK {data['version']}, {len(data['tactics'])} tactics, "
          f"{len(data['techniques'])} techniques, {len(data['revoked'])} revoked ids")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
