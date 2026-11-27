"""Playbooks (v0.2): machine-readable hunting recipes.

Each playbook is one JSON file in freeday/playbooks/, distilled from a
house hunt-* skill's methodology: an ordered set of tool steps plus the
output patterns that count as a LEAD. A playbook never verifies a
finding — its steps feed the same lead -> human PoC -> verified flow
as the base pipeline, and every active step still passes the gate.

Placeholders available in step argv:
  {target}  full target URL as given      {host}  bare host
  {out}     this step's evidence file     {wordlist:<relpath>}  a file
            under the house SecLists root (missing file -> step fails
            honestly, it is never silently swapped)
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

PLAYBOOK_DIR = Path(__file__).parent / "playbooks"


@dataclass
class PlaybookStep:
    tool: str
    active: bool
    argv: list[str]
    lead_patterns: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class Playbook:
    id: str
    name: str
    bug_class: str
    source_skill: str
    summary: str
    tech_hints: list[str] = field(default_factory=list)
    steps: list[PlaybookStep] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    manual_only: bool = False


def _load_one(path: Path) -> Playbook:
    raw = json.loads(path.read_text(encoding="utf-8"))
    steps = [
        PlaybookStep(
            tool=s["tool"], active=bool(s["active"]), argv=list(s["argv"]),
            lead_patterns=list(s.get("lead_patterns", [])), note=s.get("note", ""),
        )
        for s in raw.get("steps", [])
    ]
    return Playbook(
        id=raw["id"], name=raw["name"], bug_class=raw["bug_class"],
        source_skill=raw.get("source_skill", ""), summary=raw.get("summary", ""),
        tech_hints=[h.lower() for h in raw.get("tech_hints", [])],
        steps=steps, notes=list(raw.get("notes", [])),
        manual_only=bool(raw.get("manual_only", False)),
    )


def load_playbooks(directory: Path | None = None) -> dict[str, Playbook]:
    """Load every playbook; a broken file is a hard error, not a skip —
    a silently missing playbook would fake coverage we do not have."""
    directory = directory or PLAYBOOK_DIR
    books: dict[str, Playbook] = {}
    for path in sorted(directory.glob("*.json")):
        pb = _load_one(path)
        if pb.id in books:
            raise ValueError(f"duplicate playbook id: {pb.id}")
        books[pb.id] = pb
    return books


def match_hints(books: dict[str, Playbook], text: str) -> list[str]:
    """Suggest playbook ids whose tech hints appear in recon text
    (e.g. an httpx tech-detect line). Advisory only — the operator
    still chooses what runs."""
    low = text.lower()
    return [pb.id for pb in books.values()
            if any(h in low for h in pb.tech_hints)]


def lead_lines(pb: Playbook, step: PlaybookStep, lines: list[str]) -> list[str]:
    """Lines of a step's output that count as leads. No patterns means
    every non-empty line is a lead (template scanners like nuclei);
    patterns keep noisy tools (sqlmap, dalfox) honest."""
    if not step.lead_patterns:
        return [ln for ln in lines if ln.strip()][:50]
    pats = [re.compile(p, re.IGNORECASE) for p in step.lead_patterns]
    return [ln for ln in lines if any(p.search(ln) for p in pats)][:50]
