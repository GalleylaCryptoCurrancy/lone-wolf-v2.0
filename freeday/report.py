"""Filing-ready report generator (v0.4: platform templates + gate).

Emits one Markdown report per VERIFIED finding. Leads are never
rendered — a lead without a human PoC is not a finding.

Filing gate: a verified finding renders only when it is complete
(title, real severity, a human-written detail beyond the scanner stub,
and evidence). Incomplete ones are held back and listed in
HELD-BACK.md with what is missing — an incomplete report filed anyway
is how researchers burn reputation with triage teams.

Platforms: generic (house format), bugcrowd, sherlock, hackerone —
section layouts follow each platform's own report conventions.
All rendered text passes evidence-hygiene redaction first.
"""
from __future__ import annotations

from pathlib import Path

from .hygiene import redact
from .store import Store

STUB_MARKERS = ("LEAD only", "raw scanner output")

GENERIC = """# {title}

- Program: {program}
- Severity (claimed): {severity}
- Asset: {asset}
- Status: verified (human PoC attached below)

## Summary
{detail}

## Impact
_Describe the concrete loss class: whose funds / data / access, and how much._

## Reproduction (PoC)
_Executable steps or harness, run against the target's own code where possible.
State prerequisites and limits honestly._

## Evidence
{evidence}

## Suggested fix
_The smallest change that closes the hole, in the maintainers' own idiom._
"""

BUGCROWD = """# {title}

**Program:** {program}
**Severity:** {severity}
**Asset / URL:** {asset}

## Summary
{detail}

## Steps To Reproduce
_Numbered steps from the PoC, exactly as executed, with prerequisites._

## Expected vs Actual
_Expected: the control holds. Actual: the behaviour proven in the PoC._

## Impact
_Concrete loss class and affected users/funds._

## Supporting Evidence
{evidence}

## Remediation
_The smallest change that closes the hole._
"""

SHERLOCK = """# {title}

**Program:** {program}  **Severity:** {severity}  **Asset:** {asset}

## Summary
{detail}

## Root Cause
_The exact code path and the check that is missing or wrong._

## Internal Pre-conditions
_What must hold before the issue can be triggered._

## External Pre-conditions
_External state the trigger depends on, if any._

## Attack Path
_Step-by-step, as proven by the PoC._

## Impact
_Quantified loss class, per the program's severity definitions._

## PoC
{evidence}

## Mitigation
_The smallest change that closes the hole._
"""

HACKERONE = """# {title}

**Program:** {program}
**Severity:** {severity}
**Asset:** {asset}

## Summary
{detail}

## Steps To Reproduce
_Numbered steps from the PoC, exactly as executed._

## Impact
_Concrete loss class: whose funds / data / access, and how much._

## Supporting Material
{evidence}

## Suggested Fix
_The smallest change that closes the hole._
"""

PLATFORMS = {
    "generic": GENERIC,
    "bugcrowd": BUGCROWD,
    "sherlock": SHERLOCK,
    "hackerone": HACKERONE,
}


def filing_gate(f: dict) -> list[str]:
    """What is missing before this verified finding may be filed."""
    missing: list[str] = []
    if not (f.get("title") or "").strip():
        missing.append("title")
    if not (f.get("severity") or "").strip() or f.get("severity") == "info":
        missing.append("a claimed severity (not info)")
    detail = (f.get("detail") or "").strip()
    if not detail or any(m in detail for m in STUB_MARKERS) and len(detail) < 200:
        missing.append("a human-written summary beyond the scanner stub")
    if not (f.get("evidence") or "").strip():
        missing.append("evidence")
    return missing


def generate(store: Store, program: str, outdir: Path,
             platform: str = "generic") -> list[Path]:
    if platform not in PLATFORMS:
        raise ValueError(f"unknown platform {platform} (have: {', '.join(PLATFORMS)})")
    outdir.mkdir(parents=True, exist_ok=True)
    assets = {a["id"]: a for a in store.assets()}
    template = PLATFORMS[platform]
    written: list[Path] = []
    held: list[str] = []
    for f in store.findings(status="verified"):
        missing = filing_gate(f)
        if missing:
            held.append(f"- finding #{f['id']} '{f['title'][:60]}' — missing: {', '.join(missing)}")
            continue
        asset = assets.get(f.get("asset_id") or 0, {}).get("value", "-")
        body = template.format(
            title=redact(f["title"]), program=program, severity=f["severity"],
            asset=asset, detail=redact(f.get("detail") or ""),
            evidence=redact(f.get("evidence") or "-"),
        )
        path = outdir / f"finding-{f['id']}-{platform}.md"
        path.write_text(body, encoding="utf-8")
        written.append(path)
    if held:
        (outdir / "HELD-BACK.md").write_text(
            "# Held back by the filing gate (not filed, not rendered)\n\n"
            + "\n".join(held) + "\n", encoding="utf-8")
    return written
