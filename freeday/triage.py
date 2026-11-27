"""FP-check triage (v0.4): cheap reproducibility screening for leads.

From the house fp-check skill: a scanner lead earns human time only if
the behaviour it claims is actually reproducible. For leads whose
title carries a URL, triage fetches that URL twice and classifies:

  reproducible  same status twice and not a bare 404 — worth a PoC
  unstable      the two fetches disagree — flaky target or WAF noise
  dead          connection failure or 404 on both fetches
  no-url        nothing fetchable in the title — human reviews as-is

Triage NEVER kills or verifies a finding. It appends a dated note;
the kill/verify decision stays with the human, per the house rules.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.request

from .store import Store

URL_RX = re.compile(r"https?://[^\s\]\)\"'<>]+")
UA = {"User-Agent": "FreedayFaunder-Triage/0.4 (authorized-security-research)"}


def extract_url(title: str) -> str | None:
    m = URL_RX.search(title or "")
    return m.group(0).rstrip(".,;") if m else None


def _fetch(url: str, timeout: int = 10) -> tuple[int | None, int]:
    req = urllib.request.Request(url, headers=UA, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536)
            return resp.status, len(body)
    except urllib.error.HTTPError as e:
        return e.code, 0
    except Exception:
        return None, 0


def classify(title: str, fetch=_fetch) -> str:
    url = extract_url(title)
    if url is None:
        return "no-url"
    s1, _ = fetch(url)
    if s1 is None:
        return "dead"
    s2, _ = fetch(url)
    if s2 is None or s1 != s2:
        return "unstable"
    if s1 == 404:
        return "dead"
    return "reproducible"


def triage_leads(store: Store, fetch=_fetch) -> dict[str, int]:
    """Classify every lead finding and note the verdict on it."""
    counts: dict[str, int] = {}
    for f in store.findings(status="lead"):
        verdict = classify(f["title"], fetch=fetch)
        counts[verdict] = counts.get(verdict, 0) + 1
        store.append_finding_note(f["id"], f"triage: {verdict} (fp-check, advisory only)")
    return counts
