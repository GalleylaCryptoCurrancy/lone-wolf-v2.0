"""Out-of-band (OOB) capture via interactsh-client (v0.3).

Blind bug classes (SSRF, XXE, blind injection) are only proven when
the target itself calls back to a listener we control. This module
mints a payload host and listens for a bounded window, writing every
interaction to an evidence file. A callback is evidence for a human
PoC — it is never, by itself, a verified finding.
"""
from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from .tools import find_binary

PAYLOAD_RX = re.compile(r"\b([a-z0-9]{20,}\.(?:oast\.[a-z]+|interact\.[a-z]+|oastify\.com))\b")


def extract_payload(text: str) -> str | None:
    m = PAYLOAD_RX.search(text or "")
    return m.group(1) if m else None


def capture(seconds: int = 30, evidence_dir: Path | None = None) -> dict:
    """Run interactsh-client for `seconds`, return {ok, payload, log}.
    Offline / missing binary -> ok False with an honest note."""
    binary = find_binary("interactsh-client")
    if binary is None:
        return {"ok": False, "payload": None, "log": "interactsh-client not installed"}
    proc = subprocess.Popen([binary, "-v"], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = proc.communicate(timeout=max(5, seconds))
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    payload = extract_payload(out)
    if evidence_dir is not None:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (evidence_dir / f"oob-{int(time.time())}.log").write_text(
            out, encoding="utf-8", errors="replace")
    return {"ok": payload is not None, "payload": payload, "log": out[-2000:]}


def mint_payload(evidence_dir: Path | None = None, seconds: int = 6) -> str | None:
    """Mint a fresh interactsh payload host for playbook seeding
    (v1.2). Listens only long enough to register the session; the
    operator reviews callbacks afterwards with the `oob` command or
    the interactsh log. Returns None when unavailable — callers must
    skip {oob} steps honestly rather than fake a payload."""
    res = capture(seconds=seconds, evidence_dir=evidence_dir)
    return res["payload"] if res["ok"] else None
