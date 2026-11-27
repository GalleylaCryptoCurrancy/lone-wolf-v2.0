"""Approval gate: passive steps flow, active steps ask first.

Modes:
- interactive: prompt on the terminal for every active step.
- auto: active steps run only when the run was started with an explicit
  --approve-active flag (the operator's word, per run, never ambient).
Every decision is appended to the run's audit log.
"""
from __future__ import annotations

import time
from pathlib import Path


class Gate:
    def __init__(self, mode: str = "interactive", approve_active: bool = False, audit_path: Path | None = None):
        self.mode = mode
        self.approve_active = approve_active
        self.audit_path = audit_path

    def _log(self, msg: str) -> None:
        line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
        if self.audit_path:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def ask(self, step: str, target: str, active: bool) -> bool:
        if not active:
            self._log(f"ALLOW passive step={step} target={target}")
            return True
        if self.mode == "auto":
            ok = self.approve_active
            self._log(f"{'ALLOW' if ok else 'DENY'} active step={step} target={target} (auto, approve_active={ok})")
            return ok
        try:
            ans = input(f"[gate] ACTIVE step '{step}' on {target} — run it? [y/N] ").strip().lower()
        except EOFError:
            ans = ""
        ok = ans in ("y", "yes")
        self._log(f"{'ALLOW' if ok else 'DENY'} active step={step} target={target} (interactive)")
        return ok
