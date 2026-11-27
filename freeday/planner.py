"""Planner + workers (Phase 2).

The planner turns one scoped target into an intent pipeline:
  recon (subdomains, probe, ports) -> crawl -> scan/fuzz/xss (gated)
Workers execute intents; independent recon intents run in a small
thread pool, gated active steps run sequentially after approval.
Results land in the store as assets + LEAD findings. Nothing here
verifies a finding — that stays a human PoC job, by design.
"""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .gate import Gate
from .playbooks import Playbook, lead_lines, load_playbooks
from .scope import Scope
from .store import Store
from .tools import TOOLCHAIN, run_argv, run_tool

PIPELINE: list[tuple[str, str]] = [
    ("recon", "subdomains"),
    ("recon", "subs2"),
    ("recon", "dns"),
    ("recon", "probe"),
    ("recon", "ports"),
    ("recon", "naabu"),
    ("recon", "waybackurls"),
    ("recon", "spider-params"),
    ("crawl", "crawl"),
    ("crawl", "shots"),
    ("scan", "scan"),
    ("scan", "fuzz"),
    ("scan", "xss"),
]

# gf patterns used to mine crawl/archive output for hunt candidates
GF_PATTERNS = ["xss", "sqli", "ssrf", "idor", "lfi", "redirect", "ssti", "rce"]


class Runner:
    def __init__(self, scope: Scope, store: Store, gate: Gate, workdir: Path, workers: int = 3):
        self.scope = scope
        self.store = store
        self.gate = gate
        self.workdir = workdir
        self.workers = max(1, workers)

    def plan(self, target: str) -> list[dict]:
        self.scope.require(target)  # fail closed before planning anything
        return [{"step": step, "tool_step": ts, "target": target} for step, ts in PIPELINE]

    def _execute(self, run_id: str, intent: dict) -> None:
        iid = self.store.add_intent(run_id, intent["step"], intent["target"],
                                    TOOLCHAIN[intent["tool_step"]]["bin"], "running")
        res = run_tool(intent["tool_step"], intent["target"], self.workdir / "evidence")
        status = "done" if res.ok else "failed"
        self.store.set_intent(iid, status, f"{res.lines} lines -> {res.output_file} {res.note}".strip())
        if res.ok and res.lines:
            self._absorb(intent, res)

    def _absorb(self, intent: dict, res) -> None:
        """Fold raw tool output into the asset graph + lead findings."""
        try:
            lines = Path(res.output_file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        ts = intent["tool_step"]
        if ts in ("subdomains", "subs2"):
            parent = self.store.add_asset("domain", intent["target"])
            for ln in lines:
                host = ln.strip().split()[0] if ln.strip() else ""
                if host and "." in host:
                    self.store.add_asset("subdomain", host, parent)
        elif ts in ("waybackurls", "spider-params"):
            for ln in lines[:500]:
                if ln.strip().startswith("http"):
                    self.store.add_asset("endpoint", ln.strip())
        elif ts == "crawl":
            # v0.3: mine crawled URLs with gf patterns -> endpoint
            # candidates per bug class (assets, never findings)
            from .tools import gf_filter
            urls = [ln.strip() for ln in lines if ln.strip().startswith("http")]
            for pat in GF_PATTERNS:
                for url in gf_filter(pat, urls)[:100]:
                    self.store.add_asset("endpoint", f"[{pat}] {url}")
        elif ts in ("scan", "xss"):
            asset = self.store.add_asset("endpoint", intent["target"])
            for ln in lines[:50]:
                if ln.strip():
                    self.store.add_finding(
                        title=ln.strip()[:200], severity="info", asset_id=asset,
                        source_tool=res.tool, evidence=res.output_file,
                        detail="raw scanner output — LEAD only, needs human PoC",
                    )

    # --- v0.2: playbook execution ---
    def _execute_playbook_step(self, run_id: str, pb: Playbook, step, target: str) -> None:
        iid = self.store.add_intent(run_id, f"playbook:{pb.id}", target, step.tool, "running")
        oob = getattr(self, "_oob_payload", None)
        res = run_argv(step.tool, step.argv, target, self.workdir / "evidence", oob=oob)
        status = "done" if res.ok else "failed"
        self.store.set_intent(iid, status, f"{res.lines} lines -> {res.output_file} {res.note}".strip())
        if not (res.ok and res.lines):
            return
        try:
            lines = Path(res.output_file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        asset = self.store.add_asset("endpoint", target)
        for ln in lead_lines(pb, step, lines):
            self.store.add_finding(
                title=f"[{pb.bug_class}] {ln.strip()[:180]}", severity="info", asset_id=asset,
                source_tool=f"playbook:{pb.id}/{step.tool}", evidence=res.output_file,
                detail=f"playbook {pb.id} ({pb.source_skill}) — LEAD only, needs human PoC",
            )

    def run_playbooks(self, run_id: str, target: str, playbook_ids: list[str]) -> None:
        books = load_playbooks()
        # v1.2: if any chosen playbook seeds out-of-band payloads,
        # mint ONE interactsh host for this run and share it.
        self._oob_payload = None
        needs_oob = any("{oob}" in arg for pid in playbook_ids if pid in books
                        for st in books[pid].steps for arg in st.argv)
        if needs_oob:
            from .oob import mint_payload
            self._oob_payload = mint_payload(self.workdir / "evidence")
            self.store.add_intent(
                run_id, "oob-seed", target, "interactsh-client",
                "done" if self._oob_payload else "failed",
                f"payload host: {self._oob_payload}" if self._oob_payload
                else "interactsh unavailable — {oob} steps will fail honestly")
        for pid in playbook_ids:
            pb = books[pid]  # KeyError surfaces to the CLI: unknown id is an error, not a skip
            if pb.manual_only or not pb.steps:
                self.store.add_intent(run_id, f"playbook:{pb.id}", target, "-",
                                      "manual", "manual-only playbook — see its notes, no automated steps")
                continue
            for step in pb.steps:
                if step.active:
                    if self.gate.ask(f"playbook:{pb.id}:{step.tool}", target, active=True):
                        self._execute_playbook_step(run_id, pb, step, target)
                    else:
                        self.store.add_intent(run_id, f"playbook:{pb.id}", target,
                                              step.tool, "blocked", "approval gate denied")
                else:
                    self._execute_playbook_step(run_id, pb, step, target)

    def run(self, target: str, playbook_ids: list[str] | None = None,
            advisor=None) -> str:
        """advisor: optional callable(store, target) -> list[str] of
        playbook ids (Lone Wolf's LLM brain). Consulted after recon,
        only when no playbooks were chosen manually. Its picks pass
        the same gate as manual ones; a failing advisor is reported
        and the run continues without advice."""
        self.scope.require(target)
        run_id = uuid.uuid4().hex[:12]
        self.store.start_run(run_id, self.scope.program, target)
        intents = self.plan(target)
        passive = [i for i in intents if not TOOLCHAIN[i["tool_step"]]["active"]]
        active = [i for i in intents if TOOLCHAIN[i["tool_step"]]["active"]]
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(lambda i: self._execute(run_id, i), passive))
        for intent in active:
            if self.gate.ask(intent["tool_step"], target, active=True):
                self._execute(run_id, intent)
            else:
                self.store.add_intent(run_id, intent["step"], target,
                                      TOOLCHAIN[intent["tool_step"]]["bin"], "blocked",
                                      "approval gate denied")
        if not playbook_ids and advisor is not None:
            try:
                playbook_ids = advisor(self.store, target)
                self.store.add_intent(run_id, "advisor", target, "llm",
                                      "done", f"advised playbooks: {', '.join(playbook_ids)}")
            except Exception as e:  # advisor must never break a run
                self.store.add_intent(run_id, "advisor", target, "llm",
                                      "failed", f"advisor unavailable: {e}")
                playbook_ids = []
        if playbook_ids:
            self.run_playbooks(run_id, target, playbook_ids)
        self.store.finish_run(run_id, "pipeline complete")
        return run_id
