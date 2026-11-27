"""Web3 lane (v0.5): static pattern scan of Solidity sources.

Local-only analysis — no network, no target contact. Each pattern hit
becomes a LEAD in the store, tagged with the fatal-first class it
belongs to. A pattern hit is not a bug: per the house rules (and the
hard lessons behind them) a human verifies reachability and impact
with the project's own test suite / a Foundry PoC, and checks the
protocol docs first — documented intended behaviour kills the lead.
"""
from __future__ import annotations

import re
from pathlib import Path

from .store import Store

# (id, regex, fatal class, why it matters)
PATTERNS: list[tuple[str, str, str, str]] = [
    ("tx-origin-auth", r"\btx\.origin\b", "mass-takeover",
     "tx.origin used for authorization is phishable — any contract the owner calls can act as them."),
    ("delegatecall", r"\bdelegatecall\b", "pooled-drain",
     "delegatecall executes foreign code in this contract's storage context; an attacker-controlled target or calldata path drains everything."),
    ("selfdestruct", r"\bselfdestruct\b|\bsuicide\s*\(", "pooled-drain",
     "selfdestruct can force-send ETH and, in upgradeable contexts, brick implementations."),
    ("external-value-call", r"\.call\s*\{\s*value", "pooled-drain",
     "Low-level call carrying value: verify checks-effects-interactions and that the return value is handled, or reentrancy drains the pool."),
    ("lowlevel-call", r"\.(call|delegatecall|staticcall)\s*[\{\(]", "pooled-drain",
     "Low-level call: confirm the success flag is checked on every path."),
    ("weak-randomness", r"\bblockhash\b|\bblock\.difficulty\b|\bblock\.prevrandao\b", "unlimited-spend",
     "Block-derived values are miner/validator-influenceable — never a fairness or lottery source."),
    ("timestamp-dependence", r"\bblock\.timestamp\b", "logic",
     "block.timestamp is adjustable within seconds by validators; deadlines and unlocks must tolerate drift."),
    ("unprotected-initialize", r"function\s+initialize\s*\([^)]*\)\s*(external|public)(?![^{]*initializer)", "mass-takeover",
     "An initialize() without the initializer modifier can be claimed by anyone on an uninitialized proxy/implementation."),
    ("floating-pragma", r"pragma\s+solidity\s+\^", "logic",
     "Floating pragma: the deployed compiler may differ from the audited one."),
    ("arbitrary-approve", r"\.approve\s*\(\s*[^,]+,\s*(type\(uint256\)\.max|2\*\*256\s*-\s*1)", "unlimited-spend",
     "Unlimited approval granted by the contract itself — a compromised spender takes the full balance."),
]


def scan_source(text: str) -> list[dict]:
    hits: list[dict] = []
    lines = text.splitlines()
    for pid, rx, fatal, why in PATTERNS:
        pat = re.compile(rx)
        for i, ln in enumerate(lines, 1):
            if pat.search(ln):
                hits.append({"pattern": pid, "fatal_class": fatal, "why": why,
                             "line": i, "text": ln.strip()[:200]})
    return hits


def scan_dir(store: Store, root: Path, program: str = "contract-scan") -> dict:
    """Scan every .sol file under root; store hits as leads."""
    counts = {"files": 0, "leads": 0}
    run_id = f"contract-{int(__import__('time').time())}"
    store.start_run(run_id, program, str(root))
    for path in sorted(root.rglob("*.sol")):
        counts["files"] += 1
        asset = store.add_asset("contract", str(path))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for hit in scan_source(text):
            store.add_finding(
                title=f"[{hit['fatal_class']}] {hit['pattern']} at {path.name}:{hit['line']}",
                severity="info", asset_id=asset,
                source_tool=f"contract-scan:{hit['pattern']}",
                evidence=str(path),
                detail=f"{hit['why']} Line: {hit['text']} — LEAD only, needs human verification "
                       f"(reachability + docs check + Foundry PoC).",
            )
            counts["leads"] += 1
    store.finish_run(run_id, f"contract scan: {counts}")
    return counts
