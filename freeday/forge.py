"""Web3 lane, deepened (Lone Wolf v1.3): Foundry PoC harnesses.

The static scanner (contract.py) says *where a fatal pattern sits*.
This module turns each pattern class found in a source tree into a
ready-to-fill Foundry test skeleton — the harness an operator wires
to the target's real contracts to prove or kill the lead, per the
house rule that a candidate is only real with an executable PoC on
the target's own code.

Honesty boundary: a scaffold is NOT a proof. `forge test` only means
something after a human has wired the actual contracts and written
the exploit steps; the generated tests fail on purpose (TODO
assertions) until then.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .contract import PATTERNS, scan_dir, scan_source
from .store import Store

# pattern id -> (what the exploit must show, assertion sketch)
SKETCH: dict[str, tuple[str, str]] = {
    "tx-origin-auth": (
        "A contract the owner is tricked into calling passes the tx.origin check and performs the privileged action.",
        "assertTrue(privilegedActionHappened, 'tx.origin check was bypassed via intermediary contract');"),
    "delegatecall": (
        "An attacker-influenced delegatecall target/calldata writes storage or moves funds out of the victim contract.",
        "assertGt(attacker.balance, attackerBefore, 'funds left the victim via delegatecall');"),
    "selfdestruct": (
        "selfdestruct is reachable by an unauthorized caller, or force-sends ETH to break a balance invariant.",
        "assertTrue(invariantBroken, 'selfdestruct broke the accounting invariant');"),
    "external-value-call": (
        "A reentrant callback withdraws more than the caller's entitlement before state is updated.",
        "assertGt(attacker.balance, entitlement, 'reentrancy paid out more than the entitlement');"),
    "lowlevel-call": (
        "A failing low-level call is treated as success on some path, crediting value that never moved.",
        "assertTrue(creditedWithoutPayment, 'failed call was treated as success');"),
    "weak-randomness": (
        "The block-derived 'random' outcome is predictable enough to win on demand.",
        "assertGt(wins, fairExpectation, 'outcome was predictable');"),
    "timestamp-dependence": (
        "Shifting block.timestamp within validator tolerance changes who wins / what unlocks.",
        "assertTrue(outcomeFlipped, 'timestamp drift flipped the outcome');"),
    "unprotected-initialize": (
        "initialize() on the live proxy/implementation can be called by an attacker, seizing ownership.",
        "assertEq(target.owner(), attacker, 'attacker initialized and owns the contract');"),
    "floating-pragma": (
        "Behaviour differs between the pinned audited compiler and the floating range's newest compiler.",
        "assertTrue(behaviourDiffers, 'compiler version changed behaviour');"),
    "arbitrary-approve": (
        "The contract grants an unlimited approval a compromised spender can fully drain through.",
        "assertEq(token.allowance(address(target), spender), type(uint256).max, 'unlimited approval present');"),
}

TEST_TEMPLATE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// =====================================================================
// Lone Wolf v1.3 — Foundry PoC harness (SCAFFOLD, not a proof)
// Pattern : {pattern}  (fatal class: {fatal})
// Why     : {why}
// Must show: {must_show}
//
// Wire-up:
//   1. Copy/link the target sources into ../src and fix the import.
//   2. Fill setUp() with the real deployment (fork or local deploy).
//   3. Replace the TODO body with the exploit steps.
//   4. `forge test --match-contract {test_name} -vvvv`
// Until the assertion below passes against the target's own code,
// the lead stays a lead.
// =====================================================================

import "forge-std/Test.sol";
// import "../src/Target.sol";  // TODO: point at the real contract

contract {test_name} is Test {{
    address attacker = address(0xA77ACC);

    function setUp() public {{
        // TODO: deploy or fork the target; fund accounts with vm.deal.
    }}

    function test_exploit_{pattern_fn}() public {{
        // TODO: perform the attack as `attacker` (vm.prank).
        // Assertion that would prove the class:
        // {assertion}
        fail("TODO: harness not wired yet — scaffold only, proves nothing");
    }}
}}
"""


def forge_available() -> str | None:
    return shutil.which("forge")


def scaffold(store: Store, root: Path, out_dir: Path,
             program: str = "contract-scan") -> dict:
    """Scan `root`, then write one harness per pattern class found."""
    counts = scan_dir(store, root, program=program)
    found: dict[str, tuple[str, str]] = {}
    for path in sorted(root.rglob("*.sol")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for hit in scan_source(text):
            found[hit["pattern"]] = (hit["fatal_class"], hit["why"])
    test_dir = out_dir / "test"
    test_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\n'
        'solc = "0.8.24"\n', encoding="utf-8")
    (out_dir / "src").mkdir(exist_ok=True)
    written: list[str] = []
    why_by_id = {pid: (fatal, why) for pid, _rx, fatal, why in PATTERNS}
    for pid in sorted(found):
        fatal, why = why_by_id[pid]
        must_show, assertion = SKETCH.get(pid, ("the pattern's loss happens", "assertTrue(false);"))
        test_name = "".join(w.capitalize() for w in pid.split("-")) + "ExploitTest"
        body = TEST_TEMPLATE.format(pattern=pid, fatal=fatal, why=why,
                                    must_show=must_show, test_name=test_name,
                                    pattern_fn=pid.replace("-", "_"),
                                    assertion=assertion)
        (test_dir / f"{test_name}.t.sol").write_text(body, encoding="utf-8")
        written.append(pid)
    (out_dir / "HARNESS.md").write_text(
        "# Foundry PoC harnesses (Lone Wolf v1.3)\n\n"
        "Generated from the static contract scan. **A scaffold is not a proof.**\n\n"
        f"Patterns found: {', '.join(written) or 'none'}\n\n"
        "For each harness: copy/link the target sources into `src/`, fix the "
        "import in the test, fill `setUp()` and the exploit steps, then run "
        "`forge test -vvvv`. Only a passing assertion against the target's own "
        "code promotes a lead — and documented intended behaviour kills it "
        "before any of this (house rule).\n", encoding="utf-8")
    return {**counts, "harnesses": len(written), "patterns": written,
            "out": str(out_dir)}


def run_harness(out_dir: Path, timeout: int = 600) -> dict:
    """Run `forge test` in a scaffolded harness dir, if forge exists."""
    binary = forge_available()
    if binary is None:
        return {"ok": False, "note": "forge not installed on this machine — "
                                      "harness scaffolded only, nothing was run"}
    if not (out_dir / "foundry.toml").exists():
        return {"ok": False, "note": f"no harness at {out_dir} — run `forge <src>` first"}
    try:
        proc = subprocess.run([binary, "test"], cwd=out_dir, capture_output=True,
                              text=True, timeout=timeout)
        tail = (proc.stdout + proc.stderr).strip().splitlines()[-15:]
        return {"ok": proc.returncode == 0, "note": "\n".join(tail)}
    except subprocess.TimeoutExpired:
        return {"ok": False, "note": f"forge test timed out after {timeout}s"}
    except Exception as exc:
        return {"ok": False, "note": f"{type(exc).__name__}: {exc}"}
