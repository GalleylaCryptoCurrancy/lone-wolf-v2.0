"""Lone Wolf v2.0 — the wolf hunts: bounded autonomous campaigns.

`auto` runs the base pipeline, then loops: the advisor reads the
current state (assets, leads, actions already taken) and chooses the
next playbook — or stops. Every choice is executed through the same
Runner, so the scope guard and the approval gate apply to every step
exactly as in manual mode.

The bounds are hard, not advisory:
- scope is re-checked before the campaign and the target never changes;
- rounds are capped (operator flag, hard ceiling MAX_ROUNDS_CAP);
- a playbook already run in this campaign is never re-run — the
  advisor repeating itself ends the campaign;
- without the operator's --approve-active, every active step still
  prompts at the gate, one by one;
- every advisor decision is written to the intent log ('auto' step),
  so the campaign is fully auditable afterwards.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .advisor import DEFAULT_MODEL, AdvisorUnavailable, _ask, free_models, summarize
from .gate import Gate
from .planner import Runner
from .playbooks import load_playbooks
from .scope import Scope
from .store import Store

MAX_ROUNDS_CAP = 6


def build_plan_prompt(store: Store, target: str, done: list[str]) -> str:
    books = load_playbooks()
    menu = "\n".join(
        f"  {pb.id}: {pb.bug_class} — {pb.name} ({'manual-only' if pb.manual_only else 'automated'})"
        for pb in books.values() if pb.id not in done)
    taken = ", ".join(done) if done else "none yet"
    return (
        "You are running a bounded bug-bounty campaign. From the state below, "
        "choose the SINGLE next playbook to run, or stop. Prefer fatal-loss "
        "classes (pooled drains, other users' money, mass takeover, unlimited "
        "spend) and lines the recon actually supports. Never repeat a playbook "
        "already taken. Reply with ONLY a JSON object, no prose:\n"
        '{"action": "playbook", "id": "<id>", "why": "<one short reason>"}\n'
        'or {"action": "stop", "why": "<one short reason>"}\n\n'
        f"ALREADY TAKEN: {taken}\nAVAILABLE PLAYBOOKS:\n{menu}\n\n"
        f"STATE:\n{summarize(store, target)}\n")


def parse_action(text: str) -> dict:
    books = load_playbooks()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise AdvisorUnavailable("planner reply contained no JSON object")
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError as e:
        raise AdvisorUnavailable(f"planner reply was not valid JSON: {e}") from e
    if data.get("action") == "stop":
        return {"action": "stop", "why": str(data.get("why", ""))[:200]}
    pid = str(data.get("id", "")).strip()
    if data.get("action") == "playbook" and pid in books:
        return {"action": "playbook", "id": pid, "why": str(data.get("why", ""))[:200]}
    raise AdvisorUnavailable("planner reply named no known playbook and did not stop")


def plan_next(store: Store, target: str, done: list[str], model: str = DEFAULT_MODEL,
              transport=None) -> dict:
    from .advisor import default_transport
    send = transport or default_transport()
    prompt = build_plan_prompt(store, target, done)
    candidates = [model] + [m for m in free_models(send) if m != model]
    errors: list[str] = []
    for cand in candidates[:3]:
        try:
            return _ask(send, cand, prompt, prompt, parse_action)
        except AdvisorUnavailable as e:
            errors.append(f"{cand}: {e}")
    raise AdvisorUnavailable("planner unavailable — " + " | ".join(errors))


def run_auto(scope: Scope, store: Store, gate: Gate, workdir: Path, target: str,
             max_rounds: int = 3, model: str = DEFAULT_MODEL, transport=None,
             workers: int = 3) -> dict:
    """Run a bounded autonomous campaign; return a summary dict."""
    scope.require(target)  # fail closed before anything runs
    max_rounds = max(1, min(max_rounds, MAX_ROUNDS_CAP))
    runner = Runner(scope, store, gate, workdir, workers=workers)
    run_id = runner.run(target)  # base pipeline first, as always
    done: list[str] = []
    log: list[dict] = []
    for rnd in range(1, max_rounds + 1):
        try:
            step = plan_next(store, target, done, model=model, transport=transport)
        except AdvisorUnavailable as e:
            store.add_intent(run_id, "auto", target, "llm", "failed",
                             f"round {rnd}: planner unavailable: {e}")
            log.append({"round": rnd, "action": "planner-failed"})
            break
        if step["action"] == "stop":
            store.add_intent(run_id, "auto", target, "llm", "done",
                             f"round {rnd}: advisor stopped the campaign — {step['why']}")
            log.append({"round": rnd, "action": "stop", "why": step["why"]})
            break
        pid = step["id"]
        if pid in done:
            store.add_intent(run_id, "auto", target, "llm", "done",
                             f"round {rnd}: advisor repeated {pid} — campaign ended")
            log.append({"round": rnd, "action": "repeat-stop", "id": pid})
            break
        store.add_intent(run_id, "auto", target, "llm", "done",
                         f"round {rnd}: advisor chose {pid} — {step['why']}")
        runner.run_playbooks(run_id, target, [pid])
        done.append(pid)
        log.append({"round": rnd, "action": "playbook", "id": pid})
    return {"run_id": run_id, "rounds": len(log), "actions": log, "playbooks": done}
