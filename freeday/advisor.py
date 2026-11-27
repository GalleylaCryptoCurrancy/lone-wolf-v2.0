"""Lone Wolf's brain: an LLM advisor that ranks playbooks from recon.

The advisor reads a compact summary of what recon already found
(asset counts, gf-classed endpoint candidates, lead titles) plus the
playbook registry, and asks a model to rank which playbooks to run
next — fatal-loss classes first, per the house doctrine.

Hard limits, by design:
- The advisor only ADVISES. Scope guard and the approval gate stay in
  charge: advised playbooks pass exactly the same checks as manually
  chosen ones, and their output is still only leads.
- It is strictly opt-in (--advise / the `advise` command). Nothing is
  sent anywhere unless the operator asks.
- What leaves the machine when it runs: the target string, asset
  hostnames / endpoint paths, and lead titles from the local store —
  sent to the model provider (OpenRouter). No credentials, no
  evidence file contents, no scope file contents.
- Unknown playbook ids in a model reply are dropped, never trusted.
  A failed / unparseable reply is reported honestly; the scan then
  continues without advice.

Transports, in order: (1) an injected transport (tests), (2) the
house OpenRouter helper CLI when present on this machine, (3) direct
HTTPS to OpenRouter with the OPENROUTER_API_KEY environment variable.
The API key is never stored in this repo or printed.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

from .playbooks import load_playbooks
from .store import Store

# Verified live 2026-11-27: this free model answers the full advisor
# prompt with valid ranked JSON. Several other :free slugs had been
# retired (404) or returned empty content on long prompts that night.
DEFAULT_MODEL = os.environ.get("LONEWOLF_MODEL", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free")
HELPER = Path.home() / "workspace" / "custom-connectors" / "custom.openrouter" / "bin" / "openrouter.py"
MAX_PICKS = 6
# Generous on purpose: reasoning-style free models spend tokens
# thinking before they answer; a tight cap returns empty content.
MAX_TOKENS = 2500


class AdvisorUnavailable(Exception):
    """No usable transport, or the model reply could not be used."""


# --- summary + prompt -------------------------------------------------

def summarize(store: Store, target: str, max_endpoints: int = 40, max_leads: int = 15) -> str:
    assets = store.assets()
    by_kind: dict[str, int] = {}
    endpoints: list[str] = []
    for a in assets:
        by_kind[a["kind"]] = by_kind.get(a["kind"], 0) + 1
        if a["kind"] == "endpoint":
            endpoints.append(a["value"])
    leads = [f for f in store.findings("lead")]
    lines = [f"target: {target}",
             f"assets: {by_kind or 'none yet'}"]
    if endpoints:
        lines.append("endpoint candidates (gf-classed ones carry a [class] tag):")
        lines += [f"  {e}" for e in endpoints[:max_endpoints]]
    if leads:
        lines.append("current leads:")
        lines += [f"  [{f['source_tool']}] {f['title']}" for f in leads[:max_leads]]
    return "\n".join(lines)


def build_prompt(summary: str) -> str:
    books = load_playbooks()
    menu = "\n".join(
        f"  {pb.id}: {pb.bug_class} — {pb.name} ({'manual-only' if pb.manual_only else 'automated'})"
        for pb in books.values())
    return (
        "You advise a bug-bounty workbench. From the recon summary below, rank the "
        "playbooks to run next, most promising first, at most "
        f"{MAX_PICKS}. Order by loss class: pooled-fund drains, other users' money, "
        "mass account takeover, unlimited spending, credit without payment — then the rest. "
        "Only pick ids from the menu. Reply with ONLY a JSON object, no prose:\n"
        '{"playbooks": [{"id": "<id>", "why": "<one short reason>"}]}\n\n'
        f"PLAYBOOK MENU:\n{menu}\n\nRECON SUMMARY:\n{summary}\n"
    )


# --- reply parsing ------------------------------------------------------

def parse_advice(text: str) -> list[dict]:
    """Extract validated picks from a model reply. Unknown ids dropped."""
    books = load_playbooks()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise AdvisorUnavailable("model reply contained no JSON object")
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError as e:
        raise AdvisorUnavailable(f"model reply was not valid JSON: {e}") from e
    picks: list[dict] = []
    for item in data.get("playbooks", []):
        pid = str(item.get("id", "")).strip()
        if pid in books and pid not in [p["id"] for p in picks]:
            picks.append({"id": pid, "why": str(item.get("why", ""))[:200]})
        if len(picks) >= MAX_PICKS:
            break
    if not picks:
        raise AdvisorUnavailable("model reply named no known playbook")
    return picks


# --- transports ---------------------------------------------------------

def _helper_transport(model: str, prompt: str) -> str:
    out = subprocess.run(
        ["python3", str(HELPER), "chat", model, prompt, str(MAX_TOKENS)],
        capture_output=True, text=True, timeout=180)
    if out.returncode != 0:
        raise AdvisorUnavailable(f"openrouter helper failed: {out.stderr.strip()[:200]}")
    return out.stdout


def _direct_transport(model: str, prompt: str) -> str:
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if not key:
        raise AdvisorUnavailable("OPENROUTER_API_KEY is not set and the house helper is absent")
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": MAX_TOKENS,
    }).encode()
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/chat/completions", data=body,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = json.loads(r.read().decode("utf-8", "replace"))
    return data["choices"][0]["message"]["content"]


def default_transport():
    if HELPER.exists():
        return _helper_transport
    return _direct_transport


# --- entry point --------------------------------------------------------

def _ask(send, model: str, prompt_full: str, prompt_trim: str, parse):
    """One model, two attempts (full prompt, then trimmed)."""
    last: Exception | None = None
    for prompt in (prompt_full, prompt_trim):
        try:
            reply = send(model, prompt)
            if not reply or not reply.strip():
                raise AdvisorUnavailable("model returned an empty reply")
            return parse(reply)
        except AdvisorUnavailable as e:
            last = e
    raise AdvisorUnavailable(str(last))


def advise(store: Store, target: str, model: str = DEFAULT_MODEL, transport=None,
           memory_path: Path | None = None) -> list[dict]:
    """Return ranked picks [{id, why}]. Raises AdvisorUnavailable.

    v1.1: if the chosen model fails, the advisor falls back through
    the currently-live free models (the free roster changes often —
    slugs retire, pools rate-limit). Past advice for this target is
    included in the prompt when a memory log is supplied.
    """
    send = transport or default_transport()
    past = past_advice(memory_path, target) if memory_path else ""
    full = summarize(store, target) + past
    trim = summarize(store, target, max_endpoints=15, max_leads=5) + past
    candidates = [model] + [m for m in free_models(send) if m != model]
    errors: list[str] = []
    for cand in candidates[:3]:
        try:
            picks = _ask(send, cand, build_prompt(full), build_prompt(trim), parse_advice)
            log_advice(memory_path, target, "playbooks", cand, picks)
            return picks
        except AdvisorUnavailable as e:
            errors.append(f"{cand}: {e}")
    raise AdvisorUnavailable("no usable advice — " + " | ".join(errors))


# --- v1.1: live free-model roster ---------------------------------------

def free_models(send=None) -> list[str]:
    """Currently-free OpenRouter models, via the house helper's
    `models` view. Falls back to the built-in default when the roster
    cannot be read (e.g. direct transport, offline)."""
    if send is not None and send is not _helper_transport:
        return []
    try:
        out = subprocess.run(["python3", str(HELPER), "models"],
                             capture_output=True, text=True, timeout=60)
        data = json.loads(out.stdout)
        free = data.get("free") or []
        return [m for m in free if isinstance(m, str)] or []
    except Exception:
        return []


# --- v1.1: advice memory (per-program, local JSON log) ------------------

def log_advice(memory_path: Path | None, target: str, kind: str,
               model: str, picks: list[dict]) -> None:
    if memory_path is None:
        return
    try:
        memory_path.parent.mkdir(parents=True, exist_ok=True)
        rows = []
        if memory_path.exists():
            rows = json.loads(memory_path.read_text(encoding="utf-8"))
        rows.append({"target": target, "kind": kind, "model": model,
                     "picks": [p.get("id") for p in picks]})
        memory_path.write_text(json.dumps(rows[-50:], indent=1), encoding="utf-8")
    except Exception:
        pass  # memory is a convenience, never a reason to fail a run


def past_advice(memory_path: Path | None, target: str) -> str:
    if memory_path is None or not memory_path.exists():
        return ""
    try:
        rows = json.loads(memory_path.read_text(encoding="utf-8"))
    except Exception:
        return ""
    mine = [r for r in rows if r.get("target") == target][-2:]
    if not mine:
        return ""
    lines = "\n".join(f"  past {r['kind']} advice ({r['model']}): {', '.join(r['picks'])}"
                      for r in mine)
    return f"\nadvice history for this target (do not simply repeat it):\n{lines}"


# --- v1.1: round 2 — rank the leads for human PoC ------------------------

def build_rank_prompt(store: Store, target: str) -> tuple[str, list[dict]]:
    leads = store.findings("lead")
    menu = "\n".join(f"  {f['id']}: [{f['source_tool']}] ({f['severity']}) {f['title']}"
                     for f in leads[:40])
    prompt = (
        "You advise a bug-bounty workbench. These scanner LEADS await human "
        "verification. Rank the ids most worth a human PoC first — real loss "
        "potential (other users' money, takeover, pooled drains) above noise. "
        "Reply with ONLY a JSON object, no prose:\n"
        '{"order": [{"id": <finding id>, "why": "<one short reason>"}]}\n\n'
        f"TARGET: {target}\nLEADS:\n{menu}\n")
    return prompt, leads


def parse_ranking(text: str, valid_ids: set[int]) -> list[dict]:
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise AdvisorUnavailable("model reply contained no JSON object")
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError as e:
        raise AdvisorUnavailable(f"model reply was not valid JSON: {e}") from e
    out: list[dict] = []
    for item in data.get("order", []):
        try:
            fid = int(item.get("id"))
        except (TypeError, ValueError):
            continue
        if fid in valid_ids and fid not in [o["id"] for o in out]:
            out.append({"id": fid, "why": str(item.get("why", ""))[:200]})
    if not out:
        raise AdvisorUnavailable("model reply named no known lead")
    return out


def rank_leads(store: Store, target: str, model: str = DEFAULT_MODEL,
               transport=None, memory_path: Path | None = None) -> list[dict]:
    """Round 2: rank current leads for human PoC. Advisory only —
    the ranking is appended to each lead as a note; nothing is
    verified or killed by the advisor."""
    leads = store.findings("lead")
    if not leads:
        raise AdvisorUnavailable("no leads to rank")
    prompt, _ = build_rank_prompt(store, target)
    valid = {f["id"] for f in leads}
    send = transport or default_transport()
    candidates = [model] + [m for m in free_models(send) if m != model]
    errors: list[str] = []
    for cand in candidates[:3]:
        try:
            ranking = _ask(send, cand, prompt, prompt,
                           lambda t: parse_ranking(t, valid))
            for rank, item in enumerate(ranking, 1):
                store.append_finding_note(
                    item["id"], f"advisor priority #{rank}: {item['why']}")
            log_advice(memory_path, target, "leads", cand,
                       [{"id": str(i["id"])} for i in ranking])
            return ranking
        except AdvisorUnavailable as e:
            errors.append(f"{cand}: {e}")
    raise AdvisorUnavailable("no usable ranking — " + " | ".join(errors))
