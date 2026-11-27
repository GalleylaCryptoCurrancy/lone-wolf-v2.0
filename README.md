# 🐺 Lone Wolf

**A bug-bounty workbench with a brain — private work, not for distribution.**

Lone Wolf is Freeday The Faunder v0.5 plus the one piece the Faunder
line deliberately left out: an **LLM advisor**. After recon, the
advisor reads what the hunt already found and ranks which playbooks
to run next — fatal-loss classes first, per the house doctrine.

It hunts alone, but it does not decide alone: the advisor only
*advises*. The scope guard, the approval gate, and the human PoC stay
in charge, exactly as in the Faunder line.

Original code (MIT). Private repository by the owner's decision —
our work, kept in-house while it matures.

## The brain (new in Lone Wolf)

```
./lone-wolf.sh scan https://app.example.com --scope scope.json --advise
./lone-wolf.sh advise https://app.example.com        # rank from stored recon
```

- **Opt-in only.** Nothing is sent anywhere unless `--advise` is
  passed or `advise` is run. A plain scan behaves exactly like
  Faunder v0.5.
- **What it sees:** a compact summary built from the local store —
  target, asset counts, endpoint candidates (including the
  `[class]`-tagged ones mined by `gf`), and current lead titles —
  plus the playbook menu.
- **What it returns:** a ranked JSON list of playbook ids with a
  one-line reason each, ordered by loss class (pooled drains → other
  users' money → mass takeover → unlimited spend → credit without
  payment → the rest). Unknown ids in a reply are dropped, never
  trusted; at most 6 picks.
- **What leaves the machine:** the summary above, to the model
  provider (OpenRouter). No credentials, no evidence files, no scope
  contents. The API key is never stored in this repo: transports are
  the house OpenRouter helper CLI when present, else a direct call
  with `OPENROUTER_API_KEY` from the environment.
- **Failure is honest:** no transport, a dead lane, or an
  unparseable reply is reported as `advisor unavailable` and the
  scan continues without advice — the brain never blocks the hunt.
- Model: `--model` flag or `LONEWOLF_MODEL`; default is a free
  OpenRouter model. Advice quality varies with the model; the
  ranking is a lead for the operator, not an order.

## What's new in Lone Wolf v2.0 — the wolf hunts

- **`auto <target> --scope … [--max-rounds N]`:** a bounded
  autonomous campaign. The base pipeline runs first; then the
  advisor loops — read state, choose the next playbook (or stop),
  execute through the normal Runner. Hard bounds: scope re-checked
  up front and the target never changes; rounds capped (default 3,
  ceiling 6); a repeated pick ends the campaign; every decision is
  written to the intent log. Without `--approve-active`, every
  active step still prompts at the gate one by one — autonomy picks
  the order, the operator keeps the brake.

## What's new in Lone Wolf v1.3

- **Web3 lane deepened — `forge <src-dir>`:** the static contract
  scan now also scaffolds a Foundry PoC harness per pattern class
  found (foundry.toml, one test skeleton per pattern with the
  assertion that would prove its loss class, and a HARNESS.md
  wire-up guide). `--run` executes `forge test` when forge is
  installed; where it is not, that is reported honestly. A scaffold
  is not a proof — only a passing assertion against the target's
  own code promotes a lead.

## What's new in Lone Wolf v1.2

- **Playbook wave 3 — 53 total.** The remaining house `hunt-*`
  skills distilled: aspnet, cicd, clickjacking, cloud-misconfig,
  deserialization, dom, exceptional-conditions, grpc, html-injection,
  k8s, laravel, ldap, nextjs, nodejs, source-leak, spa-api,
  springboot, tls-network — plus manual-only brute-force,
  captcha-bypass, http-smuggling and saml, where automation would
  fake the proof.
- **OOB wired into the hunt.** When a chosen playbook seeds
  out-of-band payloads (the SSRF and XXE playbooks now carry `curl`
  steps with an `{oob}` placeholder), the runner mints ONE
  interactsh host per run, records an `oob-seed` intent, and the
  steps expand it. No payload available → the steps fail honestly,
  never silently.

## What's new in Lone Wolf v1.1

- **Round 2 — `prioritize`:** after a hunt, the advisor ranks the
  stored leads for human PoC (real loss potential first) and appends
  its ranking to each lead as a note. Advisory only — it never
  verifies or kills.
- **Automatic model fallback:** the free-model roster changes often
  (slugs retire, pools rate-limit). If the chosen model fails, the
  advisor walks the currently-live free roster before giving up.
- **Per-target memory:** advice is logged locally
  (`data/advice-log.json`) and the last two rounds for a target are
  fed back into the next prompt, so the wolf remembers its own
  earlier calls on the same ground.

## The house rules (baked in, not optional)

1. **No scope file, no run.** Out-of-scope targets are refused before
   anything is planned. Deny always wins over allow. Fail closed.
2. **A scanner hit is a lead, never a finding.** Reports are generated
   only for findings a human marked `verified` after a real PoC.
   Candidates disproven by evidence get `killed`, never filed.
3. **Active steps pass the approval gate.** Passive recon flows;
   intrusive steps need the operator's explicit per-run word. The
   advisor's picks pass the same gate as manual picks.
4. **Authorized targets only.** Use it on programs whose written scope
   covers the target — your own assets, labs, and live bounty programs.

## What it carries (from the Faunder line, v0.1–v0.5)

- Scope guard, tool runner over the house warehouse (subfinder,
  assetfinder, httpx, dnsx, nmap `-sT`, naabu, katana, gau,
  waybackurls, paramspider, gowitness, nuclei, ffuf + SecLists,
  feroxbuster, arjun, sqlmap, nikto, dalfox, commix), SQLite store,
  approval gate with audit log, asset graph.
- **31 playbooks** distilled from the house `hunt-*` skills —
  automated recipes per bug class plus manual-only playbooks for
  classes a scanner cannot prove (race conditions, business logic,
  account takeover, LLM/RAG weaknesses, Web3 contract sweeps).
- Out-of-band capture via interactsh (`oob`) for blind SSRF/XXE.
- FP-check triage, evidence redaction, per-platform report templates
  (Bugcrowd / Sherlock / HackerOne) and the filing gate that holds
  back incomplete findings.
- Offline Solidity pattern scanner (`contract <dir>`) — ten
  fatal-first patterns, every hit a lead tagged with its loss class.

## Quick start

```
cp scope.example.json scope.json     # edit: YOUR program's written scope
./lone-wolf.sh scan https://app.example.com --scope scope.json
./lone-wolf.sh scan https://app.example.com --scope scope.json --advise --approve-active
./lone-wolf.sh findings              # leads from the run
./lone-wolf.sh verify 3              # after YOUR human PoC checks out
./lone-wolf.sh report --scope scope.json --platform bugcrowd
./lone-wolf.sh serve                 # console on 127.0.0.1:8899
```

Run the smoke tests (no network, no targets):

```
python3 tests/test_smoke.py
```

## Layout

```
freeday/     the package: scope, store, tools, gate, planner, advisor,
             playbooks/, report, triage, hygiene, contract, oob, console, cli
tests/       smoke tests (scope rules, lead->verified flow, gate modes,
             playbooks, triage, contract scan, advisor parsing)
data/        runtime state (db, evidence, gate audit log) — git-ignored
reports/     generated filing-ready reports — git-ignored
```

## Status

Lone Wolf 2.0.0 — bounded autonomous campaigns (`auto`) on v1.3 (Foundry harnesses, 53 playbooks, OOB seeding, v1.1 advisor). Private. The fatal-first
doctrine applies when operating it: hunt the largest loss class first
(pooled fund drains, other users' money, mass takeover, unlimited
spending, credit without equivalent payment), prove it, then sweep
the rest.
