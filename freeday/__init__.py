"""Lone Wolf — bug-bounty workbench with an LLM advisor.

Built on Freeday The Faunder v0.5 (same house codebase, original code
by FREEDAY) plus the advisor: an opt-in LLM that ranks playbooks from
recon results. The advisor only advises — the scope guard and the
approval gate stay in charge, and scanner output is still only a lead
until a human PoC verifies it.

Hard rules baked in (the house rules):
- No scope file, no run. Out-of-scope targets are refused, always.
- Scanner output is a LEAD, never a finding. Findings are filed only
  after a human-verified PoC; this tool never auto-files.
- Active/intrusive steps pass an approval gate first.
- The advisor is opt-in; nothing is sent to a model provider unless
  the operator asks for advice.
"""

__version__ = "2.0.0"
PRODUCT = "Lone Wolf"
