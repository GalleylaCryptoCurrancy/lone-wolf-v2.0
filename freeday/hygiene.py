"""Evidence hygiene (v0.4): redact secrets from text before it can
reach a report, a console, or another person.

House rule (from the evidence-hygiene skill): evidence proves the bug,
it must never leak live credentials — ours or the target's users'.
Redaction is pattern-based and conservative: it masks values, keeps
the shape of the evidence readable, and never invents replacements.
"""
from __future__ import annotations

import re

_PATTERNS: list[tuple[str, str]] = [
    # PEM private keys
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
     "[REDACTED-PRIVATE-KEY]"),
    # JWTs
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}", "[REDACTED-JWT]"),
    # Authorization / Cookie headers
    (r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"']+", r"\1[REDACTED]"),
    (r"(?i)(cookie\s*:\s*)[^\n]+", r"\1[REDACTED]"),
    (r"(?i)(set-cookie\s*:\s*)[^\n]+", r"\1[REDACTED]"),
    # AWS access keys + generic cloud keys
    (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED-AWS-KEY]"),
    (r"\bghp_[A-Za-z0-9]{30,}\b", "[REDACTED-GH-TOKEN]"),
    (r"\bsk-[A-Za-z0-9_-]{20,}\b", "[REDACTED-API-KEY]"),
    # key = value assignments for common secret names
    (r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|session[_-]?id)"
     r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)", r"\1\2[REDACTED]"),
    # session-ish cookies in URLs
    (r"(?i)([?&](?:session|sid|token|auth)=)[^&\s]+", r"\1[REDACTED]"),
]


def redact(text: str) -> str:
    out = text or ""
    for rx, repl in _PATTERNS:
        out = re.sub(rx, repl, out, flags=re.DOTALL if "PRIVATE KEY" in rx else 0)
    return out
