"""Scope guard: the first and last word on what may be touched.

A scope file is JSON:
{
  "program": "Example Bounty",
  "allow": ["example.com", "*.example.com", "203.0.113.0/24"],
  "deny":  ["admin.example.com"],
  "max_rate_per_min": 45
}

Matching rules:
- "example.com" matches the apex and any subdomain.
- "*.example.com" matches subdomains only.
- CIDR entries match IPs inside the range.
- Deny always wins over allow.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from urllib.parse import urlparse


def _host_of(target: str) -> str:
    t = target.strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    return t.split("/")[0].split(":")[0].lower()


@dataclass
class Scope:
    program: str = "unnamed"
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    max_rate_per_min: int = 45

    @classmethod
    def load(cls, path: str) -> "Scope":
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        return cls(
            program=raw.get("program", "unnamed"),
            allow=[str(x).lower() for x in raw.get("allow", [])],
            deny=[str(x).lower() for x in raw.get("deny", [])],
            max_rate_per_min=int(raw.get("max_rate_per_min", 45)),
        )

    def _matches(self, host: str, pattern: str) -> bool:
        if "/" in pattern:  # CIDR
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False)
            except ValueError:
                return False
        if pattern.startswith("*."):
            return host.endswith("." + pattern[2:])
        return host == pattern or host.endswith("." + pattern)

    def check(self, target: str) -> tuple[bool, str]:
        """Return (allowed, reason). Fail closed on anything unclear."""
        host = _host_of(target)
        if not host:
            return False, "empty or unparseable target"
        for pat in self.deny:
            if self._matches(host, pat):
                return False, f"{host} is explicitly denied by scope ({pat})"
        for pat in self.allow:
            if self._matches(host, pat):
                return True, f"{host} allowed by {pat}"
        return False, f"{host} is not in scope for program '{self.program}'"

    def require(self, target: str) -> None:
        ok, reason = self.check(target)
        if not ok:
            raise PermissionError(f"SCOPE REFUSAL: {reason}")
