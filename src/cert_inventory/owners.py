"""Owner mapping: match certificates to teams with glob rules.

Rules file (TOML or JSON, same shape)::

    [[rule]]
    owner = "payments"
    contact = "payments-oncall@corp.example"
    san = ["*.pay.example", "pay.example"]   # any SAN DNS name or IP
    subject = ["*O=Example Payments*"]       # subject DN string
    host = ["pay-*.example"]                 # any host seen in the scan

The first rule with any matching pattern wins. Matching is case-insensitive
``fnmatch`` (``*`` and ``?``); ``*`` also crosses dots.
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from .x509 import Certificate

UNKNOWN = "(unknown)"


@dataclass
class Rule:
    owner: str
    contact: str = ""
    san: list[str] = field(default_factory=list)
    subject: list[str] = field(default_factory=list)
    host: list[str] = field(default_factory=list)

    def matches(self, cert: Certificate, hosts: list[str]) -> str | None:
        """Return a short reason when the rule matches, else None."""
        for pat in self.san:
            for name in cert.san_dns + cert.san_ip:
                if fnmatchcase(name.lower(), pat.lower()):
                    return f"SAN {name} ~ {pat}"
        for pat in self.subject:
            if fnmatchcase(cert.subject_str.lower(), pat.lower()):
                return f"subject ~ {pat}"
        for pat in self.host:
            for h in hosts:
                if fnmatchcase(h.lower(), pat.lower()):
                    return f"host {h} ~ {pat}"
        return None


@dataclass
class OwnerRules:
    rules: list[Rule] = field(default_factory=list)

    def resolve(self, cert: Certificate, hosts: list[str]) -> tuple[str, str, str]:
        """Return (owner, contact, reason)."""
        for r in self.rules:
            why = r.matches(cert, hosts)
            if why:
                return r.owner, r.contact, why
        return UNKNOWN, "", "no rule matched"

    def contact_for(self, owner: str) -> str:
        return next((r.contact for r in self.rules if r.owner == owner and r.contact), "")


def _as_list(v: object) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return list(v)
    raise ValueError(f"expected a string or list of strings, got {v!r}")


def rules_from_dict(data: dict) -> OwnerRules:
    raw = data.get("rule", data.get("rules", []))
    if not isinstance(raw, list):
        raise ValueError("'rule' must be a list of tables")
    rules = []
    for i, r in enumerate(raw, start=1):
        if not isinstance(r, dict) or not r.get("owner"):
            raise ValueError(f"rule {i} needs an 'owner'")
        rules.append(Rule(owner=str(r["owner"]), contact=str(r.get("contact", "")),
                          san=_as_list(r.get("san")), subject=_as_list(r.get("subject")),
                          host=_as_list(r.get("host"))))
    return OwnerRules(rules)


def load_rules(path: str | Path | None) -> OwnerRules:
    if not path:
        return OwnerRules()
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig")
    data = json.loads(text) if p.suffix.lower() == ".json" else tomllib.loads(text)
    return rules_from_dict(data)
