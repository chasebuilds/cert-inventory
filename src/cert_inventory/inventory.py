"""De-duplicated certificate inventory with sources, scan sightings, owners and chains."""

from __future__ import annotations

from dataclasses import dataclass, field

from .loaders import LoadError, LoadResult, Observation
from .owners import OwnerRules
from .x509 import Certificate


@dataclass
class Entry:
    cert: Certificate
    sources: list[str] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    owner: str = ""
    contact: str = ""
    owner_reason: str = ""

    @property
    def fp(self) -> str:
        return self.cert.sha256

    @property
    def hosts(self) -> list[str]:
        return sorted({o.host for o in self.observations})

    @property
    def endpoints(self) -> list[str]:
        return sorted({f"{o.host}:{o.port}" if o.port else o.host for o in self.observations})

    @property
    def is_leaf(self) -> bool:
        return not self.cert.is_ca


@dataclass
class Inventory:
    entries: dict[str, Entry] = field(default_factory=dict)
    errors: list[LoadError] = field(default_factory=list)
    unmatched: list[Observation] = field(default_factory=list)
    duplicates_merged: int = 0

    def __iter__(self):
        return iter(sorted(self.entries.values(), key=lambda e: (e.cert.not_after, e.fp)))

    def __len__(self) -> int:
        return len(self.entries)

    def find_issuer(self, entry: Entry) -> tuple[Entry | None, str]:
        """Find the issuing certificate inside the inventory: by AKI/SKI first, then by DN.

        Returns (issuer entry or None, method). Self-signed certificates return (None, "self-signed").
        """
        c = entry.cert
        if c.self_signed:
            return None, "self-signed"
        others = [e for e in self.entries.values() if e.fp != entry.fp]
        if c.aki:
            hits = [e for e in others if e.cert.ski == c.aki]
            if hits:
                return _prefer_ca(hits), "aki"
        hits = [e for e in others if e.cert.subject_der == c.issuer_der]
        if hits:
            return _prefer_ca(hits), "dn"
        return None, "missing"

    def chain(self, entry: Entry, limit: int = 10) -> tuple[list[Entry], bool]:
        """Walk issuers upward. Returns (chain starting at entry, complete?)."""
        out = [entry]
        seen = {entry.fp}
        cur = entry
        while len(out) < limit:
            issuer, how = self.find_issuer(cur)
            if issuer is None:
                return out, how == "self-signed"
            if issuer.fp in seen:
                return out, False
            out.append(issuer)
            seen.add(issuer.fp)
            cur = issuer
        return out, False


def _prefer_ca(hits: list[Entry]) -> Entry:
    return sorted(hits, key=lambda e: (not e.cert.is_ca, -e.cert.not_after.timestamp(), e.fp))[0]


def build_inventory(result: LoadResult, rules: OwnerRules | None = None) -> Inventory:
    inv = Inventory(errors=list(result.errors))
    for item in result.certs:
        fp = item.cert.sha256
        if fp in inv.entries:
            inv.duplicates_merged += 1
            if item.source not in inv.entries[fp].sources:
                inv.entries[fp].sources.append(item.source)
        else:
            inv.entries[fp] = Entry(item.cert, [item.source])
    by_sha1 = {e.cert.sha1: e for e in inv.entries.values()}
    for obs in result.observations:
        fp = obs.fingerprint
        if fp is None and obs.raw_fingerprint:
            raw = obs.raw_fingerprint
            if len(raw) == 64 and raw in inv.entries:
                fp = raw
            elif len(raw) == 40 and raw in by_sha1:
                fp = by_sha1[raw].fp
        if fp and fp in inv.entries:
            obs.fingerprint = fp
            inv.entries[fp].observations.append(obs)
        else:
            inv.unmatched.append(obs)
    rules = rules or OwnerRules()
    for e in inv.entries.values():
        e.owner, e.contact, e.owner_reason = rules.resolve(e.cert, e.hosts)
    return inv
