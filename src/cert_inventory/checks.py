"""Hygiene checks over an inventory. Each finding carries an id, severity, explanation and fix."""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .inventory import Entry, Inventory
from .owners import UNKNOWN

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

BR_URL = "https://cabforum.org/working-groups/server/baseline-requirements/requirements/"
RFC5280_URL = "https://www.rfc-editor.org/rfc/rfc5280"

# CA/Browser Forum Baseline Requirements section 6.3.2 (version 2.3.2, fetched 2026-12-05):
# maximum validity of a subscriber certificate by issuance date. notBefore stands in for issuance.
BR_MAX_VALIDITY = [
    (datetime(2026, 3, 15, tzinfo=timezone.utc), 398),
    (datetime(2027, 3, 15, tzinfo=timezone.utc), 200),
    (datetime(2029, 3, 15, tzinfo=timezone.utc), 100),
    (None, 47),
]


@dataclass(frozen=True)
class CheckInfo:
    id: str
    title: str
    severity: str
    explanation: str
    fix: str


CHECKS: dict[str, CheckInfo] = {c.id: c for c in [
    CheckInfo("expired", "Certificate has expired", "critical",
              "notAfter is in the past. Clients reject it and anything still serving it is down or warning users.",
              "Issue a replacement now, deploy it to every listed endpoint, then remove the old file."),
    CheckInfo("expiring-7d", "Expires within 7 days", "high",
              "Less than a week of validity left. There is little room for approval or deployment delays.",
              "Start renewal today and confirm the deploy path for every endpoint."),
    CheckInfo("expiring-30d", "Expires within 30 days", "medium",
              "Inside the usual renewal window.",
              "Renew and schedule the deployment before the 7-day mark."),
    CheckInfo("expiring-60d", "Expires within 60 days", "low",
              "Coming up. Good time to check the owner and the automation.",
              "Confirm the owner and that renewal is automated or ticketed."),
    CheckInfo("not-yet-valid", "Not yet valid", "medium",
              "notBefore is in the future. Clients will reject it until then, often a clock or staging mix-up.",
              "Check the issuing system's clock and that the right certificate was deployed."),
    CheckInfo("weak-rsa-key", "RSA key shorter than 2048 bits", "high",
              "RSA moduli under 2048 bits are below current minimums and are rejected by public CAs.",
              "Generate a new key (RSA 2048+ or ECDSA P-256) and reissue."),
    CheckInfo("weak-signature", "Weak signature hash (SHA-1 or MD5)", "high",
              "The certificate was signed with a hash that has practical collision attacks.",
              "Reissue with a SHA-256 (or stronger) signature."),
    CheckInfo("long-validity", "Validity longer than the CA/B Forum maximum", "medium",
              "The validity period exceeds the Baseline Requirements limit for a subscriber TLS certificate "
              "issued on that date (section 6.3.2). Publicly trusted clients may reject it; long lifetimes also "
              "slow down key rotation.",
              "Reissue with a validity inside the limit and automate renewal."),
    CheckInfo("missing-san", "No subjectAltName", "high",
              "A TLS leaf with no DNS or IP subjectAltName. Modern clients ignore the CN for name matching "
              "(RFC 5280 4.2.1.6 says identities go in subjectAltName).",
              "Reissue with every served hostname in subjectAltName."),
    CheckInfo("wildcard-sprawl", "Same wildcard on many hosts", "medium",
              "One wildcard name is served by many hosts, so one key compromise exposes all of them.",
              "Split into per-service certificates or narrow the wildcard; keep the key on fewer machines."),
    CheckInfo("duplicate-key", "Public key shared by several certificates", "medium",
              "Several distinct certificates carry the same public key, so the private key has been reused.",
              "Generate fresh keys for each certificate, especially across teams or environments."),
    CheckInfo("self-signed-leaf", "Self-signed leaf on a production endpoint", "high",
              "A production endpoint serves a self-signed certificate. Clients can only trust it by pinning or "
              "by turning verification off.",
              "Replace it with a certificate from your internal or public CA."),
    CheckInfo("incomplete-chain", "Issuer not found in the provided bundles", "medium",
              "No certificate in the inputs matches the leaf's issuer (by AKI/SKI, then issuer DN). "
              "Either the bundle is incomplete or the endpoint may be serving a broken chain.",
              "Add the intermediate to the bundle and to the server's chain file, then re-run."),
    CheckInfo("ca-as-leaf", "CA certificate served as an endpoint certificate", "high",
              "An endpoint presents a certificate with basicConstraints cA=TRUE as its own certificate.",
              "Deploy a proper leaf certificate; CA keys should never sit on a web server."),
    CheckInfo("missing-serverauth", "TLS endpoint certificate lacks serverAuth EKU", "high",
              "The certificate is served on a TLS endpoint but its extendedKeyUsage does not include serverAuth.",
              "Reissue with id-kp-serverAuth in extendedKeyUsage."),
    CheckInfo("no-eku", "TLS endpoint certificate has no extendedKeyUsage", "low",
              "No extendedKeyUsage extension. RFC 5280 treats that as unrestricted, but public TLS profiles "
              "require serverAuth to be present.",
              "Reissue with extendedKeyUsage serverAuth."),
    CheckInfo("unknown-owner", "No owner", "low",
              "No owner rule matched this leaf, so nobody gets the renewal reminder.",
              "Add a rule to the owners file (SAN, subject or host pattern)."),
]}


@dataclass
class Finding:
    check_id: str
    severity: str
    fingerprint: str
    name: str
    owner: str
    detail: str
    hosts: list[str] = field(default_factory=list)

    @property
    def info(self) -> CheckInfo:
        return CHECKS[self.check_id]

    def to_dict(self) -> dict:
        i = self.info
        return {"check": self.check_id, "severity": self.severity, "title": i.title, "name": self.name,
                "fingerprint": self.fingerprint, "owner": self.owner, "detail": self.detail,
                "hosts": self.hosts, "explanation": i.explanation, "fix": i.fix}


@dataclass
class CheckOptions:
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    wildcard_threshold: int = 5
    production_envs: tuple[str, ...] = ("production", "prod")


def days_left(entry: Entry, now: datetime) -> float:
    return (entry.cert.not_after - now).total_seconds() / 86400


def br_max_days(not_before: datetime) -> int:
    for cutoff, days in BR_MAX_VALIDITY:
        if cutoff is None or not_before < cutoff:
            return days
    return BR_MAX_VALIDITY[-1][1]


def validity_days(entry: Entry) -> int:
    # BR 6.3.2: a day is 86,400 seconds and any remainder counts as another day.
    return math.ceil(entry.cert.validity_seconds / 86400)


def is_tls_leaf(entry: Entry) -> bool:
    eku = entry.cert.eku
    return entry.is_leaf and (eku is None or "serverAuth" in eku or "anyExtendedKeyUsage" in eku)


def _f(check_id: str, e: Entry, detail: str) -> Finding:
    return Finding(check_id, CHECKS[check_id].severity, e.fp, e.cert.display_name, e.owner, detail, e.endpoints)


def run_checks(inv: Inventory, opts: CheckOptions | None = None) -> list[Finding]:
    opts = opts or CheckOptions()
    now = opts.now
    out: list[Finding] = []
    entries = list(inv)

    for e in entries:
        c = e.cert
        dl = days_left(e, now)
        if dl < 0:
            out.append(_f("expired", e, f"expired {math.ceil(-dl)} day(s) ago on {c.not_after:%Y-%m-%d}"))
        else:
            for cid, limit in (("expiring-7d", 7), ("expiring-30d", 30), ("expiring-60d", 60)):
                if dl <= limit:
                    out.append(_f(cid, e, f"{math.floor(dl)} day(s) left, notAfter {c.not_after:%Y-%m-%d %H:%M}Z"))
                    break
        if c.not_before > now:
            out.append(_f("not-yet-valid", e, f"valid from {c.not_before:%Y-%m-%d %H:%M}Z"))
        if c.key_algorithm in ("RSA", "RSA-PSS") and c.key_bits is not None and c.key_bits < 2048:
            out.append(_f("weak-rsa-key", e, f"RSA {c.key_bits}-bit"))
        if c.weak_signature:
            f = _f("weak-signature", e, c.signature_algorithm)
            if c.self_signed and c.is_ca:
                # Root signatures are not relied on by path validation; still worth knowing.
                f.severity = "low"
                f.detail += " (self-signed root: the signature itself is not used for trust)"
            out.append(f)
        if is_tls_leaf(e):
            limit = br_max_days(c.not_before)
            vd = validity_days(e)
            if vd > limit:
                out.append(_f("long-validity", e,
                              f"{vd} days; limit for issuance on {c.not_before:%Y-%m-%d} is {limit} days"))
        if e.is_leaf and not c.san_dns and not c.san_ip:
            out.append(_f("missing-san", e, f"subject {c.subject_str or '(empty)'}"))
        if e.is_leaf and c.self_signed and any(o.env in opts.production_envs for o in e.observations):
            prod = sorted({o.host for o in e.observations if o.env in opts.production_envs})
            out.append(_f("self-signed-leaf", e, "served on " + ", ".join(prod)))
        if e.is_leaf and not c.self_signed:
            issuer, _how = inv.find_issuer(e)
            if issuer is None:
                hint = f" (AKI {c.aki[:16]}...)" if c.aki else ""
                out.append(_f("incomplete-chain", e, f"issuer {c.issuer_str}{hint} not in inputs"))
        if c.is_ca and e.observations:
            out.append(_f("ca-as-leaf", e, "served on " + ", ".join(e.endpoints)))
        if e.is_leaf and e.observations:
            if c.eku is None:
                out.append(_f("no-eku", e, "no extendedKeyUsage extension"))
            elif "serverAuth" not in c.eku and "anyExtendedKeyUsage" not in c.eku:
                out.append(_f("missing-serverauth", e, "EKU: " + ", ".join(c.eku)))
        if e.is_leaf and e.owner == UNKNOWN:
            out.append(_f("unknown-owner", e, "no owner rule matched"))

    wild_hosts: dict[str, set[str]] = defaultdict(set)
    wild_entries: dict[str, list[Entry]] = defaultdict(list)
    for e in entries:
        for name in e.cert.san_dns:
            if name.startswith("*."):
                wild_hosts[name.lower()].update(e.hosts)
                wild_entries[name.lower()].append(e)
    for name, hosts in sorted(wild_hosts.items()):
        if len(hosts) >= opts.wildcard_threshold:
            for e in wild_entries[name]:
                out.append(_f("wildcard-sprawl", e,
                              f"{name} seen on {len(hosts)} hosts (threshold {opts.wildcard_threshold})"))

    by_key: dict[str, list[Entry]] = defaultdict(list)
    for e in entries:
        by_key[e.cert.spki_sha256].append(e)
    for key, group in sorted(by_key.items()):
        if len(group) > 1:
            names = sorted({g.cert.display_name for g in group})
            for e in group:
                out.append(_f("duplicate-key", e,
                              f"key {key[:16]}... shared by {len(group)} certificates: {', '.join(names)}"))

    out.sort(key=lambda f: (SEV_RANK[f.severity], f.check_id, f.name, f.fingerprint))
    return out


def severity_at_least(findings: list[Finding], threshold: str) -> list[Finding]:
    return [f for f in findings if SEV_RANK[f.severity] <= SEV_RANK[threshold]]
