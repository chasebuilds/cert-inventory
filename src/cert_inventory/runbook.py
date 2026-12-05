"""Per-owner renewal runbooks in Markdown."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from .checks import CHECKS, SEV_RANK, Finding, days_left
from .inventory import Inventory


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def owner_slug(owner: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", owner.lower()).strip("-") or "unknown"


def runbook_markdown(inv: Inventory, findings: list[Finding], owner: str, now: datetime,
                     contact: str = "") -> str:
    entries = [e for e in inv if e.owner == owner]
    by_fp: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_fp[f.fingerprint].append(f)
    lines = [f"# Certificate renewal runbook: {owner}", "",
             f"Generated {now:%Y-%m-%d %H:%M}Z by cert-inventory from exported files. "
             "Nothing was fetched from the network.", ""]
    if contact:
        lines += [f"Contact: {contact}", ""]
    lines += [f"Certificates owned: {len(entries)}", "",
              "| Name | Expires | Days left | Endpoints | Issuer | Findings |",
              "|---|---|---:|---|---|---|"]
    for e in entries:
        fs = sorted(by_fp.get(e.fp, []), key=lambda f: SEV_RANK[f.severity])
        lines.append(f"| {_md(e.cert.display_name)} | {e.cert.not_after:%Y-%m-%d} | {days_left(e, now):.0f} | "
                     f"{_md(', '.join(e.endpoints) or '-')} | {_md(e.cert.issuer_str)} | "
                     f"{_md(', '.join(f.check_id for f in fs) or 'none')} |")
    lines += ["", "## Steps per certificate", ""]
    for e in entries:
        c = e.cert
        fs = sorted(by_fp.get(e.fp, []), key=lambda f: SEV_RANK[f.severity])
        lines += [f"### {c.display_name}", "",
                  f"- SHA-256: `{e.fp}`",
                  f"- Serial: `{c.serial_hex}`",
                  f"- Valid: {c.not_before:%Y-%m-%d} to {c.not_after:%Y-%m-%d}",
                  f"- Key: {c.key_algorithm} {c.key_bits or '?'}{' ' + c.key_curve if c.key_curve else ''}",
                  f"- SAN: {', '.join(c.san_dns + c.san_ip) or 'none'}",
                  f"- Found in: {', '.join(e.sources)}",
                  f"- Served on: {', '.join(e.endpoints) or 'not seen in scans'}",
                  f"- Owner rule: {e.owner_reason}", ""]
        if fs:
            lines.append("Findings:")
            lines.append("")
            for f in fs:
                lines.append(f"- **{f.severity}** `{f.check_id}`: {f.detail}. Fix: {CHECKS[f.check_id].fix}")
            lines.append("")
        lines += ["Renewal:", "",
                  "1. Generate a new key pair on the target system (do not reuse the old key).",
                  f"2. Request a certificate with the same names: {', '.join(c.san_dns + c.san_ip) or c.subject_str}.",
                  f"3. Deploy it with its intermediate chain to: {', '.join(e.endpoints) or 'every system that uses it'}.",
                  "4. Re-export and re-run `cert-inventory check` to confirm the new fingerprint is served.",
                  "5. Remove the old certificate and key files.", ""]
    return "\n".join(lines)


def write_runbooks(inv: Inventory, findings: list[Finding], out_dir: str | Path, now: datetime,
                   contacts: dict[str, str] | None = None) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    contacts = contacts or {}
    written = []
    for owner in sorted({e.owner for e in inv}):
        p = out / f"runbook-{owner_slug(owner)}.md"
        p.write_text(runbook_markdown(inv, findings, owner, now, contacts.get(owner, "")),
                     encoding="utf-8", newline="\n")
        written.append(p)
    return written
