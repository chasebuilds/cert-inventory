"""Plain output formats: dict/JSON, text, CSV and Markdown."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime

from . import __version__
from .checks import SEVERITIES, Finding, days_left
from .inventory import Entry, Inventory
from .schedule import expiry_calendar


def cert_dict(inv: Inventory, e: Entry, now: datetime) -> dict:
    c = e.cert
    chain, complete = inv.chain(e)
    return {
        "fingerprint": e.fp, "name": c.display_name, "subject": c.subject_str, "issuer": c.issuer_str,
        "serial": c.serial_hex, "version": c.version,
        "not_before": c.not_before.isoformat(), "not_after": c.not_after.isoformat(),
        "days_left": round(days_left(e, now), 1),
        "key_algorithm": c.key_algorithm, "key_bits": c.key_bits, "key_curve": c.key_curve,
        "spki_sha256": c.spki_sha256, "signature_algorithm": c.signature_algorithm,
        "san_dns": c.san_dns, "san_ip": c.san_ip, "is_ca": c.is_ca, "self_signed": c.self_signed,
        "key_usage": c.key_usage, "eku": c.eku, "ski": c.ski, "aki": c.aki,
        "crl_urls": c.crl_urls, "ocsp_urls": c.ocsp_urls, "ca_issuer_urls": c.ca_issuer_urls,
        "sources": e.sources, "endpoints": e.endpoints, "owner": e.owner, "contact": e.contact,
        "owner_reason": e.owner_reason,
        "chain": [x.cert.display_name for x in chain], "chain_complete": complete,
    }


def build_report(inv: Inventory, findings: list[Finding], now: datetime) -> dict:
    sev = Counter(f.severity for f in findings)
    owners: dict[str, dict] = {}
    for e in inv:
        o = owners.setdefault(e.owner, {"owner": e.owner, "contact": e.contact, "certificates": 0, "findings": 0,
                                        "next_expiry": None})
        o["certificates"] += 1
        if e.cert.not_after >= now and (o["next_expiry"] is None or e.cert.not_after.isoformat() < o["next_expiry"]):
            o["next_expiry"] = e.cert.not_after.isoformat()
        if e.contact and not o["contact"]:
            o["contact"] = e.contact
    for f in findings:
        owners.setdefault(f.owner, {"owner": f.owner, "contact": "", "certificates": 0, "findings": 0,
                                    "next_expiry": None})["findings"] += 1
    leaves = sum(1 for e in inv if e.is_leaf)
    return {
        "tool": "cert-inventory", "version": __version__, "generated": now.isoformat(),
        "summary": {
            "certificates": len(inv), "leaves": leaves, "cas": len(inv) - leaves,
            "duplicates_merged": inv.duplicates_merged,
            "endpoints": len({ep for e in inv for ep in e.endpoints}),
            "expired": sum(1 for e in inv if e.cert.not_after < now),
            "expiring_30d": sum(1 for e in inv if 0 <= days_left(e, now) <= 30),
            "findings": len(findings),
            "by_severity": {s: sev.get(s, 0) for s in SEVERITIES},
            "by_check": dict(sorted(Counter(f.check_id for f in findings).items())),
            "unmatched_observations": len(inv.unmatched), "load_errors": len(inv.errors),
        },
        "owners": sorted(owners.values(), key=lambda o: (o["owner"] == "(unknown)", o["owner"])),
        "certificates": [cert_dict(inv, e, now) for e in inv],
        "findings": [f.to_dict() for f in findings],
        "calendar": {
            "month": [{"key": b.key, "label": b.label, "certificates": [x.fp for x in b.entries]}
                      for b in expiry_calendar(inv, now, "month", 365)],
            "week": [{"key": b.key, "label": b.label, "certificates": [x.fp for x in b.entries]}
                     for b in expiry_calendar(inv, now, "week", 120)],
        },
        "unmatched_observations": [{"host": o.host, "port": o.port, "fingerprint": o.raw_fingerprint,
                                    "row": o.row} for o in inv.unmatched],
        "errors": [{"source": x.source, "message": x.message} for x in inv.errors],
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=False) + "\n"


def findings_text(report: dict) -> str:
    s = report["summary"]
    lines = [f"cert-inventory {report['version']}  generated {report['generated'][:16]}Z",
             f"{s['certificates']} certificates ({s['leaves']} leaf, {s['cas']} CA), {s['endpoints']} endpoints, "
             f"{s['expired']} expired, {s['expiring_30d']} expiring within 30 days",
             "findings: " + ", ".join(f"{k} {v}" for k, v in s["by_severity"].items() if v) if s["findings"]
             else "findings: none", ""]
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper():8}] {f['check']:18} {f['name']}  [owner: {f['owner']}]")
        lines.append(f"           {f['detail']}")
        lines.append(f"           fix: {f['fix']}")
    if report["errors"]:
        lines += ["", "input notes:"] + [f"  {e['source']}: {e['message']}" for e in report["errors"]]
    if report["unmatched_observations"]:
        lines += ["", "scan rows that match no certificate in the inputs:"]
        lines += [f"  row {u['row']}: {u['host']}:{u['port']} fp {u['fingerprint']}" for u in report["unmatched_observations"]]
    return "\n".join(lines) + "\n"


def inventory_text(report: dict) -> str:
    lines = [f"{'expires':10}  {'days':>6}  {'name':32}  {'key':10}  {'owner':14}  endpoints"]
    for c in report["certificates"]:
        key = f"{c['key_algorithm']} {c['key_bits'] or ''}".strip()
        lines.append(f"{c['not_after'][:10]}  {c['days_left']:>6.0f}  {c['name'][:32]:32}  {key[:10]:10}  "
                     f"{c['owner'][:14]:14}  {', '.join(c['endpoints']) or '-'}")
    s = report["summary"]
    lines.append(f"\n{s['certificates']} unique certificates ({s['duplicates_merged']} duplicate copies merged), "
                 f"{s['load_errors']} input notes")
    return "\n".join(lines) + "\n"


def _csv(rows: list[dict], cols: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: "; ".join(map(str, v)) if isinstance(v, list) else v for k, v in r.items()})
    return buf.getvalue()


def findings_csv(report: dict) -> str:
    return _csv(report["findings"], ["severity", "check", "name", "owner", "detail", "hosts", "fingerprint", "fix"])


def inventory_csv(report: dict) -> str:
    return _csv(report["certificates"], ["fingerprint", "name", "subject", "issuer", "serial", "not_before",
                                         "not_after", "days_left", "key_algorithm", "key_bits", "key_curve",
                                         "signature_algorithm", "san_dns", "san_ip", "is_ca", "self_signed",
                                         "owner", "endpoints", "sources"])


def _md(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def findings_markdown(report: dict) -> str:
    s = report["summary"]
    lines = ["# Certificate hygiene report", "",
             f"Generated {report['generated'][:16]}Z. {s['certificates']} certificates, {s['endpoints']} endpoints, "
             f"{s['findings']} findings.", "",
             "| Severity | Count |", "|---|---:|"]
    lines += [f"| {k} | {v} |" for k, v in s["by_severity"].items()]
    lines += ["", "## Findings", "", "| Severity | Check | Certificate | Owner | Detail | Fix |", "|---|---|---|---|---|---|"]
    lines += [f"| {f['severity']} | `{f['check']}` | {_md(f['name'])} | {_md(f['owner'])} | {_md(f['detail'])} | "
              f"{_md(f['fix'])} |" for f in report["findings"]]
    lines += ["", "## Inventory", "", "| Name | Expires | Days | Key | Owner | Endpoints |", "|---|---|---:|---|---|---|"]
    lines += [f"| {_md(c['name'])} | {c['not_after'][:10]} | {c['days_left']:.0f} | {c['key_algorithm']} "
              f"{c['key_bits'] or ''} | {_md(c['owner'])} | {_md(', '.join(c['endpoints']) or '-')} |"
              for c in report["certificates"]]
    return "\n".join(lines) + "\n"


def calendar_text(buckets: list, now: datetime) -> str:
    lines = []
    for b in buckets:
        lines.append(f"{b.label}  ({len(b.entries)})")
        for e in b.entries:
            lines.append(f"  {e.cert.not_after:%Y-%m-%d}  {days_left(e, now):>5.0f}d  {e.cert.display_name}  [{e.owner}]")
    return ("\n".join(lines) or "nothing expires in the horizon") + "\n"


def calendar_markdown(buckets: list, now: datetime) -> str:
    lines = ["# Certificate expiry calendar", ""]
    for b in buckets:
        lines += [f"## {b.label}", "", "| Expires | Days | Certificate | Owner |", "|---|---:|---|---|"]
        lines += [f"| {e.cert.not_after:%Y-%m-%d} | {days_left(e, now):.0f} | {_md(e.cert.display_name)} | {_md(e.owner)} |"
                  for e in b.entries]
        lines.append("")
    return "\n".join(lines)


def owners_text(report: dict) -> str:
    lines = [f"{'owner':20}  {'certs':>5}  {'findings':>8}  {'next expiry':12}  contact"]
    for o in report["owners"]:
        lines.append(f"{o['owner'][:20]:20}  {o['certificates']:>5}  {o['findings']:>8}  "
                     f"{(o['next_expiry'] or '-')[:10]:12}  {o['contact'] or '-'}")
    return "\n".join(lines) + "\n"
