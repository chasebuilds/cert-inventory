"""Command line: scan, check, calendar, owners, runbook, demo."""

from __future__ import annotations

import argparse
import csv
import io
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .checks import SEVERITIES, CheckOptions, run_checks, severity_at_least
from .demo import write_demo
from .html_report import render_html
from .inventory import Inventory, build_inventory
from .loaders import LoadResult, load_files, load_scan_csv
from .owners import load_rules
from .report import (
    build_report,
    calendar_markdown,
    calendar_text,
    findings_csv,
    findings_markdown,
    findings_text,
    inventory_csv,
    inventory_text,
    owners_text,
    to_json,
)
from .runbook import runbook_markdown, write_runbooks
from .schedule import expiry_calendar, to_ics


def parse_now(s: str | None) -> datetime:
    if not s:
        return datetime.now(timezone.utc).replace(microsecond=0)
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _load(args: argparse.Namespace) -> Inventory:
    result = LoadResult()
    if args.paths:
        load_files(args.paths, result)
    for scan in args.scan_csv or []:
        load_scan_csv(scan, result)
    if not args.paths and not args.scan_csv:
        raise SystemExit("cert-inventory: give certificate files or folders, or --scan-csv (nothing is read by default)")
    return build_inventory(result, load_rules(args.owners))


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _common(p: argparse.ArgumentParser, formats: list[str]) -> None:
    p.add_argument("paths", nargs="*", help="PEM/DER/P7B files or folders (searched for .pem .crt .cer .der .p7b .p7c)")
    p.add_argument("--scan-csv", action="append", metavar="CSV", help="scan export: host,port,pem|fingerprint,observed[,env]")
    p.add_argument("--owners", metavar="FILE", help="owner rules (TOML or JSON)")
    p.add_argument("--now", metavar="ISO", help="evaluate as of this UTC time (default: now)")
    p.add_argument("--format", choices=formats, default="text")
    p.add_argument("-o", "--output", metavar="FILE", help="write to a file instead of stdout")


def cmd_scan(args: argparse.Namespace) -> int:
    inv = _load(args)
    report = build_report(inv, [], parse_now(args.now))
    fmt = args.format
    text = (to_json({k: report[k] for k in ("tool", "version", "generated", "summary", "certificates",
                                           "unmatched_observations", "errors")}) if fmt == "json"
            else inventory_csv(report) if fmt == "csv" else inventory_text(report))
    _emit(text, args.output)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    now = parse_now(args.now)
    inv = _load(args)
    findings = run_checks(inv, CheckOptions(now=now, wildcard_threshold=args.wildcard_threshold))
    if args.min_severity:
        findings = severity_at_least(findings, args.min_severity)
    report = build_report(inv, findings, now)
    text = {"json": to_json, "csv": findings_csv, "md": findings_markdown, "html": render_html,
            "text": findings_text}[args.format](report)
    _emit(text, args.output)
    if args.fail_on and severity_at_least(findings, args.fail_on):
        return 1
    return 0


def cmd_calendar(args: argparse.Namespace) -> int:
    now = parse_now(args.now)
    inv = _load(args)
    buckets = expiry_calendar(inv, now, args.by, args.horizon)
    if args.ics:
        Path(args.ics).write_text(to_ics(inv, now, args.lead_days, args.horizon), encoding="utf-8", newline="")
        print(f"wrote {args.ics}", file=sys.stderr)
    if args.format == "json":
        text = to_json({"by": args.by, "generated": now.isoformat(), "buckets": [
            {"key": b.key, "label": b.label, "certificates": [
                {"name": e.cert.display_name, "not_after": e.cert.not_after.isoformat(), "owner": e.owner,
                 "fingerprint": e.fp} for e in b.entries]} for b in buckets]})
    elif args.format == "md":
        text = calendar_markdown(buckets, now)
    else:
        text = calendar_text(buckets, now)
    _emit(text, args.output)
    return 0


def cmd_owners(args: argparse.Namespace) -> int:
    now = parse_now(args.now)
    inv = _load(args)
    report = build_report(inv, run_checks(inv, CheckOptions(now=now)), now)
    if args.format == "json":
        text = to_json({"owners": report["owners"]})
    elif args.format == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["owner", "contact", "certificates", "findings", "next_expiry"],
                           lineterminator="\n")
        w.writeheader()
        w.writerows(report["owners"])
        text = buf.getvalue()
    else:
        text = owners_text(report)
    _emit(text, args.output)
    return 0


def cmd_runbook(args: argparse.Namespace) -> int:
    now = parse_now(args.now)
    inv = _load(args)
    findings = run_checks(inv, CheckOptions(now=now))
    rules = load_rules(args.owners)
    contacts = {r.owner: r.contact for r in rules.rules if r.contact}
    if args.owner:
        _emit(runbook_markdown(inv, findings, args.owner, now, contacts.get(args.owner, "")), args.output)
        return 0
    out_dir = args.out_dir or "runbooks"
    for p in write_runbooks(inv, findings, out_dir, now, contacts):
        print(f"wrote {p.as_posix()}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    now = parse_now(args.now)
    out = Path(args.out_dir)
    write_demo(out, now)
    result = load_files([out / "bundles"])
    load_scan_csv(out / "scan.csv", result)
    rules = load_rules(out / "owners.toml")
    inv = build_inventory(result, rules)
    findings = run_checks(inv, CheckOptions(now=now))
    report = build_report(inv, findings, now)
    (out / "report.html").write_text(render_html(report), encoding="utf-8", newline="\n")
    (out / "report.json").write_text(to_json(report), encoding="utf-8", newline="\n")
    (out / "report.md").write_text(findings_markdown(report), encoding="utf-8", newline="\n")
    (out / "renewals.ics").write_text(to_ics(inv, now), encoding="utf-8", newline="")
    write_runbooks(inv, findings, out / "runbooks", now, {r.owner: r.contact for r in rules.rules})
    sys.stdout.write(findings_text(report))
    print(f"\ndemo written to {out.as_posix()}/ (report.html, report.json, report.md, renewals.ics, runbooks/)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cert-inventory",
                                 description="Offline certificate inventory and hygiene report from exported files. "
                                             "Reads only the files you name; never connects to any host.")
    ap.add_argument("--version", action="version", version=f"cert-inventory {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="parse files and list the de-duplicated inventory")
    _common(p, ["text", "json", "csv"])
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("check", help="run hygiene checks")
    _common(p, ["text", "json", "csv", "md", "html"])
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any finding is at or above this severity")
    p.add_argument("--min-severity", choices=SEVERITIES, help="only report findings at or above this severity")
    p.add_argument("--wildcard-threshold", type=int, default=5, help="hosts per wildcard before flagging (default 5)")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("calendar", help="expiry calendar by week or month, optional ICS export")
    _common(p, ["text", "json", "md"])
    p.add_argument("--by", choices=["week", "month"], default="month")
    p.add_argument("--horizon", type=int, default=365, help="days ahead to include (default 365)")
    p.add_argument("--ics", metavar="FILE", help="also write renewal reminders as an .ics file")
    p.add_argument("--lead-days", type=int, default=30, help="reminder this many days before expiry (default 30)")
    p.set_defaults(func=cmd_calendar)

    p = sub.add_parser("owners", help="certificates and findings per owner")
    _common(p, ["text", "json", "csv"])
    p.set_defaults(func=cmd_owners)

    p = sub.add_parser("runbook", help="Markdown renewal runbook per owner")
    _common(p, ["text"])
    p.add_argument("--out-dir", metavar="DIR", help="folder for runbook-<owner>.md files (default ./runbooks)")
    p.add_argument("--owner", help="print one owner's runbook instead of writing files")
    p.set_defaults(func=cmd_runbook)

    p = sub.add_parser("demo", help="generate a synthetic fleet and every report")
    p.add_argument("--out-dir", default="cert-inventory-demo", metavar="DIR")
    p.add_argument("--now", metavar="ISO", help="pretend it is this UTC time")
    p.set_defaults(func=cmd_demo)
    return ap


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except (ValueError, OSError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"cert-inventory: {exc}", file=sys.stderr)
        return 2
