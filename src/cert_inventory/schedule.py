"""Expiry calendar (week or month buckets) and ICS renewal reminders (RFC 5545)."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta

from .inventory import Entry, Inventory


@dataclass
class Bucket:
    key: str
    label: str
    entries: list[Entry]


def bucket_key(dt: datetime, by: str) -> tuple[str, str]:
    if by == "week":
        y, w, _ = dt.isocalendar()
        monday = (dt - timedelta(days=dt.weekday())).date()
        return f"{y}-W{w:02d}", f"{y}-W{w:02d} (week of {monday:%b %d})"
    if by == "month":
        return f"{dt:%Y-%m}", f"{dt:%B %Y}"
    raise ValueError("by must be 'week' or 'month'")


def expiry_calendar(inv: Inventory, now: datetime, by: str = "month", horizon_days: int = 365,
                    include_expired: bool = True) -> list[Bucket]:
    """Group certificates by when they expire. Expired ones go into one leading bucket."""
    end = now + timedelta(days=horizon_days)
    buckets: OrderedDict[str, Bucket] = OrderedDict()
    expired = [e for e in inv if e.cert.not_after < now]
    if include_expired and expired:
        buckets["expired"] = Bucket("expired", "Already expired", expired)
    for e in inv:
        na = e.cert.not_after
        if na < now or na > end:
            continue
        key, label = bucket_key(na, by)
        buckets.setdefault(key, Bucket(key, label, [])).entries.append(e)
    return list(buckets.values())


def _ics_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\r\n", "\\n").replace("\n", "\\n")


def _fold(line: str) -> list[str]:
    """Fold to 75 octets per RFC 5545 3.1 without splitting a UTF-8 character."""
    out: list[str] = []
    cur = ""
    for ch in line:
        if len((cur + ch).encode("utf-8")) > 75:
            out.append(cur)
            cur = " " + ch
        else:
            cur += ch
    out.append(cur)
    return out


def to_ics(inv: Inventory, now: datetime, lead_days: int = 30, horizon_days: int = 365,
           only_leaves: bool = False) -> str:
    """One all-day VEVENT per certificate on its renew-by date, with a 7-day display alarm."""
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//chasebuilds//cert-inventory//EN",
             "CALSCALE:GREGORIAN", "METHOD:PUBLISH", "X-WR-CALNAME:Certificate renewals"]
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    end = now + timedelta(days=horizon_days)
    for e in inv:
        c = e.cert
        if c.not_after > end or (only_leaves and not e.is_leaf):
            continue
        renew = max((c.not_after - timedelta(days=lead_days)).date(), now.date())
        summary = f"Renew {c.display_name} ({e.owner or 'unknown owner'})"
        desc = (f"Expires {c.not_after:%Y-%m-%d %H:%M}Z. Owner: {e.owner}. "
                f"Endpoints: {', '.join(e.endpoints) or 'none seen'}. Subject: {c.subject_str}. "
                f"Issuer: {c.issuer_str}. SHA-256: {e.fp}")
        event = [
            "BEGIN:VEVENT",
            f"UID:{e.fp[:32]}-renew@cert-inventory.invalid",
            f"DTSTAMP:{stamp}",
            f"DTSTART;VALUE=DATE:{renew:%Y%m%d}",
            f"DTEND;VALUE=DATE:{renew + timedelta(days=1):%Y%m%d}",
            f"SUMMARY:{_ics_escape(summary)}",
            f"DESCRIPTION:{_ics_escape(desc)}",
            "CATEGORIES:certificate,renewal",
            "TRANSP:TRANSPARENT",
            "BEGIN:VALARM",
            "ACTION:DISPLAY",
            f"DESCRIPTION:{_ics_escape(summary)}",
            "TRIGGER:-P7D",
            "END:VALARM",
            "END:VEVENT",
        ]
        lines.extend(event)
    lines.append("END:VCALENDAR")
    return "".join(part + "\r\n" for line in lines for part in _fold(line))
