import csv
import io
import json
import re

from cert_inventory.checks import CheckOptions, run_checks
from cert_inventory.html_report import render_html
from cert_inventory.report import (
    build_report,
    findings_csv,
    findings_markdown,
    findings_text,
    inventory_csv,
    inventory_text,
)
from cert_inventory.runbook import owner_slug, runbook_markdown, write_runbooks
from cert_inventory.schedule import _fold, bucket_key, expiry_calendar, to_ics

from .conftest import NOW, days, inventory, leaf_spec, root_spec


def fleet():
    root = root_spec("Test CA")
    specs = [leaf_spec("a.t.example", issuer=root, na=-3), leaf_spec("b.t.example", issuer=root, na=10),
             leaf_spec("c.t.example", issuer=root, na=40), leaf_spec("d.t.example", issuer=root, na=400, nb=-1), root]
    return inventory(specs, [("a.t.example", 0), ("b.t.example", 1)])


def test_month_buckets_and_expired_bucket():
    b = expiry_calendar(fleet(), NOW, "month", 365)
    assert b[0].key == "expired" and [e.cert.common_name for e in b[0].entries] == ["a.t.example"]
    keys = [x.key for x in b[1:]]
    assert keys == ["2026-12", "2027-01"]  # d expires past the horizon, root far later
    assert b[1].label == "December 2026"


def test_week_buckets():
    b = expiry_calendar(fleet(), NOW, "week", 60, include_expired=False)
    assert [x.key for x in b] == ["2026-W50", "2027-W01"]
    assert bucket_key(NOW, "week")[0] == "2026-W49"


def test_bad_bucket_kind():
    import pytest
    with pytest.raises(ValueError):
        bucket_key(NOW, "year")


def ics_lines(text):
    assert text.endswith("\r\n")
    raw = text.split("\r\n")[:-1]
    for line in raw:
        assert len(line.encode("utf-8")) <= 75
    unfolded = []
    for line in raw:
        if line.startswith(" "):
            unfolded[-1] += line[1:]
        else:
            unfolded.append(line)
    return unfolded


def test_ics_structure_and_dates():
    text = to_ics(fleet(), NOW, lead_days=30, horizon_days=365)
    lines = ics_lines(text)
    assert lines[0] == "BEGIN:VCALENDAR" and lines[-1] == "END:VCALENDAR"
    assert lines.count("BEGIN:VEVENT") == lines.count("END:VEVENT") == 3
    assert lines.count("BEGIN:VALARM") == 3 and "VERSION:2.0" in lines
    starts = [x for x in lines if x.startswith("DTSTART;VALUE=DATE:")]
    # c expires in 40 days, reminder 30 days earlier; already-expired a and 10-day b clamp to today
    assert sorted(starts) == ["DTSTART;VALUE=DATE:20261201", "DTSTART;VALUE=DATE:20261201", "DTSTART;VALUE=DATE:20261211"]
    uids = [x for x in lines if x.startswith("UID:")]
    assert len(set(uids)) == 3
    assert all(re.fullmatch(r"DTSTAMP:\d{8}T\d{6}Z", x) for x in lines if x.startswith("DTSTAMP"))


def test_ics_escaping_and_folding():
    inv = inventory([leaf_spec("x,y;z.t.example", dns=["a.t.example"])])
    lines = ics_lines(to_ics(inv, NOW))
    summary = next(x for x in lines if x.startswith("SUMMARY:"))
    assert "x\\,y\\;z.t.example" in summary
    folded = _fold("DESCRIPTION:" + "\u00e9" * 80)
    assert all(len(p.encode()) <= 75 for p in folded) and "".join(p.lstrip(" ") for p in folded).count("\u00e9") == 80


def report_for(inv):
    return build_report(inv, run_checks(inv, CheckOptions(now=NOW)), NOW)


def test_report_dict_and_json():
    r = report_for(fleet())
    s = r["summary"]
    assert s["certificates"] == 5 and s["leaves"] == 4 and s["cas"] == 1 and s["expired"] == 1
    assert s["by_severity"]["critical"] == 1 and s["endpoints"] == 2
    a = next(c for c in r["certificates"] if c["name"] == "a.t.example")
    assert a["chain"] == ["a.t.example", "Test CA"] and a["chain_complete"]
    assert json.loads(json.dumps(r)) == r


def test_text_csv_markdown():
    r = report_for(fleet())
    assert "[CRITICAL] expired" in findings_text(r)
    rows = list(csv.DictReader(io.StringIO(findings_csv(r))))
    assert rows[0]["severity"] == "critical" and rows[0]["check"] == "expired"
    inv_rows = list(csv.DictReader(io.StringIO(inventory_csv(r))))
    assert len(inv_rows) == 5 and inv_rows[0]["name"] == "a.t.example"
    md = findings_markdown(r)
    assert md.startswith("# Certificate hygiene report") and "| critical | `expired` |" in md
    assert "a.t.example" in inventory_text(r)


def test_html_is_self_contained_and_themed():
    html = render_html(report_for(fleet()))
    assert html.startswith("<!doctype html>")
    for banned in ("<link", " src=", "@import", "url(http", "fonts.googleapis"):
        assert banned not in html
    assert "prefers-reduced-motion" in html and 'data-theme="dark"' in html and "themeBtn" in html
    assert "prefers-color-scheme: dark" in html


def test_html_escapes_hostile_names():
    inv = inventory([leaf_spec("</script><img src=x>.t.example", dns=["a.t.example"])])
    html = render_html(report_for(inv))
    data = html.split('id="report-data">', 1)[1].split("</script>", 1)[0]
    assert "<" not in data and "\\u003c/script\\u003e" in data
    assert json.loads(data)["certificates"][0]["name"].startswith("</script>")


def test_runbooks(tmp_path):
    inv = fleet()
    fs = run_checks(inv, CheckOptions(now=NOW))
    md = runbook_markdown(inv, fs, "(unknown)", NOW, "ops@corp.example")
    assert md.startswith("# Certificate renewal runbook: (unknown)") and "ops@corp.example" in md
    assert "**critical** `expired`" in md and "Renewal:" in md
    paths = write_runbooks(inv, fs, tmp_path, NOW)
    assert [p.name for p in paths] == ["runbook-unknown.md"]
    assert owner_slug("Web Platform / EU") == "web-platform-eu"
    assert days(0) == NOW
