import json

import pytest

from cert_inventory.cli import main
from cert_inventory.demo import demo_files

NOW = "2026-12-01T12:00:00Z"


@pytest.fixture(scope="module")
def demo_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    assert main(["demo", "--out-dir", str(d), "--now", NOW]) == 0
    return d


def args(d, *extra):
    return [str(d / "bundles"), "--scan-csv", str(d / "scan.csv"), "--owners", str(d / "owners.toml"), "--now", NOW, *extra]


def test_demo_writes_everything(demo_dir):
    for name in ("report.html", "report.json", "report.md", "renewals.ics", "scan.csv", "owners.toml",
                 "bundles/ca-chain.p7b", "runbooks/runbook-web-platform.md"):
        assert (demo_dir / name).exists(), name


def test_demo_trips_every_check(demo_dir):
    report = json.loads((demo_dir / "report.json").read_text())
    found = set(report["summary"]["by_check"])
    expected = {"expired", "expiring-7d", "expiring-30d", "expiring-60d", "not-yet-valid", "weak-rsa-key",
                "weak-signature", "long-validity", "missing-san", "wildcard-sprawl", "duplicate-key",
                "self-signed-leaf", "incomplete-chain", "ca-as-leaf", "missing-serverauth", "unknown-owner"}
    assert expected <= found
    assert report["summary"]["unmatched_observations"] == 1
    assert report["summary"]["duplicates_merged"] >= 2


def test_check_json_and_fail_on(demo_dir, capsys):
    assert main(["check", *args(demo_dir, "--format", "json")]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["certificates"] == 21
    assert main(["check", *args(demo_dir, "--fail-on", "critical", "--format", "csv")]) == 1
    assert main(["check", *args(demo_dir, "--min-severity", "critical", "--format", "md")]) == 0
    out = capsys.readouterr().out
    assert "`expired`" in out and "`weak-rsa-key`" not in out


def test_check_html_to_file(demo_dir, tmp_path):
    out = tmp_path / "r.html"
    assert main(["check", *args(demo_dir, "--format", "html", "-o", str(out))]) == 0
    assert "Certificate Inventory Report" in out.read_text(encoding="utf-8")


def test_scan_formats(demo_dir, capsys):
    assert main(["scan", *args(demo_dir)]) == 0
    assert "unique certificates" in capsys.readouterr().out
    assert main(["scan", *args(demo_dir, "--format", "csv")]) == 0
    assert capsys.readouterr().out.startswith("fingerprint,name")
    assert main(["scan", *args(demo_dir, "--format", "json")]) == 0
    assert "findings" not in json.loads(capsys.readouterr().out)


def test_calendar_and_ics(demo_dir, tmp_path, capsys):
    ics = tmp_path / "r.ics"
    assert main(["calendar", *args(demo_dir, "--by", "week", "--horizon", "90", "--ics", str(ics))]) == 0
    out = capsys.readouterr().out
    assert "Already expired" in out and "-W" in out
    assert ics.read_bytes().count(b"BEGIN:VEVENT") >= 5 and b"\r\n" in ics.read_bytes()
    assert main(["calendar", *args(demo_dir, "--format", "json")]) == 0
    assert json.loads(capsys.readouterr().out)["by"] == "month"
    assert main(["calendar", *args(demo_dir, "--format", "md")]) == 0
    assert capsys.readouterr().out.startswith("# Certificate expiry calendar")


def test_owners(demo_dir, capsys):
    assert main(["owners", *args(demo_dir)]) == 0
    out = capsys.readouterr().out
    assert "web-platform" in out and "(unknown)" in out
    assert main(["owners", *args(demo_dir, "--format", "csv")]) == 0
    assert capsys.readouterr().out.startswith("owner,contact")
    assert main(["owners", *args(demo_dir, "--format", "json")]) == 0
    assert json.loads(capsys.readouterr().out)["owners"]


def test_runbook(demo_dir, tmp_path, capsys):
    assert main(["runbook", *args(demo_dir, "--out-dir", str(tmp_path / "rb"))]) == 0
    names = sorted(p.name for p in (tmp_path / "rb").iterdir())
    assert "runbook-payments.md" in names and "runbook-unknown.md" in names
    capsys.readouterr()
    assert main(["runbook", *args(demo_dir, "--owner", "payments")]) == 0
    assert "payments-oncall@corp.example" in capsys.readouterr().out


def test_no_inputs_is_an_error():
    with pytest.raises(SystemExit) as e:
        main(["check"])
    assert "nothing is read by default" in str(e.value)


def test_bad_owners_file_exits_2(demo_dir, tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text("[[rule]]\nsan = 'x'\n")
    assert main(["check", str(demo_dir / "bundles"), "--owners", str(bad)]) == 2


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "cert-inventory" in capsys.readouterr().out


def test_demo_is_deterministic():
    from datetime import datetime, timezone
    now = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
    assert demo_files(now) == demo_files(now)
