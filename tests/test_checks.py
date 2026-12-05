from datetime import datetime, timezone

import pytest

from cert_inventory.checks import CHECKS, CheckOptions, br_max_days, run_checks, severity_at_least
from cert_inventory.owners import OwnerRules, Rule
from cert_inventory.synth import CertSpec, KeySpec

from .conftest import NOW, days, inventory, leaf_spec, root_spec

OWN = OwnerRules([Rule("team", san=["*.t.example", "*.example"]), Rule("pki", subject=["*CA*"])])


def ids(specs, obs=None, rules=OWN, env="production", **opts):
    inv = inventory(specs, obs, rules=rules, env=env)
    return {f.check_id for f in run_checks(inv, CheckOptions(now=NOW, **opts))}


def ok_leaf(cn="ok.t.example", **kw):
    root = root_spec("Test CA")
    return [leaf_spec(cn, issuer=root, **kw), root]


def test_clean_fleet_has_no_findings():
    assert ids(ok_leaf(), [("ok.t.example", 0)]) == set()


@pytest.mark.parametrize("na,expected", [(-1, "expired"), (3, "expiring-7d"), (7, "expiring-7d"), (20, "expiring-30d"),
                                         (45, "expiring-60d"), (61, None)])
def test_expiry_buckets(na, expected):
    found = ids(ok_leaf(nb=-20, na=na)) & {"expired", "expiring-7d", "expiring-30d", "expiring-60d"}
    assert found == ({expected} if expected else set())


def test_not_yet_valid():
    assert "not-yet-valid" in ids(ok_leaf(nb=2, na=60))
    assert "not-yet-valid" not in ids(ok_leaf(nb=-1, na=80))


def test_weak_rsa():
    assert "weak-rsa-key" in ids(ok_leaf(key=KeySpec("RSA", 1024, seed="w")))
    assert "weak-rsa-key" not in ids(ok_leaf(key=KeySpec("RSA", 2048, seed="w")))
    assert "weak-rsa-key" not in ids(ok_leaf(key=KeySpec("EC", curve="P-256", seed="w")))


def test_weak_signature():
    assert "weak-signature" in ids(ok_leaf(signature="sha1WithRSAEncryption"))
    assert "weak-signature" in ids(ok_leaf(signature="md5WithRSAEncryption"))
    assert "weak-signature" not in ids(ok_leaf(signature="sha384WithRSAEncryption"))


def test_sha1_root_is_low_severity():
    root = root_spec("Old CA", signature="sha1WithRSAEncryption")
    inv = inventory([root], rules=OWN)
    f = [x for x in run_checks(inv, CheckOptions(now=NOW)) if x.check_id == "weak-signature"]
    assert f and f[0].severity == "low"


@pytest.mark.parametrize("issued,limit", [(datetime(2025, 1, 1, tzinfo=timezone.utc), 398),
                                          (datetime(2026, 3, 14, 23, 59, tzinfo=timezone.utc), 398),
                                          (datetime(2026, 3, 15, tzinfo=timezone.utc), 200),
                                          (datetime(2027, 3, 15, tzinfo=timezone.utc), 100),
                                          (datetime(2029, 3, 15, tzinfo=timezone.utc), 47)])
def test_br_schedule(issued, limit):
    assert br_max_days(issued) == limit


def test_long_validity():
    assert "long-validity" in ids(ok_leaf(nb=-30, na=200))  # 230 days, issued after 2026-03-15
    assert "long-validity" not in ids(ok_leaf(nb=-30, na=150))
    # exactly 200 days of validity counts as 200 (plus one second of inclusive end = 201): flagged
    assert "long-validity" in ids(ok_leaf(nb=-100, na=100))
    assert "long-validity" not in ids(ok_leaf(nb=-100, na=99.5))


def test_long_validity_ignores_ca_and_non_tls():
    assert "long-validity" not in ids([root_spec()])
    assert "long-validity" not in ids(ok_leaf(nb=-30, na=500, eku=["clientAuth"]))


def test_long_validity_old_issuance_uses_398():
    spec = CertSpec("old.t.example", datetime(2025, 6, 1, tzinfo=timezone.utc), datetime(2026, 6, 30, tzinfo=timezone.utc),
                    dns=["old.t.example"], eku=["serverAuth"])
    assert "long-validity" not in ids([spec])
    spec.not_after = datetime(2026, 7, 10, tzinfo=timezone.utc)
    assert "long-validity" in ids([spec])


def test_missing_san():
    assert "missing-san" in ids(ok_leaf(dns=[]))
    assert "missing-san" not in ids(ok_leaf(dns=[], ips=["192.0.2.3"]))
    assert "missing-san" not in ids([root_spec()])


def test_wildcard_sprawl():
    specs = ok_leaf("*.w.t.example")
    many = [(f"h{i}.w.t.example", 0) for i in range(5)]
    assert "wildcard-sprawl" in ids(specs, many)
    assert "wildcard-sprawl" not in ids(specs, many[:4])
    assert "wildcard-sprawl" not in ids(specs, many, wildcard_threshold=6)


def test_duplicate_key():
    root = root_spec("Test CA")
    k = KeySpec("RSA", 2048, seed="same")
    assert "duplicate-key" in ids([leaf_spec("a.t.example", issuer=root, key=k), leaf_spec("b.t.example", issuer=root, key=k), root])
    assert "duplicate-key" not in ids([leaf_spec("a.t.example", issuer=root), leaf_spec("b.t.example", issuer=root), root])


def test_self_signed_leaf_only_in_production():
    ss = [leaf_spec("ss.t.example", aki=False)]
    assert "self-signed-leaf" in ids(ss, [("ss.t.example", 0)])
    assert "self-signed-leaf" not in ids(ss, [("ss.t.example", 0)], env="staging")
    assert "self-signed-leaf" not in ids(ss)  # never seen on an endpoint


def test_incomplete_chain():
    root = root_spec("Missing CA")
    assert "incomplete-chain" in ids([leaf_spec("x.t.example", issuer=root)])
    assert "incomplete-chain" not in ids([leaf_spec("x.t.example", issuer=root), root])
    assert "incomplete-chain" not in ids([leaf_spec("ss.t.example", aki=False)])  # self-signed has no issuer


def test_ca_as_leaf():
    root = root_spec("Test CA")
    assert "ca-as-leaf" in ids([root], [("lb.t.example", 0)])
    assert "ca-as-leaf" not in ids([root])


def test_missing_serverauth_and_no_eku():
    assert "missing-serverauth" in ids(ok_leaf(eku=["clientAuth"]), [("ok.t.example", 0)])
    assert "missing-serverauth" not in ids(ok_leaf(eku=["clientAuth"]))  # not on a TLS endpoint
    assert "missing-serverauth" not in ids(ok_leaf(eku=["anyExtendedKeyUsage"]), [("ok.t.example", 0)])
    assert "no-eku" in ids(ok_leaf(eku=None), [("ok.t.example", 0)])
    assert "no-eku" not in ids(ok_leaf(), [("ok.t.example", 0)])


def test_unknown_owner():
    assert "unknown-owner" in ids(ok_leaf("x.internal", dns=["x.internal"]))
    assert "unknown-owner" not in ids(ok_leaf())
    assert "unknown-owner" not in ids([root_spec("Lonely Root")], rules=OwnerRules())  # CAs are not flagged


def test_every_check_has_text():
    for c in CHECKS.values():
        assert c.title and c.explanation and c.fix and c.severity in ("critical", "high", "medium", "low", "info")


def test_severity_filter_and_sorting():
    inv = inventory(ok_leaf(na=-1, key=KeySpec("RSA", 1024, seed="z"), dns=[]), rules=OWN)
    fs = run_checks(inv, CheckOptions(now=NOW))
    assert fs[0].severity == "critical"
    assert {f.severity for f in severity_at_least(fs, "high")} <= {"critical", "high"}
    assert days(0) == NOW
