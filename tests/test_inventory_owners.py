import json

import pytest

from cert_inventory.inventory import build_inventory
from cert_inventory.loaders import Loaded, LoadResult, Observation
from cert_inventory.owners import UNKNOWN, OwnerRules, Rule, load_rules, rules_from_dict
from cert_inventory.synth import CertSpec, KeySpec

from .conftest import NOW, cert, days, inventory, leaf_spec, root_spec


def test_dedupe_by_fingerprint():
    c = cert(leaf_spec())
    res = LoadResult(certs=[Loaded(c, "one.pem"), Loaded(cert(leaf_spec()), "two.pem"), Loaded(c, "one.pem")])
    inv = build_inventory(res)
    assert len(inv) == 1 and inv.duplicates_merged == 2
    assert next(iter(inv)).sources == ["one.pem", "two.pem"]


def test_chain_by_aki_ski(root):
    inter = CertSpec("Test Int", days(-10), days(500), issuer=root, is_ca=True)
    inv = inventory([leaf_spec(issuer=inter), inter, root])
    leaf = next(e for e in inv if e.is_leaf)
    issuer, how = inv.find_issuer(leaf)
    assert issuer.cert.common_name == "Test Int" and how == "aki"
    chain, complete = inv.chain(leaf)
    assert [e.cert.common_name for e in chain] == ["leaf.test.example", "Test Int", "Test Root CA"] and complete


def test_chain_by_dn_when_no_aki(root):
    inv = inventory([leaf_spec(issuer=root, aki=False), root])
    leaf = next(e for e in inv if e.is_leaf)
    issuer, how = inv.find_issuer(leaf)
    assert issuer.cert.common_name == "Test Root CA" and how == "dn"


def test_chain_missing_issuer(root):
    inv = inventory([leaf_spec(issuer=root)])
    e = next(iter(inv))
    assert inv.find_issuer(e) == (None, "missing")
    assert inv.chain(e) == ([e], False)


def test_aki_mismatch_falls_back_to_dn(root):
    inv = inventory([leaf_spec(issuer=root, issuer_key_id_override=b"\x07" * 20), root])
    leaf = next(e for e in inv if e.is_leaf)
    assert inv.find_issuer(leaf)[1] == "dn"


def test_observations_attach_and_unmatched():
    a = cert(leaf_spec("a.t.example"))
    res = LoadResult(certs=[Loaded(a, "a.pem")])
    res.observations = [Observation("a.t.example", 443, NOW, "production", None, raw_fingerprint=a.sha256),
                        Observation("x.t.example", 443, NOW, "production", None, raw_fingerprint=a.sha1),
                        Observation("y.t.example", 443, NOW, "production", None, raw_fingerprint="00" * 32)]
    inv = build_inventory(res)
    e = next(iter(inv))
    assert e.hosts == ["a.t.example", "x.t.example"] and e.endpoints == ["a.t.example:443", "x.t.example:443"]
    assert [o.host for o in inv.unmatched] == ["y.t.example"]


RULES = OwnerRules([
    Rule("payments", "pay@corp.example", san=["*.pay.example"]),
    Rule("pki", subject=["*CN=*Root*"]),
    Rule("edge", host=["edge*.cdn.example"]),
    Rule("catchall", san=["*.example"]),
])


def test_owner_by_san_glob():
    inv = inventory([leaf_spec("api.PAY.example")], rules=RULES)
    e = next(iter(inv))
    assert (e.owner, e.contact) == ("payments", "pay@corp.example") and "SAN" in e.owner_reason


def test_owner_by_subject():
    inv = inventory([root_spec()], rules=RULES)
    assert next(iter(inv)).owner == "pki"


def test_owner_by_scan_host():
    inv = inventory([leaf_spec("x.internal", dns=["x.internal"])], observations=[("edge07.cdn.example", 0)], rules=RULES)
    assert next(iter(inv)).owner == "edge"


def test_first_rule_wins():
    rules = OwnerRules([Rule("first", san=["*.t.example"]), Rule("second", san=["a.t.example"])])
    assert inventory([leaf_spec("a.t.example")], rules=rules).entries.popitem()[1].owner == "first"


def test_unknown_owner():
    inv = inventory([leaf_spec("x.internal", dns=["x.internal"])], rules=RULES)
    assert next(iter(inv)).owner == UNKNOWN


def test_load_rules_toml_and_json(tmp_path):
    t = tmp_path / "o.toml"
    t.write_text('[[rule]]\nowner = "web"\nsan = "*.shop.example"\n')
    j = tmp_path / "o.json"
    j.write_text(json.dumps({"rules": [{"owner": "web", "san": ["*.shop.example"], "contact": "w@corp.example"}]}))
    assert load_rules(t).rules[0].san == ["*.shop.example"]
    assert load_rules(j).contact_for("web") == "w@corp.example"
    assert load_rules(None).rules == []


@pytest.mark.parametrize("bad", [{"rule": [{"san": ["x"]}]}, {"rule": "nope"}, {"rule": [{"owner": "a", "san": 5}]}])
def test_bad_rules_raise(bad):
    with pytest.raises(ValueError):
        rules_from_dict(bad)


def test_ip_san_matches_rule():
    rules = OwnerRules([Rule("net", san=["192.0.2.*"])])
    inv = inventory([leaf_spec("ip", dns=[], ips=["192.0.2.5"], key=KeySpec(seed="ip"))], rules=rules)
    assert next(iter(inv)).owner == "net"
