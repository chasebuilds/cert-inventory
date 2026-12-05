import hashlib
from datetime import datetime, timezone

import pytest

from cert_inventory import asn1
from cert_inventory.synth import CertSpec, KeySpec, build_der, encode_name
from cert_inventory.x509 import dn_to_str, parse_certificate

from .conftest import NOW, cert, days, leaf_spec, root_spec


def test_basic_fields(root):
    c = cert(leaf_spec("www.t.example", issuer=root, serial=0x1234ABCD))
    assert c.version == 3
    assert c.serial == 0x1234ABCD and c.serial_hex == "1234abcd"
    assert c.common_name == "www.t.example"
    assert c.subject_str == "O=Example Demo Org, CN=www.t.example"
    assert c.issuer_str == "O=Example Demo Org, CN=Test Root CA"
    assert c.not_before == days(-10) and c.not_after == days(80)


def test_long_form_lengths_in_real_cert():
    der = build_der(leaf_spec())
    assert der[0] == 0x30 and der[1] == 0x82  # outer SEQUENCE uses a two-byte long-form length
    assert parse_certificate(der).sha256 == hashlib.sha256(der).hexdigest()


def test_generalized_time_validity():
    spec = CertSpec("gt", datetime(2025, 1, 1, tzinfo=timezone.utc), datetime(2060, 1, 1, tzinfo=timezone.utc))
    c = cert(spec)
    assert c.not_after.year == 2060
    forced = cert(CertSpec("gt2", days(-1), days(10), force_generalized_time=True))
    assert forced.not_before == days(-1)


@pytest.mark.parametrize("bits", [1024, 2048, 3072, 4096])
def test_rsa_key_size(bits):
    c = cert(leaf_spec(key=KeySpec("RSA", bits, seed=str(bits))))
    assert (c.key_algorithm, c.key_bits, c.key_curve) == ("RSA", bits, None)


@pytest.mark.parametrize("curve,bits", [("P-256", 256), ("P-384", 384), ("P-521", 521)])
def test_ec_curve(curve, bits):
    c = cert(leaf_spec(key=KeySpec("EC", curve=curve, seed=curve), signature="ecdsa-with-SHA256"))
    assert (c.key_algorithm, c.key_bits, c.key_curve) == ("EC", bits, curve)


@pytest.mark.parametrize("alg,weak", [("sha256WithRSAEncryption", False), ("sha1WithRSAEncryption", True),
                                      ("md5WithRSAEncryption", True), ("ecdsa-with-SHA384", False)])
def test_signature_algorithm(alg, weak):
    c = cert(leaf_spec(signature=alg))
    assert c.signature_algorithm == alg and c.weak_signature is weak


def test_san_dns_and_ip():
    c = cert(leaf_spec(dns=["a.t.example", "*.b.t.example"], ips=["192.0.2.1", "2001:db8::1"]))
    assert c.san_dns == ["a.t.example", "*.b.t.example"]
    assert c.san_ip == ["192.0.2.1", "2001:db8::1"]


def test_basic_constraints(root):
    ca = cert(CertSpec("int", days(-1), days(100), issuer=root, is_ca=True, path_len=0))
    leaf = cert(leaf_spec(issuer=root))
    assert ca.is_ca and ca.path_len == 0 and ca.has_basic_constraints
    assert not leaf.is_ca and leaf.path_len is None and leaf.has_basic_constraints
    bare = cert(leaf_spec(basic_constraints=False))
    assert not bare.has_basic_constraints


def test_key_usage_bits():
    c = cert(leaf_spec(key_usage=["digitalSignature", "keyEncipherment"]))
    assert c.key_usage == ["digitalSignature", "keyEncipherment"]
    ca = cert(root_spec())
    assert ca.key_usage == ["keyCertSign", "cRLSign"]
    one = cert(leaf_spec(key_usage=["decipherOnly"]))
    assert one.key_usage == ["decipherOnly"]


def test_eku():
    c = cert(leaf_spec(eku=["serverAuth", "clientAuth", "1.2.3.4.5"]))
    assert c.eku == ["serverAuth", "clientAuth", "1.2.3.4.5"]
    assert cert(leaf_spec(eku=None)).eku is None


def test_ski_aki_link(root):
    r = cert(root)
    leaf = cert(leaf_spec(issuer=root))
    assert r.ski and len(r.ski) == 40
    assert leaf.aki == r.ski
    assert r.aki is None


def test_crl_and_aia_urls():
    c = cert(leaf_spec(crl_urls=["http://crl.t.example/a.crl", "http://crl2.t.example/a.crl"],
                       ocsp_urls=["http://ocsp.t.example"], ca_issuer_urls=["http://pki.t.example/ca.cer"]))
    assert c.crl_urls == ["http://crl.t.example/a.crl", "http://crl2.t.example/a.crl"]
    assert c.ocsp_urls == ["http://ocsp.t.example"]
    assert c.ca_issuer_urls == ["http://pki.t.example/ca.cer"]
    assert "2.5.29.31" in c.extension_oids and "1.3.6.1.5.5.7.1.1" in c.extension_oids


def test_self_signed_detection(root):
    assert cert(root).self_signed
    assert not cert(leaf_spec(issuer=root)).self_signed
    # Same DN for issuer and subject but AKI points at another key: self-issued, not self-signed.
    other = CertSpec("Test Root CA", days(-5), days(5), is_ca=True, key=KeySpec(seed="rollover"),
                     issuer_key_id_override=b"\x01" * 20)
    c = cert(other)
    assert c.self_issued and not c.self_signed


def test_v1_certificate_without_extensions():
    tbs = asn1.seq(asn1.integer(5), asn1.seq(asn1.oid("1.2.840.113549.1.1.11"), asn1.null()),
                   encode_name([("CN", "v1")]),
                   asn1.seq(asn1.time_value(days(-1)), asn1.time_value(days(1))),
                   encode_name([("CN", "v1")]), KeySpec().spki())
    der = asn1.seq(tbs, asn1.seq(asn1.oid("1.2.840.113549.1.1.11"), asn1.null()), asn1.bit_string(b"\x00" * 8))
    c = parse_certificate(der)
    assert c.version == 1 and c.extension_oids == [] and c.san_dns == [] and c.eku is None


def test_dn_escaping():
    assert dn_to_str([("O", "Acme, Inc"), ("CN", "a+b")]) == "O=Acme\\, Inc, CN=a\\+b"


def test_display_name_falls_back_to_san():
    c = cert(CertSpec(None, days(-1), days(1), org=None, dns=["only-san.t.example"]))
    assert c.common_name is None and c.display_name == "only-san.t.example"


def test_validity_seconds_inclusive():
    c = cert(CertSpec("v", NOW, days(1)))
    assert c.validity_seconds == 86401
