import base64

from cert_inventory.loaders import (
    LoadResult,
    certs_from_bytes,
    load_files,
    load_scan_csv,
    load_scan_text,
    normalize_fingerprint,
    parse_pkcs7,
)
from cert_inventory.synth import build_der, build_p7b, to_pem

from .conftest import leaf_spec, root_spec

A = build_der(leaf_spec("a.t.example"))
B = build_der(leaf_spec("b.t.example"))
R = build_der(root_spec())


def test_pem_bundle_with_several_certs(tmp_path):
    p = tmp_path / "bundle.pem"
    p.write_text("leading text\n" + to_pem(A) + "\n" + to_pem(B) + to_pem(R))
    res = load_files([p])
    assert [c.cert.common_name for c in res.certs] == ["a.t.example", "b.t.example", "Test Root CA"]
    assert res.certs[1].source.endswith("bundle.pem#2")


def test_der_file(tmp_path):
    p = tmp_path / "a.der"
    p.write_bytes(A)
    assert load_files([p]).certs[0].cert.common_name == "a.t.example"


def test_pkcs7_der_and_pem(tmp_path):
    p7 = build_p7b([A, R])
    assert len(parse_pkcs7(p7)) == 2
    (tmp_path / "x.p7b").write_bytes(p7)
    (tmp_path / "y.p7c").write_text(to_pem(p7, "PKCS7"))
    res = load_files([tmp_path])
    assert len(res.certs) == 4 and not res.errors


def test_empty_pkcs7():
    from cert_inventory import asn1
    p7 = asn1.seq(asn1.oid("1.2.840.113549.1.7.2"), asn1.ctx(0, asn1.seq(asn1.integer(1), asn1.set_of(),
                                                                           asn1.seq(asn1.oid("1.2.840.113549.1.7.1")),
                                                                           asn1.set_of())))
    assert parse_pkcs7(p7) == []


def test_directory_recursion_filters_suffix(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.crt").write_text(to_pem(A))
    (tmp_path / "notes.txt").write_text(to_pem(B))
    res = load_files([tmp_path])
    assert [c.cert.common_name for c in res.certs] == ["a.t.example"]


def test_other_pem_blocks_are_ignored():
    res = LoadResult()
    certs_from_bytes(b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n" + to_pem(A).encode(),
                     "x.pem", res)
    assert len(res.certs) == 1 and "ignored" in res.errors[0].message


def test_missing_file_is_an_error_not_a_crash(tmp_path):
    res = load_files([tmp_path / "nope.pem"])
    assert res.certs == [] and "cannot read" in res.errors[0].message


def test_scan_csv_pem_fingerprint_and_sha1(tmp_path):
    from cert_inventory.x509 import parse_certificate
    a, b = parse_certificate(A), parse_certificate(B)
    colon = ":".join(b.sha256[i:i + 2] for i in range(0, 64, 2)).upper()
    csv_text = ("Host,Port,PEM,Fingerprint,Observed,Env\n"
                f"a.t.example,443,\"{to_pem(A)}\",,2026-11-30T00:00:00Z,\n"
                f"b.t.example,8443,,{colon},2026-11-30,staging\n"
                f"c.t.example,,,{a.sha1},,\n"
                f"d.t.example,443,{base64.b64encode(B).decode()},,,\n")
    p = tmp_path / "scan.csv"
    p.write_text(csv_text)
    res = load_scan_csv(p)
    obs = {o.host: o for o in res.observations}
    assert obs["a.t.example"].fingerprint == a.sha256 and obs["a.t.example"].env == "production"
    assert obs["b.t.example"].raw_fingerprint == b.sha256 and obs["b.t.example"].env == "staging"
    assert obs["b.t.example"].port == 8443 and obs["b.t.example"].observed.year == 2026
    assert obs["c.t.example"].raw_fingerprint == a.sha1 and obs["c.t.example"].port is None
    assert obs["d.t.example"].fingerprint == b.sha256
    assert len(res.certs) == 2


def test_scan_csv_needs_host_column():
    res = load_scan_text("name,port\nx,1\n", "s.csv", LoadResult())
    assert "host" in res.errors[0].message


def test_scan_row_without_cert_or_fp_is_reported():
    res = load_scan_text("host,port\nx.t.example,443\n,443\n", "s.csv", LoadResult())
    assert res.observations == [] and len(res.errors) == 2


def test_empty_scan_csv():
    res = load_scan_text("", "s.csv", LoadResult())
    assert "empty" in res.errors[0].message


def test_normalize_fingerprint():
    assert normalize_fingerprint("SHA256 Fingerprint=AB:CD:01") == "abcd01"
