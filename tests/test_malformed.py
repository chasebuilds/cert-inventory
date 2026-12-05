import random

import pytest

from cert_inventory import asn1
from cert_inventory.loaders import LoadResult, certs_from_bytes, load_files
from cert_inventory.synth import build_der, to_pem
from cert_inventory.x509 import CertParseError, _find_uris, parse_certificate

from .conftest import leaf_spec

VALID = build_der(leaf_spec("fuzz.t.example", crl_urls=["http://crl.t.example/x"], ips=["192.0.2.9"]))


def _parse_or_error(data: bytes) -> None:
    try:
        parse_certificate(data)
    except CertParseError:
        pass


@pytest.mark.parametrize("data", [b"", b"\x00", b"\x30", b"\x30\x00", b"\x30\x84\xff\xff\xff\xff",
                                  b"\x30\x03\x02\x01", b"hello world", b"\x30\x02\x30\x00", b"\xff" * 64])
def test_garbage_raises_parse_error(data):
    with pytest.raises(CertParseError):
        parse_certificate(data)


def test_every_truncation_is_handled():
    for n in range(0, len(VALID), 7):
        with pytest.raises(CertParseError):
            parse_certificate(VALID[:n])


def test_bit_flips_never_crash():
    rng = random.Random(1234)
    for _ in range(600):
        b = bytearray(VALID)
        for _ in range(rng.randint(1, 4)):
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)
        _parse_or_error(bytes(b))


def test_random_bytes_never_crash():
    rng = random.Random(99)
    for _ in range(300):
        _parse_or_error(bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 200))))


def test_deep_nesting_is_rejected():
    data = asn1.ctx(6, b"http://x.example", constructed=False)
    for _ in range(100):
        data = asn1.seq(data)
    with pytest.raises(asn1.DERError):
        _find_uris(data)


def test_loader_records_error_for_garbage(tmp_path):
    p = tmp_path / "junk.der"
    p.write_bytes(b"\x30\x05garbage")
    res = load_files([p])
    assert res.certs == [] and len(res.errors) == 1 and "not a certificate" in res.errors[0].message


def test_bad_base64_in_pem():
    res = LoadResult()
    certs_from_bytes(b"-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n", "x.pem", res)
    assert res.certs == [] and "base64" in res.errors[0].message


def test_unclosed_pem():
    res = LoadResult()
    certs_from_bytes(b"-----BEGIN CERTIFICATE-----\nMIIB\n", "x.pem", res)
    assert res.certs == [] and res.errors


def test_private_key_block_is_skipped_not_stored():
    label = "PRIVATE" + " KEY"
    blob = (f"-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n" + to_pem(VALID)).encode()
    res = LoadResult()
    certs_from_bytes(blob, "mixed.pem", res)
    assert len(res.certs) == 1 and res.skipped_private_keys == 1
    assert all("AAAA" not in e.message for e in res.errors)
