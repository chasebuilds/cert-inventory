from datetime import datetime, timezone

import pytest

from cert_inventory import asn1
from cert_inventory.asn1 import DERError


def test_short_form_length():
    t, end = asn1.read_tlv(b"\x04\x03abc")
    assert (t.tag, t.value, end) == (0x04, b"abc", 5)


@pytest.mark.parametrize("n", [128, 255, 256, 70000])
def test_long_form_length_roundtrip(n):
    enc = asn1.octet_string(b"x" * n)
    assert enc[1] & 0x80  # long form
    t = asn1.parse_one(enc)
    assert len(t.value) == n


def test_long_form_one_byte_header():
    assert asn1.octet_string(b"y" * 200)[1:3] == b"\x81\xc8"
    assert asn1.octet_string(b"y" * 300)[1:4] == b"\x82\x01\x2c"


def test_non_minimal_long_form_rejected():
    with pytest.raises(DERError):
        asn1.parse_one(b"\x04\x81\x05hello")


def test_indefinite_length_rejected():
    with pytest.raises(DERError):
        asn1.parse_one(b"\x30\x80\x00\x00")


def test_truncated_value_rejected():
    with pytest.raises(DERError):
        asn1.parse_one(b"\x04\x05abc")


def test_trailing_data_rejected():
    with pytest.raises(DERError):
        asn1.parse_one(b"\x05\x00\x05\x00")


def test_high_tag_number_rejected():
    with pytest.raises(DERError):
        asn1.read_tlv(b"\x1f\x81\x00")


@pytest.mark.parametrize("oid", ["2.5.29.17", "1.2.840.113549.1.1.11", "1.3.6.1.4.1.311.60.2.1.3", "2.999.1", "0.9.2342.19200300.100.1.25"])
def test_oid_roundtrip(oid):
    assert asn1.decode_oid(asn1.parse_one(asn1.oid(oid))) == oid


@pytest.mark.parametrize("n", [0, 1, 127, 128, 255, 256, -1, -129, 2**160 + 7])
def test_integer_roundtrip(n):
    assert asn1.decode_int(asn1.parse_one(asn1.integer(n))) == n


def test_utctime_two_digit_year_rules():
    t19 = asn1.parse_one(b"\x17\x0d" + b"990101000000Z")
    t20 = asn1.parse_one(b"\x17\x0d" + b"491231235959Z")
    assert asn1.decode_time(t19).year == 1999
    assert asn1.decode_time(t20) == datetime(2049, 12, 31, 23, 59, 59, tzinfo=timezone.utc)


def test_generalized_time():
    t = asn1.parse_one(b"\x18\x0f" + b"20500101000000Z")
    assert asn1.decode_time(t) == datetime(2050, 1, 1, tzinfo=timezone.utc)


def test_generalized_time_fraction_ignored():
    t = asn1.parse_one(asn1.tlv(asn1.GENERALIZED_TIME, b"20300601120000.5Z"))
    assert asn1.decode_time(t).year == 2030


@pytest.mark.parametrize("raw", [b"\x17\x0d991301000000Z", b"\x17\x0b9901010000Z", b"\x17\x0d9901010000001",
                                 b"\x18\x0d20500101000000", b"\x17\x0d99a101000000Z", b"\x02\x01\x00"])
def test_bad_times_rejected(raw):
    with pytest.raises(DERError):
        asn1.decode_time(asn1.parse_one(raw))


def test_time_value_picks_encoding():
    d49 = datetime(2049, 6, 1, tzinfo=timezone.utc)
    d50 = datetime(2050, 6, 1, tzinfo=timezone.utc)
    assert asn1.time_value(d49)[0] == asn1.UTC_TIME
    assert asn1.time_value(d50)[0] == asn1.GENERALIZED_TIME
    assert asn1.time_value(d49, force_generalized=True)[0] == asn1.GENERALIZED_TIME
    for d in (d49, d50):
        assert asn1.decode_time(asn1.parse_one(asn1.time_value(d))) == d


def test_bit_string_bad_unused_bits():
    with pytest.raises(DERError):
        asn1.decode_bit_string(asn1.parse_one(b"\x03\x02\x09\x00"))


def test_decode_string_types():
    assert asn1.decode_string(asn1.parse_one(asn1.tlv(asn1.BMP_STRING, "Zoë".encode("utf-16-be")))) == "Zoë"
    assert asn1.decode_string(asn1.parse_one(asn1.tlv(asn1.T61_STRING, b"caf\xe9"))) == "café"
    assert asn1.decode_string(asn1.parse_one(asn1.utf8("über"))) == "über"


def test_boolean():
    assert asn1.decode_bool(asn1.parse_one(asn1.boolean(True))) is True
    with pytest.raises(DERError):
        asn1.decode_bool(asn1.parse_one(b"\x01\x02\xff\xff"))
