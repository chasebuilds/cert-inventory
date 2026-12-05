"""Minimal DER (ASN.1) decoder and encoder.

Only what X.509 and PKCS#7 certificate bundles need. The decoder is strict about
lengths so truncated or padded input fails with ``DERError`` instead of reading
past the end of a buffer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

# Universal tags
BOOLEAN = 0x01
INTEGER = 0x02
BIT_STRING = 0x03
OCTET_STRING = 0x04
NULL = 0x05
OID = 0x06
UTF8_STRING = 0x0C
PRINTABLE_STRING = 0x13
T61_STRING = 0x14
IA5_STRING = 0x16
UTC_TIME = 0x17
GENERALIZED_TIME = 0x18
UNIVERSAL_STRING = 0x1C
BMP_STRING = 0x1E
SEQUENCE = 0x30
SET = 0x31

MAX_DEPTH = 32


class DERError(ValueError):
    """Raised for any malformed DER input."""


@dataclass(frozen=True)
class TLV:
    tag: int
    value: bytes
    raw: bytes  # the full encoding, tag and length included

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 0x20)

    @property
    def tag_class(self) -> int:
        return self.tag >> 6

    @property
    def tag_number(self) -> int:
        return self.tag & 0x1F

    def children(self) -> list[TLV]:
        return parse_all(self.value)


def read_tlv(data: bytes, pos: int = 0) -> tuple[TLV, int]:
    """Read one TLV at ``pos``; return it and the offset just past it."""
    start = pos
    if pos >= len(data):
        raise DERError("unexpected end of data reading tag")
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:
        raise DERError("high-tag-number form is not supported")
    if pos >= len(data):
        raise DERError("unexpected end of data reading length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise DERError("indefinite length is not allowed in DER")
    else:
        n = first & 0x7F
        if n > 4:
            raise DERError("length field too large")
        if pos + n > len(data):
            raise DERError("unexpected end of data in long-form length")
        length = int.from_bytes(data[pos:pos + n], "big")
        if length < 0x80 or data[pos] == 0:
            raise DERError("non-minimal long-form length")
        pos += n
    end = pos + length
    if end > len(data):
        raise DERError("value runs past end of data")
    return TLV(tag, bytes(data[pos:end]), bytes(data[start:end])), end


def parse_one(data: bytes) -> TLV:
    """Parse exactly one TLV that must fill ``data``."""
    tlv, end = read_tlv(data, 0)
    if end != len(data):
        raise DERError("trailing data after DER value")
    return tlv


def parse_all(data: bytes) -> list[TLV]:
    out: list[TLV] = []
    pos = 0
    while pos < len(data):
        tlv, pos = read_tlv(data, pos)
        out.append(tlv)
    return out


def expect(tlv: TLV, tag: int, what: str) -> TLV:
    if tlv.tag != tag:
        raise DERError(f"{what}: expected tag 0x{tag:02x}, got 0x{tlv.tag:02x}")
    return tlv


def decode_int(tlv: TLV) -> int:
    expect(tlv, INTEGER, "INTEGER")
    if not tlv.value:
        raise DERError("empty INTEGER")
    return int.from_bytes(tlv.value, "big", signed=True)


def decode_bool(tlv: TLV) -> bool:
    expect(tlv, BOOLEAN, "BOOLEAN")
    if len(tlv.value) != 1:
        raise DERError("BOOLEAN must be one byte")
    return tlv.value != b"\x00"


def decode_oid(tlv: TLV) -> str:
    expect(tlv, OID, "OBJECT IDENTIFIER")
    v = tlv.value
    if not v or v[-1] & 0x80:
        raise DERError("bad OBJECT IDENTIFIER encoding")
    arcs: list[int] = []
    n = 0
    for b in v:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(n)
            n = 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(a) for a in head + arcs[1:])


def decode_bit_string(tlv: TLV) -> tuple[bytes, int]:
    """Return (bytes, unused_bit_count)."""
    expect(tlv, BIT_STRING, "BIT STRING")
    if not tlv.value or tlv.value[0] > 7:
        raise DERError("bad BIT STRING")
    return tlv.value[1:], tlv.value[0]


def decode_string(tlv: TLV) -> str:
    t, v = tlv.tag, tlv.value
    if t in (UTF8_STRING,):
        return v.decode("utf-8")
    if t in (PRINTABLE_STRING, IA5_STRING, 0x12, 0x1A):  # 0x12 Numeric, 0x1A Visible
        return v.decode("ascii")
    if t == T61_STRING:
        return v.decode("latin-1")
    if t == BMP_STRING:
        return v.decode("utf-16-be")
    if t == UNIVERSAL_STRING:
        return v.decode("utf-32-be")
    return v.hex()


def _digits(s: str, what: str) -> None:
    if not s.isdigit() or not s.isascii():
        raise DERError(f"bad {what}")


def decode_time(tlv: TLV) -> datetime:
    """Decode UTCTime or GeneralizedTime (RFC 5280 4.1.2.5) to an aware UTC datetime."""
    try:
        s = tlv.value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise DERError("non-ASCII time") from exc
    if not s.endswith("Z"):
        raise DERError("time must be in UTC (end with Z)")
    body = s[:-1]
    if tlv.tag == UTC_TIME:
        if len(body) != 12:
            raise DERError("UTCTime must be YYMMDDHHMMSSZ")
        _digits(body, "UTCTime")
        yy = int(body[:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        rest = body[2:]
    elif tlv.tag == GENERALIZED_TIME:
        if "." in body:
            body = body.split(".", 1)[0]
        if len(body) != 14:
            raise DERError("GeneralizedTime must be YYYYMMDDHHMMSSZ")
        _digits(body, "GeneralizedTime")
        year = int(body[:4])
        rest = body[4:]
    else:
        raise DERError(f"expected a time, got tag 0x{tlv.tag:02x}")
    try:
        return datetime(year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]),
                        int(rest[6:8]), int(rest[8:10]), tzinfo=timezone.utc)
    except ValueError as exc:
        raise DERError(f"invalid date: {exc}") from exc


# ---------------------------------------------------------------- encoder

def enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + enc_len(len(content)) + content


def seq(*items: bytes) -> bytes:
    return tlv(SEQUENCE, b"".join(items))


def set_of(*items: bytes) -> bytes:
    return tlv(SET, b"".join(sorted(items)))


def integer(n: int) -> bytes:
    length = max(1, (n.bit_length() + 8) // 8)
    return tlv(INTEGER, n.to_bytes(length, "big", signed=True))


def boolean(v: bool) -> bytes:
    return tlv(BOOLEAN, b"\xff" if v else b"\x00")


def null() -> bytes:
    return tlv(NULL, b"")


def oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return tlv(OID, bytes(out))


def octet_string(b: bytes) -> bytes:
    return tlv(OCTET_STRING, b)


def bit_string(b: bytes, unused: int = 0) -> bytes:
    return tlv(BIT_STRING, bytes([unused]) + b)


def utf8(s: str) -> bytes:
    return tlv(UTF8_STRING, s.encode("utf-8"))


def printable(s: str) -> bytes:
    return tlv(PRINTABLE_STRING, s.encode("ascii"))


def ia5(s: str) -> bytes:
    return tlv(IA5_STRING, s.encode("ascii"))


def ctx(n: int, content: bytes, constructed: bool = True) -> bytes:
    return tlv((0xA0 if constructed else 0x80) | n, content)


def time_value(dt: datetime, force_generalized: bool = False) -> bytes:
    """Encode per RFC 5280: UTCTime through 2049, GeneralizedTime from 2050."""
    dt = dt.astimezone(timezone.utc)
    if dt.year < 2050 and dt.year >= 1950 and not force_generalized:
        return tlv(UTC_TIME, dt.strftime("%y%m%d%H%M%SZ").encode())
    return tlv(GENERALIZED_TIME, f"{dt.year:04d}{dt.strftime('%m%d%H%M%S')}Z".encode())
