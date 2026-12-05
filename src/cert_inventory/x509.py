"""X.509 v3 certificate parser (RFC 5280), stdlib only.

Parses the fields an inventory needs. Signatures are read but never verified.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

from . import asn1
from .asn1 import TLV, DERError

ATTR_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O",
    "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "2.5.4.9": "street", "2.5.4.17": "postalCode",
    "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
}

SIG_ALGS = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
WEAK_SIG_ALGS = {"md2WithRSAEncryption", "md5WithRSAEncryption", "sha1WithRSAEncryption",
                 "ecdsa-with-SHA1", "dsa-with-sha1"}

KEY_ALGS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.10": "RSA-PSS",
}
CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.132.0.33": ("P-224", 224),
    "1.3.132.0.10": ("secp256k1", 256),
}

EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning", "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}
KEY_USAGE_BITS = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
                  "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"]

EXT_SAN = "2.5.29.17"
EXT_BC = "2.5.29.19"
EXT_KU = "2.5.29.15"
EXT_EKU = "2.5.29.37"
EXT_SKI = "2.5.29.14"
EXT_AKI = "2.5.29.35"
EXT_CRLDP = "2.5.29.31"
EXT_AIA = "1.3.6.1.5.5.7.1.1"
AIA_OCSP = "1.3.6.1.5.5.7.48.1"
AIA_CA_ISSUERS = "1.3.6.1.5.5.7.48.2"


class CertParseError(ValueError):
    """The input is not a certificate this parser can read."""


@dataclass
class Certificate:
    der: bytes
    version: int
    serial: int
    signature_algorithm: str
    signature_oid: str
    issuer: list[tuple[str, str]]
    subject: list[tuple[str, str]]
    issuer_der: bytes
    subject_der: bytes
    not_before: datetime
    not_after: datetime
    key_algorithm: str
    key_bits: int | None
    key_curve: str | None
    spki_der: bytes
    san_dns: list[str] = field(default_factory=list)
    san_ip: list[str] = field(default_factory=list)
    san_email: list[str] = field(default_factory=list)
    san_uri: list[str] = field(default_factory=list)
    is_ca: bool = False
    path_len: int | None = None
    has_basic_constraints: bool = False
    key_usage: list[str] | None = None
    eku: list[str] | None = None
    ski: str | None = None
    aki: str | None = None
    crl_urls: list[str] = field(default_factory=list)
    ocsp_urls: list[str] = field(default_factory=list)
    ca_issuer_urls: list[str] = field(default_factory=list)
    extension_oids: list[str] = field(default_factory=list)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    @property
    def sha1(self) -> str:
        return hashlib.sha1(self.der).hexdigest()  # noqa: S324 - identifier only

    @property
    def spki_sha256(self) -> str:
        return hashlib.sha256(self.spki_der).hexdigest()

    @property
    def serial_hex(self) -> str:
        n = self.serial
        return ("-" if n < 0 else "") + format(abs(n), "x")

    @property
    def subject_str(self) -> str:
        return dn_to_str(self.subject)

    @property
    def issuer_str(self) -> str:
        return dn_to_str(self.issuer)

    @property
    def common_name(self) -> str | None:
        for k, v in reversed(self.subject):
            if k == "CN":
                return v
        return None

    @property
    def display_name(self) -> str:
        return self.common_name or (self.san_dns[0] if self.san_dns else self.subject_str or self.sha256[:16])

    @property
    def self_issued(self) -> bool:
        return self.subject_der == self.issuer_der

    @property
    def self_signed(self) -> bool:
        """Self-issued with no AKI, or with AKI equal to its own SKI. Not cryptographically checked."""
        if not self.self_issued:
            return False
        return self.aki is None or self.ski is None or self.aki == self.ski

    @property
    def weak_signature(self) -> bool:
        return self.signature_algorithm in WEAK_SIG_ALGS

    @property
    def validity_seconds(self) -> int:
        # RFC 5280 4.1.2.5: the validity period includes both notBefore and notAfter.
        return int((self.not_after - self.not_before).total_seconds()) + 1


def dn_to_str(rdns: list[tuple[str, str]]) -> str:
    def esc(v: str) -> str:
        return v.replace("\\", "\\\\").replace(",", "\\,").replace("+", "\\+")
    return ", ".join(f"{k}={esc(v)}" for k, v in rdns)


def _parse_name(tlv: TLV) -> list[tuple[str, str]]:
    asn1.expect(tlv, asn1.SEQUENCE, "Name")
    out: list[tuple[str, str]] = []
    for rdn in tlv.children():
        asn1.expect(rdn, asn1.SET, "RelativeDistinguishedName")
        for atv in rdn.children():
            asn1.expect(atv, asn1.SEQUENCE, "AttributeTypeAndValue")
            parts = atv.children()
            if len(parts) != 2:
                raise DERError("AttributeTypeAndValue needs two parts")
            oid = asn1.decode_oid(parts[0])
            out.append((ATTR_NAMES.get(oid, oid), asn1.decode_string(parts[1])))
    return out


def _parse_spki(tlv: TLV) -> tuple[str, int | None, str | None]:
    asn1.expect(tlv, asn1.SEQUENCE, "SubjectPublicKeyInfo")
    alg, key = tlv.children()[:2]
    alg_parts = alg.children()
    alg_oid = asn1.decode_oid(alg_parts[0])
    name = KEY_ALGS.get(alg_oid, alg_oid)
    key_bytes, _ = asn1.decode_bit_string(key)
    if name in ("RSA", "RSA-PSS"):
        rsa = asn1.parse_one(key_bytes).children()
        n = asn1.decode_int(rsa[0])
        return name, n.bit_length(), None
    if name == "EC":
        if len(alg_parts) > 1 and alg_parts[1].tag == asn1.OID:
            curve_oid = asn1.decode_oid(alg_parts[1])
            curve, bits = CURVES.get(curve_oid, (curve_oid, None))
            return name, bits, curve
        return name, None, None
    if name == "Ed25519":
        return name, 256, None
    if name == "Ed448":
        return name, 456, None
    if name == "DSA" and len(alg_parts) > 1 and alg_parts[1].tag == asn1.SEQUENCE:
        p = asn1.decode_int(alg_parts[1].children()[0])
        return name, p.bit_length(), None
    return name, None, None


def _find_uris(data: bytes, depth: int = 0) -> list[str]:
    """Collect every [6] uniformResourceIdentifier GeneralName inside ``data``."""
    if depth > asn1.MAX_DEPTH:
        raise DERError("nesting too deep")
    out: list[str] = []
    for t in asn1.parse_all(data):
        if t.tag == 0x86:
            out.append(t.value.decode("ascii", "replace"))
        elif t.constructed:
            out.extend(_find_uris(t.value, depth + 1))
    return out


def _apply_extension(cert: Certificate, oid: str, value: bytes) -> None:
    if oid == EXT_SAN:
        for tag, v in ((c.tag, c.value) for c in asn1.parse_one(value).children()):
            if tag == 0x82:
                cert.san_dns.append(v.decode("ascii", "replace"))
            elif tag == 0x87:
                if len(v) in (4, 16):
                    cert.san_ip.append(str(ipaddress.ip_address(v)))
                else:
                    cert.san_ip.append(v.hex())
            elif tag == 0x81:
                cert.san_email.append(v.decode("ascii", "replace"))
            elif tag == 0x86:
                cert.san_uri.append(v.decode("ascii", "replace"))
    elif oid == EXT_BC:
        cert.has_basic_constraints = True
        for c in asn1.parse_one(value).children():
            if c.tag == asn1.BOOLEAN:
                cert.is_ca = asn1.decode_bool(c)
            elif c.tag == asn1.INTEGER:
                cert.path_len = asn1.decode_int(c)
    elif oid == EXT_KU:
        bits, _ = asn1.decode_bit_string(asn1.parse_one(value))
        cert.key_usage = [name for i, name in enumerate(KEY_USAGE_BITS)
                          if i // 8 < len(bits) and bits[i // 8] & (0x80 >> (i % 8))]
    elif oid == EXT_EKU:
        cert.eku = [EKU_NAMES.get(o, o) for o in
                    (asn1.decode_oid(c) for c in asn1.parse_one(value).children())]
    elif oid == EXT_SKI:
        cert.ski = asn1.expect(asn1.parse_one(value), asn1.OCTET_STRING, "SKI").value.hex()
    elif oid == EXT_AKI:
        for c in asn1.parse_one(value).children():
            if c.tag == 0x80:
                cert.aki = c.value.hex()
    elif oid == EXT_CRLDP:
        cert.crl_urls = _find_uris(asn1.parse_one(value).value)
    elif oid == EXT_AIA:
        for ad in asn1.parse_one(value).children():
            parts = ad.children()
            if len(parts) != 2:
                continue
            method = asn1.decode_oid(parts[0])
            if parts[1].tag != 0x86:
                continue
            url = parts[1].value.decode("ascii", "replace")
            if method == AIA_OCSP:
                cert.ocsp_urls.append(url)
            elif method == AIA_CA_ISSUERS:
                cert.ca_issuer_urls.append(url)


def _parse(der: bytes) -> Certificate:
    top = asn1.expect(asn1.parse_one(der), asn1.SEQUENCE, "Certificate")
    parts = top.children()
    if len(parts) != 3:
        raise DERError("Certificate must have tbsCertificate, signatureAlgorithm, signature")
    tbs = asn1.expect(parts[0], asn1.SEQUENCE, "TBSCertificate").children()
    i = 0
    version = 1
    if tbs and tbs[0].tag == 0xA0:
        version = asn1.decode_int(asn1.parse_one(tbs[0].value)) + 1
        i = 1
    if len(tbs) < i + 6:
        raise DERError("TBSCertificate is missing fields")
    serial = asn1.decode_int(tbs[i])
    issuer_tlv, validity, subject_tlv, spki = tbs[i + 2], tbs[i + 3], tbs[i + 4], tbs[i + 5]
    times = asn1.expect(validity, asn1.SEQUENCE, "Validity").children()
    if len(times) != 2:
        raise DERError("Validity needs two times")
    sig_oid = asn1.decode_oid(asn1.expect(parts[1], asn1.SEQUENCE, "AlgorithmIdentifier").children()[0])
    asn1.decode_bit_string(parts[2])
    key_alg, key_bits, curve = _parse_spki(spki)
    cert = Certificate(
        der=bytes(der), version=version, serial=serial,
        signature_algorithm=SIG_ALGS.get(sig_oid, sig_oid), signature_oid=sig_oid,
        issuer=_parse_name(issuer_tlv), subject=_parse_name(subject_tlv),
        issuer_der=issuer_tlv.raw, subject_der=subject_tlv.raw,
        not_before=asn1.decode_time(times[0]), not_after=asn1.decode_time(times[1]),
        key_algorithm=key_alg, key_bits=key_bits, key_curve=curve, spki_der=spki.raw,
    )
    for extra in tbs[i + 6:]:
        if extra.tag != 0xA3:
            continue
        exts = asn1.expect(asn1.parse_one(extra.value), asn1.SEQUENCE, "Extensions")
        for ext in exts.children():
            ep = asn1.expect(ext, asn1.SEQUENCE, "Extension").children()
            oid = asn1.decode_oid(ep[0])
            value = asn1.expect(ep[-1], asn1.OCTET_STRING, "extnValue").value
            cert.extension_oids.append(oid)
            _apply_extension(cert, oid, value)
    return cert


def parse_certificate(der: bytes) -> Certificate:
    """Parse one DER certificate. Any malformed input raises ``CertParseError``."""
    try:
        return _parse(der)
    except CertParseError:
        raise
    except (DERError, IndexError, ValueError, TypeError, KeyError, OverflowError,
            UnicodeDecodeError, RecursionError) as exc:
        raise CertParseError(str(exc) or exc.__class__.__name__) from exc
