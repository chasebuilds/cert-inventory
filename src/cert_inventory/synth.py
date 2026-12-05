"""Synthetic certificate builder for the demo and the tests.

Everything here is fake on purpose:

* "Public keys" are random numbers of the requested size (RSA) or random curve
  points (EC). No private key exists anywhere, so nothing can leak.
* Signatures are random bytes of the right length. They are structurally valid
  DER but will not verify. cert-inventory never verifies signatures.

Output is deterministic for a given ``seed`` so tests and docs are reproducible.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import random
from dataclasses import dataclass, field
from datetime import datetime

from . import asn1
from .x509 import CURVES, EKU_NAMES, KEY_USAGE_BITS, SIG_ALGS

_SIG_OID = {v: k for k, v in SIG_ALGS.items()}
_EKU_OID = {v: k for k, v in EKU_NAMES.items()}
_CURVE_OID = {name: oid for oid, (name, _) in CURVES.items()}
_ATTR_OID = {"CN": "2.5.4.3", "O": "2.5.4.10", "OU": "2.5.4.11", "C": "2.5.4.6", "L": "2.5.4.7", "ST": "2.5.4.8"}


@dataclass
class KeySpec:
    kind: str = "RSA"  # RSA or EC
    bits: int = 2048
    curve: str = "P-256"
    seed: str = "key"

    def spki(self) -> bytes:
        rng = random.Random(f"spki:{self.kind}:{self.bits}:{self.curve}:{self.seed}")
        if self.kind == "RSA":
            n = rng.getrandbits(self.bits) | (1 << (self.bits - 1)) | 1
            pub = asn1.seq(asn1.integer(n), asn1.integer(65537))
            alg = asn1.seq(asn1.oid("1.2.840.113549.1.1.1"), asn1.null())
            return asn1.seq(alg, asn1.bit_string(pub))
        size = {"P-256": 32, "P-384": 48, "P-521": 66}.get(self.curve, 32)
        point = b"\x04" + bytes(rng.getrandbits(8) for _ in range(size * 2))
        alg = asn1.seq(asn1.oid("1.2.840.10045.2.1"), asn1.oid(_CURVE_OID[self.curve]))
        return asn1.seq(alg, asn1.bit_string(point))

    def key_id(self) -> bytes:
        # RFC 5280 4.2.1.2 method (1): SHA-1 of the subjectPublicKey BIT STRING value.
        spki = asn1.parse_one(self.spki()).children()
        return hashlib.sha1(asn1.decode_bit_string(spki[1])[0]).digest()  # noqa: S324

    @property
    def sig_len(self) -> int:
        return self.bits // 8 if self.kind == "RSA" else 72


@dataclass
class CertSpec:
    cn: str | None
    not_before: datetime
    not_after: datetime
    org: str | None = "Example Demo Org"
    key: KeySpec = field(default_factory=KeySpec)
    issuer: CertSpec | None = None  # None means self-signed
    signature: str = "sha256WithRSAEncryption"
    dns: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    is_ca: bool = False
    path_len: int | None = None
    basic_constraints: bool = True
    key_usage: list[str] | None = None
    eku: list[str] | None = None
    ski: bool = True
    aki: bool = True
    crl_urls: list[str] = field(default_factory=list)
    ocsp_urls: list[str] = field(default_factory=list)
    ca_issuer_urls: list[str] = field(default_factory=list)
    serial: int | None = None
    force_generalized_time: bool = False
    issuer_name_override: list[tuple[str, str]] | None = None
    issuer_key_id_override: bytes | None = None

    def name(self) -> list[tuple[str, str]]:
        out = []
        if self.org:
            out.append(("O", self.org))
        if self.cn:
            out.append(("CN", self.cn))
        return out


def encode_name(rdns: list[tuple[str, str]]) -> bytes:
    items = []
    for k, v in rdns:
        val = asn1.printable(v) if k == "C" else asn1.utf8(v)
        items.append(asn1.set_of(asn1.seq(asn1.oid(_ATTR_OID[k]), val)))
    return asn1.seq(*items)


def _ext(oid: str, value: bytes, critical: bool = False) -> bytes:
    parts = [asn1.oid(oid)]
    if critical:
        parts.append(asn1.boolean(True))
    parts.append(asn1.octet_string(value))
    return asn1.seq(*parts)


def _ku_bits(names: list[str]) -> bytes:
    n = 0
    for name in names:
        n |= 1 << (15 - KEY_USAGE_BITS.index(name))
    raw = n.to_bytes(2, "big")
    raw = raw.rstrip(b"\x00") or b"\x00"
    last = raw[-1]
    unused = (last & -last).bit_length() - 1 if last else 0
    return asn1.bit_string(raw, unused)


def build_der(spec: CertSpec) -> bytes:
    issuer = spec.issuer or spec
    issuer_name = spec.issuer_name_override or issuer.name()
    rng = random.Random(f"cert:{spec.cn}:{spec.serial}:{spec.not_before.isoformat()}:{spec.key.seed}")
    serial = spec.serial if spec.serial is not None else rng.getrandbits(64) | 1
    sig_alg = asn1.seq(asn1.oid(_SIG_OID[spec.signature]), asn1.null())

    exts: list[bytes] = []
    if spec.basic_constraints:
        bc = []
        if spec.is_ca:
            bc.append(asn1.boolean(True))
            if spec.path_len is not None:
                bc.append(asn1.integer(spec.path_len))
        exts.append(_ext("2.5.29.19", asn1.seq(*bc), critical=True))
    ku = spec.key_usage
    if ku is None:
        ku = ["keyCertSign", "cRLSign"] if spec.is_ca else ["digitalSignature", "keyEncipherment"]
    if ku:
        exts.append(_ext("2.5.29.15", _ku_bits(ku), critical=True))
    if spec.eku:
        exts.append(_ext("2.5.29.37", asn1.seq(*(asn1.oid(_EKU_OID.get(e, e)) for e in spec.eku))))
    if spec.ski:
        exts.append(_ext("2.5.29.14", asn1.octet_string(spec.key.key_id())))
    if spec.aki:
        kid = spec.issuer_key_id_override or issuer.key.key_id()
        exts.append(_ext("2.5.29.35", asn1.seq(asn1.ctx(0, kid, constructed=False))))
    if spec.dns or spec.ips:
        names = [asn1.ctx(2, d.encode("ascii"), constructed=False) for d in spec.dns]
        names += [asn1.ctx(7, ipaddress.ip_address(i).packed, constructed=False) for i in spec.ips]
        exts.append(_ext("2.5.29.17", asn1.seq(*names)))
    if spec.crl_urls:
        dps = [asn1.seq(asn1.ctx(0, asn1.ctx(0, asn1.ctx(6, u.encode(), constructed=False))))
               for u in spec.crl_urls]
        exts.append(_ext("2.5.29.31", asn1.seq(*dps)))
    if spec.ocsp_urls or spec.ca_issuer_urls:
        ads = [asn1.seq(asn1.oid("1.3.6.1.5.5.7.48.1"), asn1.ctx(6, u.encode(), constructed=False))
               for u in spec.ocsp_urls]
        ads += [asn1.seq(asn1.oid("1.3.6.1.5.5.7.48.2"), asn1.ctx(6, u.encode(), constructed=False))
                for u in spec.ca_issuer_urls]
        exts.append(_ext("1.3.6.1.5.5.7.1.1", asn1.seq(*ads)))

    tbs_parts = [
        asn1.ctx(0, asn1.integer(2)),
        asn1.integer(serial),
        sig_alg,
        encode_name(issuer_name),
        asn1.seq(asn1.time_value(spec.not_before, spec.force_generalized_time),
                 asn1.time_value(spec.not_after, spec.force_generalized_time)),
        encode_name(spec.name()),
        spec.key.spki(),
    ]
    if exts:
        tbs_parts.append(asn1.ctx(3, asn1.seq(*exts)))
    tbs = asn1.seq(*tbs_parts)
    signature = bytes(rng.getrandbits(8) for _ in range(issuer.key.sig_len))
    return asn1.seq(tbs, sig_alg, asn1.bit_string(signature))


def to_pem(der: bytes, label: str = "CERTIFICATE") -> str:
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def build_p7b(ders: list[bytes]) -> bytes:
    """A degenerate PKCS#7 SignedData (certificates only, no signers)."""
    signed = asn1.seq(
        asn1.integer(1),
        asn1.set_of(),
        asn1.seq(asn1.oid("1.2.840.113549.1.7.1")),
        asn1.ctx(0, b"".join(ders)),
        asn1.set_of(),
    )
    return asn1.seq(asn1.oid("1.2.840.113549.1.7.2"), asn1.ctx(0, signed))
