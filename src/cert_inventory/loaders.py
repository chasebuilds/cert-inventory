"""Read certificates from exported files: PEM bundles, DER, PKCS#7 and scan CSVs.

Only paths the user names are read. Nothing here touches a system certificate
store or the network.
"""

from __future__ import annotations

import base64
import binascii
import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import asn1
from .x509 import Certificate, CertParseError, parse_certificate

CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".cert"}
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
MAX_FILE_BYTES = 32 * 1024 * 1024


@dataclass
class Loaded:
    cert: Certificate
    source: str


@dataclass
class LoadError:
    source: str
    message: str


@dataclass
class Observation:
    host: str
    port: int | None
    observed: datetime | None
    env: str
    fingerprint: str | None  # sha256 hex once resolved
    raw_fingerprint: str | None = None
    row: int = 0


@dataclass
class LoadResult:
    certs: list[Loaded] = field(default_factory=list)
    errors: list[LoadError] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    skipped_private_keys: int = 0


def parse_pkcs7(der: bytes) -> list[bytes]:
    """Return the certificate DER blobs inside a degenerate PKCS#7 SignedData."""
    try:
        top = asn1.parse_one(der).children()
        if asn1.decode_oid(top[0]) != OID_SIGNED_DATA:
            raise CertParseError("PKCS#7 content is not signedData")
        signed = asn1.parse_one(top[1].value).children()
        for part in signed:
            if part.tag == 0xA0:
                return [c.raw for c in part.children()]
        return []
    except CertParseError:
        raise
    except (asn1.DERError, IndexError, ValueError) as exc:
        raise CertParseError(f"bad PKCS#7: {exc}") from exc


def _looks_like_pkcs7(der: bytes) -> bool:
    return b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" in der[:32]


def certs_from_bytes(data: bytes, source: str, result: LoadResult) -> None:
    """Extract every certificate from raw file bytes (PEM text, DER or PKCS#7)."""
    text = None
    if b"-----BEGIN" in data:
        text = data.decode("ascii", "replace")
    if text is not None:
        found = False
        for i, m in enumerate(PEM_RE.finditer(text)):
            label = m.group(1)
            found = True
            where = f"{source}#{i + 1}"
            if "PRIVATE KEY" in label:
                result.skipped_private_keys += 1
                result.errors.append(LoadError(where, "private key block skipped (never read or stored)"))
                continue
            try:
                body = base64.b64decode("".join(m.group(2).split()), validate=True)
            except (binascii.Error, ValueError):
                result.errors.append(LoadError(where, "bad base64 in PEM block"))
                continue
            if label in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"):
                _add(body, where, result)
            elif label in ("PKCS7", "CMS"):
                _add_pkcs7(body, where, result)
            else:
                result.errors.append(LoadError(where, f"ignored PEM block {label!r}"))
        if not found:
            result.errors.append(LoadError(source, "PEM armor not closed"))
        return
    if _looks_like_pkcs7(data):
        _add_pkcs7(data, source, result)
    else:
        _add(data, source, result)


def _add(der: bytes, source: str, result: LoadResult) -> None:
    try:
        result.certs.append(Loaded(parse_certificate(der), source))
    except CertParseError as exc:
        result.errors.append(LoadError(source, f"not a certificate: {exc}"))


def _add_pkcs7(der: bytes, source: str, result: LoadResult) -> None:
    try:
        blobs = parse_pkcs7(der)
    except CertParseError as exc:
        result.errors.append(LoadError(source, str(exc)))
        return
    for j, blob in enumerate(blobs):
        _add(blob, f"{source}[{j}]", result)


def iter_cert_files(paths: list[str | Path]) -> list[Path]:
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            out.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in CERT_SUFFIXES))
        else:
            out.append(p)
    return out


def load_files(paths: list[str | Path], result: LoadResult | None = None) -> LoadResult:
    result = result or LoadResult()
    for f in iter_cert_files(paths):
        try:
            if f.stat().st_size > MAX_FILE_BYTES:
                result.errors.append(LoadError(str(f), "file too large, skipped"))
                continue
            data = f.read_bytes()
        except OSError as exc:
            result.errors.append(LoadError(str(f), f"cannot read: {exc.strerror or exc}"))
            continue
        certs_from_bytes(data, f.as_posix(), result)
    return result


def normalize_fingerprint(fp: str) -> str:
    return re.sub(r"[^0-9a-f]", "", fp.lower().split("=", 1)[-1])


def parse_observed(s: str) -> datetime | None:
    s = (s or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _cell(row: dict[str, str], *names: str) -> str:
    for n in names:
        v = row.get(n)
        if v:
            return v.strip()
    return ""


def load_scan_csv(path: str | Path, result: LoadResult | None = None) -> LoadResult:
    """Read a scan export. Columns (case-insensitive): host, port, pem, fingerprint, observed, env.

    ``pem`` may hold a PEM block or bare base64 DER. ``fingerprint`` may be SHA-256 or SHA-1
    hex with or without colons. ``env`` defaults to production.
    """
    result = result or LoadResult()
    source = Path(path).as_posix()
    try:
        text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        result.errors.append(LoadError(source, f"cannot read: {exc.strerror or exc}"))
        return result
    return load_scan_text(text, source, result)


def load_scan_text(text: str, source: str, result: LoadResult) -> LoadResult:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        result.errors.append(LoadError(source, "empty scan CSV"))
        return result
    reader.fieldnames = [(f or "").strip().lower() for f in reader.fieldnames]
    if "host" not in reader.fieldnames:
        result.errors.append(LoadError(source, "scan CSV needs a 'host' column"))
        return result
    for n, row in enumerate(reader, start=2):
        host = _cell(row, "host", "hostname", "ip")
        if not host:
            result.errors.append(LoadError(f"{source}:{n}", "row without host skipped"))
            continue
        port_s = _cell(row, "port")
        port = int(port_s) if port_s.isdigit() else None
        obs = Observation(host=host.lower(), port=port, observed=parse_observed(_cell(row, "observed", "date", "seen")),
                          env=(_cell(row, "env", "environment") or "production").lower(), fingerprint=None, row=n)
        pem = _cell(row, "pem", "cert", "certificate")
        if pem:
            before = len(result.certs)
            if "-----BEGIN" in pem:
                certs_from_bytes(pem.encode(), f"{source}:{n}", result)
            else:
                try:
                    certs_from_bytes(base64.b64decode("".join(pem.split()), validate=True), f"{source}:{n}", result)
                except (binascii.Error, ValueError):
                    result.errors.append(LoadError(f"{source}:{n}", "pem column is neither PEM nor base64"))
            if len(result.certs) > before:
                # The first certificate in the cell is the one the endpoint served.
                obs.fingerprint = result.certs[before].cert.sha256
        fp = _cell(row, "fingerprint", "sha256", "sha1")
        if fp and not obs.fingerprint:
            obs.raw_fingerprint = normalize_fingerprint(fp)
        if not obs.fingerprint and not obs.raw_fingerprint:
            result.errors.append(LoadError(f"{source}:{n}", "row has neither a usable pem nor a fingerprint"))
            continue
        result.observations.append(obs)
    return result
