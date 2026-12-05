"""A synthetic fleet that trips every check at least once.

Hosts are under ``.example`` and IPs come from the documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Keys are random numbers and
signatures are random bytes: see ``synth.py``.
"""

from __future__ import annotations

import csv
import hashlib
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .synth import CertSpec, KeySpec, build_der, build_p7b, to_pem

OWNERS_TOML = """\
# Owner rules for the demo fleet. First match wins.
[[rule]]
owner = "web-platform"
contact = "web-oncall@corp.example"
san = ["*.shop.example", "shop.example"]

[[rule]]
owner = "payments"
contact = "payments-oncall@corp.example"
san = ["pay.example", "*.pay.example"]

[[rule]]
owner = "identity"
contact = "iam-team@corp.example"
san = ["login.corp.example", "intranet.corp.example", "mail.corp.example"]
host = ["intranet*.corp.example"]

[[rule]]
owner = "edge"
contact = "edge-team@corp.example"
san = ["*.cdn.example"]

[[rule]]
owner = "pki"
contact = "pki@corp.example"
subject = ["*CN=Example Demo*CA*"]
"""


def demo_specs(now: datetime) -> dict[str, CertSpec]:
    d = lambda n: now + timedelta(days=n)  # noqa: E731
    root = CertSpec("Example Demo Root CA", d(-3000), d(4000), key=KeySpec("RSA", 4096, seed="root"),
                    is_ca=True, aki=False, serial=1)
    inter = CertSpec("Example Demo Issuing CA 1", d(-900), d(1800), key=KeySpec("RSA", 2048, seed="int1"),
                     issuer=root, is_ca=True, path_len=0, serial=2,
                     crl_urls=["http://crl.pki.example/root.crl"],
                     ca_issuer_urls=["http://pki.example/root.cer"])
    partner_ca = CertSpec("Partner Issuing CA", d(-500), d(1500), org="Partner Example Ltd",
                          key=KeySpec("RSA", 2048, seed="partner"), is_ca=True)

    def leaf(cn: str, nb: int, na: int, **kw) -> CertSpec:
        kw.setdefault("dns", [cn])
        kw.setdefault("eku", ["serverAuth"])
        kw.setdefault("issuer", inter)
        kw.setdefault("key", KeySpec("RSA", 2048, seed=cn))
        kw.setdefault("crl_urls", ["http://crl.pki.example/issuing1.crl"])
        kw.setdefault("ocsp_urls", ["http://ocsp.pki.example"])
        kw.setdefault("ca_issuer_urls", ["http://pki.example/issuing1.cer"])
        return CertSpec(cn, d(nb), d(na), **kw)

    shared = KeySpec("RSA", 2048, seed="shared-key")
    return {
        "root": root, "inter": inter, "partner_ca": partner_ca,
        "www": leaf("www.shop.example", -15, 75, dns=["www.shop.example", "shop.example"]),
        "api": leaf("api.shop.example", -70, 20),
        "pay": leaf("pay.example", -95, -5, dns=["pay.example", "www.pay.example"]),
        "login": leaf("login.corp.example", -85, 5),
        "cdn": leaf("*.cdn.example", -135, 45, dns=["*.cdn.example", "cdn.example"]),
        "legacy": CertSpec("legacy.corp.example", datetime(2024, 3, 1, tzinfo=timezone.utc), d(150),
                           key=KeySpec("RSA", 1024, seed="legacy"), issuer=inter,
                           signature="sha1WithRSAEncryption", dns=["legacy.corp.example"], eku=["serverAuth"]),
        "intranet": CertSpec("intranet.corp.example", d(-200), d(165), key=KeySpec("RSA", 2048, seed="intranet"),
                             dns=["intranet.corp.example"], eku=["serverAuth"], aki=False),
        "lab": CertSpec("lab.corp.example", d(-30), d(335), key=KeySpec("EC", curve="P-256", seed="lab"),
                        signature="ecdsa-with-SHA256", dns=["lab.corp.example"], eku=["serverAuth"], aki=False),
        "future": leaf("future.shop.example", 10, 100),
        "nosan": leaf("nosan.corp.example", -40, 140, dns=[]),
        "partner": leaf("orphan.partner.example", -60, 110, issuer=partner_ca,
                        crl_urls=[], ocsp_urls=[], ca_issuer_urls=[]),
        "reuse_a": leaf("reuse-a.shop.example", -20, 70, key=shared),
        "reuse_b": leaf("reuse-b.shop.example", -10, 80, key=shared),
        "mail": leaf("mail.corp.example", -50, 130, eku=["clientAuth"]),
        "metrics": leaf("metrics.shop.example", -5, 175, key=KeySpec("EC", curve="P-256", seed="metrics"),
                        signature="ecdsa-with-SHA256", ips=["192.0.2.40"]),
        "longlived": leaf("archive.shop.example", -40, 325),
        "renewal": leaf("status.shop.example", -60, 32),
        "far": leaf("docs.shop.example", -3, 190, dns=["docs.shop.example"]),
        "gt2050": CertSpec("Example Demo Long-Lived Root", datetime(2025, 1, 1, tzinfo=timezone.utc),
                           datetime(2055, 1, 1, tzinfo=timezone.utc), key=KeySpec("RSA", 4096, seed="root2"),
                           is_ca=True, aki=False, serial=3),
    }


def demo_files(now: datetime) -> dict[str, bytes]:
    """Every file of the demo dataset, keyed by relative path."""
    specs = demo_specs(now)
    der = {k: build_der(s) for k, s in specs.items()}
    files: dict[str, bytes] = {}
    files["bundles/ca-chain.p7b"] = build_p7b([der["inter"], der["root"]])
    files["bundles/roots/long-lived-root.der"] = der["gt2050"]
    web = ["www", "api", "future", "reuse_a", "reuse_b", "metrics", "longlived", "renewal", "far"]
    files["bundles/web-platform.pem"] = "".join(to_pem(der[k]) for k in web + ["inter"]).encode()
    files["bundles/corp.pem"] = "".join(to_pem(der[k]) for k in ["login", "legacy", "intranet", "lab", "nosan", "mail"]).encode()
    files["bundles/payments.crt"] = (to_pem(der["pay"]) + to_pem(der["inter"])).encode()
    files["bundles/edge.pem"] = to_pem(der["cdn"]).encode()
    files["bundles/partner-leaf.der"] = der["partner"]

    obs_day = (now - timedelta(days=1)).strftime("%Y-%m-%dT06:00:00Z")
    fp = {k: hashlib.sha256(v).hexdigest() for k, v in der.items()}
    rows: list[dict[str, str]] = []

    def add(host: str, port: int, key: str, env: str = "production", by_pem: bool = False) -> None:
        rows.append({"host": host, "port": str(port), "pem": to_pem(der[key]) if by_pem else "",
                     "fingerprint": "" if by_pem else ":".join(fp[key][i:i + 2] for i in range(0, 64, 2)).upper(),
                     "observed": obs_day, "env": env})

    add("www.shop.example", 443, "www")
    add("shop.example", 443, "www", by_pem=True)
    add("api.shop.example", 443, "api")
    add("pay.example", 443, "pay")
    add("login.corp.example", 443, "login")
    for i in range(1, 8):
        add(f"edge{i:02d}.cdn.example", 443, "cdn")
    add("legacy.corp.example", 8443, "legacy")
    add("intranet.corp.example", 443, "intranet")
    add("lab.corp.example", 443, "lab", env="staging", by_pem=True)
    add("nosan.corp.example", 443, "nosan")
    add("orphan.partner.example", 443, "partner")
    add("reuse-a.shop.example", 443, "reuse_a")
    add("reuse-b.shop.example", 443, "reuse_b")
    add("mail.corp.example", 443, "mail")
    add("old-lb.corp.example", 443, "inter")
    add("192.0.2.40", 443, "metrics")
    add("archive.shop.example", 443, "longlived")
    add("status.shop.example", 443, "renewal")
    rows.append({"host": "198.51.100.7", "port": "443", "pem": "", "fingerprint": "ab" * 32,
                 "observed": obs_day, "env": "production"})
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["host", "port", "pem", "fingerprint", "observed", "env"], lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    files["scan.csv"] = buf.getvalue().encode()
    files["owners.toml"] = OWNERS_TOML.encode()
    return files


def write_demo(out_dir: str | Path, now: datetime) -> list[Path]:
    out = Path(out_dir)
    written = []
    for rel, data in demo_files(now).items():
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        written.append(p)
    return written
