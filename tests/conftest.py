"""Shared helpers. Every certificate in the tests is built in-process by cert_inventory.synth:
public keys are random numbers and signatures are random bytes, so no private key exists."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from cert_inventory.inventory import build_inventory
from cert_inventory.loaders import Loaded, LoadResult, Observation
from cert_inventory.owners import OwnerRules
from cert_inventory.synth import CertSpec, KeySpec, build_der
from cert_inventory.x509 import parse_certificate

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def days(n: float) -> datetime:
    return NOW + timedelta(days=n)


def root_spec(cn: str = "Test Root CA", **kw) -> CertSpec:
    kw.setdefault("key", KeySpec("RSA", 2048, seed=cn))
    return CertSpec(cn, days(-1000), days(3000), is_ca=True, aki=False, **kw)


def leaf_spec(cn: str = "leaf.test.example", nb: float = -10, na: float = 80, issuer: CertSpec | None = None,
              **kw) -> CertSpec:
    kw.setdefault("dns", [cn])
    kw.setdefault("eku", ["serverAuth"])
    kw.setdefault("key", KeySpec("RSA", 2048, seed=cn))
    return CertSpec(cn, days(nb), days(na), issuer=issuer, **kw)


def cert(spec: CertSpec):
    return parse_certificate(build_der(spec))


def inventory(specs: list[CertSpec], observations: list[tuple[str, int]] | None = None,
              rules: OwnerRules | None = None, env: str = "production"):
    """Build an inventory. observations: (host, index into specs)."""
    res = LoadResult()
    for i, s in enumerate(specs):
        res.certs.append(Loaded(cert(s), f"spec{i}"))
    for host, idx in observations or []:
        res.observations.append(Observation(host, 443, NOW, env, res.certs[idx].cert.sha256))
    return build_inventory(res, rules)


@pytest.fixture
def root():
    return root_spec()
