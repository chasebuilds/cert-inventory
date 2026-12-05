# cert-inventory

Offline certificate inventory and hygiene report built from exported files. Point it at PEM bundles, DER files, PKCS#7 (`.p7b`) bundles and the CSV export of any TLS scanner. It de-duplicates the certificates, finds out which team owns each one and where it is served, flags hygiene problems, and gives you an expiry calendar (with `.ics` reminders), per-owner renewal runbooks, and a self-contained HTML report.

- Standard library only at run time (Python 3.11+). It has its own DER/ASN.1 parser for X.509 v3.
- It reads only the files you name. It never opens a socket, never makes a TLS handshake and never reads a system certificate store, key store or browser profile.
- Its focus is fleet inventory: expiry, ownership and where each certificate is served. To lint one certificate or one TLS configuration in depth, use the sibling project [tls-lint](https://github.com/chasebuilds/tls-lint).

This is a portfolio project by chasebuilds. It is not affiliated with any certificate authority or certificate-management vendor.

![Overview, light theme](docs/overview-light.png)

## Install

```bash
pip install -e ".[dev]"      # from a checkout; console script: cert-inventory
```

PyPI name check (2026-12-05): `https://pypi.org/pypi/cert-inventory/json` returned 404, so the distribution name is `cert-inventory`. It is not published to PyPI.

## Quick start

```bash
cert-inventory demo --out-dir demo          # synthetic fleet + every report
cert-inventory check demo/bundles --scan-csv demo/scan.csv --owners demo/owners.toml
cert-inventory check certs/ --scan-csv scan.csv --owners owners.toml --format html -o report.html
cert-inventory calendar certs/ --by week --ics renewals.ics
cert-inventory runbook certs/ --owners owners.toml --out-dir runbooks
```

The demo prints 24 findings over 21 unique certificates (18 leaves, 3 CAs) seen on 24 endpoints, with every check firing at least once. A copy of its HTML report is in [docs/example-report.html](docs/example-report.html).

## Commands

| Command | What it does | Formats |
|---|---|---|
| `scan` | parse the inputs and list the de-duplicated inventory | text, json, csv |
| `check` | run the hygiene checks; `--fail-on high` exits 1 for CI, `--min-severity` filters | text, json, csv, md, html |
| `calendar` | expiry buckets by `--by week` or `--by month`; `--ics FILE` writes reminders | text, json, md |
| `owners` | certificates, findings and next expiry per owner | text, json, csv |
| `runbook` | one Markdown renewal runbook per owner (`--out-dir`), or one to stdout (`--owner`) | md |
| `demo` | write a synthetic fleet, then every report, into `--out-dir` | all |

Every command takes `paths...` (files or folders; folders are searched for `.pem .crt .cer .cert .der .p7b .p7c`), `--scan-csv` (repeatable), `--owners`, `--now` (evaluate as of an ISO time, for reproducible reports), `--format` and `-o`.

## Inputs

**Certificate files.** PEM bundles with any number of `CERTIFICATE` blocks, PEM `PKCS7` blocks, raw DER certificates and DER PKCS#7 degenerate bundles (certificates only, no signers). Other PEM blocks are skipped with a note. A private key block is skipped and counted, and its contents are never stored or printed.

**Scan CSV.** Header row, case-insensitive columns:

| Column | Meaning |
|---|---|
| `host` | hostname or IP the scanner connected to (required) |
| `port` | port number |
| `pem` | the served certificate as PEM or bare base64 DER (the first one in the cell counts) |
| `fingerprint` | SHA-256 or SHA-1 hex, colons optional, used when there is no `pem` |
| `observed` | ISO date or time of the observation |
| `env` | `production` (default), `staging`, ... Only production rows trigger the self-signed check |

Rows whose fingerprint matches nothing in the inputs are listed as unmatched rather than dropped.

**Owner rules** (TOML or JSON, same shape). The first rule with a matching pattern wins. Patterns are case-insensitive globs.

```toml
[[rule]]
owner = "payments"
contact = "payments-oncall@corp.example"
san = ["pay.example", "*.pay.example"]   # SAN DNS names and IPs
subject = ["*O=Example Payments*"]       # subject DN string
host = ["pay-*.corp.example"]            # hosts seen in the scan
```

## What gets parsed

Serial, issuer and subject DN, validity (UTCTime and GeneralizedTime, RFC 5280 4.1.2.5), SPKI algorithm and size (RSA modulus bits, EC curve by OID, Ed25519/Ed448, DSA), signature algorithm, and these extensions: subjectAltName (DNS, IP, email, URI), basicConstraints, keyUsage, extendedKeyUsage, subject and authority key identifiers, CRL distribution points and AIA (OCSP and caIssuers). The CRL and AIA URLs are kept as strings only and are never fetched. Fingerprints are SHA-256 of the DER, and duplicate keys are found by SHA-256 of the SubjectPublicKeyInfo.

Chains are built inside the inputs: the issuer is looked up by AKI to SKI first, then by issuer DN.

## Checks

| Id | Severity | Fires when |
|---|---|---|
| `expired` | critical | notAfter is in the past |
| `expiring-7d` / `-30d` / `-60d` | high / medium / low | still valid, expires within that many days (one finding, the tightest bucket) |
| `not-yet-valid` | medium | notBefore is in the future |
| `weak-rsa-key` | high | RSA modulus under 2048 bits |
| `weak-signature` | high (low for a self-signed root) | MD2, MD5 or SHA-1 signature |
| `long-validity` | medium | TLS leaf validity exceeds the CA/B Forum maximum for its issuance date (see below) |
| `missing-san` | high | leaf with no DNS or IP subjectAltName |
| `wildcard-sprawl` | medium | one wildcard name served on 5 or more hosts (`--wildcard-threshold`) |
| `duplicate-key` | medium | several distinct certificates share one public key |
| `self-signed-leaf` | high | a self-signed leaf is served on a production endpoint |
| `incomplete-chain` | medium | the leaf's issuer is not in the inputs (by AKI/SKI, then DN) |
| `ca-as-leaf` | high | a certificate with `cA=TRUE` is served by an endpoint |
| `missing-serverauth` | high | a served leaf has extendedKeyUsage without serverAuth |
| `no-eku` | low | a served leaf has no extendedKeyUsage at all |
| `unknown-owner` | low | no owner rule matched a leaf |

Every finding carries an explanation and a fix in all output formats.

**Validity limit.** The `long-validity` check follows the CA/Browser Forum Baseline Requirements section 6.3.2 (version 2.3.2, read 2026-12-05): 398 days for certificates issued before 2026-03-15, 200 days before 2027-03-15, 100 days before 2029-03-15, and 47 days after that. notBefore stands in for the issuance date. Days are counted as in that section (86,400 seconds; any remainder counts as another day), and the validity period includes both endpoints, as RFC 5280 4.1.2.5 defines it. It only applies to leaves that can be used for TLS (serverAuth or no EKU).

## Outputs

![Expiry calendar](docs/calendar.png)

- **HTML** (`check --format html`): one self-contained file with no external fonts, scripts or images. It has Overview, Findings (severity filter), Calendar (by month or week, with a timeline), Owners and Inventory (search) views, light and dark themes with a toggle (or `?theme=dark`), and it respects `prefers-reduced-motion`. Hover or tab to any row for the explanation, fix and chain.
- **ICS**: one all-day event per certificate on its renew-by date (default 30 days before expiry, clamped to today), with a 7-day display alarm. CRLF line endings, lines folded at 75 octets, text escaped as iCalendar requires.
- **Runbooks**: one Markdown file per owner, with a summary table, findings with fixes, and renewal steps for each certificate.
- JSON, CSV and Markdown versions of the inventory and findings.

![Dark theme](docs/overview-dark.png)

## How the test and demo certificates are made

All certificates in the tests and the demo are generated in-process by `cert_inventory/synth.py` using the same DER encoder the tests check. The "public keys" are random numbers of the requested size (RSA) or random curve points (EC), seeded so output is deterministic. The signatures are random bytes of the right length: the DER structure is valid, but the signatures will not verify. No private key exists at any point, and the repo contains no key files. A test scans every text file for PEM private key blocks. The demo uses only `.example` hostnames and documentation IP ranges.

## Development

```bash
py -3.14 -m venv .venv && .venv/Scripts/pip install -e ".[dev]"
ruff check .
pytest -q
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14. The suite has 165 tests covering DER edge cases (both time encodings, long-form lengths, malformed and fuzzed input), every parsed field, each check firing and not firing, chain building, de-duplication, owner mapping, ICS structure, the CLI, and hygiene tests (no network imports in `src`, no private keys, no em dashes).

## Evaluation and limits

- **Signatures are not verified.** Chains are matched by key identifiers and names only. A forged certificate with the right names would chain.
- **No revocation checks.** CRL and OCSP URLs are recorded, never fetched.
- **No live data.** What the report says about endpoints is only as fresh as the scan CSV you give it.
- `incomplete-chain` means the issuer is missing from your inputs. Without the server's own chain it cannot tell whether the endpoint itself serves a broken chain.
- `self-signed` is decided structurally (issuer DN equals subject DN, and the AKI is absent or equals the SKI).
- `long-validity` uses notBefore as the issuance date. Private PKI certificates are not bound by the Baseline Requirements, so treat that finding as advice for internal CAs.
- Name constraints, policy constraints, certificate policies and CT SCTs are not evaluated; [tls-lint](https://github.com/chasebuilds/tls-lint) covers per-certificate linting.
- The parser is strict DER. BER-encoded inputs (indefinite lengths, non-minimal lengths) are rejected with a note instead of guessed at.
- Tested only against synthetic certificates generated by this project, not a corpus of real-world certificates.

## References

- RFC 5280, Internet X.509 PKI Certificate and CRL Profile: https://www.rfc-editor.org/rfc/rfc5280 (validity encoding 4.1.2.5, subjectAltName 4.2.1.6)
- CA/Browser Forum, Baseline Requirements for TLS Server Certificates, version 2.3.2, section 6.3.2: https://cabforum.org/working-groups/server/baseline-requirements/requirements/

## Related projects

- [tls-lint](https://github.com/chasebuilds/tls-lint): offline X.509 and TLS config linter

## License

MIT, see [LICENSE](LICENSE).
