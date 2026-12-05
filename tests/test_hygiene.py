"""Repository hygiene: no network code, no private keys, no em dashes, synthetic hosts only."""

import ast
import ipaddress
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from cert_inventory.demo import demo_specs

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "cert_inventory"
NETWORK = {"socket", "ssl", "urllib", "http", "subprocess", "requests", "httpx", "ftplib", "smtplib", "asyncio",
           "telnetlib", "xmlrpc", "socketserver", "aiohttp", "urllib3"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".yml", ".yaml", ".txt", ".html", ".json", ".csv", ".cfg", ".ini", ".pem",
                 ".gitattributes", ".gitignore", ""}


def repo_text_files():
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT).parts
        if not p.is_file():
            continue
        if any(part.startswith(".") and part not in (".github", ".gitattributes", ".gitignore") for part in rel):
            continue
        if any(part in ("venv", ".venv", "__pycache__", "build", "dist") or part.endswith(".egg-info") for part in rel):
            continue
        if p.suffix.lower() in TEXT_SUFFIXES or p.name in (".gitattributes", ".gitignore", "LICENSE"):
            yield p


def test_src_imports_no_network_modules():
    for f in SRC.glob("*.py"):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            for n in names:
                assert n.split(".")[0] not in NETWORK, f"{f.name} imports {n}"


def test_runtime_loads_no_network_modules():
    # urllib.parse is allowed here: pathlib imports it on some versions and it only parses strings.
    banned = sorted(NETWORK - {"urllib"} | {"urllib.request", "urllib.response", "http.client", "http.server"})
    code = ("import sys; import cert_inventory.cli, cert_inventory.demo, cert_inventory.html_report; "
            f"b = {banned!r}; "
            "print(','.join(sorted(m for m in sys.modules if m in b or m.split('.')[0] in b)))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                         env={"PYTHONPATH": str(ROOT / "src"), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")})
    assert out.stdout.strip() == ""


def test_no_private_key_material_committed():
    pat = re.compile("-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + " KEY-----")
    hits = [p for p in repo_text_files() if pat.search(p.read_text(encoding="utf-8", errors="replace"))]
    assert hits == []


def test_no_em_dashes():
    dash = chr(0x2014)
    hits = [str(p.relative_to(ROOT)) for p in repo_text_files() if dash in p.read_text(encoding="utf-8", errors="replace")]
    assert hits == []


def test_ci_workflow_is_present_and_locked_down():
    wf = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in wf
    assert "actions/checkout@v7" in wf and "actions/setup-python@v7" in wf


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def test_demo_uses_only_reserved_names_and_doc_ips():
    specs = demo_specs(datetime(2026, 12, 1, tzinfo=timezone.utc))
    for s in specs.values():
        for name in s.dns:
            assert name.endswith(".example"), name
        for ip in s.ips:
            assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip
        for url in s.crl_urls + s.ocsp_urls + s.ca_issuer_urls:
            assert re.match(r"http://[a-z0-9.-]+\.example(/|$)", url), url
