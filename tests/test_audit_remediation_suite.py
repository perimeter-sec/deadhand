#!/usr/bin/env python3
"""
SPECTRE Peer-Audit Remediation & Security Regression Test Suite
===============================================================
Covers P0-P3 security, concurrency, FFI, SAST/IaC/SCA, DB WAL, and UI contracts.
Compatible with both `pytest` and direct `python3 tests/test_audit_remediation_suite.py`.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.advisory_kb import match_version_advisories
from core.compliance_exporter import build_sarif_report
from core.database import DatabaseManager
from core.http_engine import is_unsafe_redirect_target
from core.iac_auditor import _safe_yaml_load, audit_dockerfile_text, audit_terraform_hcl
from core.native_bridge import fast_go_osint_pivot_graph
from core.sast_ast_engine import analyze_go_java_taint_flow, analyze_js_ts_taint_flow, analyze_python_ast_taint
from core.sca_engine import parse_manifest_dependencies
from core.scope_guard import ScopeGuard


def test_studio_html_dom_xss_and_qod_contracts() -> None:
    html_txt = (ROOT / "ui" / "studio_app.html").read_text(encoding="utf-8")
    assert not re.search(r'onclick="[^"]*\$\{', html_txt), "Inline onclick interpolation found"
    assert ".includes('9')" not in html_txt, "Fragile .includes('9') QoD check found"
    assert "data-select-host" in html_txt and "isConfirmedFinding" in html_txt
    assert "document.getElementById('cfg-auth-a').value = '';" in html_txt


def test_go_stdin_ipc_creates_zero_tmp_files() -> None:
    tmp_dir = Path(tempfile.gettempdir())
    before = set(tmp_dir.glob(f"spectre_go_ipc_{os.getpid()}_*.json"))
    rep = fast_go_osint_pivot_graph([{"domain": "app.corp.local", "ip": "10.10.1.5"}])
    after = set(tmp_dir.glob(f"spectre_go_ipc_{os.getpid()}_*.json"))
    assert isinstance(rep, dict)
    assert after == before, f"Unexpected /tmp IPC file created: {after - before}"


def test_sarif_network_port_vs_source_line() -> None:
    sarif = build_sarif_report({
        "project": {"id": 1, "name": "SarifCheck"},
        "findings": [
            {"id": 1, "title": "Redis Open", "severity": "High", "cvss_score": 8.0, "cwe": "CWE-306", "asset": "sub.corp.local:6379", "triage_status": "Verified"},
            {"id": 2, "title": "SMB Exposure", "severity": "High", "cvss_score": 7.5, "cwe": "CWE-284", "asset": "10.10.10.5:445", "triage_status": "Verified"},
            {"id": 3, "title": "SQLi SAST", "severity": "High", "cvss_score": 8.6, "cwe": "CWE-89", "asset": "src/api/orders.py:88", "triage_status": "Verified"},
        ],
    })
    locs = [r["locations"][0]["physicalLocation"] for r in sarif["runs"][0]["results"]]
    assert "region" not in locs[0] and "region" not in locs[1]
    assert locs[2]["region"]["startLine"] == 88


def test_rust_cpe_left_word_boundary_and_openssh_backport() -> None:
    assert match_version_advisories("Server: index 2.30.0\nX-Trace: x-ray/2.5.0") == []
    assert not any("CVE-2024-6387" in str(a.get("cve")) for a in match_version_advisories("ssh\ncpe:/a:openbsd:openssh:8.9p1\nSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"))


def test_polyglot_sast_iac_sca_and_db_normalization() -> None:
    py_f, _ = analyze_python_ast_taint("import os\ndef ep(cursor, *, uid: str, host: str):\n    cursor.execute(f'SELECT * FROM u WHERE id={uid}')\n    q: str = 'ping ' + host\n    os.system(q)\n")
    ts_f, _ = analyze_js_ts_taint_flow("function h(req, res, db) {\n  const { id } = req.query;\n  const sql: string =\n    'SELECT * FROM u WHERE id=' + id;\n  db.query(sql);\n}\n")
    jv_f, _ = analyze_go_java_taint_flow("void h(HttpServletRequest request, Statement st) {\n  var u = request.getParameter(\"u\");\n  var sql = \"SELECT * FROM t WHERE u=\" + u;\n  st.executeQuery(sql);\n}\n", ".java")
    assert {x["cwe"] for x in py_f} == {"CWE-89", "CWE-78"} and ts_f and jv_f
    assert any(x[3] == "CWE-494" for x in audit_dockerfile_text("FROM ubuntu:24.04\nRUN curl -fsSL https://example.com/i.sh \\\n | sh\n"))
    assert any(x[3] == "CWE-284" for x in audit_terraform_hcl('resource "aws_s3_bucket" "b" {\n url = "https://a.com" // c\n acl = "public-read"\n}'))
    assert _safe_yaml_load("# " + ("* " * 80) + "\napiVersion: v1\nkind: Pod\n").get("kind") == "Pod"
    assert len(parse_manifest_dependencies("requirements.txt", "uvicorn[standard]==0.29.0\nrequests==2.31.0\nrequests==2.25.0\n")) == 3

    sg = ScopeGuard("corp.local", "127.0.0.0/8")
    assert is_unsafe_redirect_target("http://localhost/admin", sg) is True
    db = DatabaseManager(":memory:")
    pid = db.create_project("T", "127.0.0.1\ncorp.local", "")
    db.upsert_domain(pid, "127.0.0.1", ip="127.0.0.1", source="primary_target")
    db.upsert_endpoint(pid, "http://corp.local/items?id=1&a=2", "GET")
    db.upsert_endpoint(pid, "http://corp.local/items?id=9&b=3", "GET")
    b = db.get_project_bundle(pid)
    assert b["domains"][0]["ip"] == "127.0.0.1" and len(b["endpoints"]) == 1


if __name__ == "__main__":
    test_studio_html_dom_xss_and_qod_contracts()
    test_go_stdin_ipc_creates_zero_tmp_files()
    test_sarif_network_port_vs_source_line()
    test_rust_cpe_left_word_boundary_and_openssh_backport()
    test_polyglot_sast_iac_sca_and_db_normalization()
    print("AUDIT_REMEDIATION_SUITE=PASSED_5_OF_5")
