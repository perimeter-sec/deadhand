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


def test_op171_op172_op173_bsearch_proxy_and_playbook() -> None:
    import http.server
    import json
    import signal
    import subprocess
    import threading
    import urllib.request
    from core.models import get_scan_profile
    from core.native_bridge import fast_cpp_lookup_nvt, fast_go_lookup_oui, fast_go_lookup_psl, get_go_indexer_bin
    from core.remediation_cookbook import build_offline_host_playbook, build_safe_reproducer

    assert fast_cpp_lookup_nvt("NVT-KEV-CVE-2024-50302") is not None
    assert fast_go_lookup_psl("co.uk") is True and fast_go_lookup_psl("not-a-tld-zzz") is False
    assert isinstance(fast_go_lookup_oui("00:50:56:AA:BB:CC"), dict)
    prof = get_scan_profile("deep_web_dast")
    assert int(prof["max_deep_hosts"]) >= 32 and int(prof["max_bola_endpoints"]) >= 128

    pb = build_offline_host_playbook("db.corp.local", "10.10.2.9", [22, 443, 5432, 8123, 11434], ["https://db.corp.local"], [])
    assert "psql" in pb and "11434/api/tags" in pb and "SELECT%20version()" in build_safe_reproducer({"asset": "10.10.2.9:8123"})

    gobin = get_go_indexer_bin()
    assert gobin is not None
    bad = subprocess.run([str(gobin), "-live-proxy", "0.0.0.0:18088"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=4)
    assert bad.returncode != 0

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(ln)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"echo":' + body + b"}")

        def log_message(self, *_a):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    up_port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix="spectre_prx_ca_") as ca_dir:
        proc = subprocess.Popen(
            [str(gobin), "-live-proxy", "127.0.0.1:0", "-proxy-mitm", "-proxy-ca-dir", ca_dir],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            assert proc.stdout is not None
            ready = json.loads(proc.stdout.readline().strip())
            assert ready["type"] == "proxy_ready" and Path(ca_dir, "spectre_proxy_ca.key").stat().st_mode & 0o777 == 0o600
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://{ready['addr']}"}))
            req = urllib.request.Request(f"http://127.0.0.1:{up_port}/api/v1/orders?item=7", data=b'{"qty":2}', headers={"Authorization": "Bearer tok1", "Content-Type": "application/json"}, method="POST")
            with opener.open(req, timeout=5) as resp:
                assert resp.status == 200 and b'"qty":2' in resp.read()
            cap = json.loads(proc.stdout.readline().strip())
            assert cap["type"] == "proxy_entry" and cap["method"] == "POST" and "item" in cap["params"] and "Authorization: Bearer tok1" in cap["req_headers"]
            try:
                opener.open(urllib.request.Request("http://169.254.169.254/latest/meta-data/"), timeout=3)
                raise AssertionError("Metadata SSRF was not blocked by live proxy")
            except urllib.error.HTTPError as he:
                assert he.code in (502, 403)
        finally:
            httpd.shutdown()
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.wait(timeout=2)


def test_op174_clustered_nvt_negative_matcher_and_ad_wire() -> None:
    import http.server
    import json
    import subprocess
    import threading
    from core.database import DatabaseManager
    from core.http_engine import RateLimitedHttpEngine
    from core.native_bridge import get_go_indexer_bin
    from core.nvt_declarative_engine import evaluate_nvt_kb_gate, run_declarative_nvt_catalog
    from core.remediation_cookbook import build_safe_reproducer

    gobin = get_go_indexer_bin()
    assert gobin is not None
    st_proc = subprocess.run([str(gobin), "-selftest-sockets"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    assert st_proc.returncode == 0
    st_rep = json.loads(st_proc.stdout.strip())
    assert st_rep["all_passed"] is True and st_rep["checks_passed"] >= 14
    assert "PASS" in st_rep["details"]["ntlmssp_krb5_ad_wire"]
    assert "PASS" in st_rep["details"]["clustered_nvt_negative_matcher"]

    assert evaluate_nvt_kb_gate({"os/family": "linux", "http/server": "nginx"}, {"path": "/elmah.axd"})[0] is False
    assert evaluate_nvt_kb_gate({"os/family": "windows", "http/server": "Microsoft-IIS/10.0"}, {"path": "/proc/self/environ"})[0] is False
    assert "TlRMTVNTUAAB" in build_safe_reproducer({"title": "WinRM", "cwe": "CWE-1104", "asset": "dc01.corp.internal:5985"})

    class _DeclSrv(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/nginx_status":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Active connections: 7 \nserver accepts handled requests\n 10 10 20 \n")
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"not found")

        def log_message(self, *_a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _DeclSrv)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = DatabaseManager(":memory:")
        pid = db.create_project("OP174", "127.0.0.1", "")
        eng = RateLimitedHttpEngine(max_rps_per_host=50.0)
        u = f"http://127.0.0.1:{srv.server_address[1]}"
        hits = run_declarative_nvt_catalog(db, eng, pid, [{"url": u, "status_code": 200, "server": "nginx/1.24.0 (Ubuntu)", "title": "App"}], None)
        assert hits >= 1
        titles = [f["title"] for f in db.get_project_bundle(pid)["findings"]]
        assert any("Nginx Stub-Status" in t for t in titles)
    finally:
        srv.shutdown()
        srv.server_close()


def test_op175_to_op178_katana_socks5_bola_and_js_deobf() -> None:
    import subprocess
    from core.native_bridge import fast_rust_extract_js_surface, get_go_indexer_bin
    from core.nvt_declarative_engine import load_nvt_catalog
    from core.threat_intel_pack import generate_cleanroom_kev_nvts

    gobin = get_go_indexer_bin()
    assert gobin is not None
    proc = subprocess.run([str(gobin), "-selftest-sockets"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0
    import json as _j
    rep = _j.loads(proc.stdout.strip())
    assert rep["all_passed"] is True and rep["checks_passed"] >= 15
    assert "PASS" in rep["details"]["socks5_socket_proxy_opsec"]

    kev = generate_cleanroom_kev_nvts([{"cveID": "CVE-2023-7028", "vendorProject": "GitLab", "product": "GitLab", "cwes": ["CWE-287"]}], limit=1)
    assert kev[0]["path"] == "/api/v4/version" and kev[0]["passive_only"] is False

    cat_ids = {r.get("id") for r in load_nvt_catalog()}
    assert "YAML-NVT-011" in cat_ids

    js = fast_rust_extract_js_surface(
        'fetch("\\x2f\\x61\\x70\\x69\\x2f\\x76\\x31\\x2f\\x61\\x64\\x6d\\x69\\x6e"); atob("L2FwaS92Mi90b2tlbnM=");',
        "https://app.example/bundle.js",
    ) or {}
    assert {"/api/v1/admin", "/api/v2/tokens"}.issubset(set(js.get("routes") or []))

    html_txt = (ROOT / "ui" / "studio_app.html").read_text(encoding="utf-8")
    assert "promoteToAuthB()" in html_txt and "verifyBolaLive()" in html_txt


def test_op179_zero_synthetic_kev_paths_on_disk() -> None:
    from core.nvt_declarative_engine import load_nvt_catalog
    from core.threat_intel_pack import INTEL_NVT_PACK_PATH, ensure_offline_intel_pack

    ensure_offline_intel_pack()
    raw_head = INTEL_NVT_PACK_PATH.open("r", encoding="utf-8").read(256)
    assert '"pack_schema": 2' in raw_head
    kev_rules = [r for r in load_nvt_catalog() if str(r.get("id") or "").startswith("NVT-KEV-")]
    assert len(kev_rules) >= 1200
    assert not any(str(r.get("path") or "").startswith("/api/v1/") for r in kev_rules)


if __name__ == "__main__":
    test_studio_html_dom_xss_and_qod_contracts()
    test_go_stdin_ipc_creates_zero_tmp_files()
    test_sarif_network_port_vs_source_line()
    test_rust_cpe_left_word_boundary_and_openssh_backport()
    test_polyglot_sast_iac_sca_and_db_normalization()
    test_op171_op172_op173_bsearch_proxy_and_playbook()
    test_op174_clustered_nvt_negative_matcher_and_ad_wire()
    test_op175_to_op178_katana_socks5_bola_and_js_deobf()
    test_op179_zero_synthetic_kev_paths_on_disk()
    print("AUDIT_REMEDIATION_SUITE=PASSED_9_OF_9")
