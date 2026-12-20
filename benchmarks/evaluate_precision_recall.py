#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
DEADHAND Public Reproducible Precision, Recall, Latency & Memory Benchmark Suite.

Evaluates the compiled Rust, Go, and C++17 native kernels across four labeled
ground-truth security verification suites without requiring external internet:
  1. Stateful 4-Role API BOLA & 5-Persona Soft-200 SPA Decoy Calibration (Go)
  2. 6-Language Polyglot AST/CFG/SSA SAST & Dominator Guard Suppression (Rust)
  3. Call-Site Symbol Reachability VEX vs Lockfile-Only SCA (Rust)
  4. Zero-Extraction Multi-Layer OCI Whiteout & Distro Backport LSC (Go + Rust)
"""
from __future__ import annotations

import argparse
import gzip
import http.server
import io
import json
import os
import resource
import sys
import tarfile
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.native_bridge import (
    fast_go_inspect_oci_archive,
    fast_go_run_yaml_plugins,
    fast_go_verify_bola_live,
    fast_rust_analyze_cross_file_sast,
    fast_rust_match_distro_lsc_batch,
    fast_rust_sast_polyglot,
    fast_rust_verify_sca_reachability,
)
from core.sast_ast_engine import (
    analyze_go_java_taint_flow,
    analyze_js_ts_taint_flow,
    analyze_php_csharp_taint_flow,
    analyze_python_ast_taint,
)
from core.sca_engine import match_dependencies_advisories


@dataclass
class SuiteMetrics:
    name: str
    tp: int
    fp: int
    tn: int
    fn: int
    elapsed_ms: float

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2.0 * p * r / (p + r)) if (p + r) else 0.0

    @property
    def fp_rate(self) -> float:
        denom = self.fp + self.tn
        return (self.fp / denom) if denom else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.name,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "fp_rate": round(self.fp_rate, 4),
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def _make_tar_bytes(files: dict[str, bytes], *, compress_gz: bool = False) -> bytes:
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        for rel_name, payload in files.items():
            ti = tarfile.TarInfo(name=rel_name)
            ti.size = len(payload)
            ti.mode = 0o644
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(payload))
    raw_bytes = raw_buf.getvalue()
    if not compress_gz:
        return raw_bytes
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=1700000000) as gf:
        gf.write(raw_bytes)
    return gz_buf.getvalue()


class _BenchmarkApiHandler(http.server.BaseHTTPRequestHandler):
    """Multi-tenant API + 5 Soft-200 SPA catch-all decoy router."""

    persona: str = "real_api"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        auth = (self.headers.get("Authorization") or "").strip()
        p = self.path.split("?", 1)[0]

        if self.persona == "spa_catchall":
            body = (
                b"<!doctype html><html><head><title>Enterprise Portal</title></head>"
                b"<body><div id='root'></div><script src='/assets/app.88a1c.js'></script></body></html>"
            )
            self._reply(200, "text/html; charset=utf-8", body)
            return
        if self.persona == "waf_interstitial":
            body = (
                b"<!doctype html><html><head><title>Attention Required! | Cloudflare</title></head>"
                b"<body>Checking your browser before accessing the endpoint...</body></html>"
            )
            self._reply(200, "text/html; charset=utf-8", body)
            return
        if self.persona == "sso_wall":
            body = (
                b"<!doctype html><html><head><title>Sign In - Corporate SSO</title></head>"
                b"<body><form action='/oidc/authorize'><input name='username'/></form></body></html>"
            )
            self._reply(200, "text/html; charset=utf-8", body)
            return
        if self.persona == "json_soft404":
            body = json.dumps({"ok": False, "status": 404, "error": "route_not_found", "path": p}).encode("utf-8")
            self._reply(200, "application/json", body)
            return

        # Real multi-tenant API routes:
        if p == "/api/v1/tenants/42/invoices":
            # TP #1: Broken Object Level Authorization (Role-B reads Role-A tenant_42 record)
            if auth in ("Bearer token_role_a_tenant42", "Bearer token_role_b_tenant99"):
                payload = {
                    "tenant_id": "tenant_42_corp",
                    "owner_id": "user_42_cfo",
                    "email": "cfo@tenant42.example.org",
                    "invoice_id": "INV-2026-0420",
                    "iban": "DE89370400440532013000",
                    "amount_usd": 48250.00,
                }
                self._reply(200, "application/json", json.dumps(payload).encode("utf-8"))
                return
            self._reply(401, "application/json", b'{"error":"unauthorized"}')
            return

        if p == "/api/v1/tenants/42/signing-keys":
            # TN #1: Properly enforced tenant isolation (Role-B rejected with 403)
            if auth == "Bearer token_role_a_tenant42":
                payload = {
                    "tenant_id": "tenant_42_corp",
                    "owner_id": "user_42_cfo",
                    "kms_key_arn": "arn:aws:kms:eu-central-1:111122223333:key/abcd-42",
                }
                self._reply(200, "application/json", json.dumps(payload).encode("utf-8"))
                return
            if auth == "Bearer token_role_b_tenant99":
                self._reply(403, "application/json", b'{"error":"forbidden_cross_tenant"}')
                return
            self._reply(401, "application/json", b'{"error":"unauthorized"}')
            return

        if p == "/api/v1/public/catalog":
            # TN #2: Public catalog identical for Guest, Role-A, and Role-B (NOT BOLA!)
            payload = {"catalog_version": "2026.12", "plans": ["starter", "enterprise"]}
            self._reply(200, "application/json", json.dumps(payload).encode("utf-8"))
            return

        if p == "/api/tags":
            # TP #2: Real exposed AI inference model catalog for YAML v2 plugin verification
            body = b'{"models":[{"name":"qwen2.5:7b","digest":"sha256:9f8e7d6c5b4a33221100"}]}'
            self._reply(200, "application/json", body)
            return

        self._reply(404, "application/json", b'{"error":"not_found"}')

    def _reply(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_persona_server(persona: str) -> tuple[http.server.ThreadingHTTPServer, str]:
    cls = type(f"BenchHandler_{persona}", (_BenchmarkApiHandler,), {"persona": persona})
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cls)
    port = int(httpd.server_address[1])
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{port}"


def run_suite_1_bola_and_soft200() -> SuiteMetrics:
    t0 = time.perf_counter()
    tp = fp = tn = fn = 0
    plugins_dir = str(ROOT / "plugins")

    real_srv, real_url = _start_persona_server("real_api")
    decoy_srvs: list[tuple[http.server.ThreadingHTTPServer, str]] = []
    try:
        for p_name in ("spa_catchall", "waf_interstitial", "sso_wall", "json_soft404"):
            decoy_srvs.append(_start_persona_server(p_name))

        # 1. Vulnerable BOLA endpoint -> Expect True Positive
        rep_vuln = fast_go_verify_bola_live(
            "GET",
            f"{real_url}/api/v1/tenants/42/invoices",
            auth_a="Authorization: Bearer token_role_a_tenant42",
            auth_b="Authorization: Bearer token_role_b_tenant99",
        ) or {}
        if rep_vuln.get("findings"):
            tp += 1
        else:
            fn += 1

        # 2. Properly isolated tenant endpoint -> Expect True Negative
        rep_safe = fast_go_verify_bola_live(
            "GET",
            f"{real_url}/api/v1/tenants/42/signing-keys",
            auth_a="Authorization: Bearer token_role_a_tenant42",
            auth_b="Authorization: Bearer token_role_b_tenant99",
        ) or {}
        if rep_safe.get("findings"):
            fp += 1
        else:
            tn += 1

        # 3. Public catalog endpoint (Guest == Role-A == Role-B) -> Expect True Negative
        rep_pub = fast_go_verify_bola_live(
            "GET",
            f"{real_url}/api/v1/public/catalog",
            auth_a="Authorization: Bearer token_role_a_tenant42",
            auth_b="Authorization: Bearer token_role_b_tenant99",
        ) or {}
        if rep_pub.get("findings"):
            fp += 1
        else:
            tn += 1

        # 4. Real exposed /api/tags -> Expect True Positive from YAML v2 plugin runner
        real_plugin_rep = fast_go_run_yaml_plugins(real_url, plugins_dir, "os/family=linux") or {}
        real_plugin_hits = [h for h in (real_plugin_rep.get("findings") or []) if isinstance(h, dict)]
        if any("YAML-NVT-005" in str(h.get("id") or "") or "model" in str(h.get("title") or "").lower() for h in real_plugin_hits):
            tp += 1
        else:
            fn += 1

        # 5. All 30 YAML plugins against 4 Soft-200 SPA/WAF/SSO/JSON decoy servers -> Expect 0 FPs (4 TNs)
        for _, d_url in decoy_srvs:
            d_rep = fast_go_run_yaml_plugins(d_url, plugins_dir, "os/family=linux") or {}
            d_hits = [h for h in (d_rep.get("findings") or []) if isinstance(h, dict)]
            if d_hits:
                fp += len(d_hits)
            else:
                tn += 1
    finally:
        real_srv.shutdown()
        real_srv.server_close()
        for s_obj, _ in decoy_srvs:
            s_obj.shutdown()
            s_obj.server_close()

    return SuiteMetrics("Stateful 4-Role BOLA & Soft-200 Decoys (Go)", tp, fp, tn, fn, (time.perf_counter() - t0) * 1000.0)


def run_suite_2_polyglot_ast_cfg_ssa_sast() -> SuiteMetrics:
    t0 = time.perf_counter()
    tp = fp = tn = fn = 0

    # Cross-file 3-hop TypeScript Generic SQLi (True Positive) vs Dominator Guard & SSA Kill (2 True Negatives)
    cross_tp_files = [
        {
            "path": "src/routes/invoices.ts",
            "content": (
                "import { loadSortedInvoices } from '../services/billing';\n"
                "export async function listHandler(req: any) {\n"
                "  const sortCol = req.query.sort;\n"
                "  return await loadSortedInvoices(sortCol);\n"
                "}\n"
            ),
        },
        {
            "path": "src/services/billing.ts",
            "content": (
                "import { runRawInvoiceQuery } from '../db/repo';\n"
                "export async function loadSortedInvoices(col: string) {\n"
                "  return await runRawInvoiceQuery(col);\n"
                "}\n"
            ),
        },
        {
            "path": "src/db/repo.ts",
            "content": (
                "export async function runRawInvoiceQuery(orderExpr: string) {\n"
                "  return await db.query<Record<string, unknown>>('SELECT * FROM invoices ORDER BY ' + orderExpr);\n"
                "}\n"
            ),
        },
    ]
    if any(h.get("cwe") == "CWE-89" for h in fast_rust_analyze_cross_file_sast(cross_tp_files)):
        tp += 1
    else:
        fn += 1

    cross_guarded_tn = [
        {
            "path": "src/routes/safe_invoices.ts",
            "content": (
                "import { runRawInvoiceQuery } from './safe_repo';\n"
                "export async function safeHandler(req: any) {\n"
                "  const invoiceId = req.query.id;\n"
                "  if (!/^[0-9]+$/.test(invoiceId)) return null;\n"
                "  return await runRawInvoiceQuery(invoiceId);\n"
                "}\n"
            ),
        },
        {
            "path": "src/routes/safe_repo.ts",
            "content": (
                "export async function runRawInvoiceQuery(idVal: string) {\n"
                "  return await db.query<Record<string, unknown>>('SELECT * FROM invoices WHERE id = ' + idVal);\n"
                "}\n"
            ),
        },
    ]
    if fast_rust_analyze_cross_file_sast(cross_guarded_tn):
        fp += 1
    else:
        tn += 1

    single_file_cases: list[tuple[str, str, bool, str]] = [
        # (filename, source_code, expect_vuln, expected_cwe)
        (
            "app/diag.py",
            "import subprocess\ndef ping_host(request):\n    host = request.args.get('host')\n    return subprocess.check_output('ping -c 1 ' + host, "
            + "shell=True)\n",
            True,
            "CWE-78",
        ),
        (
            "app/diag_ssa_safe.py",
            "import subprocess\ndef ping_safe(request):\n    cmd = request.args.get('cmd')\n    cmd = 'uptime'\n    return subprocess.check_output(cmd, "
            + "shell=True)\n",
            False,
            "CWE-78",
        ),
        (
            "pkg/exec_vuln.go",
            'package api\nimport (\n  "net/http"\n  "os/exec"\n)\nfunc RunHook(r *http.Request) {\n  arg := r.URL.Query().Get("target")\n  cmd := "ping -c 1 " + arg\n  exec.Command("sh", "-c", cmd).Run()\n}\n',
            True,
            "CWE-78",
        ),
        (
            "pkg/exec_guarded.go",
            'package api\nimport (\n  "net/http"\n  "os/exec"\n  "strconv"\n)\nfunc RunSafe(r *http.Request) {\n  idStr := r.URL.Query().Get("id")\n  if _, err := strconv.Atoi(idStr); err != nil { return }\n  cmd := "id " + idStr\n  exec.Command("sh", "-c", cmd).Run()\n}\n',
            False,
            "CWE-78",
        ),
        (
            "UserDao.java",
            'class UserDao {\n  public void find(javax.servlet.http.HttpServletRequest request, java.sql.Statement st) throws Exception {\n    String u = request.getParameter("user");\n    String q = "SELECT * FROM users WHERE name = \'" + u + "\'";\n    st.executeQuery(q);\n  }\n}\n',
            True,
            "CWE-89",
        ),
        (
            "UserDaoSafe.java",
            'class UserDaoSafe {\n  public void findSafe(javax.servlet.http.HttpServletRequest request, java.sql.Connection c) throws Exception {\n    String u = request.getParameter("user");\n    java.sql.PreparedStatement ps = c.prepareStatement("SELECT * FROM users WHERE name = ?");\n    ps.setString(1, u);\n    ps.executeQuery();\n  }\n}\n',
            False,
            "CWE-89",
        ),
        (
            "report.php",
            '<?php\nfunction runReport() {\n  $fmt = $_GET["fmt"];\n  $cmd = "/usr/local/bin/report " . $fmt;\n  return shell_exec($cmd);\n}\n',
            True,
            "CWE-78",
        ),
        (
            "AccountRepo.cs",
            'using Microsoft.Data.SqlClient;\nclass AccountRepo {\n  public void Lookup(Microsoft.AspNetCore.Http.HttpRequest Request, SqlConnection conn) {\n    string email = Request.Query["email"];\n    string sql = "SELECT * FROM Accounts WHERE Email = \'" + email + "\'";\n    var cmd = new SqlCommand(sql, conn);\n  }\n}\n',
            True,
            "CWE-89",
        ),
    ]

    for fname, code, is_vuln, exp_cwe in single_file_cases:
        sfx = Path(fname).suffix.lower()
        if sfx == ".py":
            hits, safe_lns = analyze_python_ast_taint(code)
        elif sfx in (".js", ".ts"):
            hits, safe_lns = analyze_js_ts_taint_flow(code)
        elif sfx in (".go", ".java"):
            hits, safe_lns = analyze_go_java_taint_flow(code, sfx)
        else:
            hits, safe_lns = analyze_php_csharp_taint_flow(code, sfx)
        base_sinks = fast_rust_sast_polyglot("BASELINE_SINKS", fname, code)
        for bh in (base_sinks if isinstance(base_sinks, list) else []):
            if isinstance(bh, dict):
                b_ln = int(bh.get("lineno") or 0)
                b_tit = str(bh.get("title") or "")
                if b_ln in safe_lns and ("SQL Injection" in b_tit or "DOM-Based XSS" in b_tit):
                    continue
                hits.append(bh)
        matched = any(str(h.get("cwe") or "") == exp_cwe for h in hits)
        if is_vuln:
            if matched:
                tp += 1
            else:
                fn += 1
        else:
            if hits:
                fp += 1
            else:
                tn += 1

    return SuiteMetrics("6-Lang AST/CFG/SSA SAST & Dominator Guards (Rust)", tp, fp, tn, fn, (time.perf_counter() - t0) * 1000.0)


def run_suite_3_callsite_symbol_vex() -> SuiteMetrics:
    t0 = time.perf_counter()
    tp = fp = tn = fn = 0

    packages = [
        ("PyPI", "pyyaml"),
        ("PyPI", "jinja2"),
        ("npm", "lodash"),
        ("PyPI", "urllib3"),
        ("npm", "minimist"),
        ("Cargo", "regex"),
    ]
    sources = [
        (
            "py",
            "import yaml\nfrom jinja2 import Template\n"
            "def load_cfg(buf):\n    return yaml.load(buf)\n"
            "def render_tpl(s):\n    return Template(s).render()\n",
        ),
        (
            "js",
            "const _ = require('lodash');\n"
            "function mergeUser(dst, src) { return _.merge(dst, src); }\n",
        ),
    ]
    res = fast_rust_verify_sca_reachability(packages, sources)
    by_pkg = {str(r.get("package") or "").lower(): r for r in res if isinstance(r, dict)}

    for reachable_pkg in ("pyyaml", "jinja2", "lodash"):
        row = by_pkg.get(reachable_pkg) or {}
        if bool(row.get("reachable")):
            tp += 1
        else:
            fn += 1

    for unreachable_pkg in ("urllib3", "minimist", "regex"):
        row = by_pkg.get(unreachable_pkg) or {}
        if bool(row.get("reachable")):
            fp += 1
        else:
            tn += 1

    return SuiteMetrics("Call-Site Symbol VEX Reachability (Rust)", tp, fp, tn, fn, (time.perf_counter() - t0) * 1000.0)


def run_suite_4_zero_extraction_oci_and_backport_lsc() -> SuiteMetrics:
    t0 = time.perf_counter()
    tp = fp = tn = fn = 0

    with tempfile.TemporaryDirectory(prefix="deadhand_bench_oci_") as td:
        layer_1 = _make_tar_bytes(
            {
                "etc/os-release": b'NAME="Debian GNU/Linux"\nID=debian\nVERSION_ID="12"\n',
                "usr/lib/python3.11/site-packages/jinja2-2.11.2.dist-info/METADATA": (
                    b"Metadata-Version: 2.1\nName: Jinja2\nVersion: 2.11.2\n\n"
                ),
                "usr/lib/python3.11/site-packages/pyyaml-5.3.1.dist-info/METADATA": (
                    b"Metadata-Version: 2.1\nName: PyYAML\nVersion: 5.3.1\n\n"
                ),
            }
        )
        # Layer 2 removes PyYAML 5.3.1 via OCI whiteout marker and installs safe Jinja2 sibling package
        layer_2 = _make_tar_bytes(
            {
                "usr/lib/python3.11/site-packages/.wh.pyyaml-5.3.1.dist-info": b"",
                "usr/lib/python3.11/site-packages/markupsafe-2.1.5.dist-info/METADATA": (
                    b"Metadata-Version: 2.1\nName: MarkupSafe\nVersion: 2.1.5\n\n"
                ),
            }
        )
        img_path = Path(td) / "bench_oci_layers.tar.gz"
        img_path.write_bytes(
            _make_tar_bytes(
                {
                    "manifest.json": b'[{"Config":"cfg.json","Layers":["l1.tar","l2.tar"]}]',
                    "cfg.json": b'{"config":{"User":"65532:65532","Env":[" MODE=prod"]}}',
                    "l1.tar": layer_1,
                    "l2.tar": layer_2,
                },
                compress_gz=True,
            )
        )
        files_before = set(os.listdir(td))
        rep = fast_go_inspect_oci_archive(str(img_path))
        files_after = set(os.listdir(td))
        assert files_before == files_after, "Zero-extraction invariant violated: extra files written to disk"

        deps = [
            (str(d.get("ecosystem") or ""), str(d.get("package") or ""), str(d.get("version") or ""))
            for d in (rep.get("dependencies") or [])
            if isinstance(d, dict)
        ]
        adv_hits = match_dependencies_advisories(deps, allow_online_osv=False, use_intel_db=True)
        hit_pkgs = {str(h.get("pkg") or "").lower() for h in adv_hits}

        # Active Jinja2 2.11.2 must be detected (TP)
        if "jinja2" in hit_pkgs:
            tp += 1
        else:
            fn += 1
        # Whiteout-deleted PyYAML 5.3.1 must NOT be flagged (TN)
        if "pyyaml" in hit_pkgs:
            fp += 1
        else:
            tn += 1
        # Safe MarkupSafe 2.1.5 must NOT be flagged (TN)
        if "markupsafe" in hit_pkgs:
            fp += 1
        else:
            tn += 1

    # Debian Security Backport version comparison via Rust Notus LSC kernel:
    lsc_cand = [{"cve": "CVE-2024-45492", "min_ver": "*", "fixed_ver": "2.5.0-1+deb12u1", "cvss": 7.8, "cwe": "CWE-190"}]
    vuln_matches = fast_rust_match_distro_lsc_batch(
        {"packages": [{"pkg": "libexpat1", "installed": "2.5.0-1", "candidates": lsc_cand}]}
    )
    patched_matches = fast_rust_match_distro_lsc_batch(
        {"packages": [{"pkg": "libexpat1", "installed": "2.5.0-1+deb12u1", "candidates": lsc_cand}]}
    )
    if vuln_matches:
        tp += 1
    else:
        fn += 1
    if patched_matches:
        fp += 1
    else:
        tn += 1

    return SuiteMetrics("Zero-Extraction OCI Whiteout & Backport LSC (Go+Rust)", tp, fp, tn, fn, (time.perf_counter() - t0) * 1000.0)


def _measure_own_peak_rss_mb() -> float:
    """Reads current mm_struct VmHWM on Linux (avoiding fork-inherited signal->maxrss) with ru_maxrss fallback."""
    proc_status = Path("/proc/self/status")
    if proc_status.is_file():
        try:
            for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmHWM:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) / 1024.0
        except OSError:
            pass
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return (rss_kb / (1024.0 * 1024.0)) if sys.platform == "darwin" else (rss_kb / 1024.0)


def evaluate_all_benchmarks() -> dict[str, Any]:
    t_start = time.perf_counter()
    suites = [
        run_suite_1_bola_and_soft200(),
        run_suite_2_polyglot_ast_cfg_ssa_sast(),
        run_suite_3_callsite_symbol_vex(),
        run_suite_4_zero_extraction_oci_and_backport_lsc(),
    ]
    total_ms = (time.perf_counter() - t_start) * 1000.0
    peak_rss_mb = _measure_own_peak_rss_mb()

    tot_tp = sum(s.tp for s in suites)
    tot_fp = sum(s.fp for s in suites)
    tot_tn = sum(s.tn for s in suites)
    tot_fn = sum(s.fn for s in suites)
    agg = SuiteMetrics("AGGREGATE_TOTAL", tot_tp, tot_fp, tot_tn, tot_fn, total_ms)

    return {
        "ok": (tot_fp == 0 and tot_fn == 0 and peak_rss_mb < 150.0),
        "suites": [s.to_dict() for s in suites],
        "aggregate": agg.to_dict(),
        "peak_rss_mb": round(peak_rss_mb, 2),
        "rss_budget_mb": 150.0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run DEADHAND reproducible precision/recall/RSS benchmarks.")
    ap.add_argument("--json", action="store_true", help="Print machine-readable JSON output.")
    args = ap.parse_args(argv)

    report = evaluate_all_benchmarks()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("| Verification Suite | TP | FP | TN | FN | Precision | Recall | FP Rate | Time (ms) |")
        print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        for s in report["suites"]:
            print(
                f"| {s['suite']} | {s['tp']} | {s['fp']} | {s['tn']} | {s['fn']} | "
                f"{s['precision'] * 100:.1f}% | {s['recall'] * 100:.1f}% | {s['fp_rate'] * 100:.1f}% | {s['elapsed_ms']:.1f} |"
            )
        agg = report["aggregate"]
        print(
            f"| **Aggregate Total** | **{agg['tp']}** | **{agg['fp']}** | **{agg['tn']}** | **{agg['fn']}** | "
            f"**{agg['precision'] * 100:.1f}%** | **{agg['recall'] * 100:.1f}%** | **{agg['fp_rate'] * 100:.1f}%** | **{agg['elapsed_ms']:.1f}** |"
        )
        print(
            f"\nDEADHAND_PUBLIC_BENCHMARK_OK={report['ok']} | "
            f"Precision={agg['precision'] * 100:.1f}% | Recall={agg['recall'] * 100:.1f}% | "
            f"PeakRSS={report['peak_rss_mb']:.2f}MB/<{report['rss_budget_mb']:.0f}MB"
        )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
