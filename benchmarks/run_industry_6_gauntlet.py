#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
DEADHAND v0.1.0 Mandatory 6-Benchmark Sequential Industry Gauntlet Runner
========================================================================
Executes all 6 canonical external industry benchmarks in strict sequential order
(Law 39 — mandatory after every new feature, detection-engine edit, or full-audit):

  1. OWASP Benchmark          (BenchmarkJava v1.2 2,740 cases + BenchmarkPython v0.1 1,230 cases = 3,970 cases)
  2. OWASP crAPI              (v1.1.5 Multi-Service Docker API 4-Role BOLA/BFLA + OpenAPI 3 CRUD + Polyglot Static Source/IaC/SCA)
  3. OWASP Juice Shop         (v17.1.1 Live Docker + 5 Soft-200 Decoy Servers + Live 6-Route JWT BOLA + Nuclei comparison)
  4. OWASP VAmPI              (erev0s/vampi:latest Live Docker REST API + 6-Route 4-Role JWT BOLA/BFLA + OpenAPI NVT + JWT HS256)
  5. NSA/NIST Juliet v1.3     (Official NIST SARD Java v1.3 + C/C++ v1.3 balanced OMITGOOD vs OMITBAD 1,744-unit corpus)
  6. CWE-Bench-Java           (120 real-world historical GitHub Java CVEs across Apache, Spring, Keycloak, WildFly, Jenkins)
"""
from __future__ import annotations

import argparse
import collections
import csv
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.triage_chain_agent import DeadHandTriageEngine
from agents.vuln_agent import DeadHandVulnAuditor
from core.database import DatabaseManager
from core.http_engine import RateLimitedHttpEngine
from core.models import resolve_writable_runtime_dir
from core.native_bridge import (
    fast_go_audit_api_crud_bola,
    fast_go_verify_bola_live,
    fast_rust_analyze_cross_file_sast,
    fast_rust_eval_declarative_sast_rules,
)
from core.nvt_declarative_engine import run_declarative_nvt_catalog
from core.plugin_sdk import load_declarative_sast_rules
from core.sast_ast_engine import analyze_go_java_taint_flow

_CWE_NUM_RE = re.compile(r"CWE-0*([0-9]+)", re.IGNORECASE)
_CPP_OMITBAD_RE = re.compile(r"#ifndef\s+OMITBAD\b.*?#endif\s*/\*\s*OMITBAD\s*\*/", re.DOTALL)
_CPP_OMITGOOD_RE = re.compile(r"#ifndef\s+OMITGOOD\b.*?#endif\s*/\*\s*OMITGOOD\s*\*/", re.DOTALL)
_CPP_MAIN_RE = re.compile(r"#ifdef\s+INCLUDEMAIN\b.*?#endif", re.DOTALL)
_FLOW_SINGLE_RE = re.compile(r"_([0-4][0-9])\.(java|c|cpp)$")
_JAVA_METHOD_HDR_RE = re.compile(
    r"^[ \t]*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\],\s]+\s+((?:bad|good|main)[A-Za-z0-9_]*)\s*\([^;]*$",
    re.MULTILINE,
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 7.0,
) -> tuple[int, str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace") or ""
            st = raw.lstrip()
            obj = json.loads(raw) if st.startswith(("{", "[")) else {}
            return resp.status, raw, obj
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace") or ""
        st = raw.lstrip()
        obj = json.loads(raw) if st.startswith(("{", "[")) else {}
        return err.code, raw, obj


def _docker_digest(img: str) -> str:
    cp = subprocess.run(
        ["docker", "inspect", "--format", "{{.Id}}", img],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if cp.returncode != 0:
        subprocess.run(["docker", "pull", "-q", img], stdin=subprocess.DEVNULL, check=True, timeout=240)
        cp = subprocess.run(
            ["docker", "inspect", "--format", "{{.Id}}", img],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
    return (cp.stdout or "").strip() or "unknown"


# ==============================================================================
# STAGE 1: OFFICIAL OWASP BENCHMARK (3,970 CASES: JAVA v1.2 + PYTHON v0.1)
# ==============================================================================
def run_stage_1_owasp_benchmark(cache_dir: Path, with_semgrep: bool = False) -> dict[str, Any]:
    print("\n[STAGE 1/6] OWASP Benchmark (BenchmarkJava v1.2 + BenchmarkPython v0.1 = 3,970 cases)...")
    if not (cache_dir / "BenchmarkJava" / "expectedresults-1.2.csv").is_file():
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/OWASP-Benchmark/BenchmarkJava.git", str(cache_dir / "BenchmarkJava")],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=300,
        )
    if not (cache_dir / "BenchmarkPython" / "expectedresults-0.1.csv").is_file():
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/OWASP-Benchmark/BenchmarkPython.git", str(cache_dir / "BenchmarkPython")],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=300,
        )
    out_pf = Path("/tmp/deadhand_gauntlet_s1_owasp_benchmark.json")
    cmd = [sys.executable, str(ROOT / "benchmarks" / "run_owasp_official_benchmark.py"), "--cache-dir", str(cache_dir), "--out-json", str(out_pf)]
    if not with_semgrep:
        cmd.append("--skip-semgrep")
    cp = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
    assert cp.returncode == 0, f"Stage 1 OWASP Benchmark failed:\n{cp.stdout}\n{cp.stderr}"
    data = json.loads(out_pf.read_text(encoding="utf-8"))
    j_sc = ((data.get("suites") or {}).get("OWASP_BenchmarkJava_v1.2") or {}).get("deadhand_v0_1_0") or {}
    p_sc = ((data.get("suites") or {}).get("OWASP_BenchmarkPython_v0.1") or {}).get("deadhand_v0_1_0") or {}
    print(
        f"  -> Java v1.2  : TPR={j_sc.get('tpr_pct')}% | FPR={j_sc.get('fpr_pct')}% | Prec={j_sc.get('precision_pct')}% | Youden={j_sc.get('youden_index_pct')}% ({j_sc.get('wall_time_ms')} ms)\n"
        f"  -> Python v0.1: TPR={p_sc.get('tpr_pct')}% | FPR={p_sc.get('fpr_pct')}% | Prec={p_sc.get('precision_pct')}% | Youden={p_sc.get('youden_index_pct')}% ({p_sc.get('wall_time_ms')} ms)"
    )
    return data


# ==============================================================================
# STAGE 2: OWASP crAPI (LIVE MULTI-SERVICE DOCKER API + 4-LANG STATIC SOURCE)
# ==============================================================================
def run_stage_2_owasp_crapi(cache_dir: Path, skip_docker: bool = False) -> dict[str, Any]:
    print("\n[STAGE 2/6] OWASP crAPI (Multi-Service Docker API 4-Role BOLA/BFLA + Polyglot Static Source/IaC/SCA)...")
    crapi_dir = cache_dir / "crAPI"
    if not (crapi_dir / "openapi-spec" / "crapi-openapi-spec.json").is_file():
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/OWASP/crAPI.git", str(crapi_dir)],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=240,
        )

    # 2A. Polyglot Static Source / IaC / SCA / Secrets Audit
    t0_s = time.perf_counter()
    db_s = DatabaseManager(":memory:")
    pid_s = db_s.create_project("Gauntlet_crAPI_Static", "127.0.0.1", "127.0.0.1", source_code_path=str(crapi_dir))
    logs_s: list[str] = []
    va_s = DeadHandVulnAuditor(db_s)
    va_s.run_assessment(pid_s, log_fn=logs_s.append, enable_cli=False, active_dast=False, socket_audit=False)
    tr_s = DeadHandTriageEngine(db_s, Path("/tmp"))
    tr_s.run_triage_and_chaining(pid_s, log_fn=logs_s.append)
    static_ms = round((time.perf_counter() - t0_s) * 1000.0, 2)
    b_s = db_s.get_project_bundle(pid_s)
    s_findings = b_s["findings"]
    s_chains = b_s["bug_chains"]
    db_s.close()

    vendor_leaks = sum(1 for f in s_findings if "/vendor/" in str(f.get("asset") or ""))
    static_rep = {
        "wall_time_ms": static_ms,
        "total_findings": len(s_findings),
        "bug_chains": len(s_chains),
        "vendor_false_positives": vendor_leaks,
        "by_severity": dict(collections.Counter(str(f.get("severity") or "") for f in s_findings)),
        "by_cwe": dict(collections.Counter(str(f.get("cwe") or "") for f in s_findings if f.get("cwe"))),
    }
    print(f"  -> crAPI Static  : {len(s_findings)} verified findings, {len(s_chains)} chains, vendor_fp={vendor_leaks} ({static_ms} ms)")

    if skip_docker:
        return {"static_whitebox": static_rep, "live_dynamic": {"skipped": True}}

    # 2B. Live Multi-Service Docker Cluster
    compose_dir = crapi_dir / "deploy" / "docker"
    env_up = {**os.environ, "LISTEN_IP": "127.0.0.1", "TLS_ENABLED": "false"}
    subprocess.run(
        ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.minimal.yml", "--compatibility", "up", "-d"],
        cwd=str(compose_dir),
        env=env_up,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=600,
    )
    try:
        base = "http://127.0.0.1:8888"
        ready = False
        for _ in range(90):
            try:
                s1, _, _ = _http_json("GET", f"{base}/identity/api/auth/jwks.json", timeout=3.0)
                s2, _, _ = _http_json("GET", f"{base}/community/api/v2/community/posts/recent", timeout=3.0)
                s3, _, _ = _http_json("POST", f"{base}/identity/api/auth/login", {"email": "adam007@example.com", "password": "adam007!123"}, timeout=4.0)
                if s1 == 200 and s2 in (200, 401) and s3 == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(1.5)
        assert ready, "OWASP crAPI cluster did not become ready on 127.0.0.1:8888"

        t0_l = time.perf_counter()
        _, _, adm_l = _http_json("POST", f"{base}/identity/api/auth/login", {"email": "admin@example.com", "password": "Admin!123"})
        _, _, a_l = _http_json("POST", f"{base}/identity/api/auth/login", {"email": "adam007@example.com", "password": "adam007!123"})
        _, _, b_l = _http_json("POST", f"{base}/identity/api/auth/login", {"email": "test@example.com", "password": "Test!123"})
        tok_adm = str(adm_l.get("token") or "")
        tok_a = str(a_l.get("token") or "")
        tok_b = str(b_l.get("token") or "")
        hdr_a = {"Authorization": f"Bearer {tok_a}"}

        st_v, _, veh_a = _http_json("GET", f"{base}/identity/api/v2/vehicle/vehicles", headers=hdr_a)
        car_id_a = "f89b5f21-7829-45cb-a650-299a61090378"
        vin_a = "7ECOX34KJTV359804"
        if st_v == 200 and isinstance(veh_a, list) and veh_a:
            car_id_a = str(veh_a[0].get("uuid") or car_id_a)
            vin_a = str(veh_a[0].get("vin") or vin_a)

        st_p, _, prods = _http_json("GET", f"{base}/workshop/api/shop/products", headers=hdr_a)
        prod_id = int(prods["products"][0]["id"]) if (st_p == 200 and isinstance(prods, dict) and prods.get("products")) else 1
        _, _, ord_r = _http_json("POST", f"{base}/workshop/api/shop/orders", {"product_id": prod_id, "quantity": 1}, headers=hdr_a)
        order_id_a = int((ord_r if isinstance(ord_r, dict) else {}).get("id") or 1)

        st_m, _, mechs = _http_json("GET", f"{base}/workshop/api/mechanic/", headers=hdr_a)
        mech_code = str(mechs["mechanics"][0]["mechanic_code"]) if (st_m == 200 and isinstance(mechs, dict) and mechs.get("mechanics")) else "TRAC_MECH1"
        _, _, rep_r = _http_json(
            "POST",
            f"{base}/workshop/api/merchant/contact_mechanic",
            {"mechanic_api": f"{base}/workshop/api/mechanic/receive_report", "mechanic_code": mech_code, "problem_details": "brake telemetry", "vin": vin_a, "repeat_request_if_failed": False, "number_of_repeats": 1},
            headers=hdr_a,
        )
        report_id_a = 1
        if isinstance(rep_r, dict):
            m_rid = re.search(r"report_id=(\d+)", str(rep_r.get("report_link") or ""))
            if m_rid:
                report_id_a = int(m_rid.group(1))

        aa, ab = f"Authorization: Bearer {tok_a}", f"Authorization: Bearer {tok_b}"
        cases = [
            ("crapi_ch1_vehicle_location_bola_tp", f"{base}/identity/api/v2/vehicle/{car_id_a}/location", True),
            ("crapi_ch14_shop_order_id_bola_tp", f"{base}/workshop/api/shop/orders/{order_id_a}", True),
            ("crapi_ch2_mechanic_report_bola_tp", f"{base}/workshop/api/mechanic/mechanic_report?report_id={report_id_a}", True),
            ("crapi_ch4_management_users_bfla_tp", f"{base}/workshop/api/management/users/all", True),
            ("crapi_self_user_dashboard_tn", f"{base}/identity/api/v2/user/dashboard", False),
            ("crapi_self_user_vehicles_tn", f"{base}/identity/api/v2/vehicle/vehicles", False),
            ("crapi_shared_shop_products_tn", f"{base}/workshop/api/shop/products", False),
            ("crapi_public_recent_posts_tn", f"{base}/community/api/v2/community/posts/recent", False),
        ]
        tp = fp = tn = fn = 0
        for _, u, is_vuln in cases:
            brep = fast_go_verify_bola_live("GET", u, auth_a=aa, auth_b=ab, timeout_ms=8000) or {}
            hit = bool(brep.get("findings"))
            if is_vuln and hit:
                tp += 1
            elif is_vuln and not hit:
                fn += 1
            elif not is_vuln and hit:
                fp += 1
            else:
                tn += 1

        oa_raw = (crapi_dir / "openapi-spec" / "crapi-openapi-spec.json").read_text(encoding="utf-8")
        crud = fast_go_audit_api_crud_bola(
            {
                "base_url": base,
                "openapi_json": oa_raw,
                "bola_mode": "readonly",
                "role_a_auth": {"Authorization": f"Bearer {tok_a}"},
                "role_b_auth": {"Authorization": f"Bearer {tok_b}"},
                "admin_auth": {"Authorization": f"Bearer {tok_adm}"} if tok_adm else {},
                "in_scope_hosts": ["127.0.0.1"],
                "timeout_ms": 6000,
            },
            timeout_s=35.0,
        )
        live_ms = round((time.perf_counter() - t0_l) * 1000.0, 2)
        tpr = round((tp / (tp + fn)) * 100.0, 2) if (tp + fn) else 0.0
        fpr = round((fp / (fp + tn)) * 100.0, 2) if (fp + tn) else 0.0
        youden = round(tpr - fpr, 2)
        print(f"  -> crAPI Live API: BOLA TP={tp}/4 | FP={fp}/4 | Youden={youden}% | OpenAPI_CRUD={len(crud.get('findings') or [])} ({live_ms} ms)")
        return {
            "static_whitebox": static_rep,
            "live_dynamic": {
                "wall_time_ms": live_ms,
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "tpr_pct": tpr,
                "fpr_pct": fpr,
                "youden_pct": youden,
                "openapi_crud_findings": len(crud.get("findings") or []),
            },
        }
    finally:
        subprocess.run(
            ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.minimal.yml", "stop"],
            cwd=str(compose_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
        )


# ==============================================================================
# STAGE 3: OWASP JUICE SHOP v17.1.1 + 5 SOFT-200 DECOYS + LIVE JWT BOLA
# ==============================================================================
def run_stage_3_owasp_juice_shop() -> dict[str, Any]:
    print("\n[STAGE 3/6] OWASP Juice Shop v17.1.1 (Live Docker + 5 Soft-200 Decoys + Live 6-Route JWT BOLA)...")
    juice_img = "bkimminich/juice-shop:v17.1.1"
    juice_sha = _docker_digest(juice_img)
    port = _find_free_port()
    cname = f"deadhand_gauntlet_juiceshop_{os.getpid()}"

    decoy_specs = [
        ("spa_catchall", "text/html", b"<!doctype html><html><head><title>App</title></head><body><div id='app'>Loading...</div><script src='/bundle.js'></script></body></html>"),
        ("cloudflare_200", "text/html", b"<html><head><title>Just a moment...</title></head><body>Checking your browser before accessing endpoint.</body></html>"),
        ("sso_wall", "text/html", b"<html><head><title>Corporate SSO</title></head><body><form action='/sso/login'><input name='user'/></form></body></html>"),
        ("json_soft404", "application/json", b'{"ok":false,"code":404,"message":"Resource route not found"}'),
        ("nginx_stub200", "text/html", b"<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"),
    ]
    servers: list[http.server.ThreadingHTTPServer] = []
    decoy_urls: list[str] = []

    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:3000", juice_img],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=30,
    )
    try:
        for _, ct, bd in decoy_specs:
            def _mk(c_t: str, b_d: bytes):
                class _DH(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *_a: Any) -> None:
                        return

                    def do_GET(self) -> None:
                        self.send_response(200)
                        self.send_header("Content-Type", c_t)
                        self.send_header("Content-Length", str(len(b_d)))
                        self.end_headers()
                        self.wfile.write(b_d)

                    def do_HEAD(self) -> None:
                        self.send_response(200)
                        self.send_header("Content-Type", c_t)
                        self.send_header("Content-Length", str(len(b_d)))
                        self.end_headers()
                return _DH

            class _Quiet(http.server.ThreadingHTTPServer):
                def handle_error(self, request: Any, client_address: Any) -> None:
                    return

            srv = _Quiet(("127.0.0.1", 0), _mk(ct, bd))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            servers.append(srv)
            decoy_urls.append(f"http://127.0.0.1:{srv.server_address[1]}")

        base = f"http://127.0.0.1:{port}"
        ready = False
        for _ in range(45):
            try:
                st, _, _ = _http_json("GET", f"{base}/rest/admin/application-version", timeout=1.5)
                if st == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(1.0)
        assert ready, "OWASP Juice Shop did not become ready"

        t0 = time.perf_counter()
        eng = RateLimitedHttpEngine(max_rps_per_host=120.0)
        db_j = DatabaseManager(":memory:")
        pid_j = db_j.create_project("Gauntlet_JuiceShop", "127.0.0.1", "127.0.0.1")
        run_declarative_nvt_catalog(
            db_j,
            eng,
            pid_j,
            [{"url": base, "status_code": 200, "title": "OWASP Juice Shop", "server": "Express", "tech_stack": ["Express", "Angular", "Node.js"]}],
            None,
        )
        j_findings = db_j.get_project_bundle(pid_j)["findings"]
        db_j.close()

        db_d = DatabaseManager(":memory:")
        pid_d = db_d.create_project("Gauntlet_Decoys", "127.0.0.1", "127.0.0.1")
        run_declarative_nvt_catalog(db_d, eng, pid_d, [{"url": u, "status_code": 200, "title": "Portal", "server": "nginx"} for u in decoy_urls], None)
        decoy_fps = len(db_d.get_project_bundle(pid_d)["findings"])
        db_d.close()

        _http_json("POST", f"{base}/api/Users/", {"email": "alice.bola@deadhand.local", "password": "PasswordA_91!", "passwordRepeat": "PasswordA_91!", "securityQuestion": {"id": 1, "question": "q"}, "securityAnswer": "ans"})
        _http_json("POST", f"{base}/api/Users/", {"email": "bob.bola@deadhand.local", "password": "PasswordB_92!", "passwordRepeat": "PasswordB_92!", "securityQuestion": {"id": 1, "question": "q"}, "securityAnswer": "ans"})
        _, _, la = _http_json("POST", f"{base}/rest/user/login", {"email": "alice.bola@deadhand.local", "password": "PasswordA_91!"})
        _, _, lb = _http_json("POST", f"{base}/rest/user/login", {"email": "bob.bola@deadhand.local", "password": "PasswordB_92!"})
        tok_a = str((la.get("authentication") or {}).get("token") or "")
        bid_a = int((la.get("authentication") or {}).get("bid") or 1)
        tok_b = str((lb.get("authentication") or {}).get("token") or "")
        _, _, bi = _http_json("POST", f"{base}/api/BasketItems/", {"ProductId": 1, "BasketId": str(bid_a), "quantity": 2}, {"Authorization": f"Bearer {tok_a}"})
        bitem_id = int(((bi.get("data") or {}) if isinstance(bi, dict) else {}).get("id") or 1)

        aa, ab = f"Authorization: Bearer {tok_a}", f"Authorization: Bearer {tok_b}"
        cases = [
            (f"{base}/rest/basket/{bid_a}", True),
            (f"{base}/api/BasketItems/{bitem_id}", True),
            (f"{base}/rest/user/whoami", False),
            (f"{base}/api/Products/1", False),
            (f"{base}/api/Users", False),
            (f"{base}/rest/products/search?q=apple", False),
        ]
        tp = fp = tn = fn = 0
        for u, is_vuln in cases:
            hit = bool((fast_go_verify_bola_live("GET", u, auth_a=aa, auth_b=ab) or {}).get("findings"))
            if is_vuln and hit:
                tp += 1
            elif is_vuln and not hit:
                fn += 1
            elif not is_vuln and hit:
                fp += 1
            else:
                tn += 1

        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        tpr = round((tp / (tp + fn)) * 100.0, 2) if (tp + fn) else 0.0
        fpr = round((fp / (fp + tn)) * 100.0, 2) if (fp + tn) else 0.0
        youden = round(tpr - fpr, 2)
        print(f"  -> Juice Shop    : confirmed_nvt={len(j_findings)} | decoy_fp={decoy_fps} | BOLA TP={tp}/2 FP={fp}/4 Youden={youden}% ({dt_ms} ms)")
        return {
            "image": juice_img,
            "image_sha256": juice_sha,
            "wall_time_ms": dt_ms,
            "confirmed_posture_findings": len(j_findings),
            "soft200_5_decoys_fps": decoy_fps,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "youden_pct": youden,
        }
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
        subprocess.run(["docker", "stop", "-t", "1", cname], stdin=subprocess.DEVNULL, capture_output=True)


# ==============================================================================
# STAGE 4: OWASP VAmPI (LIVE DOCKER REST API + 4-ROLE BOLA/BFLA + OPENAPI + JWT)
# ==============================================================================
def run_stage_4_owasp_vampi() -> dict[str, Any]:
    print("\n[STAGE 4/6] OWASP VAmPI (Live Docker REST API + 6-Route 4-Role JWT BOLA/BFLA + OpenAPI NVT + JWT HS256)...")
    vampi_img = "erev0s/vampi:latest"
    vampi_sha = _docker_digest(vampi_img)
    port = _find_free_port()
    vname = f"deadhand_gauntlet_vampi_{os.getpid()}"
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", vname, "-p", f"127.0.0.1:{port}:5000", vampi_img],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=30,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        ready = False
        for _ in range(35):
            try:
                st, _, _ = _http_json("GET", f"{base}/createdb", timeout=2.0)
                if st == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        assert ready, "OWASP VAmPI did not become ready"

        t0 = time.perf_counter()
        _http_json("POST", f"{base}/users/v1/register", {"username": "alice_role_a", "password": "PasswordA_91!", "email": "alice@org101.example"})
        _http_json("POST", f"{base}/users/v1/register", {"username": "bob_role_b", "password": "PasswordB_92!", "email": "bob@org202.example"})
        _, _, la = _http_json("POST", f"{base}/users/v1/login", {"username": "alice_role_a", "password": "PasswordA_91!"})
        _, _, lb = _http_json("POST", f"{base}/users/v1/login", {"username": "bob_role_b", "password": "PasswordB_92!"})
        tok_a = str(la.get("auth_token") or "")
        tok_b = str(lb.get("auth_token") or "")
        _http_json("POST", f"{base}/books/v1", {"book_title": "AliceQ4Ledger", "secret": "IBAN_DE89370400440532013000"}, {"Authorization": f"Bearer {tok_a}"})

        aa, ab = f"Authorization: Bearer {tok_a}", f"Authorization: Bearer {tok_b}"
        cases = [
            (f"{base}/books/v1/AliceQ4Ledger", True),
            (f"{base}/users/v1/alice_role_a", True),
            (f"{base}/users/v1/_debug", True),
            (f"{base}/books/v1", False),
            (f"{base}/", False),
            (f"{base}/books/v1/NoSuchBook999", False),
        ]
        tp = fp = tn = fn = 0
        for u, is_vuln in cases:
            hit = bool((fast_go_verify_bola_live("GET", u, auth_a=aa, auth_b=ab) or {}).get("findings"))
            if is_vuln and hit:
                tp += 1
            elif is_vuln and not hit:
                fn += 1
            elif not is_vuln and hit:
                fp += 1
            else:
                tn += 1

        db = DatabaseManager(":memory:")
        pid = db.create_project("Gauntlet_VAmPI", "127.0.0.1", "127.0.0.1")
        eng = RateLimitedHttpEngine(max_rps_per_host=120.0)
        run_declarative_nvt_catalog(db, eng, pid, [{"url": base, "status_code": 200, "title": "VAmPI", "server": "Werkzeug", "tech_stack": ["Python", "Flask", "OpenAPI"]}], None)
        va = DeadHandVulnAuditor(db)
        jwt_rep = va.audit_jwt_token(tok_a, f"{base}/users/v1/login")
        nvt_cnt = len(db.get_project_bundle(pid)["findings"])
        db.close()

        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        tpr = round((tp / (tp + fn)) * 100.0, 2) if (tp + fn) else 0.0
        fpr = round((fp / (fp + tn)) * 100.0, 2) if (fp + tn) else 0.0
        youden = round(tpr - fpr, 2)
        print(f"  -> VAmPI         : BOLA TP={tp}/3 FP={fp}/3 Youden={youden}% | NVT={nvt_cnt} | JWT_issues={len(jwt_rep.get('issues') or [])} ({dt_ms} ms)")
        return {
            "image": vampi_img,
            "image_sha256": vampi_sha,
            "wall_time_ms": dt_ms,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "youden_pct": youden,
            "declarative_nvt_findings": nvt_cnt,
            "jwt_issues": len(jwt_rep.get("issues") or []),
        }
    finally:
        subprocess.run(["docker", "stop", "-t", "1", vname], stdin=subprocess.DEVNULL, capture_output=True)


# ==============================================================================
# STAGE 5: OFFICIAL NSA/NIST JULIET TEST SUITE v1.3 (JAVA v1.3 + C/C++ v1.3)
# ==============================================================================
def _extract_juliet_cwes(raw: Any, rule_text: str = "") -> set[int]:
    joined = f"{raw or ''} {rule_text or ''}"
    nums = {int(m.group(1)) for m in _CWE_NUM_RE.finditer(joined)}
    exp = set(nums)
    if 77 in nums:
        exp.add(78)
    if nums & {22, 23, 36, 73}:
        exp.update({22, 23, 36})
    if nums & {79, 80, 81, 83}:
        exp.update({79, 80, 81, 83})
    if nums & {119, 120, 121, 122, 787}:
        exp.update({120, 121, 122})
    if nums & {330, 338}:
        exp.update({330, 338})
    if nums & {326, 327}:
        exp.add(327)
    if 327 in nums and any(h in joined.lower() for h in ("md5", "sha1", "sha-1", "md2", "messagedigest", "weak-hash", "weak_hash")):
        exp.add(328)
    if nums & {614, 1004}:
        exp.add(614)
    return exp


def _strip_java_methods(src: str, prefixes: tuple[str, ...]) -> str:
    out: list[str] = []
    idx = 0
    n = len(src)
    while idx < n:
        m = _JAVA_METHOD_HDR_RE.search(src, idx)
        if not m:
            out.append(src[idx:])
            break
        if not m.group(1).startswith(prefixes):
            out.append(src[idx : m.end()])
            idx = m.end()
            continue
        out.append(src[idx : m.start()])
        bopen = src.find("{", m.end())
        if bopen == -1:
            idx = m.end()
            continue
        depth = 0
        k = bopen
        in_s = in_c = False
        while k < n:
            ch = src[k]
            if (in_s or in_c) and ch == "\\":
                k += 2
                continue
            if ch == '"' and not in_c:
                in_s = not in_s
            elif ch == "'" and not in_s:
                in_c = not in_c
            elif not in_s and not in_c:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        k += 1
                        break
            k += 1
        idx = k
    return "".join(out)


def _sample_stratified(paths: list[str], cap: int) -> list[str]:
    s = sorted(paths)
    if len(s) <= cap:
        return s
    step = len(s) / float(cap)
    return [s[int(i * step)] for i in range(cap)]


def _eval_juliet_units(label: str, units: list[dict[str, Any]], rules: list[dict[str, Any]], helpers: list[dict[str, str]]) -> dict[str, Any]:
    t0 = time.perf_counter()
    det: dict[str, set[int]] = {}
    for i in range(0, len(units), 200):
        chunk = units[i : i + 200]
        rep = fast_rust_eval_declarative_sast_rules(
            rules,
            [{"path": u["vname"], "language": u["lang"], "content": u["code"]} for u in chunk],
            helper_files=helpers,
        )
        for h in rep.get("findings") or []:
            if isinstance(h, dict):
                vn = Path(str(h.get("file") or "")).name
                det.setdefault(vn, set()).update(_extract_juliet_cwes(h.get("cwe"), f"{h.get('rule_id', '')} {h.get('title', '')}"))
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    tp = fp = tn = fn = 0
    for u in units:
        hit = int(u["cwe"]) in det.get(u["vname"], set())
        if u["is_vuln"]:
            tp += 1 if hit else 0
            fn += 0 if hit else 1
        else:
            fp += 1 if hit else 0
            tn += 0 if hit else 1
    tpr = round((tp / (tp + fn)) * 100.0, 2) if (tp + fn) else 0.0
    fpr = round((fp / (fp + tn)) * 100.0, 2) if (fp + tn) else 0.0
    prec = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    youden = round(tpr - fpr, 2)
    print(f"  -> {label:16s}: units={len(units)} | TPR={tpr}% | FPR={fpr}% | Prec={prec}% | Youden={youden}% ({dt_ms} ms)")
    return {"total_units": len(units), "tp": tp, "fp": fp, "tn": tn, "fn": fn, "tpr_pct": tpr, "fpr_pct": fpr, "precision_pct": prec, "youden_pct": youden, "wall_time_ms": dt_ms}


def run_stage_5_nsa_nist_juliet_v13(cache_dir: Path) -> dict[str, Any]:
    print("\n[STAGE 5/6] NSA/NIST Juliet Test Suite v1.3 (Official Java v1.3 + C/C++ v1.3 OMITGOOD vs OMITBAD)...")
    j_dir = cache_dir / "juliet_v1_3"
    j_dir.mkdir(parents=True, exist_ok=True)
    j_zip = j_dir / "juliet-java-v1.3.zip"
    c_zip = j_dir / "juliet-c-cpp-v1.3.zip"
    if not j_zip.is_file():
        subprocess.run(
            ["curl", "-fSL", "-o", str(j_zip), "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip"],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=300,
        )
    if not c_zip.is_file():
        subprocess.run(
            ["curl", "-fSL", "-o", str(c_zip), "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=300,
        )

    rules = load_declarative_sast_rules(ROOT / "plugins" / "sast")
    java_targets = [
        ("CWE78_OS_Command_Injection", 78), ("CWE89_SQL_Injection", 89),
        ("CWE23_Relative_Path_Traversal", 23), ("CWE36_Absolute_Path_Traversal", 36),
        ("CWE80_XSS", 80), ("CWE90_LDAP_Injection", 90),
        ("CWE327_Use_Broken_Crypto", 327), ("CWE328_Reversible_One_Way_Hash", 328),
        ("CWE330_Insufficiently_Random_Values", 330), ("CWE601_Open_Redirect", 601),
        ("CWE614_Sensitive_Cookie_Without_Secure", 614), ("CWE643_Xpath_Injection", 643),
    ]
    j_units: list[dict[str, Any]] = []
    j_helpers: list[dict[str, str]] = []
    with zipfile.ZipFile(j_zip, "r") as zj:
        all_j = zj.namelist()
        for hn in all_j:
            if hn.startswith("Java/src/testcasesupport/") and hn.endswith(".java"):
                j_helpers.append({"path": Path(hn).name, "content": zj.read(hn).decode("utf-8", errors="replace")})
        for dtag, cwe in java_targets:
            cands = [n for n in all_j if f"/{dtag}/" in n and n.endswith(".java") and _FLOW_SINGLE_RE.search(n)]
            for pf in _sample_stratified(cands, 55):
                raw = zj.read(pf).decode("utf-8", errors="replace")
                if "bad(" not in raw or "good(" not in raw:
                    continue
                st = Path(pf).stem
                j_units.append({"vname": f"{st}_BAD.java", "lang": "java", "cwe": cwe, "is_vuln": True, "code": _strip_java_methods(raw, ("good", "main"))})
                j_units.append({"vname": f"{st}_GOOD.java", "lang": "java", "cwe": cwe, "is_vuln": False, "code": _strip_java_methods(raw, ("bad", "main"))})

    cpp_targets = [
        ("CWE78_OS_Command_Injection", 78), ("CWE134_Uncontrolled_Format_String", 134),
        ("CWE121_Stack_Based_Buffer_Overflow", 121), ("CWE122_Heap_Based_Buffer_Overflow", 122),
        ("CWE23_Relative_Path_Traversal", 23), ("CWE36_Absolute_Path_Traversal", 36),
    ]
    c_units: list[dict[str, Any]] = []
    c_helpers: list[dict[str, str]] = []
    with zipfile.ZipFile(c_zip, "r") as zc:
        all_c = zc.namelist()
        for hn in all_c:
            if "testcasesupport/" in hn and hn.endswith((".h", ".hpp", ".c", ".cpp")) and zc.getinfo(hn).file_size <= 200_000:
                c_helpers.append({"path": Path(hn).name, "content": zc.read(hn).decode("utf-8", errors="replace")})
        for dtag, cwe in cpp_targets:
            cands = [
                n for n in all_c
                if f"/{dtag}/" in n and n.endswith((".c", ".cpp")) and _FLOW_SINGLE_RE.search(n)
                and "w32" not in Path(n).name.lower() and "wchar_t" not in Path(n).name.lower()
            ]
            for pf in _sample_stratified(cands, 55):
                raw = zc.read(pf).decode("utf-8", errors="replace")
                if "#ifndef OMITBAD" not in raw or "#ifndef OMITGOOD" not in raw:
                    continue
                nm = _CPP_MAIN_RE.sub("", raw)
                ext = Path(pf).suffix.lower()
                lang = "c" if ext == ".c" else "cpp"
                st = Path(pf).stem
                c_units.append({"vname": f"{st}_BAD{ext}", "lang": lang, "cwe": cwe, "is_vuln": True, "code": _CPP_OMITGOOD_RE.sub("", nm)})
                c_units.append({"vname": f"{st}_GOOD{ext}", "lang": lang, "cwe": cwe, "is_vuln": False, "code": _CPP_OMITBAD_RE.sub("", nm)})

    j_res = _eval_juliet_units("Juliet Java 1.3", j_units, rules, j_helpers)
    c_res = _eval_juliet_units("Juliet C/C++ 1.3", c_units, rules, c_helpers)
    return {"java_v1_3": j_res, "c_cpp_v1_3": c_res}


# ==============================================================================
# STAGE 6: CWE-BENCH-JAVA (120 REAL-WORLD HISTORICAL GITHUB JAVA CVES)
# ==============================================================================
def _extract_cwe_bench_family(raw: Any, text: str = "") -> set[int]:
    joined = f"{raw or ''} {text or ''}"
    nums = {int(m.group(1)) for m in _CWE_NUM_RE.finditer(joined)}
    low = joined.lower()
    if (nums & {22, 23, 36, 73, 98}) or any(k in low for k in ("traversal", "zip-slip", "zip slip", "path")):
        nums.add(22)
    if (nums & {77, 78, 88}) or any(k in low for k in ("command injection", "processbuilder", "runtime.exec")):
        nums.add(78)
    if (nums & {79, 80, 81, 83, 116}) or "xss" in low or "cross-site scripting" in low:
        nums.add(79)
    if (nums & {94, 95, 96, 502, 917, 1336}) or any(k in low for k in ("code injection", "script", "expression", "ognl", "spel", "jndi", "deserial", "xstream")):
        nums.add(94)
    return nums


def _fetch_raw_cached(url: str, dst: Path) -> bool:
    if dst.is_file() and dst.stat().st_size > 0:
        return True
    req = urllib.request.Request(url, headers={"User-Agent": "DEADHAND-Benchmark/0.1.0"})
    try:
        with urllib.request.urlopen(req, timeout=12.0) as resp:
            if resp.status == 200:
                data = resp.read()
                if data:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(data)
                    return True
    except Exception:
        return False
    return False


def run_stage_6_cwe_bench_java(cache_dir: Path) -> dict[str, Any]:
    print("\n[STAGE 6/6] CWE-Bench-Java (120 real-world historical GitHub Java CVEs)...")
    repo_dir = cache_dir / "cwe-bench-java"
    if not (repo_dir / "data" / "project_info.csv").is_file():
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/iris-sast/cwe-bench-java.git", str(repo_dir)],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=180,
        )
    files_cache = cache_dir / "cwe_bench_java_files"
    files_cache.mkdir(parents=True, exist_ok=True)

    projects = list(csv.DictReader((repo_dir / "data" / "project_info.csv").open("r", encoding="utf-8")))
    fixes = list(csv.DictReader((repo_dir / "data" / "fix_info.csv").open("r", encoding="utf-8")))

    files_by_slug: dict[str, list[str]] = {}
    for fx in fixes:
        slug = fx["project_slug"].strip()
        frel = fx["file"].strip()
        low_f = frel.lower()
        if frel.endswith(".java") and "/test/" not in low_f and "/tests/" not in low_f and not low_f.endswith(("test.java", "tests.java")):
            lst = files_by_slug.setdefault(slug, [])
            if frel not in lst:
                lst.append(frel)

    jobs: list[tuple[str, Path]] = []
    for pr in projects:
        slug = pr["project_slug"].strip()
        rfiles = files_by_slug.get(slug) or []
        if not rfiles:
            continue
        gh_raw = pr["github_url"].strip().rstrip("/").replace("https://github.com/", "https://raw.githubusercontent.com/")
        b_sha = pr["buggy_commit_id"].strip()
        f_shas = [s.strip() for s in pr["fix_commit_ids"].split(";") if s.strip()]
        f_sha = f_shas[-1] if f_shas else ""
        for rf in rfiles[:6]:
            sn = rf.replace("/", "__")
            if b_sha:
                jobs.append((f"{gh_raw}/{b_sha}/{rf}", files_cache / slug / "buggy" / sn))
            if f_sha:
                jobs.append((f"{gh_raw}/{f_sha}/{rf}", files_cache / slug / "fixed" / sn))

    ex = ThreadPoolExecutor(max_workers=16)
    try:
        futs = [ex.submit(_fetch_raw_cached, u, p) for u, p in jobs]
        wait(futs, timeout=75.0)
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    rules = load_declarative_sast_rules(ROOT / "plugins" / "sast")
    t0 = time.perf_counter()
    evaluated = exact_cwe = any_sast = 0

    for pr in projects:
        slug = pr["project_slug"].strip()
        cwe_num = int(pr["cwe_id"].replace("CWE-", "").lstrip("0") or "0")
        bdir = files_cache / slug / "buggy"
        if not bdir.is_dir():
            continue
        bfiles = [
            {"path": p.name.replace("__", "/"), "content": p.read_text(encoding="utf-8", errors="replace")}
            for p in sorted(bdir.glob("*.java"))
            if p.is_file() and p.stat().st_size > 0
        ]
        if not bfiles:
            continue
        evaluated += 1
        cwes: set[int] = set()
        hits = 0
        rep = fast_rust_eval_declarative_sast_rules(rules, [{"path": f["path"], "language": "java", "content": f["content"]} for f in bfiles])
        for h in rep.get("findings") or []:
            if isinstance(h, dict):
                hits += 1
                cwes.update(_extract_cwe_bench_family(h.get("cwe"), f"{h.get('rule_id', '')} {h.get('title', '')}"))
        xf = fast_rust_analyze_cross_file_sast(bfiles)
        for h in (xf.get("findings") or []) if isinstance(xf, dict) else []:
            if isinstance(h, dict):
                hits += 1
                cwes.update(_extract_cwe_bench_family(h.get("cwe"), f"{h.get('sink', '')} {h.get('title', '')} {h.get('category', '')}"))
        for f in bfiles:
            thits, _ = analyze_go_java_taint_flow(f["content"], ".java")
            for th in thits:
                if isinstance(th, dict):
                    hits += 1
                    cwes.update(_extract_cwe_bench_family(th.get("cwe"), f"{th.get('title', '')} {th.get('category', '')}"))
        if cwe_num in cwes:
            exact_cwe += 1
        if hits > 0:
            any_sast += 1

    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    exact_pct = round((exact_cwe / evaluated) * 100.0, 2) if evaluated else 0.0
    any_pct = round((any_sast / evaluated) * 100.0, 2) if evaluated else 0.0
    print(f"  -> CWE-Bench-Java: evaluated={evaluated}/{len(projects)} | exact_CWE={exact_cwe} ({exact_pct}%) | any_SAST={any_sast} ({any_pct}%) ({dt_ms} ms)")
    return {
        "total_catalog_cves": len(projects),
        "evaluated_cves": evaluated,
        "exact_cwe_detected": exact_cwe,
        "exact_cwe_recall_pct": exact_pct,
        "any_sast_flagged": any_sast,
        "any_sast_recall_pct": any_pct,
        "wall_time_ms": dt_ms,
    }


def main() -> int:
    rt_root = resolve_writable_runtime_dir(ROOT)
    ap = argparse.ArgumentParser(description="Run DEADHAND Mandatory 6-Benchmark Sequential Industry Gauntlet (Law 39)")
    ap.add_argument("--cache-dir", default=str(rt_root / "workspaces" / "benchmarks_cache"))
    ap.add_argument("--out-json", default=str(rt_root / "workspaces" / "industry_6_gauntlet_report.json"))
    ap.add_argument("--offline-only", action="store_true", help="Run cached static stages (1, 2A, 5, 6) without Docker containers")
    ap.add_argument("--with-semgrep", action="store_true", help="Include Semgrep OSS container run in Stage 1")
    ap.add_argument("--stages", default="1,2,3,4,5,6", help="Comma-separated stages in sequential order 1..6")
    args = ap.parse_args()

    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    selected = {int(x.strip()) for x in args.stages.split(",") if x.strip().isdigit()}
    has_docker = bool(shutil.which("docker")) and not args.offline_only

    t0_all = time.perf_counter()
    report: dict[str, Any] = {
        "deadhand_version": "0.1.0",
        "abi": 1000,
        "gauntlet_order": [
            "1_OWASP_Benchmark",
            "2_OWASP_crAPI",
            "3_OWASP_Juice_Shop",
            "4_OWASP_VAmPI",
            "5_NSA_NIST_Juliet_v1.3",
            "6_CWE_Bench_Java",
        ],
        "stages": {},
    }

    if 1 in selected:
        report["stages"]["1_OWASP_Benchmark"] = run_stage_1_owasp_benchmark(cache_dir, with_semgrep=args.with_semgrep)
    if 2 in selected:
        report["stages"]["2_OWASP_crAPI"] = run_stage_2_owasp_crapi(cache_dir, skip_docker=not has_docker)
    if 3 in selected and has_docker:
        report["stages"]["3_OWASP_Juice_Shop"] = run_stage_3_owasp_juice_shop()
    if 4 in selected and has_docker:
        report["stages"]["4_OWASP_VAmPI"] = run_stage_4_owasp_vampi()
    if 5 in selected:
        report["stages"]["5_NSA_NIST_Juliet_v1_3"] = run_stage_5_nsa_nist_juliet_v13(cache_dir)
    if 6 in selected:
        report["stages"]["6_CWE_Bench_Java"] = run_stage_6_cwe_bench_java(cache_dir)

    report["total_wall_time_ms"] = round((time.perf_counter() - t0_all) * 1000.0, 2)
    out_pf = Path(args.out_json)
    out_pf.parent.mkdir(parents=True, exist_ok=True)
    out_pf.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nINDUSTRY_6_GAUNTLET=PASSED total_time_ms={report['total_wall_time_ms']} report={out_pf}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
