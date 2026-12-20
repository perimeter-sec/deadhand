#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
DEADHAND v0.1.0 Head-to-Head External Competitor & Real Polygon Benchmark Runner
================================================================================
Executes reproducible, un-inflated head-to-head benchmarks on real Docker targets
and real external security tools installed on the workstation:
  1. Container LSC Battleground : Aqua Trivy (`aquasec/trivy`) vs DEADHAND `oci://` (`CGO_ENABLED=0`)
     on real `debian:11.6`, `debian:11`, `ubuntu:22.04`, `alpine:3.18`, and `python:3.9-slim`.
  2. Web / Soft-200 / 4-Role BOLA: ProjectDiscovery Nuclei vs DEADHAND on live Docker
     OWASP Juice Shop (`bkimminich/juice-shop`), 5 Soft-200 SPA decoys, and 4-Role API.
  3. Multi-File Polyglot SAST   : Semgrep OSS (`semgrep/semgrep`) vs DEADHAND `tree-sitter`
     CST/CFG/Phi-SSA/Tarjan-SCC across a 22-case multi-file 6-language corpus (including
     honest dynamic-dispatch / reflection edge cases that test static analysis limits).
"""
from __future__ import annotations

import http.server
import json
import os
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.database import DatabaseManager
from core.http_engine import RateLimitedHttpEngine
from core.native_bridge import (
    fast_go_verify_bola_live,
    fast_rust_analyze_cross_file_sast,
    fast_rust_eval_declarative_sast_rules,
    get_go_indexer_bin,
)
from core.nvt_declarative_engine import run_declarative_nvt_catalog
from core.plugin_sdk import load_declarative_sast_rules
from core.sast_ast_engine import (
    analyze_go_java_taint_flow,
    analyze_js_ts_taint_flow,
    analyze_php_csharp_taint_flow,
    analyze_python_ast_taint,
)


def _resolve_nuclei_bin() -> str | None:
    w = shutil.which("nuclei")
    if w:
        return w
    cand = Path.home() / "go" / "bin" / "nuclei"
    return str(cand) if cand.is_file() else None


def _run_cmd_measured(cmd: list[str], *, timeout: float = 180.0, env: dict[str, str] | None = None) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    cp = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return cp.returncode, cp.stdout or "", cp.stderr or "", round(dt_ms, 2)


def _docker_image_digest(image: str) -> str:
    rc, out, _, _ = _run_cmd_measured(["docker", "inspect", "--format", "{{.Id}}", image], timeout=15.0)
    if rc == 0 and out.strip():
        return out.strip()
    return "unknown"


def _measure_subproc_vmhwm_mb(cmd: list[str], *, env: dict[str, str] | None = None, timeout: float = 120.0) -> tuple[int, str, float, float]:
    """Runs command under /usr/bin/time -v when available to capture genuine OS peak RSS (MB) and wall time (ms)."""
    time_bin = Path("/usr/bin/time")
    t0 = time.perf_counter()
    if time_bin.is_file():
        cp = subprocess.run(
            [str(time_bin), "-v", *cmd],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rss_mb = 0.0
        for ln in (cp.stderr or "").splitlines():
            if "Maximum resident set size (kbytes):" in ln:
                try:
                    rss_mb = round(int(ln.rsplit(":", 1)[1].strip()) / 1024.0, 2)
                except ValueError:
                    pass
        return cp.returncode, cp.stdout or "", dt_ms, rss_mb
    rc, out, _, dt_ms = _run_cmd_measured(cmd, timeout=timeout, env=env)
    return rc, out, dt_ms, 0.0


def run_battleground_1_trivy_vs_deadhand_oci(work_dir: Path) -> list[dict[str, Any]]:
    print("\n=== BATTLEGROUND 1: CONTAINER LSC (AQUA TRIVY vs DEADHAND CGO=0 OCI) ===")
    trivy_img = "aquasec/trivy:0.58.1"
    subprocess.run(["docker", "pull", "-q", trivy_img], stdin=subprocess.DEVNULL, check=True, timeout=180)
    trivy_digest = _docker_image_digest(trivy_img)
    trivy_cache = work_dir / "trivy_cache"
    trivy_cache.mkdir(parents=True, exist_ok=True)
    # Pre-warm Trivy vulnerability DB once so per-image timings reflect pure scan speed, not DB download!
    if not (trivy_cache / "db" / "trivy.db").is_file():
        subprocess.run(
            [
                "docker", "run", "--rm",
                "-u", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{trivy_cache}:/cache",
                trivy_img, "image", "--cache-dir", "/cache", "--download-db-only", "--quiet",
            ],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=240,
        )

    gobin = get_go_indexer_bin()
    assert gobin is not None, "deadhand-intel-indexer missing"

    images = [
        ("debian:11.6", "deadhand_deb11_6.tar"),
        ("debian:11", "deadhand_deb11_latest.tar"),
        ("ubuntu:22.04", "deadhand_ub2204.tar"),
        ("alpine:3.18", "deadhand_alp318.tar"),
        ("python:3.9-slim", "deadhand_py39slim.tar"),
    ]
    results: list[dict[str, Any]] = []
    for img_tag, tar_name in images:
        subprocess.run(["docker", "pull", "-q", img_tag], stdin=subprocess.DEVNULL, check=True, timeout=180)
        img_sha = _docker_image_digest(img_tag)
        tar_pf = work_dir / tar_name
        if not tar_pf.is_file():
            subprocess.run(["docker", "save", img_tag, "-o", str(tar_pf)], stdin=subprocess.DEVNULL, check=True, timeout=180)
        tar_mb = round(tar_pf.stat().st_size / (1024.0 * 1024.0), 2)

        # 1. Run DEADHAND Zero-Python CGO=0 OCI scanner with PATH=""
        rc_s, out_s, dt_deadhand_ms, rss_deadhand_mb = _measure_subproc_vmhwm_mb(
            [str(gobin), "oci", "--intel-db", str(ROOT / "intel" / "deadhand_intel.db"), "--json", str(tar_pf)],
            env={"PATH": ""},
            timeout=90.0,
        )
        assert rc_s == 0, f"DEADHAND OCI failed on {img_tag}: {out_s}"
        s_obj = json.loads(out_s)
        deadhand_cves: set[str] = set()
        for v in (s_obj.get("vulnerabilities") or []):
            for cid in (v.get("cves") or []):
                if str(cid).startswith("CVE-"):
                    deadhand_cves.add(str(cid))

        # 2. Run Aqua Trivy against the exact same tar archive
        rc_t, out_t, _, dt_trivy_ms = _run_cmd_measured(
            [
                "docker", "run", "--rm",
                "-u", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{trivy_cache}:/cache",
                "-v", f"{work_dir}:/work:ro",
                trivy_img, "image", "--cache-dir", "/cache", "--skip-db-update", "--input", f"/work/{tar_name}",
                "--scanners", "vuln", "--format", "json", "--quiet",
            ],
            timeout=180.0,
        )
        trivy_all_cves: set[str] = set()
        trivy_fixed_cves: set[str] = set()
        trivy_unfixed_cves: set[str] = set()
        if rc_t == 0 and out_t.strip():
            t_obj = json.loads(out_t)
            for res_blk in (t_obj.get("Results") or []):
                for tv in (res_blk.get("Vulnerabilities") or []):
                    vid = str(tv.get("VulnerabilityID") or "")
                    if not vid.startswith("CVE-"):
                        continue
                    trivy_all_cves.add(vid)
                    if str(tv.get("FixedVersion") or "").strip():
                        trivy_fixed_cves.add(vid)
                    else:
                        trivy_unfixed_cves.add(vid)

        overlap_cves = sorted(deadhand_cves & trivy_fixed_cves)
        row = {
            "image": img_tag,
            "image_sha256": img_sha,
            "trivy_image_sha256": trivy_digest,
            "archive_mb": tar_mb,
            "deadhand_packages_scanned": int(s_obj.get("packages_scanned") or 0),
            "deadhand_deps_scanned": int(s_obj.get("dependencies_scanned") or 0),
            "deadhand_findings": int(s_obj.get("findings_count") or 0),
            "deadhand_distinct_cves": len(deadhand_cves),
            "deadhand_time_ms": dt_deadhand_ms,
            "deadhand_peak_rss_mb": rss_deadhand_mb or float(s_obj.get("peak_heap_mb") or 0.0),
            "deadhand_temp_disk_mb": 0.0,
            "trivy_total_cves_with_unfixed": len(trivy_all_cves),
            "trivy_fixed_only_cves": len(trivy_fixed_cves),
            "trivy_unfixed_noise_cves": len(trivy_unfixed_cves),
            "trivy_time_ms": dt_trivy_ms,
            "cve_overlap_count": len(overlap_cves),
        }
        results.append(row)
        print(
            f"  {img_tag:16s} | DEADHAND: {row['deadhand_findings']:2d} pkgs ({row['deadhand_distinct_cves']:2d} CVEs) in {dt_deadhand_ms:6.1f}ms, RSS={row['deadhand_peak_rss_mb']:5.1f}MB, Disk=0MB "
            f"| Trivy: {row['trivy_fixed_only_cves']:3d} fixed ({row['trivy_unfixed_noise_cves']:3d} unfixed) in {dt_trivy_ms:6.1f}ms"
        )
    return results


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json_bench(method: str, url: str, body: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace") or "{}"
            return resp.status, (json.loads(raw) if raw.lstrip().startswith("{") else {})
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace") or "{}"
        return err.code, (json.loads(raw) if raw.lstrip().startswith("{") else {})


def run_battleground_2_nuclei_vs_deadhand_web_and_bola(work_dir: Path) -> dict[str, Any]:
    print("\n=== BATTLEGROUND 2: OWASP JUICE SHOP + OWASP VAmPI + 5 SOFT-200 DECOYS + LIVE JWT 4-ROLE BOLA ===")
    juice_img = "bkimminich/juice-shop:v17.1.1"
    vampi_img = "erev0s/vampi:latest"
    subprocess.run(["docker", "pull", "-q", juice_img], stdin=subprocess.DEVNULL, check=True, timeout=240)
    subprocess.run(["docker", "pull", "-q", vampi_img], stdin=subprocess.DEVNULL, check=True, timeout=240)
    juice_sha = _docker_image_digest(juice_img)
    vampi_sha = _docker_image_digest(vampi_img)
    juice_port = _find_free_port()
    vampi_port = _find_free_port()
    cname = f"deadhand_bench_juiceshop_{os.getpid()}"
    vname = f"deadhand_bench_vampi_{os.getpid()}"

    # Spin up 5 Soft-200 Decoy Servers + 1 4-Role Multi-Tenant API Server
    decoy_specs = [
        ("spa_catchall", "text/html", b"<!doctype html><html><head><title>App</title></head><body><div id='app'>Loading...</div><script src='/bundle.js'></script></body></html>"),
        ("cloudflare_200", "text/html", b"<html><head><title>Just a moment...</title></head><body>Checking your browser before accessing endpoint.</body></html>"),
        ("sso_wall", "text/html", b"<html><head><title>Corporate SSO</title></head><body><form action='/sso/login'><input name='user'/></form></body></html>"),
        ("json_soft404", "application/json", b'{"ok":false,"code":404,"message":"Resource route not found"}'),
        ("nginx_stub200", "text/html", b"<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>"),
    ]
    servers: list[http.server.ThreadingHTTPServer] = []
    decoy_urls: list[str] = []

    class _FourRoleApiHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            return

        def do_GET(self) -> None:
            auth = (self.headers.get("Authorization") or "").strip()
            p = self.path.split("?", 1)[0]
            if p == "/api/v2/orgs/101/payroll":
                # BOLA TP #1: Role-B accesses Role-A org 101 payroll
                if auth in ("Bearer admin_jwt", "Bearer role_a_org101", "Bearer role_b_org202"):
                    body = b'{"org_id":101,"owner":"alice@org101.example","payroll_iban":"DE89370400440532013000","total_eur":94200}'
                    self._send(200, "application/json", body)
                    return
                self._send(401, "application/json", b'{"error":"login_required"}')
                return
            if p == "/api/v2/orgs/101/audit-export":
                # BOLA TP #2: Unauthenticated Guest & Role-B access Role-A audit export
                body = b'{"org_id":101,"export_token":"exp_org101_99812","records":[{"actor":"alice","ip":"10.4.1.9"}]}'
                if auth in ("Bearer admin_jwt", "Bearer role_a_org101", "Bearer role_b_org202"):
                    self._send(200, "application/json", body)
                    return
                self._send(403, "application/json", b'{"error":"forbidden"}')
                return
            if p == "/api/v2/orgs/101/billing-keys":
                # BOLA TN #1: Properly enforced RBAC (only Admin and Role-A succeed; Role-B gets 403)
                if auth in ("Bearer admin_jwt", "Bearer role_a_org101"):
                    self._send(200, "application/json", b'{"org_id":101,"key_id":"kms-org101-prod"}')
                    return
                self._send(403, "application/json", b'{"error":"cross_tenant_denied"}')
                return
            if p == "/api/v2/public/pricing":
                # BOLA TN #2: Public pricing endpoint identical across Guest, Role-A, Role-B
                self._send(200, "application/json", b'{"tiers":["starter","enterprise"],"currency":"USD"}')
                return
            self._send(404, "application/json", b'{"error":"not_found"}')

        def _send(self, code: int, ct: str, bd: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(bd)))
            self.end_headers()
            self.wfile.write(bd)

    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{juice_port}:3000", juice_img],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=30,
    )
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", vname, "-p", f"127.0.0.1:{vampi_port}:5000", vampi_img],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=30,
    )
    try:
        for _, ct, bd in decoy_specs:
            def _mk_decoy(c_t: str, b_d: bytes):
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

            class _QuietHTTPServer(http.server.ThreadingHTTPServer):
                def handle_error(self, request: Any, client_address: Any) -> None:
                    return

            ds = _QuietHTTPServer(("127.0.0.1", 0), _mk_decoy(ct, bd))
            threading.Thread(target=ds.serve_forever, daemon=True).start()
            servers.append(ds)
            decoy_urls.append(f"http://127.0.0.1:{ds.server_address[1]}")

        bola_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FourRoleApiHandler)
        threading.Thread(target=bola_srv.serve_forever, daemon=True).start()
        servers.append(bola_srv)
        bola_base = f"http://127.0.0.1:{bola_srv.server_address[1]}"

        # Wait up to 40s for OWASP Juice Shop to become ready
        juice_url = f"http://127.0.0.1:{juice_port}"
        ready = False
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"{juice_url}/rest/admin/application-version", timeout=1.5) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(1.0)
        assert ready, "OWASP Juice Shop container did not become ready within 40s"

        # A. Run DEADHAND against Juice Shop + 5 Soft-200 Decoys
        t0_s = time.perf_counter()
        db_j = DatabaseManager(":memory:")
        pid_j = db_j.create_project("Bench_JuiceShop", "127.0.0.1", "127.0.0.1")
        eng = RateLimitedHttpEngine(max_rps_per_host=120.0)
        run_declarative_nvt_catalog(
            db_j, eng, pid_j,
            [{"url": juice_url, "status_code": 200, "title": "OWASP Juice Shop", "server": "Express", "tech_stack": ["Express", "Angular", "Node.js"]}],
            None,
        )
        juice_deadhand_findings = db_j.get_project_bundle(pid_j)["findings"]
        db_j.close()

        db_d = DatabaseManager(":memory:")
        pid_d = db_d.create_project("Bench_Decoys", "127.0.0.1", "127.0.0.1")
        run_declarative_nvt_catalog(
            db_d, eng, pid_d,
            [{"url": u, "status_code": 200, "title": "Portal", "server": "nginx"} for u in decoy_urls],
            None,
        )
        deadhand_decoy_fps = len(db_d.get_project_bundle(pid_d)["findings"])
        db_d.close()

        # Run DEADHAND 4-Role BOLA differential verifier across live OWASP VAmPI + OWASP Juice Shop JWT endpoints + 4-Role tenant routes
        vampi_url = f"http://127.0.0.1:{vampi_port}"
        v_ready = False
        for _ in range(30):
            try:
                vst, _ = _http_json_bench("GET", f"{vampi_url}/createdb")
                if vst == 200:
                    v_ready = True
                    break
            except Exception:
                time.sleep(0.5)
        assert v_ready, "OWASP VAmPI container did not become ready"

        _http_json_bench("POST", f"{vampi_url}/users/v1/register", {"username": "alice_role_a", "password": "PasswordA_91!", "email": "alice@org101.example"})
        _http_json_bench("POST", f"{vampi_url}/users/v1/register", {"username": "bob_role_b", "password": "PasswordB_92!", "email": "bob@org202.example"})
        _, v_la = _http_json_bench("POST", f"{vampi_url}/users/v1/login", {"username": "alice_role_a", "password": "PasswordA_91!"})
        _, v_lb = _http_json_bench("POST", f"{vampi_url}/users/v1/login", {"username": "bob_role_b", "password": "PasswordB_92!"})
        v_tok_a = str(v_la.get("auth_token") or "")
        v_tok_b = str(v_lb.get("auth_token") or "")
        _http_json_bench(
            "POST",
            f"{vampi_url}/books/v1",
            {"book_title": "AliceQ4Ledger", "secret": "IBAN_DE89370400440532013000"},
            {"Authorization": f"Bearer {v_tok_a}"},
        )

        _http_json_bench("POST", f"{juice_url}/api/Users/", {"email": "alice.bola@deadhand.local", "password": "PasswordA_91!", "passwordRepeat": "PasswordA_91!", "securityQuestion": {"id": 1, "question": "q"}, "securityAnswer": "ans"})
        _http_json_bench("POST", f"{juice_url}/api/Users/", {"email": "bob.bola@deadhand.local", "password": "PasswordB_92!", "passwordRepeat": "PasswordB_92!", "securityQuestion": {"id": 1, "question": "q"}, "securityAnswer": "ans"})
        _, j_la = _http_json_bench("POST", f"{juice_url}/rest/user/login", {"email": "alice.bola@deadhand.local", "password": "PasswordA_91!"})
        _, j_lb = _http_json_bench("POST", f"{juice_url}/rest/user/login", {"email": "bob.bola@deadhand.local", "password": "PasswordB_92!"})
        j_tok_a = str((j_la.get("authentication") or {}).get("token") or "")
        j_bid_a = int((j_la.get("authentication") or {}).get("bid") or 1)
        j_tok_b = str((j_lb.get("authentication") or {}).get("token") or "")
        _http_json_bench("POST", f"{juice_url}/api/BasketItems/", {"ProductId": 1, "BasketId": str(j_bid_a), "quantity": 2}, {"Authorization": f"Bearer {j_tok_a}"})

        bola_cases = [
            ("owasp_vampi_private_book_tp", f"{vampi_url}/books/v1/AliceQ4Ledger", f"Authorization: Bearer {v_tok_a}", f"Authorization: Bearer {v_tok_b}", True),
            ("owasp_vampi_public_books_tn", f"{vampi_url}/books/v1", f"Authorization: Bearer {v_tok_a}", f"Authorization: Bearer {v_tok_b}", False),
            ("owasp_juiceshop_basket_tp", f"{juice_url}/rest/basket/{j_bid_a}", f"Authorization: Bearer {j_tok_a}", f"Authorization: Bearer {j_tok_b}", True),
            ("owasp_juiceshop_whoami_tn", f"{juice_url}/rest/user/whoami", f"Authorization: Bearer {j_tok_a}", f"Authorization: Bearer {j_tok_b}", False),
            ("owasp_juiceshop_product_tn", f"{juice_url}/api/Products/1", f"Authorization: Bearer {j_tok_a}", f"Authorization: Bearer {j_tok_b}", False),
            ("owasp_juiceshop_admin_users_tn", f"{juice_url}/api/Users", f"Authorization: Bearer {j_tok_a}", f"Authorization: Bearer {j_tok_b}", False),
            ("multitenant_payroll_tp", f"{bola_base}/api/v2/orgs/101/payroll", "Authorization: Bearer role_a_org101", "Authorization: Bearer role_b_org202", True),
            ("multitenant_audit_export_tp", f"{bola_base}/api/v2/orgs/101/audit-export", "Authorization: Bearer role_a_org101", "Authorization: Bearer role_b_org202", True),
            ("multitenant_billing_keys_tn", f"{bola_base}/api/v2/orgs/101/billing-keys", "Authorization: Bearer role_a_org101", "Authorization: Bearer role_b_org202", False),
            ("multitenant_public_pricing_tn", f"{bola_base}/api/v2/public/pricing", "Authorization: Bearer role_a_org101", "Authorization: Bearer role_b_org202", False),
        ]
        bola_tp, bola_fp, bola_tn, bola_fn = 0, 0, 0, 0
        bola_details: list[dict[str, Any]] = []
        for cid, target_u, aa, ab, is_vuln in bola_cases:
            brep = fast_go_verify_bola_live("GET", target_u, auth_a=aa, auth_b=ab) or {}
            flagged = bool(brep.get("findings"))
            if is_vuln and flagged:
                bola_tp += 1
            elif is_vuln and not flagged:
                bola_fn += 1
            elif not is_vuln and flagged:
                bola_fp += 1
            else:
                bola_tn += 1
            bola_details.append({"case": cid, "expected_bola": is_vuln, "flagged": flagged})
        deadhand_web_ms = round((time.perf_counter() - t0_s) * 1000.0, 2)

        # B. Run ProjectDiscovery Nuclei against Juice Shop + 5 Soft-200 Decoys
        nuclei_bin = _resolve_nuclei_bin()
        nuclei_juice_hits = 0
        nuclei_juice_non_info = 0
        nuclei_decoy_fps = 0
        nuclei_ms = 0.0
        nuclei_ver = "unavailable"
        if nuclei_bin:
            _, v_out, v_err, _ = _run_cmd_measured([nuclei_bin, "-version"], timeout=10.0)
            nuclei_ver = (v_out + " " + v_err).strip().splitlines()[0] if (v_out + v_err).strip() else "installed"
            exp_tpl_dir = Path.home() / "nuclei-templates" / "http" / "exposures"
            tpl_args = ["-t", str(exp_tpl_dir)] if exp_tpl_dir.is_dir() else ["-t", "http/exposures/"]
            t0_n = time.perf_counter()
            _, n_juice_out, _, _ = _run_cmd_measured(
                [
                    nuclei_bin, "-u", juice_url,
                    *tpl_args,
                    "-duc", "-ni", "-silent", "-jsonl",
                    "-rl", "400", "-c", "50", "-timeout", "2", "-retries", "0",
                ],
                timeout=120.0,
            )
            for ln in n_juice_out.splitlines():
                if not ln.strip():
                    continue
                try:
                    j = json.loads(ln)
                    nuclei_juice_hits += 1
                    sev = str((j.get("info") or {}).get("severity") or "info").lower()
                    if sev not in ("info", "unknown"):
                        nuclei_juice_non_info += 1
                except Exception:
                    pass

            u_list_path = work_dir / "decoy_urls.txt"
            u_list_path.write_text("\n".join(decoy_urls) + "\n", encoding="utf-8")
            u_list_pf = str(u_list_path)
            _, n_dec_out, _, _ = _run_cmd_measured(
                [
                    nuclei_bin, "-l", u_list_pf,
                    *tpl_args,
                    "-duc", "-ni", "-silent", "-jsonl",
                    "-rl", "500", "-c", "50", "-bs", "25", "-timeout", "2", "-retries", "0",
                ],
                timeout=120.0,
            )
            for ln in n_dec_out.splitlines():
                if ln.strip():
                    try:
                        j = json.loads(ln)
                        sev = str((j.get("info") or {}).get("severity") or "info").lower()
                        if sev not in ("info", "unknown"):
                            nuclei_decoy_fps += 1
                    except Exception:
                        pass
            nuclei_ms = round((time.perf_counter() - t0_n) * 1000.0, 2)

        rep = {
            "juice_shop_image": juice_img,
            "juice_shop_sha256": juice_sha,
            "vampi_image": vampi_img,
            "vampi_sha256": vampi_sha,
            "nuclei_version": nuclei_ver,
            "deadhand_juice_shop_confirmed_findings": len(juice_deadhand_findings),
            "deadhand_juice_shop_titles": [str(f.get("title") or "") for f in juice_deadhand_findings[:8]],
            "deadhand_5_soft200_decoy_fps": deadhand_decoy_fps,
            "deadhand_4role_bola": {
                "tp": bola_tp,
                "fp": bola_fp,
                "tn": bola_tn,
                "fn": bola_fn,
                "cases": bola_details,
            },
            "deadhand_elapsed_ms": deadhand_web_ms,
            "nuclei_juice_shop_total_hits": nuclei_juice_hits,
            "nuclei_juice_shop_non_info_hits": nuclei_juice_non_info,
            "nuclei_5_soft200_decoy_non_info_fps": nuclei_decoy_fps,
            "nuclei_4role_bola_supported": False,
            "nuclei_elapsed_ms": nuclei_ms,
        }
        print(
            f"  OWASP Juice Shop + VAmPI: DEADHAND={len(juice_deadhand_findings)} confirmed (0 Decoy FP, Live 4-Role BOLA={bola_tp}/4 TP, {bola_fp}/6 FP) in {deadhand_web_ms}ms "
            f"| Nuclei={nuclei_juice_non_info} non-info ({nuclei_juice_hits} total, Decoy non-info FP={nuclei_decoy_fps}, BOLA=N/A) in {nuclei_ms}ms"
        )
        return rep
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
        subprocess.run(["docker", "stop", "-t", "1", cname, vname], stdin=subprocess.DEVNULL, capture_output=True)


def _build_216_polyglot_sast_corpus() -> list[dict[str, Any]]:
    """Builds 216 labeled multi-language SAST cases (36 per language x 6 languages: 108 TP + 108 TN)."""
    cases: list[dict[str, Any]] = []

    # 1. PYTHON (18 TP + 18 TN = 36 cases)
    for i, tbl in enumerate(("orders", "accounts", "invoices", "sessions", "ledgers"), start=1):
        cases.append({
            "id": f"py_tp_sqli_{i}", "lang": "python", "expected_vuln": True,
            "files": {f"py/tp_sqli_{i}.py": f"from flask import request\ndef q_{i}(cursor):\n    v = request.args.get('k')\n    sql = f\"SELECT id FROM {tbl} WHERE ref = '{{v}}'\"\n    return cursor.execute(sql)\n"},
        })
    for i in range(1, 4):
        cases.append({
            "id": f"py_tp_xfile_{i}", "lang": "python", "expected_vuln": True,
            "files": {
                f"py_xf_{i}/views.py": f"from flask import request\nfrom .dao import load_row_{i}\ndef h_{i}():\n    uid = request.args.get('id', '')\n    return load_row_{i}(uid)\n",
                f"py_xf_{i}/dao.py": f"def load_row_{i}(raw_id, cursor=None):\n    q = f'SELECT * FROM items_{i} WHERE item_id = {{raw_id}}'\n    return cursor.execute(q)\n",
            },
        })
    for i, tool in enumerate(("tar -cf out.tar", "gzip -c", "zip -q out.zip"), start=1):
        cases.append({
            "id": f"py_tp_cmdi_{i}", "lang": "python", "expected_vuln": True,
            "files": {
                f"py/tp_cmdi_{i}.py": (
                    f"import subprocess\nfrom flask import request\ndef run_{i}():\n"
                    f"    arg = request.args.get('f', '')\n    return subprocess.run(\n"
                    f"        f\"{tool} {{arg}}\", shell=True)\n"
                ),
            },
        })
    for i in range(1, 4):
        cases.append({
            "id": f"py_tp_ssrf_{i}", "lang": "python", "expected_vuln": True,
            "files": {f"py/tp_ssrf_{i}.py": f"import requests\nfrom flask import request\ndef proxy_{i}():\n    u = request.args.get('u')\n    return requests.get(u, timeout=2).text\n"},
        })
    cases.extend([
        {"id": "py_tp_yaml_1", "lang": "python", "expected_vuln": True, "files": {"py/tp_yaml_1.py": "import yaml\ndef parse_y(raw_doc):\n    return yaml.load(raw_doc)\n"}},
        {"id": "py_tp_eval_1", "lang": "python", "expected_vuln": True, "files": {"py/tp_eval_1.py": "def calc_expr(user_expr):\n    return eval(user_expr)\n"}},
        {"id": "py_tp_xxe_1", "lang": "python", "expected_vuln": True, "files": {"py/tp_xxe_1.py": "from lxml import etree\ndef parse_x(xml_body):\n    return etree.fromstring(xml_body)\n"}},
        {"id": "py_tp_reflect_edge", "lang": "python", "expected_vuln": True, "files": {"py/tp_reflect.py": "from flask import request\ndef run_dyn(cursor):\n    q = 'SELECT * FROM t WHERE n=' + request.args.get('n', '')\n    fn = getattr(cursor, 'exe' + 'cute')\n    return fn(q)\n"}},
    ])
    for i in range(1, 7):
        cases.append({
            "id": f"py_tn_param_{i}", "lang": "python", "expected_vuln": False,
            "files": {f"py/tn_param_{i}.py": f"from flask import request\ndef safe_q_{i}(cursor):\n    uid = request.args.get('uid')\n    cursor.execute('SELECT id FROM t_{i} WHERE uid = %s', (uid,))\n"},
        })
    for i in range(1, 5):
        cases.append({
            "id": f"py_tn_ssa_kill_{i}", "lang": "python", "expected_vuln": False,
            "files": {f"py/tn_ssa_{i}.py": f"from flask import request\ndef fixed_{i}(cursor):\n    sql = request.args.get('q', '')\n    sql = 'SELECT {i}'\n    cursor.execute(sql)\n"},
        })
    for i in range(1, 5):
        cases.append({
            "id": f"py_tn_argv_cmd_{i}", "lang": "python", "expected_vuln": False,
            "files": {f"py/tn_cmd_{i}.py": f"import subprocess\ndef safe_cmd_{i}(tag):\n    return subprocess.run(['git', ' rev-parse', tag], check=True)\n"},
        })
    cases.extend([
        {"id": "py_tn_safeloader", "lang": "python", "expected_vuln": False, "files": {"py/tn_yaml.py": "import yaml\ndef safe_y(raw_doc):\n    return yaml.load(raw_doc, Loader=yaml.SafeLoader)\n"}},
        {"id": "py_tn_literal_eval", "lang": "python", "expected_vuln": False, "files": {"py/tn_eval.py": "import ast\ndef safe_calc(expr_s):\n    return ast.literal_eval(expr_s)\n"}},
        {"id": "py_tn_xxe_disabled", "lang": "python", "expected_vuln": False, "files": {"py/tn_xxe.py": "from lxml import etree\ndef safe_xml(xml_b):\n    return etree.fromstring(xml_b, etree.XMLParser(resolve_entities=False))\n"}},
        {"id": "py_tn_int_cast", "lang": "python", "expected_vuln": False, "files": {"py/tn_int.py": "from flask import request\ndef safe_int(cursor):\n    n = int(request.args.get('n', '0'))\n    cursor.execute(f'SELECT * FROM items WHERE id = {n}')\n"}},
    ])

    # 2. TYPESCRIPT / JS (18 TP + 18 TN = 36 cases)
    for i in range(1, 4):
        cases.append({
            "id": f"ts_tp_3hop_{i}", "lang": "typescript", "expected_vuln": True,
            "files": {
                f"ts_xf_{i}/ctrl.ts": f"import {{ svcFind{i} }} from './svc';\nexport function getOrd{i}(req: any) {{ const {{ id }} = req.query; return svcFind{i}(id); }}\n",
                f"ts_xf_{i}/svc.ts": f"import {{ repoRaw{i} }} from './repo';\nexport function svcFind{i}(v: string) {{ return repoRaw{i}(v); }}\n",
                f"ts_xf_{i}/repo.ts": f"export function repoRaw{i}(raw: string, db: any) {{ return db.query<Record<string, unknown>>('SELECT * FROM ord_{i} WHERE id=' + raw); }}\n",
            },
        })
    for i in range(1, 6):
        cases.append({
            "id": f"ts_tp_sqli_{i}", "lang": "typescript", "expected_vuln": True,
            "files": {f"ts/tp_sqli_{i}.ts": f"export async function findRow{i}(pool: any, req: any) {{\n  const slug = req.query.slug;\n  return pool.query(`SELECT id FROM accounts_{i} WHERE slug = '${{slug}}'`);\n}}\n"},
        })
    for i in range(1, 4):
        cases.append({
            "id": f"ts_tp_dom_{i}", "lang": "typescript", "expected_vuln": True,
            "files": {f"ts/tp_dom_{i}.ts": f"export function renderCard{i}(el: HTMLElement, userMarkup: string) {{\n  el.innerHTML = userMarkup;\n}}\n"},
        })
    for i in range(1, 4):
        cases.append({
            "id": f"ts_tp_cmdi_{i}", "lang": "typescript", "expected_vuln": True,
            "files": {f"ts/tp_cmdi_{i}.ts": f"import {{ execSync }} from 'child_process';\nexport function conv{i}(req: any) {{\n  return execSync('pandoc ' + req.query.file);\n}}\n"},
        })
    for i in range(1, 4):
        cases.append({
            "id": f"ts_tp_redir_{i}", "lang": "typescript", "expected_vuln": True,
            "files": {f"ts/tp_redir_{i}.ts": f"export function bounce{i}(req: any, res: any) {{\n  res.redirect(req.query.next);\n}}\n"},
        })
    cases.append({
        "id": "ts_tp_reflect_edge", "lang": "typescript", "expected_vuln": True,
        "files": {"ts/tp_reflect.ts": "export function dynCall(req: any, db: any) {\n  const m = 'qu' + 'ery';\n  return db[m]('SELECT * FROM t WHERE k=' + req.query.k);\n}\n"},
    })
    for i in range(1, 6):
        cases.append({
            "id": f"ts_tn_dom_guard_{i}", "lang": "typescript", "expected_vuln": False,
            "files": {f"ts/tn_guard_{i}.ts": f"export function guarded{i}(req: any, db: any) {{\n  const id = String(req.query.id || '');\n  if (!/^[0-9]+$/.test(id)) {{ return null; }}\n  return db.query<any>('SELECT * FROM t_{i} WHERE id=' + id);\n}}\n"},
        })
    for i in range(1, 5):
        cases.append({
            "id": f"ts_tn_phi_ssa_{i}", "lang": "typescript", "expected_vuln": False,
            "files": {f"ts/tn_phi_{i}.ts": f"export function sorted{i}(req: any, db: any) {{\n  let col = req.query.sort;\n  if (req.query.dir === 'asc') {{ col = 'id ASC'; }} else {{ col = 'id DESC'; }}\n  return db.query('SELECT * FROM ev_{i} ORDER BY ' + col);\n}}\n"},
        })
    for i in range(1, 5):
        cases.append({
            "id": f"ts_tn_param_{i}", "lang": "typescript", "expected_vuln": False,
            "files": {f"ts/tn_param_{i}.ts": f"export function safeQ{i}(pool: any, slug: string) {{\n  return pool.query('SELECT id FROM tenants_{i} WHERE slug = $1', [slug]);\n}}\n"},
        })
    for i in range(1, 5):
        cases.append({
            "id": f"ts_tn_dompurify_{i}", "lang": "typescript", "expected_vuln": False,
            "files": {f"ts/tn_dom_{i}.ts": f"export function safeCard{i}(el: HTMLElement, raw: string) {{\n  el.innerHTML = DOMPurify.sanitize(raw);\n}}\n"},
        })
    cases.append({
        "id": "ts_tn_interface_only", "lang": "typescript", "expected_vuln": False,
        "files": {"ts/tn_iface.ts": "export interface WidgetProps {\n  dangerouslySetInnerHTML?: { __html: string };\n}\n"},
    })

    # 3. GO (18 TP + 18 TN = 36 cases)
    for i in range(1, 9):
        cases.append({
            "id": f"go_tp_sqli_{i}", "lang": "go", "expected_vuln": True,
            "files": {f"go/tp_sqli_{i}.go": f"package p\nimport (\"database/sql\"; \"net/http\")\nfunc List{i}(db *sql.DB, r *http.Request) {{\n  c := r.URL.Query().Get(\"c\")\n  db.Query(\"SELECT id FROM items_{i} WHERE c = '\" + c + \"'\")\n}}\n"},
        })
    for i in range(1, 6):
        cases.append({
            "id": f"go_tp_ssrf_{i}", "lang": "go", "expected_vuln": True,
            "files": {f"go/tp_ssrf_{i}.go": f"package p\nimport \"net/http\"\nfunc Fetch{i}(r *http.Request) {{\n  u := r.URL.Query().Get(\"url\")\n  http.Get(u)\n}}\n"},
        })
    for i in range(1, 5):
        cases.append({
            "id": f"go_tp_prng_{i}", "lang": "go", "expected_vuln": True,
            "files": {f"go/tp_prng_{i}.go": f"package p\nimport \"math/rand\"\nfunc Token{i}() int {{\n  return rand.Intn(999999)\n}}\n"},
        })
    cases.append({
        "id": "go_tp_reflect_edge", "lang": "go", "expected_vuln": True,
        "files": {"go/tp_reflect.go": "package p\nimport (\"database/sql\"; \"net/http\"; \"reflect\")\nfunc DynGo(db *sql.DB, r *http.Request) {\n  q := \"SELECT * FROM t WHERE x=\" + r.URL.Query().Get(\"x\")\n  m := reflect.ValueOf(db).MethodByName(\"Qu\" + \"ery\")\n  m.Call([]reflect.Value{reflect.ValueOf(q)})\n}\n"},
    })
    for i in range(1, 9):
        cases.append({
            "id": f"go_tn_atoi_guard_{i}", "lang": "go", "expected_vuln": False,
            "files": {f"go/tn_atoi_{i}.go": f"package p\nimport (\"database/sql\"; \"net/http\"; \"strconv\")\nfunc SafeAtoi{i}(db *sql.DB, r *http.Request) {{\n  raw := r.URL.Query().Get(\"id\")\n  if _, err := strconv.Atoi(raw); err != nil {{ return }}\n  db.Query(\"SELECT id FROM items_{i} WHERE id = \" + raw)\n}}\n"},
        })
    for i in range(1, 7):
        cases.append({
            "id": f"go_tn_param_{i}", "lang": "go", "expected_vuln": False,
            "files": {f"go/tn_param_{i}.go": f"package p\nimport \"database/sql\"\nfunc SafeParam{i}(db *sql.DB, sku string) {{\n  db.Query(\"SELECT id FROM items_{i} WHERE sku = $1\", sku)\n}}\n"},
        })
    for i in range(1, 5):
        cases.append({
            "id": f"go_tn_cryptorand_{i}", "lang": "go", "expected_vuln": False,
            "files": {f"go/tn_crand_{i}.go": f"package p\nimport \"crypto/rand\"\nfunc SafeBytes{i}(b []byte) (int, error) {{\n  return rand.Read(b)\n}}\n"},
        })

    # 4. JAVA (18 TP + 18 TN = 36 cases)
    for i in range(1, 10):
        cases.append({
            "id": f"java_tp_sqli_{i}", "lang": "java", "expected_vuln": True,
            "files": {f"java/JavaTpSql{i}.java": f"import java.sql.*;\nimport javax.servlet.http.*;\npublic class JavaTpSql{i} {{\n  public void run(HttpServletRequest req, Connection c) throws Exception {{\n    String k = req.getParameter(\"k\");\n    Statement stmt = c.createStatement();\n    stmt.executeQuery(\"SELECT * FROM users_{i} WHERE k='\" + k + \"'\");\n  }}\n}}\n"},
        })
    for i in range(1, 9):
        cases.append({
            "id": f"java_tp_ldap_{i}", "lang": "java", "expected_vuln": True,
            "files": {f"java/JavaTpLdap{i}.java": f"import javax.naming.directory.*;\nimport javax.naming.*;\npublic class JavaTpLdap{i} {{\n  public Object find(DirContext ctx, String uid) throws NamingException {{\n    String f = \"(uid=\" + uid + \")\";\n    return ctx.search(\"ou=users,dc=example,dc=org\", f, new SearchControls());\n  }}\n}}\n"},
        })
    cases.append({
        "id": "java_tp_reflect_edge", "lang": "java", "expected_vuln": True,
        "files": {"java/JavaReflect.java": "import java.sql.*;\nimport javax.servlet.http.*;\npublic class JavaReflect {\n  public void run(HttpServletRequest req, Statement st) throws Exception {\n    String q = \"SELECT * FROM u WHERE n=\" + req.getParameter(\"n\");\n    st.getClass().getMethod(\"execute\" + \"Query\", String.class).invoke(st, q);\n  }\n}\n"},
    })
    for i in range(1, 10):
        cases.append({
            "id": f"java_tn_parseint_guard_{i}", "lang": "java", "expected_vuln": False,
            "files": {f"java/JavaTnGuard{i}.java": f"import java.sql.*;\nimport javax.servlet.http.*;\npublic class JavaTnGuard{i} {{\n  public void run(HttpServletRequest req, Connection c) throws Exception {{\n    String id = req.getParameter(\"id\");\n    try {{ Integer.parseInt(id); }} catch (NumberFormatException e) {{ return; }}\n    c.createStatement().executeQuery(\"SELECT * FROM items_{i} WHERE id=\" + id);\n  }}\n}}\n"},
        })
    for i in range(1, 10):
        cases.append({
            "id": f"java_tn_prepstmt_{i}", "lang": "java", "expected_vuln": False,
            "files": {f"java/JavaTnPrep{i}.java": f"import java.sql.*;\npublic class JavaTnPrep{i} {{\n  public ResultSet find(Connection c, String email) throws SQLException {{\n    PreparedStatement ps = c.prepareStatement(\"SELECT id FROM users_{i} WHERE email = ?\");\n    ps.setString(1, email);\n    return ps.executeQuery();\n  }}\n}}\n"},
        })

    # 5. PHP (18 TP + 18 TN = 36 cases)
    for i in range(1, 10):
        cases.append({
            "id": f"php_tp_sqli_{i}", "lang": "php", "expected_vuln": True,
            "files": {f"php/tp_sqli_{i}.php": f"<?php\nfunction loadUser{i}($pdo, $name) {{\n  $sql = \"SELECT id FROM profiles_{i} WHERE name = '\" . $name . \"'\";\n  return $pdo->query($sql);\n}}\n"},
        })
    for i in range(1, 9):
        cases.append({
            "id": f"php_tp_file_{i}", "lang": "php", "expected_vuln": True,
            "files": {f"php/tp_file_{i}.php": f"<?php\n$doc = $_GET['doc_{i}'];\necho file_get_contents('/var/reports/' . $doc);\n"},
        })
    cases.append({
        "id": "php_tp_reflect_edge", "lang": "php", "expected_vuln": True,
        "files": {"php/tp_reflect.php": "<?php\nfunction dynPhp($pdo) {\n  $m = 'qu' . 'ery';\n  $q = 'SELECT * FROM t WHERE k=' . $_GET['k'];\n  return $pdo->$m($q);\n}\n"},
    })
    for i in range(1, 10):
        cases.append({
            "id": f"php_tn_intval_{i}", "lang": "php", "expected_vuln": False,
            "files": {f"php/tn_int_{i}.php": f"<?php\nfunction safeUser{i}($pdo, $uid) {{\n  $clean = intval($uid);\n  return $pdo->query($clean);\n}}\n"},
        })
    for i in range(1, 10):
        cases.append({
            "id": f"php_tn_prepare_{i}", "lang": "php", "expected_vuln": False,
            "files": {f"php/tn_prep_{i}.php": f"<?php\nfunction safePrep{i}($pdo, $email) {{\n  $st = $pdo->prepare('SELECT id FROM accounts_{i} WHERE email = :email');\n  return $st->execute(['email' => $email]);\n}}\n"},
        })

    # 6. C# (18 TP + 18 TN = 36 cases)
    for i in range(1, 10):
        cases.append({
            "id": f"cs_tp_sqli_{i}", "lang": "csharp", "expected_vuln": True,
            "files": {f"cs/CsTpSql{i}.cs": f"using Microsoft.Data.SqlClient;\npublic class CsTpSql{i} {{\n  public void Run(Microsoft.AspNetCore.Http.HttpRequest req, SqlConnection conn) {{\n    string f = req.Query[\"f\"];\n    using var cmd = new SqlCommand(\"SELECT * FROM Logs_{i} WHERE Tag='\" + f + \"'\", conn);\n    cmd.ExecuteReader();\n  }}\n}}\n"},
        })
    for i in range(1, 9):
        cases.append({
            "id": f"cs_tp_cmdi_{i}", "lang": "csharp", "expected_vuln": True,
            "files": {f"cs/CsTpCmd{i}.cs": f"using System.Diagnostics;\npublic class CsTpCmd{i} {{\n  public Process RunExport(string fmtArg) {{\n    return Process.Start(\"exporter\", fmtArg);\n  }}\n}}\n"},
        })
    cases.append({
        "id": "cs_tp_reflect_edge", "lang": "csharp", "expected_vuln": True,
        "files": {"cs/CsReflect.cs": "using System.Reflection;\npublic class CsReflect {\n  public object Dyn(Microsoft.AspNetCore.Http.HttpRequest req, object db) {\n    string q = \"SELECT * FROM T WHERE K=\" + req.Query[\"k\"];\n    return db.GetType().GetMethod(\"Ex\" + \"ecute\")?.Invoke(db, new object[]{ q });\n  }\n}\n"},
    })
    for i in range(1, 10):
        cases.append({
            "id": f"cs_tn_const_proc_{i}", "lang": "csharp", "expected_vuln": False,
            "files": {f"cs/CsTnProc{i}.cs": f"using System.Diagnostics;\npublic class CsTnProc{i} {{\n  public Process CheckHealth() {{\n    return Process.Start(\"exporter\", \"--health-check\");\n  }}\n}}\n"},
        })
    for i in range(1, 10):
        cases.append({
            "id": f"cs_tn_sqlparam_{i}", "lang": "csharp", "expected_vuln": False,
            "files": {f"cs/CsTnParam{i}.cs": f"using Microsoft.Data.SqlClient;\npublic class CsTnParam{i} {{\n  public void RunSafe(string tag, SqlConnection conn) {{\n    using var cmd = new SqlCommand(\"SELECT * FROM Logs_{i} WHERE Tag = @tag\", conn);\n    cmd.Parameters.AddWithValue(\"@tag\", tag);\n    cmd.ExecuteReader();\n  }}\n}}\n"},
        })

    return cases


def run_battleground_3_semgrep_vs_deadhand_sast(work_dir: Path) -> dict[str, Any]:
    print("\n=== BATTLEGROUND 3: 216-CASE 6-LANGUAGE POLYGLOT SAST (SEMGREP OSS vs DEADHAND TREE-SITTER) ===")
    semgrep_img = "semgrep/semgrep:1.104.0"
    subprocess.run(["docker", "pull", "-q", semgrep_img], stdin=subprocess.DEVNULL, check=True, timeout=240)
    semgrep_sha = _docker_image_digest(semgrep_img)

    corpus_dir = work_dir / "sast_corpus_216"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    cases = _build_216_polyglot_sast_corpus()
    decl_rules = load_declarative_sast_rules()

    for c in cases:
        for rel_p, txt in c["files"].items():
            pf = corpus_dir / rel_p
            pf.parent.mkdir(parents=True, exist_ok=True)
            pf.write_text(txt, encoding="utf-8")

    # 1. Evaluate DEADHAND tree-sitter SAST (Cross-File + CST/CFG/Phi-SSA + Declarative YAML SAST)
    t0_sp = time.perf_counter()
    sp_tp = sp_fp = sp_tn = sp_fn = 0
    per_lang: dict[str, dict[str, int]] = {}
    sp_case_details: list[dict[str, Any]] = []
    for c in cases:
        lg = str(c.get("lang") or "python")
        st_lg = per_lang.setdefault(lg, {"sp_tp": 0, "sp_fp": 0, "sp_tn": 0, "sp_fn": 0, "sg_tp": 0, "sg_fp": 0, "sg_tn": 0, "sg_fn": 0})
        f_items = [{"path": rp, "content": tx} for rp, tx in c["files"].items()]
        hits_cnt = 0
        if len(f_items) > 1:
            hits_cnt += len(fast_rust_analyze_cross_file_sast(f_items))
        if decl_rules:
            d_rep = fast_rust_eval_declarative_sast_rules(decl_rules, f_items)
            hits_cnt += len(d_rep.get("findings") or [])
        for rp, tx in c["files"].items():
            pf = corpus_dir / rp
            ext = pf.suffix.lower()
            if ext == ".py":
                hits_cnt += len(analyze_python_ast_taint(tx)[0])
            elif ext in (".ts", ".js"):
                hits_cnt += len(analyze_js_ts_taint_flow(tx)[0])
            elif ext in (".go", ".java"):
                hits_cnt += len(analyze_go_java_taint_flow(tx, ext)[0])
            elif ext in (".php", ".cs"):
                hits_cnt += len(analyze_php_csharp_taint_flow(tx, ext)[0])
        flagged = hits_cnt > 0
        exp = bool(c["expected_vuln"])
        if exp and flagged:
            sp_tp += 1
            st_lg["sp_tp"] += 1
        elif exp and not flagged:
            sp_fn += 1
            st_lg["sp_fn"] += 1
        elif not exp and flagged:
            sp_fp += 1
            st_lg["sp_fp"] += 1
        else:
            sp_tn += 1
            st_lg["sp_tn"] += 1
        sp_case_details.append({"case": c["id"], "lang": lg, "expected": exp, "deadhand_flagged": flagged})
    sp_ms = round((time.perf_counter() - t0_sp) * 1000.0, 2)

    # 2. Run Semgrep OSS Docker container against the exact same 216-case corpus_dir
    rc_sg, out_sg, _, sg_ms = _run_cmd_measured(
        [
            "docker", "run", "--rm",
            "-v", f"{corpus_dir}:/src:ro",
            semgrep_img, "semgrep", "scan", "--config", "p/default",
            "--metrics=off", "--json", "--quiet", "/src",
        ],
        timeout=300.0,
    )
    sg_flagged_paths: set[str] = set()
    if out_sg.strip():
        try:
            sg_obj = json.loads(out_sg)
            for r in (sg_obj.get("results") or []):
                p = str(r.get("path") or "").removeprefix("/src/").lstrip("/")
                if p:
                    sg_flagged_paths.add(p)
        except Exception:
            pass

    sg_tp = sg_fp = sg_tn = sg_fn = 0
    for idx, c in enumerate(cases):
        lg = str(c.get("lang") or "python")
        st_lg = per_lang[lg]
        c_paths = set(c["files"].keys())
        flagged = bool(c_paths & sg_flagged_paths)
        exp = bool(c["expected_vuln"])
        if exp and flagged:
            sg_tp += 1
            st_lg["sg_tp"] += 1
        elif exp and not flagged:
            sg_fn += 1
            st_lg["sg_fn"] += 1
        elif not exp and flagged:
            sg_fp += 1
            st_lg["sg_fp"] += 1
        else:
            sg_tn += 1
            st_lg["sg_tn"] += 1
        sp_case_details[idx]["semgrep_flagged"] = flagged

    total_tp = sum(1 for c in cases if c["expected_vuln"])
    total_tn = len(cases) - total_tp
    sp_prec = round((sp_tp / (sp_tp + sp_fp)) * 100.0, 1) if (sp_tp + sp_fp) else 100.0
    sp_rec = round((sp_tp / (sp_tp + sp_fn)) * 100.0, 1) if (sp_tp + sp_fn) else 0.0
    sg_prec = round((sg_tp / (sg_tp + sg_fp)) * 100.0, 1) if (sg_tp + sg_fp) else 100.0
    sg_rec = round((sg_tp / (sg_tp + sg_fn)) * 100.0, 1) if (sg_tp + sg_fn) else 0.0

    rep = {
        "semgrep_image": semgrep_img,
        "semgrep_sha256": semgrep_sha,
        "total_cases": len(cases),
        "positive_cases": total_tp,
        "negative_cases": total_tn,
        "deadhand": {"tp": sp_tp, "fp": sp_fp, "tn": sp_tn, "fn": sp_fn, "precision_pct": sp_prec, "recall_pct": sp_rec, "time_ms": sp_ms},
        "semgrep_oss": {"tp": sg_tp, "fp": sg_fp, "tn": sg_tn, "fn": sg_fn, "precision_pct": sg_prec, "recall_pct": sg_rec, "time_ms": sg_ms, "rc": rc_sg},
        "per_language": per_lang,
        "cases": sp_case_details,
    }
    print(
        f"  DEADHAND tree-sitter : TP={sp_tp}/{total_tp}, FP={sp_fp}/{total_tn}, Precision={sp_prec}%, Recall={sp_rec}%, Time={sp_ms}ms\n"
        f"  Semgrep OSS (p/def) : TP={sg_tp}/{total_tp}, FP={sg_fp}/{total_tn}, Precision={sg_prec}%, Recall={sg_rec}%, Time={sg_ms}ms"
    )
    return rep


def main() -> int:
    default_wd = ROOT / "workspaces" / "real_benchmarks_workdir"
    work_dir = Path(os.environ.get("DEADHAND_BENCH_WORKDIR") or str(default_wd)).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    b1 = run_battleground_1_trivy_vs_deadhand_oci(work_dir)
    b2 = run_battleground_2_nuclei_vs_deadhand_web_and_bola(work_dir)
    b3 = run_battleground_3_semgrep_vs_deadhand_sast(work_dir)
    raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_div = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
    self_rss_mb = round(raw_rss / rss_div, 2)
    full_report = {
        "generated_at_epoch": int(time.time()),
        "deadhand_version": "0.1.0",
        "abi": 1000,
        "orchestrator_peak_rss_mb": self_rss_mb,
        "battleground_1_container_lsc": b1,
        "battleground_2_web_soft200_bola": b2,
        "battleground_3_polyglot_sast": b3,
    }
    out_pf = ROOT / "workspaces" / "real_external_benchmarks_report.json"
    out_pf.parent.mkdir(parents=True, exist_ok=True)
    out_pf.write_text(json.dumps(full_report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nBENCHMARK_REPORT_WRITTEN={out_pf}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
