import base64
import ipaddress
import json
import os
import re
import socket
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from core.advisory_kb import extract_cpe_inventory, match_version_advisories
from core.ai_llm_auditor import (
    audit_ai_code_and_mcp_configs,
    audit_ai_llm_web_surface,
    select_ai_llm_origin_targets,
)
from core.cms_enterprise_nvts import (
    build_engine_posture_transport_ctx,
    run_cms_and_enterprise_nvts,
    select_cms_nvt_candidates,
)
from core.database import DatabaseManager
from core.feed_updater import enrich_project_findings_with_kev
from core.http_engine import RateLimitedHttpEngine
from core.models import release_runtime_memory, resolve_writable_runtime_dir, walk_safe_repo_files
from core.native_bridge import (
    fast_go_diff_git_workspace, fast_go_run_active_dast, fast_go_run_nvt_batch, fast_go_run_stateful_authz,
    fast_go_run_web_posture_batch, fast_go_run_yaml_plugins,
    fast_rust_analyze_cross_file_sast, fast_rust_audit_http_posture, fast_rust_audit_jwt_and_oidc,
    fast_rust_audit_open_ports, fast_rust_consolidate_cpe, fast_rust_consolidate_js_surface,
    fast_rust_eval_declarative_sast_rules, fast_rust_expand_changed_dependents,
    fast_rust_sast_polyglot, fast_rust_verify_reflection_context,
    fast_sast_prefilter_mask, get_go_indexer_bin, is_native_eligible_engine, is_vendor_js_or_map_py,
    persist_go_web_posture_report,
)


def _is_vendor_js_or_map(url_or_path: str) -> bool:
    return is_vendor_js_or_map_py(url_or_path)


def _is_static_or_vendor_endpoint(url_or_path: str) -> bool:
    if _is_vendor_js_or_map(url_or_path):
        return True
    p = str(url_or_path or "").lower().split("?", 1)[0].split("#", 1)[0]
    return p.endswith((
        ".js", ".mjs", ".cjs", ".map", ".css", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".pdf",
    ))
from core.nvt_declarative_engine import build_host_kb_facts, run_declarative_nvt_catalog, run_hostkb_nvt_v3_dag_audit
from core.plugin_runner import PhaseOrchestrator, QoD, ScanContextKB, ScanPhase
from core.plugin_sdk import load_declarative_sast_rules
from core.protocol_verifiers import run_active_protocol_verifiers
from core.scope_guard import ScopeGuard
from core.cicd_workflow_auditor import run_cicd_and_registry_audit
from core.iac_auditor import run_iac_security_audit
from core.sast_ast_engine import (
    analyze_go_java_taint_flow, analyze_js_ts_taint_flow, analyze_php_csharp_taint_flow,
    analyze_python_ast_taint, analyze_sharp_edges_and_timing, analyze_toctou_race_patterns,
    analyze_unauthenticated_entry_points,
)
from core.sca_engine import run_sca_dependency_audit, run_web_and_js_sca_audit


class DeadHandVulnAuditor:
    """
    Phase 2 Engine: KB-Gated Vulnerability Assessment, Socket NVT, AI/MCP, SCA & SAST Auditor.
    1. HTTP Security Headers, CORS, TLS va Cookie bayroqlarini audit qiladi.
    2. Topilgan endpoint va parametrlarni IDOR, SSRF, Injection va Business Logic bo'yicha saralaydi.
    3. JS DOM Sink va API hujjatlaridagi xavflarni tahlil qiladi.
    4. White-box (SAST): Loyiha kodidagi xavfli funksiyalarni qatorigacha topadi.
    5. JWT Token strukturasini tekshiradi.
    """

    SAST_RULES = (
        "CWE-89", "CWE-78", "CWE-502", "CWE-798", "CWE-918", "CWE-22",
        "CWE-1336", "CWE-328", "CWE-79", "CWE-295", "CWE-611",
    )

    def __init__(self, db: DatabaseManager, shared_session: Any = None):
        self.db = db
        self.http_engine = RateLimitedHttpEngine(shared_session, max_rps_per_host=10.0, fail_threshold=4)
        self.session = self.http_engine.session
        if shared_session is None:
            self.session.headers.update({"User-Agent": "DEADHAND-VulnAgent/0.1.0"})
        self.admin_headers: dict[str, str] = {}
        self.role_a_headers: dict[str, str] = {}
        self.role_b_headers: dict[str, str] = {}
        self.admin_login_spec: dict | None = None
        self.role_a_login_spec: dict | None = None
        self.role_b_login_spec: dict | None = None
        self.admin_refresh_spec: dict | None = None
        self.role_a_refresh_spec: dict | None = None
        self.role_b_refresh_spec: dict | None = None
        self.race_candidates: list[dict] = []
        self.since_git_ref: str = ""
        self.canary_listen: str = ""
        self.abort_flags: set[int] = set()
        self.cancel_events: dict[int, threading.Event] = {}
        self.active_procs: dict[int, list[object]] = {}
        self._proc_lock = threading.Lock()

    def _is_aborted(self, project_id: int) -> bool:
        if project_id in self.abort_flags:
            return True
        ev = self.cancel_events.get(project_id)
        return bool(ev is not None and ev.is_set())

    def abort_project(self, project_id: int, log_fn=None) -> None:
        self.abort_flags.add(project_id)
        ev = self.cancel_events.get(project_id)
        if ev is not None:
            ev.set()
        with self._proc_lock:
            self.active_procs.pop(project_id, None)
        if log_fn:
            log_fn("[ABORT] Zaifliklar tahlili jarayoni to'xtatildi.")

    @staticmethod
    def _parse_auth_header(raw_auth: str) -> dict[str, str]:
        s = re.sub(r"[\r\n\x00]+", "", (raw_auth or "")).strip()
        if not s:
            return {}
        if s.lower().startswith(("bearer ", "basic ")):
            return {"Authorization": s}
        if ":" in s:
            k, v = s.split(":", 1)
            k_cl = re.sub(r"[^!#$%&'*+\-.^_`|~0-9A-Za-z]", "", k.strip())
            if k_cl:
                return {k_cl: v.strip()}
        return {"Cookie": s}

    def configure_context(
        self,
        primary_auth: str = "",
        secondary_auth: str = "",
        proxy_url: str = "",
        admin_auth: str = "",
        admin_login: dict | None = None,
        role_a_login: dict | None = None,
        role_b_login: dict | None = None,
        race_candidates: list[dict] | None = None,
        admin_refresh: dict | None = None,
        role_a_refresh: dict | None = None,
        role_b_refresh: dict | None = None,
        admin_refresh_spec: dict | None = None,
        role_a_refresh_spec: dict | None = None,
        role_b_refresh_spec: dict | None = None,
        since_git_ref: str = "",
        canary_listen: str = "",
        bola_mode: str = "readonly",
        openapi_json: str = "",
        postman_json: str = "",
        proxy_har_json: str = "",
    ) -> None:
        from core.http_engine import _SENSITIVE_AUTH_HEADERS
        self.admin_headers = self._parse_auth_header(admin_auth)
        self.role_a_headers = self._parse_auth_header(primary_auth)
        self.role_b_headers = self._parse_auth_header(secondary_auth)
        for hk in list(self.session.headers.keys()):
            if hk.lower() in _SENSITIVE_AUTH_HEADERS or hk.lower() == "cookie":
                self.session.headers.pop(hk, None)
        if hasattr(self.session, "cookies") and hasattr(self.session.cookies, "clear"):
            self.session.cookies.clear()
        self.http_engine.extra_auth_headers = dict(self.role_a_headers)
        self.admin_login_spec = dict(admin_login) if isinstance(admin_login, dict) else None
        self.role_a_login_spec = dict(role_a_login) if isinstance(role_a_login, dict) else None
        self.role_b_login_spec = dict(role_b_login) if isinstance(role_b_login, dict) else None
        adm_ref = admin_refresh if isinstance(admin_refresh, dict) else admin_refresh_spec
        ra_ref = role_a_refresh if isinstance(role_a_refresh, dict) else role_a_refresh_spec
        rb_ref = role_b_refresh if isinstance(role_b_refresh, dict) else role_b_refresh_spec
        self.admin_refresh_spec = dict(adm_ref) if isinstance(adm_ref, dict) else None
        self.role_a_refresh_spec = dict(ra_ref) if isinstance(ra_ref, dict) else None
        self.role_b_refresh_spec = dict(rb_ref) if isinstance(rb_ref, dict) else None
        self.race_candidates = list(race_candidates) if isinstance(race_candidates, list) else []
        self.since_git_ref = str(since_git_ref or "").strip()
        self.canary_listen = str(canary_listen or "").strip()
        bm_clean = str(bola_mode or "readonly").strip().lower()
        self.bola_mode = "stateful-sandbox" if bm_clean == "stateful-sandbox" else "readonly"
        self.openapi_json = str(openapi_json or "")
        self.postman_json = str(postman_json or "")
        self.proxy_har_json = str(proxy_har_json or "")
        self.proxy_url = proxy_url.strip()
        self.session.proxies.clear()
        if self.proxy_url:
            self.session.proxies.update({"http": self.proxy_url, "https": self.proxy_url})

    def audit_jwt_token(self, token: str, asset_url: str = "") -> dict:
        parts = token.strip().split(".")
        if len(parts) < 2:
            return {"valid": False, "error": "Noto'g'ri JWT format"}
        def _b64_dec(s: str) -> dict:
            pad = "=" * ((4 - len(s) % 4) % 4)
            return json.loads(base64.urlsafe_b64decode(s + pad).decode("utf-8", errors="ignore"))
        try:
            header = _b64_dec(parts[0])
            payload = _b64_dec(parts[1])
            issues = []
            alg = str(header.get("alg", "")).lower()
            if alg in ("none", ""):
                issues.append("CRITICAL: 'alg: none' ruxsat etilgan bo'lishi mumkin (Authentication Bypass xavfi).")
            if alg in ("hs256", "hs384", "hs512"):
                issues.append("MEDIUM: Simmetrik HMAC algoritmi ('" + alg.upper() + "') ishlatilgan — zaif JWT secret kalitga sezgir.")
                if len(parts) == 3 and parts[2]:
                    sig_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
                    pad_s = "=" * ((4 - len(parts[2]) % 4) % 4)
                    raw_sig = base64.urlsafe_b64decode(parts[2] + pad_s)
                    from agents.active_web_auditor import DEFAULT_JWT_SECRETS
                    from core.native_bridge import fast_jwt_hmac_audit
                    matched_k = fast_jwt_hmac_audit(sig_input, raw_sig, alg, DEFAULT_JWT_SECRETS)
                    if matched_k:
                        issues.insert(0, f"CRITICAL [QoD: 99%]: JWT imzosi standart zaif kalit ('{matched_k}') bilan tasdiqlandi!")
            if "exp" not in payload and str(payload.get("role") or "") not in ("anon", "public", "guest_public"):
                issues.append("MEDIUM: Token muddati ('exp' claim) belgilanmagan — token doimiy amal qilishi mumkin.")
            sens_k = [str(k) for k in payload.keys() if any(sk in str(k).lower() for sk in ("password", "passwd", "secret", "private_key", "api_key", "ssn", "pin_code"))]
            if sens_k:
                issues.append(f"HIGH: JWT payload ichida sezgir maydonlar ochiq (Base64) saqlangan: {', '.join(sens_k)}.")
            if "kid" in header:
                issues.append("MEDIUM: Headerda 'kid' mavjud — kalit identifikatori validatsiyasini tekshiring.")
            for r_hit in fast_rust_audit_jwt_and_oidc([{"kind": "JWT", "asset": asset_url or "jwt-token", "value": token}]):
                sev_u = str(r_hit.get("severity") or "MEDIUM").upper()
                rule_s = str(r_hit.get("rule") or "")
                if sev_u in ("CRITICAL", "HIGH") and rule_s not in ("JWT_ALG_NONE_OR_UNSIGNED",):
                    issues.insert(0, f"{sev_u} [QoD: {r_hit.get('qod', 93)}%]: {rule_s} — {r_hit.get('detail', '')}")
            return {"valid": True, "header": header, "payload": payload, "issues": issues}
        except Exception as e:
            return {"valid": False, "error": str(e)}

    def _store_rust_posture_findings(self, project_id: int, findings: list[dict]) -> None:
        for f in findings:
            if not isinstance(f, dict) or not f.get("title"):
                continue
            self.db.upsert_finding(
                project_id,
                str(f.get("agent") or "DEADHAND-Web"),
                str(f["title"]),
                str(f.get("category") or "Security Misconfiguration"),
                str(f.get("severity") or "Medium"),
                float(f.get("cvss") or 5.3),
                str(f.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                str(f.get("cwe") or "CWE-200"),
                str(f.get("owasp") or "A05:2021 - Security Misconfiguration"),
                str(f.get("asset") or ""),
                str(f.get("evidence") or ""),
                str(f.get("root_cause") or ""),
                str(f.get("remediation") or ""),
                confidence=str(f.get("confidence") or QoD.HEADER_CONFIG),
            )

    def _refresh_scoped_http_services(self, project_id: int, snapshot_svcs: list[dict] | None) -> list[dict]:
        cur_list = list(snapshot_svcs or [])
        if not hasattr(self.db, "get_project_bundle"):
            return cur_list
        b_now = self.db.get_project_bundle(project_id)
        proj_now = b_now.get("project") or {}
        in_sc = str(proj_now.get("in_scope") or "").strip()
        out_sc = str(proj_now.get("out_of_scope") or "").strip()
        sg_now = ScopeGuard(in_sc, out_sc) if (in_sc or out_sc) else None
        fresh = [
            s for s in (b_now.get("http_services") or [])
            if sg_now is None or (sg_now.is_in_scope(str(s.get("url") or ""))[0] if in_sc else not any(sg_now._matches_rule(str(s.get("url") or ""), r, is_out_of_scope=True) for r in sg_now.out_of_scope))
        ]
        return fresh if len(fresh) > len(cur_list) else cur_list

    def _audit_http_services(self, project_id: int, http_services: list[dict], log_fn, active_dast: bool = True):
        http_services = self._refresh_scoped_http_services(project_id, http_services)
        rs_rep = fast_rust_audit_http_posture(http_services, mode="HTTP")
        self._store_rust_posture_findings(project_id, rs_rep.get("findings") or [])
        for jc in rs_rep.get("jwt_cookies") or []:
            ck_name = str(jc.get("name") or "session")
            url_j = str(jc.get("url") or "")
            j_res = self.audit_jwt_token(str(jc.get("jwt") or ""), asset_url=url_j)
            crit_iss = [x for x in j_res.get("issues", []) if x.startswith("CRITICAL")]
            if crit_iss:
                self.db.upsert_finding(
                    project_id, "DEADHAND-Schema", f"[CONFIRMED] Weak JWT Cryptographic Posture in '{ck_name}' Cookie",
                    "Cryptographic Failure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    "CWE-347", "A02:2021 - Cryptographic Failures", url_j,
                    " | ".join(crit_iss),
                    "Sessiya cookie ichidagi JWT token zaif HMAC kalit yoki xavfsiz bo'lmagan algoritm bilan imzolangan.",
                    "Kamida 256-bitli kriptografik tasodifiy kalit yoki RS256/EdDSA asimmetrik imzoga o'ting.",
                    confidence=QoD.ACTIVE_VERIFIED,
                )

        if not active_dast:
            log_fn(f"  [+] {len(http_services)} ta HTTP servis va passiv xavfsizlik sarlavhalari tekshirildi (Safe Passive Mode).")
            return

        seen_cors_templates: set[tuple[str, str, int]] = set()
        cors_dead_hosts: set[str] = set()
        ordered_svcs = sorted(
            http_services,
            key=lambda s: (
                0 if str(s.get("url") or "").lower().startswith("https://") else 1,
                1 if (urllib.parse.urlparse(str(s.get("url") or "")).hostname or "").lower().startswith("www.") else 0,
            ),
        )
        ctx_cors = build_engine_posture_transport_ctx(
            self.db, self.http_engine, project_id, extra_auth_headers=self.role_a_headers
        )
        existing_cors_conf = {str(x).rstrip("/").lower() for x in (ctx_cors.get("existing_confirmed") or []) if x}
        existing_cors_std_hosts: set[str] = set()
        for ex_cu in existing_cors_conf:
            p_ex = urllib.parse.urlparse(ex_cu)
            if p_ex.hostname and (p_ex.port in (None, 80, 443)):
                existing_cors_std_hosts.add(p_ex.hostname.lower())
        vh_cors = ctx_cors.get("vhost_ip_map") or {}
        px_cors = bool(ctx_cors.get("proxy_url"))
        cors_candidates: list[str] = []
        seen_cors_urls: set[str] = set()
        seen_cors_std_hosts: set[str] = set()
        for svc in ordered_svcs:
            url = str(svc.get("url") or "").strip().rstrip("/")
            if not url:
                continue
            url_key = url.split("?", 1)[0].lower()
            if url_key in seen_cors_urls or url_key in existing_cors_conf:
                continue
            scode = int(svc.get("status_code") or 0)
            if scode in (301, 302, 303, 307, 308) or scode >= 500:
                continue
            p_cur = urllib.parse.urlparse(url)
            host_only = (p_cur.hostname or "").lower()
            if not host_only:
                continue
            is_std_port = p_cur.port in (None, 80, 443)
            if is_std_port and (host_only in existing_cors_std_hosts or host_only in seen_cors_std_hosts):
                continue
            if not px_cors and host_only not in vh_cors and (
                host_only in ("example.org", "example.com", "example.net")
                or host_only.endswith((".example.org", ".example.com", ".example.net", ".invalid", ".test", ".corp.local"))
            ):
                continue
            raw_title_c = str(svc.get("title") or "").strip()[:50]
            if scode == 403 and int(svc.get("content_length") or 0) <= 768 and "403" in raw_title_c.lower():
                continue
            orig_cors = f"{(p_cur.scheme or 'https').lower()}://{p_cur.netloc.lower()}"
            cors_tpl = (str(svc.get("server") or ""), raw_title_c or f"api:{host_only}", int(svc.get("content_length") or 0) // 2048)
            if cors_tpl not in seen_cors_templates and orig_cors not in cors_dead_hosts and not self.http_engine.is_host_dead(url):
                seen_cors_templates.add(cors_tpl)
                seen_cors_urls.add(url_key)
                if is_std_port:
                    seen_cors_std_hosts.add(host_only)
                cors_candidates.append(url)

        handled_cors_go = False
        if cors_candidates and is_native_eligible_engine(self.http_engine) and get_go_indexer_bin() is not None:
            rep_cors = fast_go_run_web_posture_batch(
                {
                    **ctx_cors,
                    "targets": [{"url": u_c} for u_c in cors_candidates],
                    "checks": ["cors"],
                    "timeout_ms": 2200,
                },
                timeout_s=16.0,
            )
            if int(rep_cors.get("abi") or 0) == 1000:
                persist_go_web_posture_report(self.db, project_id, rep_cors)
                handled_cors_go = True

        if not handled_cors_go:
            for url in cors_candidates:
                p_cu = urllib.parse.urlparse(url)
                orig_cu = f"{(p_cu.scheme or 'https').lower()}://{p_cu.netloc.lower()}"
                if orig_cu in cors_dead_hosts or self.http_engine.is_host_dead(url):
                    continue
                try:
                    r_cors = self.http_engine.request(
                        "GET", url, headers={"Origin": "https://cors-check.example.org"}, timeout=(2.5, 3.5), allow_redirects=False
                    )
                    st_c = int(r_cors.status_code or 0)
                    if (300 <= st_c < 400) or st_c >= 500:
                        continue
                    trim_cb = (r_cors.text or "").strip()
                    if st_c == 403 and len(trim_cb) <= 768 and "403 forbidden" in trim_cb.lower():
                        continue
                    ref_acao = r_cors.headers.get("Access-Control-Allow-Origin", "")
                    ref_acac = r_cors.headers.get("Access-Control-Allow-Credentials", "").lower()
                    if ref_acao == "https://cors-check.example.org":
                        is_plain_stub = (
                            st_c in (404, 400, 405)
                            and len(trim_cb) <= 128
                            and not trim_cb.startswith(("{", "["))
                        )
                        if ref_acac == "true":
                            sev_c = "Medium" if is_plain_stub else "Critical"
                            cvss_c = 5.4 if is_plain_stub else 8.8
                        else:
                            sev_c = "Medium"
                            cvss_c = 5.3
                        self.db.upsert_finding(
                            project_id, "DEADHAND-Origin", f"[CONFIRMED] Arbitrary CORS Origin Reflection ({url})",
                            "CORS Origin Reflection", sev_c, cvss_c, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                            "CWE-942", "A05:2021 - Security Misconfiguration", url,
                            f"Status: HTTP {st_c} ({len(trim_cb)}B) | Sent Origin: https://cors-check.example.org -> Reflected ACAO: {ref_acao} | ACAC: {ref_acac}",
                            "Server har qanday tashqi Origin sarlavhasini Access-Control-Allow-Origin ichida aks ettirmoqda.",
                            "Origin sarlavhasini avtomatik aks ettirmang; qat'iy oq ro'yxat (allowlist) tekshiruvini o'rnating.",
                            confidence=QoD.ACTIVE_VERIFIED,
                        )
                except OSError:
                    cors_dead_hosts.add(orig_cu)
                except Exception:
                    pass

        self._consolidate_cluster_cors_findings(project_id)
        log_fn(f"  [+] {len(http_services)} ta HTTP servis, Server versiyalari va Active CORS Reflection tekshirildi.")

    def _consolidate_cluster_cors_findings(self, project_id: int) -> None:
        b_cur = self.db.get_project_bundle(project_id)
        api_hosts = {
            (urllib.parse.urlparse(str(e.get("url") or "")).hostname or "").lower()
            for e in (b_cur.get("endpoints") or [])
            if e.get("category") in ("api_endpoint", "high_value_endpoint") or "/api" in str(e.get("url") or "").lower()
        }
        prim_t = str((b_cur.get("project") or {}).get("primary_target") or "").strip().lower()
        prim_h = (ScopeGuard.extract_host(prim_t) or urllib.parse.urlparse(prim_t).hostname or "").lower()
        cors_rows = [
            f for f in (b_cur.get("findings") or [])
            if str(f.get("cwe") or "") == "CWE-942"
            and str(f.get("triage_status") or "Verified") != "False-Positive"
            and str(f.get("title") or "").startswith("[CONFIRMED] Arbitrary CORS Origin Reflection (")
            and "Across " not in str(f.get("title") or "")
        ]
        if len(cors_rows) < 2:
            return
        https_std_hosts = {
            (urllib.parse.urlparse(str(f.get("asset") or "")).hostname or "").lower()
            for f in cors_rows
            if str(f.get("asset") or "").lower().startswith("https://")
            and urllib.parse.urlparse(str(f.get("asset") or "")).port in (None, 443)
        }
        kept_rows: list[dict] = []
        for f_it in cors_rows:
            a_u = str(f_it.get("asset") or "").strip()
            p_a = urllib.parse.urlparse(a_u)
            h_a = (p_a.hostname or "").lower()
            if a_u.lower().startswith("http://") and p_a.port in (None, 80) and h_a in https_std_hosts:
                self.db.delete_finding_by_id(int(f_it["id"]))
                continue
            kept_rows.append(f_it)
        by_bucket: dict[tuple[str, float], list[dict]] = {}
        for f_it in kept_rows:
            b_k = (str(f_it.get("severity") or "Medium"), round(float(f_it.get("cvss_score") or 5.3), 1))
            by_bucket.setdefault(b_k, []).append(f_it)
        for (_, _), grp in by_bucket.items():
            if len(grp) < 2:
                continue
            grp_sorted = sorted(
                grp,
                key=lambda r: (
                    0 if (urllib.parse.urlparse(str(r.get("asset") or "")).hostname or "").lower() in api_hosts else 1,
                    0 if (urllib.parse.urlparse(str(r.get("asset") or "")).hostname or "").lower() == prim_h else 1,
                    0 if str(r.get("asset") or "").lower().startswith("https://") else 1,
                    int(r.get("id") or 0),
                ),
            )
            lead = grp_sorted[0]
            lead_id = int(lead["id"])
            origins: list[str] = []
            for r_g in grp_sorted:
                au = str(r_g.get("asset") or "").strip()
                if au and au not in origins:
                    origins.append(au)
            new_title = f"[CONFIRMED] Arbitrary CORS Origin Reflection (Across {len(origins)} Hosts)"
            base_ev = str(lead.get("evidence") or "").split(" | Affected Origins (")[0].strip()
            new_ev = f"{base_ev} | Affected Origins ({len(origins)}): {', '.join(origins[:8])}"[:900]
            with self.db._lock, self.db._get_conn() as conn:
                conn.execute("UPDATE findings SET title = ?, evidence = ? WHERE id = ?", (new_title, new_ev, lead_id))
                for dup_r in grp_sorted[1:]:
                    conn.execute("DELETE FROM findings WHERE id = ?", (int(dup_r["id"]),))

    def _audit_open_ports(self, project_id: int, ports: list[dict], log_fn, domains: list[dict] | None = None):
        fresh_b = self.db.get_project_bundle(project_id)
        if fresh_b.get("ports"):
            ports = fresh_b["ports"]
        dom_list = domains if domains is not None else fresh_b.get("domains", [])
        live_ports = [pt for pt in ports if str(pt.get("source") or "") != "shodan_internetdb"]
        rs_findings = fast_rust_audit_open_ports(live_ports, domains=dom_list, existing_findings=fresh_b.get("findings", []))
        self._store_rust_posture_findings(project_id, rs_findings)

    def _audit_version_cve_advisories(
        self,
        project_id: int,
        http_services: list[dict],
        ports: list[dict],
        log_fn,
        domains: list[dict] | None = None,
        kb: ScanContextKB | None = None,
    ):
        fresh_bundle = self.db.get_project_bundle(project_id)
        if fresh_bundle.get("http_services"):
            http_services = fresh_bundle["http_services"]
        if fresh_bundle.get("ports"):
            ports = fresh_bundle["ports"]
        non_cdn_dom_ip: dict[str, str] = {}
        ip_to_primary_dom: dict[str, str] = {}
        sorted_doms = sorted(
            domains or [],
            key=lambda x: (1 if str(x.get("domain") or "").lower().startswith("www.") else 0, len(str(x.get("domain") or "")), str(x.get("domain") or "")),
        )
        for d in sorted_doms:
            dom = str(d.get("domain") or "").strip().lower()
            dip = str(d.get("ip") or "").strip()
            if dom and dip:
                ip_to_primary_dom.setdefault(dip, dom)
                if not d.get("cdn_waf"):
                    non_cdn_dom_ip[dom] = dip

        distro_re = re.compile(r"\b(?:ubuntu|debian|deb1[0-5]|rhel|centos|rocky|almalinux|el[7-9])\b", re.I)
        distro_hosts: set[str] = set()
        host_os_map: dict[str, str] = {}
        for pt in ports:
            raw_h = str(pt.get("host") or pt.get("ip") or "").lower()
            pt_ip = str(pt.get("ip") or "").strip()
            dh = non_cdn_dom_ip.get(raw_h, "") or pt_ip or ip_to_primary_dom.get(raw_h, raw_h)
            blob_p = f"{pt.get('version', '')} {pt.get('banner', '')}"
            if dh and distro_re.search(blob_p):
                for dk_alias in (dh, raw_h, pt_ip.lower()):
                    if dk_alias:
                        distro_hosts.add(dk_alias)
                        host_os_map.setdefault(dk_alias, "linux")
            elif dh and any(wk in blob_p.lower() for wk in ("windows", "microsoft-iis", "win32")):
                for dk_alias in (dh, raw_h, pt_ip.lower()):
                    if dk_alias:
                        host_os_map.setdefault(dk_alias, "windows")

        grouped: dict[tuple[str, str], dict] = {}

        for svc in http_services:
            url = svc.get("url", "")
            raw_h = (urllib.parse.urlparse(url).hostname or url).lower()
            origin_ip = non_cdn_dom_ip.get(raw_h, "")
            dedup_host = origin_ip or ip_to_primary_dom.get(raw_h, raw_h)
            if dedup_host and distro_re.search(str(svc.get("server") or "")):
                for dk_alias in (dedup_host, raw_h, origin_ip.lower()):
                    if dk_alias:
                        distro_hosts.add(dk_alias)
                        host_os_map.setdefault(dk_alias, "linux")
            try:
                raw_hdrs = json.loads(svc.get("headers_json") or "{}") if isinstance(svc.get("headers_json"), str) else (svc.get("headers_json") or {})
            except Exception:
                raw_hdrs = {}
            hdrs_l = {str(k).lower(): str(v) for k, v in (raw_hdrs.items() if isinstance(raw_hdrs, dict) else ())}
            segments = [
                str(svc.get("server") or ""),
                hdrs_l.get("x-powered-by", ""),
                hdrs_l.get("x-generator", ""),
                hdrs_l.get("x-aspnet-version", ""),
                f"Jenkins/{hdrs_l['x-jenkins']}" if hdrs_l.get("x-jenkins") else "",
                f"Gitea/{hdrs_l['x-gitea-version']}" if hdrs_l.get("x-gitea-version") else "",
                f"InfluxDB/{hdrs_l['x-influxdb-version']}" if hdrs_l.get("x-influxdb-version") else "",
                f"SonarQube/{hdrs_l['x-sonarqube-version']}" if hdrs_l.get("x-sonarqube-version") else "",
                f"Plesk/{hdrs_l['x-plesk-version']}" if hdrs_l.get("x-plesk-version") else "",
                hdrs_l.get("via", ""),
                *self._parse_tech_stack_items(svc.get("tech_stack")),
            ]
            combined = "\n".join(x for x in segments if x)
            if kb is not None:
                for cpe_item in extract_cpe_inventory(combined):
                    kb.add_fact("CPE/inventory", cpe_item)
            for adv in match_version_advisories(combined, host_os_hint=host_os_map.get(dedup_host, "")):
                sig = (dedup_host, adv["cve"])
                if sig not in grouped:
                    grouped[sig] = {"adv": adv, "primary_asset": url, "vhosts": [raw_h], "banner": combined.replace("\n", " | ")[:120], "is_port": False, "shodan_only": False}
                else:
                    grouped[sig]["shodan_only"] = False
                    if raw_h not in grouped[sig]["vhosts"]:
                        grouped[sig]["vhosts"].append(raw_h)

        for pt in ports:
            raw_h = str(pt.get("host") or pt.get("ip") or "").lower()
            pt_ip = str(pt.get("ip") or "").strip()
            pt_src = str(pt.get("source") or "").strip().lower()
            is_shodan_pt = pt_src == "shodan_internetdb"
            dedup_host = non_cdn_dom_ip.get(raw_h, "") or pt_ip or ip_to_primary_dom.get(raw_h, raw_h)
            disp_host = ip_to_primary_dom.get(raw_h, raw_h)
            pnum = int(pt.get("port") or 0)
            combined = "\n".join(x for x in (str(pt.get("service") or ""), str(pt.get("version") or ""), str(pt.get("banner") or "")) if x)
            if kb is not None and not is_shodan_pt:
                for cpe_item in extract_cpe_inventory(combined):
                    kb.add_fact("CPE/inventory", cpe_item)
                for rs_row in fast_rust_consolidate_cpe(combined):
                    if isinstance(rs_row, dict) and rs_row.get("cpe23"):
                        kb.add_fact("CPE/inventory", str(rs_row["cpe23"]))
            for adv in match_version_advisories(combined, host_os_hint=host_os_map.get(dedup_host, "")):
                sig = (dedup_host, adv["cve"])
                if sig not in grouped:
                    disp_fmt = f"[{disp_host}]" if (":" in disp_host and not disp_host.startswith("[")) else disp_host
                    grouped[sig] = {"adv": adv, "primary_asset": f"{disp_fmt}:{pnum}", "vhosts": [disp_host], "banner": combined.replace("\n", " | ")[:120], "is_port": True, "shodan_only": is_shodan_pt}
                else:
                    if not is_shodan_pt:
                        grouped[sig]["shodan_only"] = False
                    if disp_host not in grouped[sig]["vhosts"]:
                        grouped[sig]["vhosts"].append(disp_host)

        # Consolidate identical CVEs across multi-node clusters while preserving all affected hosts
        by_cve: dict[str, dict] = {}
        distro_pkg_prods = {"openssh", "exim", "apache", "apache_http_server", "nginx", "postfix", "dovecot", "proftpd", "vsftpd", "mariadb", "postgresql", "php"}
        for (dedup_h, cve_id), item in grouped.items():
            adv = item["adv"]
            is_shodan_c = bool(item.get("shodan_only"))
            is_bp = (
                bool(adv.get("distro_backport_likely"))
                or (dedup_h in distro_hosts and adv.get("product") in distro_pkg_prods)
                or (adv.get("product") == "openssh" and adv.get("detected_version") in ("9.2p1", "8.9p1", "8.4p1", "9.6p1"))
            )
            if cve_id not in by_cve:
                by_cve[cve_id] = {
                    "adv": adv,
                    "primary_asset": item["primary_asset"],
                    "vhosts": list(item["vhosts"]),
                    "banner": item["banner"],
                    "is_port": item["is_port"],
                    "is_bp": is_bp,
                    "shodan_only": is_shodan_c,
                }
            else:
                for vh in item["vhosts"]:
                    if vh not in by_cve[cve_id]["vhosts"]:
                        by_cve[cve_id]["vhosts"].append(vh)
                if not is_shodan_c:
                    by_cve[cve_id]["shodan_only"] = False
                if not is_bp and not is_shodan_c:
                    by_cve[cve_id]["is_bp"] = False
                    by_cve[cve_id]["adv"] = adv
                    by_cve[cve_id]["is_port"] = item["is_port"]
                    by_cve[cve_id]["primary_asset"] = item["primary_asset"]
                    by_cve[cve_id]["banner"] = item["banner"]
        for item_c in by_cve.values():
            vh_set = set(item_c["vhosts"])
            item_c["vhosts"] = [vh for vh in item_c["vhosts"] if not (vh.startswith("www.") and vh[4:] in vh_set)] or item_c["vhosts"]

        for cve_id, item in by_cve.items():
            adv = item["adv"]
            vhosts = item["vhosts"]
            is_shodan_only = bool(item.get("shodan_only"))
            if kb is not None and not is_shodan_only:
                kb.add_fact("CVE/detected", cve_id)
            bp_note = (
                " [Passive Shodan Cache — verify live port/banner]"
                if is_shodan_only
                else (" [OS Distro Backport Possible — verify dpkg/rpm patch level]" if item["is_bp"] else "")
            )
            vh_note = f" | Shared Origin VHosts ({len(vhosts)}): {', '.join(vhosts[:8])}" if len(vhosts) > 1 else ""
            conf_qod = (
                "Manual-Review (QoD: 60% [Passive Shodan Cache])"
                if is_shodan_only
                else (QoD.HEURISTIC if item["is_bp"] else QoD.BANNER_CVE)
            )
            src_lbl = "Tarmoq porti" if item["is_port"] else "HTTP servis"
            host_sfx = f" ({len(vhosts)} Hosts)" if len(vhosts) > 1 else ""
            self.db.upsert_finding(
                project_id, "DEADHAND-Web", f"{adv['title']}{host_sfx} [{cve_id}]",
                "Vulnerable & Outdated Components", adv["severity"], adv["cvss"], adv["vector"],
                adv["cwe"], adv["owasp"], item["primary_asset"],
                f"CPE: {adv.get('cpe23', '')} | Detected: {adv['product']} {adv['detected_version']} (>= {adv['min']}, < {adv['max']}){bp_note}{vh_note} | Banner: {item['banner']}",
                f"{src_lbl} bannerida eskirgan '{adv['product']} {adv['detected_version']}' versiyasi aniqlandi ({cve_id}).{bp_note}",
                adv["remediation"],
                confidence=conf_qod,
            )
        if by_cve:
            log_fn(f"  [CVE-ENGINE] Semantic Version & CPE 2.3 tahlili: {len(by_cve)} ta unikal komponent / CVE tavsiyasi aniqlandi.")

    def _audit_tls_and_cache_posture(self, project_id: int, http_services: list[dict], log_fn):
        http_services = self._refresh_scoped_http_services(project_id, http_services)
        rs_rep = fast_rust_audit_http_posture(http_services, mode="TLS")
        self._store_rust_posture_findings(project_id, rs_rep.get("findings") or [])




    def _audit_endpoints_and_js(self, project_id: int, endpoints: list[dict], js_assets: list[dict], log_fn):
        import urllib.parse

        idor_by_host: dict[str, list[str]] = {}
        ssrf_by_host: dict[str, list[str]] = {}
        biz_by_host: dict[str, list[str]] = {}

        for ep in endpoints:
            url = str(ep.get("url") or "")
            if not url or _is_static_or_vendor_endpoint(url) or ep.get("category") in ("static_asset", "javascript"):
                continue
            tags = json.loads(ep.get("risk_tags_json") or "[]")
            params = json.loads(ep.get("params_json") or "[]")
            host = urllib.parse.urlparse(url).hostname or url
            entry_str = f"[{ep['method']}] {url}" + (f" (params: {', '.join(params[:5])})" if params else "")
            if "IDOR_Candidate" in tags:
                idor_by_host.setdefault(host, []).append(entry_str)
            if "SSRF_or_Redirect_Candidate" in tags:
                ssrf_by_host.setdefault(host, []).append(entry_str)
            if "Business_Logic_Candidate" in tags:
                biz_by_host.setdefault(host, []).append(entry_str)

        for host, routes in idor_by_host.items():
            self.db.log_task(
                project_id, "DEADHAND-Intel", "idor_surface_guide", "COMPLETED", host,
                f"Object-ID Routes ({len(routes)}): {' | '.join(routes[:4])[:200]}",
            )
        for host, routes in ssrf_by_host.items():
            self.db.log_task(
                project_id, "DEADHAND-Intel", "redirect_ssrf_surface", "COMPLETED", host,
                f"URL/Redirect Params ({len(routes)}): {' | '.join(routes[:4])[:200]}",
            )
        for host, routes in biz_by_host.items():
            self.db.log_task(
                project_id, "DEADHAND-Intel", "business_logic_surface", "COMPLETED", host,
                f"Role/Numeric Params ({len(routes)}): {' | '.join(routes[:4])[:200]}",
            )

        ex_findings = self.db.get_project_bundle(project_id).get("findings", [])
        rs_js_findings = fast_rust_consolidate_js_surface(js_assets, existing_findings=ex_findings)
        self._store_rust_posture_findings(project_id, rs_js_findings)


    @staticmethod
    def _clean_rel_repo_path(raw_p: str) -> str:
        s = str(raw_p or "").strip().replace("\\", "/")
        while s.startswith("./"):
            s = s[2:]
        return s.lstrip("/")

    def _resolve_differential_git_scope(
        self,
        code_path_str: str,
        since_ref: str,
        log_fn,
    ) -> dict[str, Any] | None:
        clean_ref = str(since_ref or "").strip()
        if not clean_ref or not code_path_str:
            return None
        try:
            src_root = Path(code_path_str).resolve()
        except OSError:
            return None
        if not src_root.is_dir():
            return None
        rep = fast_go_diff_git_workspace(str(src_root), since_ref=clean_ref)
        if not rep.get("ok"):
            log_fn(
                f"  [DIFF-CI] Git ref '{clean_ref}' yechilmadi ({rep.get('error', 'unavailable')}) — to'liq skanerlashga o'tildi."
            )
            return None
        try:
            repo_root = Path(str(rep.get("repo_root") or str(src_root))).resolve()
        except OSError:
            repo_root = src_root
        changed_rel: set[str] = set()
        for rel_p in rep.get("changed_files") or []:
            rp_s = self._clean_rel_repo_path(rel_p)
            if not rp_s:
                continue
            try:
                abs_p = (repo_root / rp_s).resolve()
                sub_rel = self._clean_rel_repo_path(str(abs_p.relative_to(src_root)))
                if sub_rel:
                    changed_rel.add(sub_rel)
            except (OSError, ValueError):
                continue
        return {
            "ok": True,
            "since_ref": clean_ref,
            "base_commit": str(rep.get("base_commit") or ""),
            "target_commit": str(rep.get("target_commit") or ""),
            "changed_rel": changed_rel,
        }

    def _run_sast_scan(
        self,
        project_id: int,
        code_path_str: str,
        log_fn,
        diff_scope: dict[str, Any] | None = None,
    ):
        if not code_path_str:
            return
        try:
            root = Path(code_path_str).resolve()
        except OSError:
            root = Path(code_path_str)
        if not root.exists():
            log_fn(f"  [!] SAST: Ko'rsatilgan kod papkasi topilmadi ({code_path_str})")
            return
        log_fn(f"[SAST] White-box Source Code tahlili boshlandi: {root}")
        exts = {".py", ".php", ".cs", ".js", ".ts", ".tsx", ".jsx", ".vue", ".go", ".java", ".rb", ".env"}
        sast_graph_exts = (".py", ".js", ".jsx", ".ts", ".tsx", ".vue", ".go", ".java", ".php", ".cs")
        entry_kw = (
            "controller", "handler", "route", "router", "api", "auth",
            "endpoint", "view", "servlet", "action", "webhook", "graphql",
            "rpc", "main.", "app.", "server.", "index.",
        )
        service_kw = (
            "service", "repo", "dao", "query", "db", "store",
            "client", "exec", "runner", "fetch", "util", "helper", "middleware",
        )

        def _sast_file_priority(pf: Path) -> tuple[int, str]:
            try:
                rel_l = str(pf.relative_to(root)).replace("\\", "/").lower()
            except ValueError:
                rel_l = pf.name.lower()
            if any(k in rel_l for k in entry_kw):
                return (0, rel_l)
            if any(k in rel_l for k in service_kw):
                return (1, rel_l)
            return (2, rel_l)

        is_sourcemap_root = root.name.startswith("project_") and root.parent.name == "sourcemaps"
        sm_lineage: dict[str, str] = {}
        sm_fallback_base = ""
        if is_sourcemap_root:
            lin_pf = root / "_sourcemap_lineage.json"
            if lin_pf.is_file() and not lin_pf.is_symlink():
                try:
                    raw_lm = json.loads(lin_pf.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(raw_lm, dict):
                        sm_lineage = {str(k).replace("\\", "/").lstrip("./"): str(v) for k, v in raw_lm.items() if k and v}
                except Exception:
                    pass
            proj_meta = (self.db.get_project(project_id) if hasattr(self.db, "get_project") else None) or {}
            pt_first = str(proj_meta.get("primary_target") or "").splitlines()[0].strip() if proj_meta.get("primary_target") else ""
            if pt_first:
                sm_fallback_base = pt_first.rstrip("/") if pt_first.startswith(("http://", "https://")) else f"https://{pt_first.rstrip('/')}"

        def _format_sast_asset_ref(fpath_obj: Path, line_no: int) -> str:
            if not is_sourcemap_root:
                return f"{fpath_obj}:{line_no}"
            try:
                rel_p = str(fpath_obj.relative_to(root)).replace("\\", "/").lstrip("./")
            except ValueError:
                rel_p = fpath_obj.name
            map_origin_u = sm_lineage.get(rel_p)
            if not map_origin_u and sm_lineage:
                for lk, lv in sm_lineage.items():
                    if lk.endswith("/" + rel_p) or rel_p.endswith("/" + lk):
                        map_origin_u = lv
                        break
            if map_origin_u:
                return f"{map_origin_u}#{rel_p}:{line_no}"
            if sm_fallback_base:
                return f"{sm_fallback_base}/sourcemaps#{rel_p}:{line_no}"
            return f"sourcemap://{rel_p}:{line_no}"

        def _qualify_sast_title(raw_t: str, fpath_obj: Path) -> str:
            if not is_sourcemap_root:
                return raw_t
            bname = fpath_obj.name
            if bname and bname not in raw_t:
                return f"{raw_t} [{bname}]"
            return raw_t

        cand_files = walk_safe_repo_files(
            root,
            max_files=1400,
            match_fn=lambda p: (
                p.suffix.lower() in exts
                and p.name != "_sourcemap_lineage.json"
                and not p.name.endswith((".spec.js", ".test.js", ".spec.ts", ".test.ts", ".min.js", ".pack.js"))
                and not (
                    (is_sourcemap_root or p.suffix.lower() in (".js", ".mjs", ".cjs"))
                    and (
                        _is_vendor_js_or_map(str(p.relative_to(root)))
                        or (is_sourcemap_root and _is_vendor_js_or_map(sm_lineage.get(str(p.relative_to(root)).replace("\\", "/"), "")))
                    )
                )
            ),
        )
        cand_files.sort(key=_sast_file_priority)
        ws_manifest_names = {"package.json", "tsconfig.json", "tsconfig.base.json", "jsconfig.json", "go.mod", "composer.json"}
        ws_manifest_items: list[dict[str, str]] = []
        for mf in walk_safe_repo_files(
            root,
            max_files=160,
            match_fn=lambda p: p.name.lower() in ws_manifest_names or (p.name.lower().startswith(("tsconfig.", "jsconfig.")) and p.suffix.lower() == ".json"),
        )[:120]:
            try:
                if mf.stat().st_size <= 131072:
                    m_rel = self._clean_rel_repo_path(str(mf.relative_to(root)))
                    m_txt = mf.read_text(encoding="utf-8", errors="ignore")
                    if m_rel and m_txt:
                        ws_manifest_items.append({"path": m_rel, "content": m_txt})
            except Exception:
                continue

        rev_dependents_filter: set[str] | None = None
        if diff_scope is not None and diff_scope.get("ok"):
            changed_rel_set = set(diff_scope.get("changed_rel") or set())
            if not changed_rel_set:
                log_fn(
                    f"  [DIFF-CI] Git ref '{diff_scope.get('since_ref')}' bo'yicha o'zgargan kod fayllari topilmadi (0 ta fayl)."
                )
                return
            all_graph_batch: list[dict[str, str]] = list(ws_manifest_items)
            for gf in cand_files[:1200]:
                if gf.suffix.lower() not in sast_graph_exts:
                    continue
                try:
                    g_rel = self._clean_rel_repo_path(str(gf.relative_to(root)))
                    g_txt = gf.read_text(encoding="utf-8", errors="ignore")
                    if g_rel and g_txt:
                        all_graph_batch.append({"path": g_rel, "content": g_txt})
                except Exception:
                    continue
            dep_rep = fast_rust_expand_changed_dependents(sorted(changed_rel_set), all_graph_batch)
            rev_dependents_filter = set(dep_rep.get("reverse_dependents") or []) | changed_rel_set
            active_closure_set = set(dep_rep.get("active_closure") or []) | rev_dependents_filter
            files = [
                pf for pf in cand_files
                if self._clean_rel_repo_path(str(pf.relative_to(root))) in active_closure_set
            ][:600]
            log_fn(
                f"  [DIFF-CI] Git ref '{diff_scope.get('since_ref')}' ({str(diff_scope.get('base_commit') or '')[:10]}): "
                f"{len(changed_rel_set)} o'zgargan -> {len(rev_dependents_filter)} reverse-dependent -> {len(files)} faol graf fayli."
            )
        else:
            files = cand_files[:600]
        hits = 0
        rule_counts: dict[str, int] = {}
        xf_verified_keys: set[tuple[str, int, str]] = set()
        reported_lines_by_path: dict[str, set[int]] = {}
        files_batch: list[dict[str, str]] = list(ws_manifest_items)
        raw_files_data: list[tuple[Path, str, str, str, list[str]]] = []
        by_rel: dict[str, tuple[Path, list[str]]] = {}

        for fpath in files:
            try:
                raw_src = fpath.read_text(encoding="utf-8", errors="ignore")
                sfx = fpath.suffix.lower()
                lines = raw_src.splitlines()
                rel_fname = str(fpath.relative_to(root)).replace("\\", "/")
                norm_rel = self._clean_rel_repo_path(rel_fname)
                reported_lines_by_path[str(fpath)] = set()
                raw_files_data.append((fpath, sfx, rel_fname, raw_src, lines))
                if sfx in (
                    ".py", ".js", ".jsx", ".ts", ".tsx", ".vue",
                    ".go", ".java", ".php", ".cs",
                    ".rs", ".kt", ".kts", ".rb",
                    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
                ):
                    files_batch.append({"path": norm_rel, "content": raw_src})
                    by_rel[norm_rel] = (fpath, lines)
            except Exception:
                pass

        if len(files_batch) >= 2:
            try:
                xf_hits = fast_rust_analyze_cross_file_sast(files_batch)
                for xh in xf_hits:
                    sink_rel = self._clean_rel_repo_path(xh.get("sink_file") or "")
                    sink_ln = int(xh.get("sink_line") or 0)
                    cwe_s = str(xh.get("cwe") or "").upper()
                    r_title = str(xh.get("title") or "")
                    rec = by_rel.get(sink_rel)
                    if not r_title or rec is None:
                        continue
                    sink_fpath, sink_lines = rec
                    if not (1 <= sink_ln <= len(sink_lines)):
                        continue
                    sink_abs_path = str(sink_fpath)
                    call_chain = str(xh.get("call_chain") or f"{xh.get('entry_file')}:{xh.get('entry_line')} -> {sink_rel}:{sink_ln}")
                    if rev_dependents_filter is not None:
                        entry_rel = self._clean_rel_repo_path(xh.get("entry_file") or "")
                        chain_files = {
                            self._clean_rel_repo_path(st.rsplit(":", 1)[0])
                            for st in call_chain.split(" -> ")
                            if ":" in st
                        }
                        chain_files.update({entry_rel, sink_rel})
                        if not (chain_files & rev_dependents_filter):
                            continue
                    if (sink_abs_path, sink_ln, cwe_s) in xf_verified_keys or rule_counts.get(r_title, 0) >= 5:
                        continue
                    rule_counts[r_title] = rule_counts.get(r_title, 0) + 1
                    xf_verified_keys.add((sink_abs_path, sink_ln, cwe_s))
                    reported_lines_by_path.setdefault(sink_abs_path, set()).add(sink_ln)
                    ent_rel_xf = self._clean_rel_repo_path(xh.get("entry_file") or "")
                    ent_ln_xf = int(xh.get("entry_line") or 0)
                    ent_rec_xf = by_rel.get(ent_rel_xf)
                    if ent_rec_xf is not None and ent_ln_xf > 0:
                        reported_lines_by_path.setdefault(str(ent_rec_xf[0]), set()).add(ent_ln_xf)
                    hop_n = int(xh.get("hop_count") or 1)
                    ev_txt = f"Call Chain ({hop_n}-hop): {call_chain} | Line {sink_ln}: {sink_lines[sink_ln - 1].strip()[:140]}"
                    rc_txt = (
                        f"2-bosqichli fayllararo (cross-file) ma'lumotlar oqimi tahlili "
                        f"{xh.get('entry_file')}:{xh.get('entry_line')} kirish nuqtasidan "
                        f"{sink_rel}:{sink_ln} xavfli chaqiruvigacha ({hop_n}-hop) tozalanmagan oqimni tasdiqladi."
                    )
                    self.db.upsert_finding(
                        project_id, "DEADHAND-SAST", _qualify_sast_title(r_title, sink_fpath),
                        xh["category"], xh["severity"], float(xh["cvss"]), xh["vector"],
                        cwe_s, xh["owasp"], _format_sast_asset_ref(sink_fpath, sink_ln),
                        ev_txt, rc_txt, xh["remediation"],
                        confidence=QoD.SAST_TAINT,
                    )
                    hits += 1
            except Exception:
                pass

        for fpath, sfx, rel_fname, raw_src, lines in raw_files_data:
            if rev_dependents_filter is not None and self._clean_rel_repo_path(rel_fname) not in rev_dependents_filter:
                continue
            try:
                if sfx == ".py":
                    ast_flows, safe_sast_lns = analyze_python_ast_taint(raw_src)
                elif sfx in (".js", ".jsx", ".ts", ".tsx"):
                    ast_flows, safe_sast_lns = analyze_js_ts_taint_flow(raw_src)
                elif sfx in (".go", ".java"):
                    ast_flows, safe_sast_lns = analyze_go_java_taint_flow(raw_src, sfx)
                elif sfx in (".php", ".cs"):
                    ast_flows, safe_sast_lns = analyze_php_csharp_taint_flow(raw_src, sfx)
                else:
                    ast_flows, safe_sast_lns = ([], set())
                if sfx in (".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".php", ".cs"):
                    sast_mask = fast_sast_prefilter_mask(raw_src)
                    ast_flows = (
                        list(ast_flows)
                        + analyze_sharp_edges_and_timing(fpath.name, raw_src, prefilter_mask=sast_mask)
                        + analyze_unauthenticated_entry_points(fpath.name, raw_src, prefilter_mask=sast_mask)
                        + analyze_toctou_race_patterns(fpath.name, raw_src, prefilter_mask=sast_mask)
                    )
                f_abs = str(fpath)
                ast_reported_lines = reported_lines_by_path.setdefault(f_abs, set())
                for af in ast_flows:
                    a_ln = int(af["lineno"])
                    r_title = af["title"]
                    af_cwe = str(af.get("cwe") or "").upper()
                    if (
                        (f_abs, a_ln, af_cwe) in xf_verified_keys
                        or rule_counts.get(r_title, 0) >= 5
                        or not (1 <= a_ln <= len(lines))
                    ):
                        continue
                    rule_counts[r_title] = rule_counts.get(r_title, 0) + 1
                    ast_reported_lines.add(a_ln)
                    self.db.upsert_finding(
                        project_id, "DEADHAND-SAST", _qualify_sast_title(r_title, fpath),
                        af["category"], af["severity"], af["cvss"], af["vector"],
                        af["cwe"], af["owasp"], _format_sast_asset_ref(fpath, a_ln),
                        f"Line {a_ln}: {lines[a_ln - 1].strip()[:160]}",
                        f"AST ma'lumotlar oqimi (taint-flow) tahlili {a_ln}-qatordagi xavfli chaqiruvga tashqi o'zgaruvchi yetib kelganini tasdiqladi.",
                        af["remediation"],
                        confidence=QoD.STATIC_SAST,
                    )
                    hits += 1
                base_hits = fast_rust_sast_polyglot("BASELINE_SINKS", rel_fname, raw_src)
                for bh in (base_hits if isinstance(base_hits, list) else []):
                    b_ln = int(bh.get("lineno") or 0)
                    r_title = str(bh.get("title") or "")
                    bh_cwe = str(bh.get("cwe") or "").upper()
                    if (
                        not r_title
                        or (f_abs, b_ln, bh_cwe) in xf_verified_keys
                        or rule_counts.get(r_title, 0) >= 5
                        or not (1 <= b_ln <= len(lines))
                        or b_ln in ast_reported_lines
                    ):
                        continue
                    if b_ln in safe_sast_lns and ("SQL Injection" in r_title or "DOM-Based XSS" in r_title):
                        continue
                    rule_counts[r_title] = rule_counts.get(r_title, 0) + 1
                    self.db.upsert_finding(
                        project_id, "DEADHAND-SAST", _qualify_sast_title(r_title, fpath),
                        bh["category"], bh["severity"], float(bh["cvss"]), bh["vector"],
                        bh["cwe"], bh["owasp"], _format_sast_asset_ref(fpath, b_ln),
                        f"Line {b_ln}: {lines[b_ln - 1].strip()[:160]}",
                        f"Kodning {b_ln}-qatorida dinamik o'zgaruvchi qatnashgan xavfli konstruksiya aniqlandi.",
                        bh["remediation"],
                        confidence=QoD.STATIC_SAST,
                    )
                    hits += 1
            except Exception:
                pass
        try:
            decl_rules = load_declarative_sast_rules()
            decl_src_batch = [
                it for it in files_batch
                if str(it.get("path") or "") in by_rel
                and (rev_dependents_filter is None or str(it.get("path") or "") in rev_dependents_filter)
            ]
            if decl_rules and decl_src_batch:
                decl_rep = fast_rust_eval_declarative_sast_rules(decl_rules, decl_src_batch)
                for dh in (decl_rep.get("findings") or []):
                    if not isinstance(dh, dict):
                        continue
                    d_rel = self._clean_rel_repo_path(dh.get("file") or "")
                    rec = by_rel.get(d_rel)
                    if rec is None:
                        continue
                    d_fpath, d_lines = rec
                    d_ln = int(dh.get("line") or 0)
                    d_title = str(dh.get("title") or "").strip()
                    d_cwe = str(dh.get("cwe") or "CWE-20").upper()
                    f_abs = str(d_fpath)
                    rep_lns = reported_lines_by_path.setdefault(f_abs, set())
                    if (
                        not d_title
                        or not (1 <= d_ln <= len(d_lines))
                        or (f_abs, d_ln, d_cwe) in xf_verified_keys
                        or d_ln in rep_lns
                        or rule_counts.get(d_title, 0) >= 5
                    ):
                        continue
                    rule_counts[d_title] = rule_counts.get(d_title, 0) + 1
                    xf_verified_keys.add((f_abs, d_ln, d_cwe))
                    rep_lns.add(d_ln)
                    d_qod = max(80, min(99, int(dh.get("qod") or 92)))
                    self.db.upsert_finding(
                        project_id,
                        "DEADHAND-SAST",
                        _qualify_sast_title(d_title, d_fpath),
                        str(dh.get("category") or "Injection / Data-Flow (SAST)"),
                        str(dh.get("severity") or "High"),
                        float(dh.get("cvss") or 8.0),
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        d_cwe,
                        str(dh.get("owasp") or "A03:2021"),
                        _format_sast_asset_ref(d_fpath, d_ln),
                        f"Rule: {dh.get('rule_id')} | Line {d_ln}: {d_lines[d_ln - 1].strip()[:160]}",
                        f"Declarative tree-sitter CST/CFG/SSA rule ({dh.get('rule_id')}) confirmed unsanitized data flow into '{dh.get('callee')}' at line {d_ln}.",
                        str(dh.get("remediation") or "Parameterize or sanitize untrusted inputs before sink invocation."),
                        confidence=f"Confirmed-AST (QoD: {d_qod}%)",
                        rule_id=str(dh.get("rule_id") or ""),
                    )
                    hits += 1
        except Exception:
            pass
        raw_files_data.clear()
        files_batch.clear()
        by_rel.clear()
        release_runtime_memory(self.db)
        log_fn(f"  [+] SAST yakunlandi: {len(files)} ta fayl tekshirildi, {hits} ta xavfli qator topildi.")

    def _extract_fail_closed_proxy_url(self) -> str:
        px_direct = str(getattr(self, "proxy_url", "") or "").strip()
        if px_direct:
            if not px_direct.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
                return "http://127.0.0.1:1"
            return px_direct
        px_map = getattr(self.session, "proxies", None) or {}
        if isinstance(px_map, dict) and px_map:
            cand = str(px_map.get("https") or px_map.get("http") or px_map.get("all") or next(iter(px_map.values()), "")).strip()
            if not cand or not cand.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
                return "http://127.0.0.1:1"
            return cand
        return ""

    def _build_native_dast_context(self, project_id: int) -> dict:
        from agents import recon_stage36_native
        from agents.recon_agent import _SCOPED_VHOST_MAPS, _VHOST_MAP_LOCK, _VIRTUAL_HOST_IP_MAP

        b_cur = self.db.get_project_bundle(project_id)
        with _VHOST_MAP_LOCK:
            vh_map: dict[str, str] = dict(_VIRTUAL_HOST_IP_MAP)
            scoped_vh = _SCOPED_VHOST_MAPS.get(str(project_id)) or _SCOPED_VHOST_MAPS.get(int(project_id))
            if isinstance(scoped_vh, dict):
                vh_map.update(scoped_vh)
        for d in b_cur.get("domains", []):
            dom_s = str(d.get("domain") or "").strip().lower()
            ip_s = str(d.get("ip") or "").split(",")[0].strip()
            if dom_s and ip_s and not d.get("cdn_waf"):
                vh_map[dom_s] = ip_s
        sg = getattr(self.http_engine, "scope", None)
        if sg is not None:
            in_sc, out_sc = recon_stage36_native.serialize_scope_lists(sg)
        else:
            in_sc, out_sc = [], []
        return {
            "vhost_ip_map": vh_map,
            "auth_headers": dict(self.role_a_headers or {}),
            "in_scope_hosts": in_sc,
            "out_of_scope": out_sc,
            "proxy_url": self._extract_fail_closed_proxy_url(),
        }

    def _store_native_dast_findings(self, project_id: int, findings: list[dict], log_fn) -> None:
        for f in findings:
            if not isinstance(f, dict) or not f.get("title"):
                continue
            qod_v = max(50, min(99, int(f.get("qod") or 95)))
            ag_s = str(f.get("agent") or "DEADHAND-Web")
            conf_s = str(f.get("confidence") or "").strip()
            if not conf_s:
                conf_s = f"Confirmed-Canary (QoD: {qod_v}%)" if ag_s == "DEADHAND-Canary" else f"Confirmed (QoD: {qod_v}%)"
            self.db.upsert_finding(
                project_id,
                ag_s,
                str(f["title"]),
                str(f.get("category") or "Active DAST Verification"),
                str(f.get("severity") or "Medium"),
                float(f.get("cvss") or 6.1),
                str(f.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                str(f.get("cwe") or "CWE-20"),
                str(f.get("owasp") or "A03:2021 - Injection"),
                str(f.get("asset") or ""),
                str(f.get("evidence") or ""),
                str(f.get("root_cause") or ""),
                str(f.get("remediation") or ""),
                confidence=conf_s,
            )
            log_fn(f"  [NATIVE-DAST] {f['title']} (QoD: {qod_v}%)")

    def _audit_egress_canary_posture(self, project_id: int, http_svcs: list[dict], endpoints: list[dict], log_fn) -> None:
        spec = str(getattr(self, "canary_listen", "") or "").strip()
        if not spec:
            return
        from core.native_bridge import fast_go_verify_egress_canary
        svc_urls = [
            str(s.get("url") or "").strip()
            for s in (http_svcs or [])[:12]
            if str(s.get("url") or "").strip() and not self._is_redirect_or_stub_service(s)
        ]
        ep_items: list[dict] = []
        for ep in (endpoints or [])[:40]:
            u_s = str(ep.get("url") or "").strip()
            if not u_s:
                continue
            p_l, b_f, c_h, r_t = self._unpack_endpoint_schema_meta(ep)
            m_up = str(ep.get("method") or "GET").upper()
            u_clean = u_s.replace("{param}", "1")
            if m_up in ("POST", "PUT", "PATCH") or "JS_AST_DTO" in r_t:
                q_keys = list(dict.fromkeys(urllib.parse.parse_qs(urllib.parse.urlsplit(u_clean).query, keep_blank_values=True).keys()))
                q_set = set(q_keys)
                q_params = [str(x) for x in q_keys[:12]]
                body_f = [str(x) for x in b_f if str(x) not in q_set][:12]
            else:
                q_params = [str(x) for x in p_l[:12]]
                body_f = []
            ep_items.append({
                "url": u_clean,
                "method": m_up,
                "params": q_params,
                "body_fields": body_f,
                "custom_headers": c_h,
                "risk_tags": r_t[:16],
            })
        if not svc_urls and not ep_items:
            return
        ctx_base = self._build_native_dast_context(project_id)
        rep = fast_go_verify_egress_canary({
            **ctx_base,
            "listen_spec": spec,
            "http_services": svc_urls,
            "endpoints": ep_items,
        })
        if isinstance(rep, dict) and rep.get("findings"):
            self._store_native_dast_findings(project_id, rep["findings"], log_fn)

    def _audit_proxy_and_oidc_parity(self, project_id: int, http_svcs: list[dict], endpoints: list[dict], log_fn) -> None:
        from agents.active_web_auditor import _get_session_cache_lock, canonicalize_web_origin_url
        from core.native_bridge import fast_go_audit_proxy_oidc_parity

        def _orig_key(raw_u: str) -> str:
            return canonicalize_web_origin_url(raw_u, keep_subpath=False)

        def _clean_path(raw_u: str) -> str:
            try:
                p = (urllib.parse.urlsplit(str(raw_u or "").strip()).path or "").strip("/")
            except Exception:
                return "/"
            return f"/{p}" if p else "/"

        canon_base_paths = {
            "/internal", "/admin", "/api/admin", "/actuator",
            "/metrics", "/console", "/debug", "/swagger-ui.html",
        }
        realm_rx = re.compile(r"(?i)/realms/[a-z0-9_\-]+")

        svc_urls = [
            str(s.get("url") or "").strip()
            for s in (http_svcs or [])[:12]
            if str(s.get("url") or "").strip() and not self._is_redirect_or_stub_service(s)
        ]
        ep_items: list[dict] = []
        for ep in (endpoints or [])[:32]:
            u_s = str(ep.get("url") or "").strip()
            if not u_s:
                continue
            ep_items.append({
                "url": u_s.replace("{param}", "1"),
                "method": str(ep.get("method") or "GET").upper(),
            })
        if not svc_urls and not ep_items:
            return

        covered_origins: set[str] = set()
        cache_done_origins: set[str] = set()
        jwt_covered_origins: set[str] = set()
        covered_paths: dict[str, set[str]] = {}

        cand_origins = {_orig_key(u) for u in svc_urls} | {_orig_key(e["url"]) for e in ep_items}
        cand_origins.discard("")
        raw_cache = getattr(self.session, "_web_posture_cache", None)
        sess_lk = _get_session_cache_lock(self.session)
        if isinstance(raw_cache, dict):
            with sess_lk:
                for (k_pid, k_url), hd in list(raw_cache.items()):
                    if int(k_pid) != int(project_id):
                        continue
                    orig = _orig_key(str(k_url))
                    if orig not in cand_origins:
                        continue
                    if isinstance(hd, dict) and not hd.get("_failed"):
                        done_list = hd.get("checks_completed") or []
                        if isinstance(done_list, list):
                            if "web_suite" in done_list or "proxy_oidc_parity" in done_list:
                                covered_origins.add(orig)
                                covered_paths.setdefault(orig, set()).update(canon_base_paths)
                            if "cache" in done_list:
                                cache_done_origins.add(orig)
                            if "proxy_oidc_jwt" in done_list:
                                jwt_covered_origins.add(orig)

        bundle_cur = (self.db.get_project_bundle(project_id) if hasattr(self.db, "get_project_bundle") else None) or {}
        for tl_row in (bundle_cur.get("task_logs") or []):
            if str(tl_row.get("status") or "") != "COMPLETED":
                continue
            tool_n = str(tl_row.get("tool") or "")
            cmd_s = str(tl_row.get("command") or "").strip()
            if tool_n == "active_web_suite" and cmd_s.startswith("active_web_suite "):
                o_tl = _orig_key(cmd_s[len("active_web_suite "):].strip())
                if o_tl:
                    covered_origins.add(o_tl)
                    covered_paths.setdefault(o_tl, set()).update(canon_base_paths)
            elif tool_n == "proxy_oidc_parity" and cmd_s.startswith("proxy_oidc_parity "):
                o_tl = _orig_key(cmd_s[len("proxy_oidc_parity "):].strip())
                if o_tl:
                    covered_origins.add(o_tl)
                    p_set = covered_paths.setdefault(o_tl, set())
                    p_set.update(canon_base_paths)
                    try:
                        meta_o = json.loads(str(tl_row.get("summary") or "{}"))
                    except Exception:
                        meta_o = {}
                    if isinstance(meta_o, dict):
                        if meta_o.get("jwt") is True:
                            jwt_covered_origins.add(o_tl)
                        for kp in (meta_o.get("paths") or []):
                            if isinstance(kp, str) and kp.startswith("/"):
                                p_set.add(kp)

        ctx_base = self._build_native_dast_context(project_id)
        auth_val = next(
            (str(v).strip() for k, v in (ctx_base.get("auth_headers") or {}).items() if str(k).lower() == "authorization"),
            "",
        )
        raw_jwt = auth_val[7:].strip() if auth_val.lower().startswith("bearer ") else ""
        has_bearer_jwt = raw_jwt.count(".") == 2

        def _record_parity_completion(origins_done: set[str], eps_used: list[dict], jwt_ran: bool) -> None:
            for o_done in sorted(origins_done):
                if not o_done:
                    continue
                p_set = covered_paths.setdefault(o_done, set())
                p_set.update(canon_base_paths)
                for e_u in eps_used:
                    if _orig_key(e_u["url"]) == o_done:
                        cp_s = _clean_path(e_u["url"])
                        if cp_s != "/":
                            p_set.add(cp_s)
                eff_jwt = jwt_ran or (o_done in jwt_covered_origins)
                if isinstance(raw_cache, dict):
                    with sess_lk:
                        cur_hd = dict(raw_cache.get((int(project_id), o_done)) or {})
                        cur_done = list(cur_hd.get("checks_completed") or [])
                        for mk in ("web_suite", "proxy_oidc_parity"):
                            if mk not in cur_done and (mk == "proxy_oidc_parity" or "web_suite" in cur_done):
                                cur_done.append(mk)
                        if eff_jwt and "proxy_oidc_jwt" not in cur_done:
                            cur_done.append("proxy_oidc_jwt")
                        cur_hd["checks_completed"] = cur_done
                        raw_cache[(int(project_id), o_done)] = cur_hd
                if hasattr(self.db, "log_task"):
                    extra_p = sorted(p for p in p_set if p not in canon_base_paths)[:24]
                    self.db.log_task(
                        project_id, "DEADHAND-Protocol", "proxy_oidc_parity", "COMPLETED",
                        f"proxy_oidc_parity {o_done}",
                        json.dumps({"jwt": bool(eff_jwt), "paths": extra_p}),
                    )

        unseen_svcs = [u for u in svc_urls if _orig_key(u) and _orig_key(u) not in covered_origins]
        unseen_eps = [e for e in ep_items if _orig_key(e["url"]) and _orig_key(e["url"]) not in covered_origins]
        if unseen_svcs or unseen_eps:
            unseen_origs = {_orig_key(u) for u in unseen_svcs} | {_orig_key(e["url"]) for e in unseen_eps}
            skip_cache_unseen = bool(unseen_origs) and unseen_origs.issubset(cache_done_origins)
            rep = fast_go_audit_proxy_oidc_parity({
                **ctx_base,
                "skip_unkeyed_cache": skip_cache_unseen,
                "http_services": unseen_svcs,
                "endpoints": unseen_eps,
            })
            if isinstance(rep, dict) and rep.get("ok"):
                if rep.get("findings"):
                    self._store_native_dast_findings(project_id, rep["findings"], log_fn)
                _record_parity_completion(unseen_origs, unseen_eps, has_bearer_jwt)

        for cov_orig in sorted(cand_origins & covered_origins):
            known_p = covered_paths.setdefault(cov_orig, set(canon_base_paths))
            orig_eps = [e for e in ep_items if _orig_key(e["url"]) == cov_orig]
            delta_eps = [e for e in orig_eps if _clean_path(e["url"]) != "/" and _clean_path(e["url"]) not in known_p]
            has_new_realm = any(bool(realm_rx.search(e["url"])) for e in delta_eps)
            need_jwt = has_bearer_jwt and (cov_orig not in jwt_covered_origins)
            if not delta_eps and not need_jwt:
                continue
            delta_ctx = dict(ctx_base)
            if not need_jwt:
                delta_ctx["auth_headers"] = {}
                delta_ctx["bearer_token"] = ""
            rep_delta = fast_go_audit_proxy_oidc_parity({
                **delta_ctx,
                "oidc_jwt_only": bool(need_jwt and not delta_eps and not has_new_realm),
                "skip_unkeyed_cache": True,
                "skip_oidc_discovery": not has_new_realm,
                "candidate_paths_only": True,
                "http_services": [cov_orig] if (need_jwt and not delta_eps) else [],
                "endpoints": delta_eps if delta_eps else (orig_eps if need_jwt else []),
            })
            if isinstance(rep_delta, dict) and rep_delta.get("ok"):
                if rep_delta.get("findings"):
                    self._store_native_dast_findings(project_id, rep_delta["findings"], log_fn)
                _record_parity_completion({cov_orig}, delta_eps or orig_eps, has_bearer_jwt)

    @staticmethod
    def _parse_tech_stack_items(raw_ts: Any) -> list[str]:
        if isinstance(raw_ts, list):
            return [str(x).strip() for x in raw_ts if str(x).strip()]
        s = str(raw_ts or "").strip()
        if not s or s == "[]":
            return []
        if s.startswith("["):
            try:
                arr = json.loads(s)
                if isinstance(arr, list):
                    return [str(x).strip() for x in arr if str(x).strip()]
            except Exception:
                return []
        return [x.strip() for x in s.split(",") if x.strip()]

    @staticmethod
    def _is_redirect_or_stub_service(svc: dict) -> bool:
        sc = int(svc.get("status_code") or 0)
        cl = int(svc.get("content_length") or 0)
        tl = str(svc.get("title") or "").strip()
        if sc in (301, 302, 303, 307, 308, 400, 404, 410) or sc >= 500:
            return True
        if tl.startswith(("Redirect (", "External Redirect", "Meta-Refresh ->")):
            return True
        if 0 < cl < 64 and sc != 401:
            return True
        return False

    def _audit_http_methods_and_overrides(self, project_id: int, http_services: list[dict], log_fn):
        http_services = self._refresh_scoped_http_services(project_id, http_services)
        done_origs = getattr(self, "_coalesced_http_methods_by_proj", {}).get(project_id, set())
        svc_urls: list[str] = []
        seen_origs: set[str] = set(done_origs)
        for s in (http_services or [])[:12]:
            if self._is_redirect_or_stub_service(s):
                continue
            u_s = str(s.get("url") or "").strip().rstrip("/")
            if not u_s or self.http_engine.is_host_dead(u_s):
                continue
            pu = urllib.parse.urlparse(u_s)
            orig_k = f"{pu.scheme.lower()}://{pu.netloc.lower()}" if pu.scheme and pu.netloc else u_s.lower()
            if orig_k in seen_origs:
                continue
            seen_origs.add(orig_k)
            svc_urls.append(u_s)
        if not svc_urls:
            return
        if is_native_eligible_engine(self.http_engine) and get_go_indexer_bin() is not None:
            ctx_hm = build_engine_posture_transport_ctx(
                self.db, self.http_engine, project_id, extra_auth_headers=self.role_a_headers
            )
            rep_hm = fast_go_run_web_posture_batch(
                {
                    **ctx_hm,
                    "proxy_url": str(ctx_hm.get("proxy_url") or ""),
                    "targets": [{"url": u} for u in svc_urls],
                    "checks": ["http_methods"],
                    "timeout_ms": 2800,
                },
                timeout_s=22.0,
            )
            if int(rep_hm.get("abi") or 0) == 1000:
                persist_go_web_posture_report(self.db, project_id, rep_hm)
                return
        ctx_base = self._build_native_dast_context(project_id)
        rep_go = fast_go_run_active_dast({**ctx_base, "endpoints": [], "http_services": svc_urls})
        if rep_go.get("services_probed", 0) >= 1:
            self._store_native_dast_findings(project_id, rep_go.get("findings") or [], log_fn)

    @staticmethod
    def _extract_hidden_form_defaults(html_body: str) -> dict[str, str]:
        defaults: dict[str, str] = {}
        if not html_body:
            return defaults
        for tag_m in re.finditer(r"<input\b[^>]*type=['\"]?hidden['\"]?[^>]*>", html_body[:65000], re.I):
            tag_s = tag_m.group(0)
            nm = re.search(r"\bname=['\"]([^'\"]{1,64})['\"]", tag_s, re.I)
            vl = re.search(r"\bvalue=['\"]([^'\"]{0,256})['\"]", tag_s, re.I)
            if nm and vl and nm.group(1) not in defaults:
                defaults[nm.group(1)] = vl.group(1)
                if len(defaults) >= 8:
                    break
        return defaults

    @staticmethod
    def _unpack_endpoint_schema_meta(ep: dict) -> tuple[list[str], list[str], list[str], list[str]]:
        p_list = [str(x) for x in json.loads(ep.get("params_json") or "[]") if x]
        r_tags = [str(x) for x in json.loads(ep.get("risk_tags_json") or "[]") if x][:24]
        cust_hdrs: list[str] = []
        seen_h: set[str] = set()
        for tg in r_tags:
            if tg.lower().startswith("hdr:") and len(tg) > 4:
                hn = tg[4:].strip()
                if hn and hn.lower() not in seen_h:
                    seen_h.add(hn.lower())
                    cust_hdrs.append(hn)
        m_up = str(ep.get("method") or "GET").upper()
        body_fields = p_list[:12] if ("JS_AST_DTO" in r_tags or m_up in ("POST", "PUT", "PATCH")) else []
        return p_list, body_fields, cust_hdrs[:6], r_tags

    def _audit_safe_differential_verifiers(self, project_id: int, endpoints: list[dict], log_fn):
        hv_route_toks = (
            "/search", "/redirect", "/login", "/auth", "/rest/", "/api/",
            "/graphql", "/v1/", "/v2/", "/v3/", "/query", "/filter", "/lookup", "/download",
        )

        def _ep_prio(item: dict) -> tuple[int, int, int]:
            u_s = str(item.get("url") or "")
            u_l = u_s.lower()
            cat_s = str(item.get("category") or "")
            m_s = str(item.get("method") or "GET").upper()
            has_real_q = "=" in urllib.parse.urlparse(u_s).query or (
                "{param}" not in u_s and bool(json.loads(item.get("params_json") or "[]"))
            )
            route_boost = 0 if (has_real_q and any(t in u_l for t in hv_route_toks)) else (1 if has_real_q else 2)
            p_rank = 0 if cat_s in ("api_endpoint", "high_value_endpoint") else (1 if m_s != "GET" else 2)
            return (route_boost, p_rank, len(u_s))

        cand_eps = sorted(
            [
                e for e in endpoints
                if (
                    json.loads(e.get("params_json") or "[]")
                    or "{param}" in str(e.get("url") or "")
                    or "=" in urllib.parse.urlparse(str(e.get("url") or "")).query
                )
                and not any(
                    seg in str(e.get("url") or "").lower()
                    for seg in (".m3u8", ".mp4", ".mp3", ".jpg", ".png", ".gif", ".svg", ".woff", "/thumbnail/", "key-pair-id")
                )
            ],
            key=_ep_prio,
        )

        distinct_dast_hosts = {
            (urllib.parse.urlparse(str(e.get("url") or "").replace("{param}", "1")).hostname or "").lower()
            for e in cand_eps
        } - {""}
        prof_cur_dast = str(getattr(self, "_profile_id", "") or "").lower()
        is_deep_dast = prof_cur_dast in ("enterprise_deep", "deep_web_dast")
        total_dast_cap = 60 if is_deep_dast else 45
        if len(distinct_dast_hosts) <= 1:
            per_host_cap = 45 if is_deep_dast else 35
        elif len(distinct_dast_hosts) == 2:
            per_host_cap = 28 if is_deep_dast else 20
        else:
            per_host_cap = 16 if is_deep_dast else 10

        native_ep_inputs: list[dict] = []
        per_h_nat: dict[str, int] = {}
        for ep in cand_eps[:total_dast_cap]:
            raw_u = str(ep.get("url") or "")
            u_norm = raw_u.replace("{param}", "1")
            p_norm = urllib.parse.urlparse(u_norm)
            hk_n = (p_norm.hostname or "").lower()
            if per_h_nat.get(hk_n, 0) >= per_host_cap:
                continue
            p_list, body_fields, cust_hdrs, r_tags = self._unpack_endpoint_schema_meta(ep)
            if not p_list and p_norm.query:
                p_list = list(urllib.parse.parse_qs(p_norm.query, keep_blank_values=True).keys())
            if not p_list and "{param}" in raw_u:
                p_list = ["id"]
            if not p_list:
                continue
            per_h_nat[hk_n] = per_h_nat.get(hk_n, 0) + 1
            native_ep_inputs.append({
                "url": u_norm,
                "method": str(ep.get("method") or "GET").upper(),
                "category": "API" if str(ep.get("category") or "") == "api_endpoint" else "WEB",
                "params": [str(x) for x in p_list[:6]],
                "body_fields": [str(x) for x in body_fields[:8]],
                "custom_headers": cust_hdrs,
                "risk_tags": r_tags[:24],
            })
        if native_ep_inputs:
            ctx_base = self._build_native_dast_context(project_id)
            rep_dast = fast_go_run_active_dast({**ctx_base, "endpoints": native_ep_inputs, "http_services": []})
            if rep_dast.get("endpoints_probed", 0) >= 1:
                self._store_native_dast_findings(project_id, rep_dast.get("findings") or [], log_fn)


    @staticmethod
    def _has_exec_script_canary(html_txt: str, canary: str) -> bool:
        ctx = fast_rust_verify_reflection_context(html_txt or "", "text/html", canary)
        return bool(ctx.get("in_exec_script"))

    @staticmethod
    def _has_unescaped_script_quote(html_txt: str, marker_prefix: str = "sp7x") -> bool:
        ctx = fast_rust_verify_reflection_context(html_txt or "", "text/html", marker_prefix)
        return bool(
            ctx.get("executable")
            and str(ctx.get("verdict") or "").startswith(("JS_", "SCRIPT_CLOSE_TAG"))
        )


    def _audit_multi_role_access_control(self, project_id: int, endpoints: list[dict], log_fn):
        max_bola_cap = int(getattr(self, "_profile_max_bola", 48) or 48)
        api_cands = [
            e for e in endpoints
            if str(e.get("method") or "GET").upper() in ("GET", "DELETE", "PUT", "PATCH", "POST")
            and e.get("category") not in ("static_asset", "javascript")
            and not _is_static_or_vendor_endpoint(str(e.get("url") or ""))
            and (
                e.get("category") in ("api_endpoint", "high_value_endpoint")
                or "IDOR_Candidate" in (e.get("risk_tags_json") or "")
                or "NEXT_SERVER_ACTION" in (e.get("risk_tags_json") or "")
                or "TRPC_PROCEDURE" in (e.get("risk_tags_json") or "")
                or "GRPC_WEB_ENDPOINT" in (e.get("risk_tags_json") or "")
                or "race_candidate" in (e.get("risk_tags_json") or "").lower()
            )
        ][:max_bola_cap]
        has_crud_spec = bool(
            getattr(self, "openapi_json", "")
            or getattr(self, "postman_json", "")
            or getattr(self, "proxy_har_json", "")
        )
        has_multi_role = bool(
            (self.role_a_headers and self.role_b_headers)
            or self.admin_headers
        )
        if not api_cands and not self.race_candidates and not has_crud_spec:
            return
        proxy_str = self._extract_fail_closed_proxy_url()
        ctx_base = self._build_native_dast_context(project_id)
        b_cur = self.db.get_project_bundle(project_id)
        svc_urls = [str(s.get("url") or "") for s in b_cur.get("http_services", [])[:8] if s.get("url")]
        if api_cands or self.race_candidates:
            ep_inputs: list[dict] = []
            for e in api_cands:
                if not e.get("url"):
                    continue
                p_l, b_f, c_h, r_t = self._unpack_endpoint_schema_meta(e)
                ep_inputs.append({
                    "url": str(e.get("url") or ""),
                    "method": str(e.get("method") or "GET").upper(),
                    "category": str(e.get("category") or "API"),
                    "params": p_l[:10],
                    "body_fields": b_f[:10],
                    "custom_headers": c_h,
                    "risk_tags": r_t[:24],
                })
            auto_races = list(self.race_candidates or [])
            rep_az = fast_go_run_stateful_authz({
                "vhost_ip_map": ctx_base["vhost_ip_map"],
                "proxy_url": proxy_str,
                "in_scope_hosts": ctx_base["in_scope_hosts"],
                "out_of_scope": ctx_base["out_of_scope"],
                "admin_auth": dict(self.admin_headers or {}),
                "role_a_auth": dict(self.role_a_headers or {}),
                "role_b_auth": dict(self.role_b_headers or {}),
                "admin_login": self.admin_login_spec,
                "role_a_login": self.role_a_login_spec,
                "role_b_login": self.role_b_login_spec,
                "admin_refresh": self.admin_refresh_spec,
                "role_a_refresh": self.role_a_refresh_spec,
                "role_b_refresh": self.role_b_refresh_spec,
                "race_candidates": auto_races,
                "http_services": svc_urls,
                "max_endpoints": max_bola_cap,
                "endpoints": ep_inputs,
            })
            if int(rep_az.get("abi") or rep_az.get("ABI") or 0) == 1000:
                self._store_native_dast_findings(project_id, rep_az.get("findings") or [], log_fn)
                mad_v = float(rep_az.get("mad_latency_us") or 0.0)
                if mad_v > 0.0:
                    log_fn(f"  [CPP-TELEMETRY] Authz Matrix MAD Latency Spread: {mad_v:.1f} us")

        if has_crud_spec or (has_multi_role and (svc_urls or api_cands)):
            from core.native_bridge import fast_go_audit_api_crud_bola
            sc_g = self.http_engine.scope
            cand_origins: list[str] = []
            seen_crud_orig: set[str] = set()
            proj_pt = str((b_cur.get("project") or {}).get("primary_target") or "").strip()
            raw_origin_sources = list(svc_urls) + [str(e.get("url") or "") for e in api_cands]
            if proj_pt.lower().startswith(("http://", "https://")):
                raw_origin_sources.append(proj_pt)
            for raw_ou in raw_origin_sources:
                pu_o = urllib.parse.urlparse(raw_ou.strip())
                if pu_o.scheme.lower() in ("http", "https") and pu_o.netloc:
                    orig_u = f"{pu_o.scheme.lower()}://{pu_o.netloc.lower()}"
                    if orig_u not in seen_crud_orig and (
                        sc_g is None or not sc_g.in_scope or sc_g.is_in_scope(orig_u, proxy_active=bool(proxy_str))[0]
                    ):
                        seen_crud_orig.add(orig_u)
                        cand_origins.append(orig_u)
                if len(cand_origins) >= 4:
                    break
            if not cand_origins and has_crud_spec:
                cand_origins.append("")
            for base_u in cand_origins:
                crud_rep = fast_go_audit_api_crud_bola({
                    "base_url": base_u,
                    "bola_mode": str(getattr(self, "bola_mode", "readonly") or "readonly"),
                    "openapi_json": str(getattr(self, "openapi_json", "") or ""),
                    "postman_json": str(getattr(self, "postman_json", "") or ""),
                    "proxy_har_json": str(getattr(self, "proxy_har_json", "") or ""),
                    "admin_auth": dict(self.admin_headers or {}),
                    "role_a_auth": dict(self.role_a_headers or {}),
                    "role_b_auth": dict(self.role_b_headers or {}),
                    "proxy_url": proxy_str,
                    "in_scope_hosts": ctx_base["in_scope_hosts"],
                    "out_of_scope": ctx_base["out_of_scope"],
                    "vhost_ip_map": ctx_base["vhost_ip_map"],
                })
                for af in (crud_rep.get("findings") or []):
                    if not isinstance(af, dict) or not af.get("title"):
                        continue
                    ast_u = str(af.get("asset") or base_u or proj_pt)
                    if ast_u.startswith(("http://", "https://")):
                        self.db.upsert_endpoint(project_id, ast_u, "GET", category="api_endpoint", source="deadhand_api_crud_bola")
                    qod_n = max(80, min(99, int(af.get("qod") or 96)))
                    self.db.upsert_finding(
                        project_id,
                        str(af.get("agent") or "DEADHAND-Schema"),
                        str(af.get("title") or ""),
                        str(af.get("category") or "Broken Object Level Authorization (BOLA)"),
                        str(af.get("severity") or "High").capitalize(),
                        float(af.get("cvss") or 8.6),
                        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                        str(af.get("cwe") or "CWE-639").upper(),
                        str(af.get("owasp") or "API1:2023 - Broken Object Level Authorization"),
                        ast_u,
                        str(af.get("evidence") or "")[:1800],
                        str(af.get("root_cause") or "Ob'ekt va maydon darajasida rol/mulkdorlik tekshirilmagan."),
                        str(af.get("remediation") or "Enforce object-level owner and role authorization checks."),
                        confidence=f"Confirmed-PoC (QoD: {qod_n}%)",
                    )

    @staticmethod
    def _derive_nvt_tech_tags(http_services: list[dict], deep_mode: bool = False) -> str:
        tags: list[str] = ["exposure", "misconfig", "panel", "token", "cve"]
        if deep_mode:
            tags.extend(["default-login", "takeover"])
        tech_map = (
            (("wordpress", "wp-"), "wordpress"),
            (("laravel",), "laravel"),
            (("django",), "django"),
            (("spring", "tomcat"), "springboot"),
            (("nextjs", "next.js"), "nextjs"),
            (("drupal",), "drupal"),
            (("joomla",), "joomla"),
            (("gitlab",), "gitlab"),
            (("jenkins",), "jenkins"),
            (("grafana",), "grafana"),
            (("harbor",), "harbor"),
            (("keycloak",), "keycloak"),
            (("minio",), "minio"),
            (("proxmox",), "proxmox"),
            (("roundcube",), "roundcube"),
            (("sonarqube",), "sonarqube"),
            (("jira", "confluence", "atlassian"), "atlassian"),
            (("elastic", "kibana"), "elasticsearch"),
            (("nginx",), "nginx"),
            (("apache",), "apache"),
            (("iis", "asp.net"), "iis"),
            (("php",), "php"),
            (("graphql",), "graphql"),
        )
        blob = " ".join(
            f"{s.get('tech_stack', '')} {s.get('server', '')} {s.get('title', '')}".lower()
            for s in (http_services or [])
        )
        max_tags = 20 if deep_mode else 16
        for needles, tag_v in tech_map:
            if any(nd in blob for nd in needles) and tag_v not in tags:
                tags.append(tag_v)
            if len(tags) >= max_tags:
                break
        return ",".join(tags)

    @staticmethod
    def _rank_nvt_service(svc: dict, primary_target: str, seen_titles: dict[str, int]) -> tuple[int, int, str]:
        raw_u = str(svc.get("url") or "").strip()
        pu = urllib.parse.urlparse(raw_u)
        hn = (pu.hostname or "").lower()
        pt = pu.port or (443 if (pu.scheme or "").lower() == "https" else 80)
        score = int(svc.get("priority_score") or 50)
        if pt not in (80, 443):
            score += 45
        first_lbl = hn.split(".")[0] if hn else ""
        hv_tokens = ("api", "admin", "portal", "auth", "sso", "id", "git", "gitlab", "jenkins", "grafana", "harbor", "jira", "vpn", "panel", "console")
        if (primary_target and hn == primary_target) or any(tok in first_lbl for tok in hv_tokens):
            score += 25
        if DeadHandVulnAuditor._parse_tech_stack_items(svc.get("tech_stack")):
            score += 12
        if int(svc.get("status_code") or 0) == 401:
            score += 8
        norm_title = " ".join(str(svc.get("title") or "").strip().lower().split())
        if norm_title and seen_titles.get(norm_title, 0) >= 1 and pt in (80, 443):
            score -= 35
        if len(first_lbl) == 2 and first_lbl.isalpha() and pt in (80, 443):
            score -= 20
        return (-score, 0 if pt not in (80, 443) else 1, raw_u)

    @staticmethod
    def _resolve_vuln_active_tool_ids(active_tool_ids: list[str] | set[str] | None) -> set[str]:
        if active_tool_ids is not None:
            return set(active_tool_ids)
        from core.models import safe_yaml_load_fallback
        rt_dir = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
        reg_pf = rt_dir / "config" / "tools_registry.yaml"
        if not reg_pf.is_file():
            reg_pf = Path(__file__).resolve().parent.parent / "config" / "tools_registry.yaml"
        if not reg_pf.is_file():
            return {"deadhand_nvt_cluster", "deadhand_yaml_nvt_v2", "deadhand_reflection_ast"}
        try:
            reg_obj = safe_yaml_load_fallback(reg_pf.read_text(encoding="utf-8")) or {}
            return {str(t["id"]) for t in (reg_obj.get("tools") or []) if t.get("id") and t.get("enabled", True)}
        except Exception:
            return {"deadhand_nvt_cluster", "deadhand_yaml_nvt_v2", "deadhand_reflection_ast"}

    def _run_cli_vuln_scanners(
        self,
        project_id: int,
        bundle: dict,
        log_fn,
        enable_cli: bool = True,
        active_tool_ids: list[str] | set[str] | None = None,
    ):
        if not enable_cli:
            return
        from agents.cli_orchestrator import _redact_proxy_for_msg, _verify_proxy_fail_closed
        prx_u = self._extract_fail_closed_proxy_url()
        if prx_u and not _verify_proxy_fail_closed(prx_u):
            log_fn(f"  [PROXY-FAIL-CLOSED] Phase 2 CLI skanerlari to'xtatildi: proksi ({_redact_proxy_for_msg(prx_u)}) mavjud emas.")
            return
        active_ids = self._resolve_vuln_active_tool_ids(active_tool_ids)
        svcs: list[str] = []
        seen_nuc_origins: set[tuple[str, str, int]] = set()
        prim_tgt = str((self.db.get_project(project_id) or {}).get("primary_target") or "").lower().strip()
        prim_host_clean = (ScopeGuard.extract_host(prim_tgt) or urllib.parse.urlparse(prim_tgt).hostname or "").lower()
        allow_loopback = any(tok in prim_tgt for tok in ("127.0.0.1", "localhost", "::1"))
        prof_id_cur = str(getattr(self, "_profile_id", "") or "").lower()
        is_deep_nuc = prof_id_cur in ("enterprise_deep", "deep_web_dast")
        https_live_nuc = {
            (urllib.parse.urlparse(str(sx.get("url") or "")).hostname or "").lower()
            for sx in bundle.get("http_services", [])
            if str(sx.get("url") or "").lower().startswith("https://")
            and urllib.parse.urlparse(str(sx.get("url") or "")).port in (None, 443)
            and int(sx.get("status_code") or 0) in (200, 401)
        }
        generic_srv_techs = {"nginx", "apache", "cloudflare", "openresty", "iis", "microsoft-iis", "caddy"}
        dns_ok_cache: dict[str, bool] = {}

        def _is_nuc_dns_reachable(host_n: str) -> bool:
            if not host_n:
                return False
            if prx_u or host_n in ("127.0.0.1", "localhost", "::1") or host_n.endswith((".local", ".test", ".invalid", ".example.org", ".example.com")):
                return True
            try:
                ipaddress.ip_address(host_n.strip("[]"))
                return True
            except ValueError:
                pass
            if host_n not in dns_ok_cache:
                try:
                    dns_ok_cache[host_n] = bool(socket.getaddrinfo(host_n, None))
                except Exception:
                    dns_ok_cache[host_n] = False
            return dns_ok_cache[host_n]

        raw_svcs: list[dict] = []
        svc_by_url: dict[str, dict] = {}
        for s in bundle.get("http_services", []):
            sc_n = int(s.get("status_code") or 0)
            su_n = str(s.get("url") or "").strip()
            if sc_n not in (200, 401, 403) or not su_n or self.http_engine.is_host_dead(su_n):
                continue
            pu_n = urllib.parse.urlparse(su_n)
            hn_n = (pu_n.hostname or "").lower()
            if su_n.lower().startswith("http://") and pu_n.port in (None, 80) and hn_n in https_live_nuc:
                continue
            if sc_n == 403:
                tl_n = str(s.get("title") or "").strip().lower()
                cl_n = int(s.get("content_length") or 0)
                raw_ts = s.get("tech_stack")
                ts_items = self._parse_tech_stack_items(raw_ts)
                app_ts = [
                    str(t).strip().lower().split("/")[0].split()[0]
                    for t in ts_items
                    if str(t).strip() and not str(t).strip().lower().startswith("topology:")
                ]
                has_app_tech = any(tk and tk not in generic_srv_techs for tk in app_ts)
                if ("403" in tl_n or cl_n <= 768) and not has_app_tech:
                    continue
            if not _is_nuc_dns_reachable(hn_n):
                continue
            raw_svcs.append(s)
            svc_by_url[su_n] = s
        seen_titles_nvt: dict[str, int] = {}
        ordered_svcs: list[tuple[tuple[int, int, str], dict]] = []
        for s_cand in sorted(raw_svcs, key=lambda item: self._rank_nvt_service(item, prim_host_clean, {})):
            nt = " ".join(str(s_cand.get("title") or "").strip().lower().split())
            ordered_svcs.append((self._rank_nvt_service(s_cand, prim_host_clean, seen_titles_nvt), s_cand))
            if nt:
                seen_titles_nvt[nt] = seen_titles_nvt.get(nt, 0) + 1
        for _, s in sorted(ordered_svcs, key=lambda pair: pair[0]):
            pu = urllib.parse.urlparse(s["url"])
            hn = (pu.hostname or "").lower()
            if not hn or (hn in ("127.0.0.1", "localhost", "::1") and not allow_loopback):
                continue
            orig_k = (pu.scheme or "https", hn, pu.port or (443 if pu.scheme == "https" else 80))
            if orig_k not in seen_nuc_origins:
                seen_nuc_origins.add(orig_k)
                svcs.append(s["url"])
            if len(svcs) >= int(getattr(self, "_profile_max_nvt", 8) or 8):
                break
        want_nvt = "deadhand_nvt_cluster" in active_ids
        want_yaml = "deadhand_yaml_nvt_v2" in active_ids
        if (want_nvt or want_yaml) and svcs and not self._is_aborted(project_id):
            from core.nvt_declarative_engine import PLUGINS_DIR, build_host_kb_facts, load_nvt_catalog
            nvt_tags = self._derive_nvt_tech_tags(raw_svcs or bundle.get("http_services", []), deep_mode=is_deep_nuc)
            auto_flag = " mode=deep" if prof_id_cur == "enterprise_deep" else ""
            log_fn(f"[DEADHAND-Web -> Native NVT/YAML Posture Batch] {len(svcs)} ta ustuvor veb-servisda ({nvt_tags}) qoidalari tekshirilmoqda...")
            dast_ctx = self._build_native_dast_context(project_id)
            vh_map = dast_ctx.get("vhost_ip_map") or {}
            live_nvt_targets: list[dict] = []
            for u_s in svcs:
                hn_s = (urllib.parse.urlparse(u_s).hostname or "").lower()
                can_dial = bool(prx_u or hn_s in vh_map or hn_s in ("127.0.0.1", "localhost", "::1"))
                if not can_dial and not hn_s.endswith((".local", ".test", ".invalid", ".example.org", ".example.com")):
                    try:
                        ipaddress.ip_address(hn_s.strip("[]"))
                        can_dial = True
                    except ValueError:
                        can_dial = bool(dns_ok_cache.get(hn_s))
                if can_dial:
                    raw_kb = build_host_kb_facts(svc_by_url.get(u_s, {"url": u_s}))
                    kb_str = {str(k): str(v) for k, v in raw_kb.items() if isinstance(v, str) and v}
                    live_nvt_targets.append({"url": u_s, "kb": kb_str})
            nvt_hits = 0
            yaml_hits = 0
            if live_nvt_targets and get_go_indexer_bin() is not None:
                nvt_rules = [r for r in load_nvt_catalog() if not r.get("passive_only")][:240]
                rule_by_id = {str(r.get("id") or ""): r for r in nvt_rules}
                findings_nb: list[dict] = []
                if want_nvt or (want_yaml and PLUGINS_DIR.is_dir()):
                    rep_nb = fast_go_run_nvt_batch(
                        live_nvt_targets if want_nvt else live_nvt_targets[:3],
                        nvt_rules if want_nvt else [],
                        plugins_dir=str(PLUGINS_DIR) if (want_yaml and PLUGINS_DIR.is_dir()) else "",
                        proxy_url=prx_u,
                        extra_headers=dast_ctx.get("auth_headers") or {},
                        vhost_ip_map=vh_map,
                        timeout_ms=2400,
                        out_of_scope=dast_ctx.get("out_of_scope") or [],
                    )
                    findings_nb.extend(list((rep_nb or {}).get("findings") or []))
                    yaml_hits = sum(1 for f in findings_nb if isinstance(f, dict) and str(f.get("plugin_id") or "") not in rule_by_id)
                grouped_nb: dict[str, list[dict]] = {}
                for gf in findings_nb:
                    if not isinstance(gf, dict):
                        continue
                    pid_r = str(gf.get("plugin_id") or "NVT-POSTURE")
                    grouped_nb.setdefault(pid_r, []).append(gf)
                for pid_r, g_items in grouped_nb.items():
                    gf0 = g_items[0]
                    rl_m = rule_by_id.get(pid_r) or gf0
                    t_title = str(rl_m.get("title") or gf0.get("title") or pid_r).strip()
                    n_sev = str(rl_m.get("severity") or gf0.get("severity") or "Medium").capitalize()
                    seen_u_nb: list[str] = []
                    for gi in g_items:
                        ma_i = str(gi.get("asset") or live_nvt_targets[0]["url"])
                        if ma_i not in seen_u_nb:
                            seen_u_nb.append(ma_i)
                    matched_at = seen_u_nb[0]
                    host0_nb = urllib.parse.urlparse(matched_at).netloc or matched_at
                    suffix_nb = f"({len(seen_u_nb)} Hosts)" if len(seen_u_nb) > 1 else f"({host0_nb})"
                    ev_urls_nb = ", ".join(seen_u_nb[:5])
                    ev_first = str(gf0.get("evidence") or matched_at)
                    ev_full_nb = f"NVT {pid_r} | {ev_first} | Verified: {ev_urls_nb}" if len(seen_u_nb) > 1 else f"NVT {pid_r} | {ev_first}"
                    cvss_v = float(rl_m.get("cvss") or {"Critical": 9.3, "High": 8.1, "Medium": 6.1, "Low": 3.7}.get(n_sev, 5.3))
                    cwe_v = str(rl_m.get("cwe") or gf0.get("cwe") or "CWE-200")
                    conf_lbl = str(gf0.get("qod") or "").strip() or QoD.ACTIVE_VERIFIED
                    self.db.upsert_finding(
                        project_id, "DEADHAND-Web", f"[CONFIRMED] {t_title} {suffix_nb}",
                        str(rl_m.get("category") or "Security Misconfiguration"), n_sev, cvss_v,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cwe_v,
                        str(rl_m.get("owasp") or "A05:2021 - Security Misconfiguration"), matched_at,
                        ev_full_nb,
                        str(rl_m.get("description") or f"Kalibratsiyalangan NVT '{pid_r}' tekshiruvi orqali holat tasdiqlandi."),
                        str(rl_m.get("remediation") or "Ushbu resursga tashqi tarmoqdan kirishni cheklang."),
                        confidence=conf_lbl,
                    )
                    nvt_hits += 1
            if want_nvt:
                self.db.log_task(
                    project_id, "DEADHAND-Web", "deadhand_nvt_cluster", "COMPLETED",
                    f"native:go_nvt_cluster{auto_flag} tags={nvt_tags} | targets={','.join(svcs)}",
                    f"Completed native clustered NVT verification across {len(svcs)} prioritized targets ({nvt_hits} hits)",
                )
            if want_yaml and PLUGINS_DIR.is_dir():
                self.db.log_task(
                    project_id, "DEADHAND-Web", "deadhand_yaml_nvt_v2", "COMPLETED",
                    f"native:go_yaml_nvt_v2 | targets={','.join(svcs[:3])}",
                    f"Completed stateful multi-step YAML NVT v2 checks across {min(len(svcs), 3)} targets ({yaml_hits} hits)",
                )
        if "deadhand_reflection_ast" in active_ids:
            self._verify_reflection_ast_discovery(project_id, bundle, {}, prx_u, allow_loopback, log_fn)

    def _verify_reflection_ast_discovery(
        self,
        project_id: int,
        bundle: dict,
        env: dict,
        prx_u: str,
        allow_loopback: bool,
        log_fn,
    ) -> None:
        _ = env
        if self._is_aborted(project_id) or get_go_indexer_bin() is None:
            return
        max_df = int(getattr(self, "_profile_max_reflection", 8) or 8)
        df_urls: list[str] = []
        ep_inputs: list[dict] = []
        seen_df: set[str] = set()
        sc_g = self.http_engine.scope
        df_dns_cache: dict[str, bool] = {}
        dast_ctx = self._build_native_dast_context(project_id)
        vh_map = dast_ctx.get("vhost_ip_map") or {}
        eps_ordered = sorted(
            bundle.get("endpoints", []),
            key=lambda e: (
                0 if str(e.get("source") or "").startswith(("deadhand_param_", "js_")) else 1,
                0 if str(e.get("category") or "") in ("high_value_endpoint", "api_endpoint") else 1,
            ),
        )
        for ep in eps_ordered:
            eu = str(ep.get("url") or "").strip()
            if not eu or _is_static_or_vendor_endpoint(eu) or self.http_engine.is_host_dead(eu):
                continue
            if str(ep.get("method") or "GET").upper() != "GET":
                continue
            if sc_g is not None and sc_g.in_scope and not sc_g.is_in_scope(eu)[0]:
                continue
            pu = urllib.parse.urlparse(eu)
            hn = (pu.hostname or "").lower()
            if not hn or (hn in ("127.0.0.1", "localhost", "::1") and not allow_loopback):
                continue
            if not prx_u and hn not in vh_map and hn not in ("127.0.0.1", "localhost", "::1") and not hn.endswith((".local", ".test", ".invalid")):
                if hn not in df_dns_cache:
                    try:
                        ipaddress.ip_address(hn.strip("[]"))
                        df_dns_cache[hn] = True
                    except ValueError:
                        try:
                            df_dns_cache[hn] = bool(socket.getaddrinfo(hn, None))
                        except Exception:
                            df_dns_cache[hn] = False
                if not df_dns_cache[hn]:
                    continue
            p_names: list[str] = []
            try:
                raw_p = json.loads(ep.get("params_json") or "[]")
                if isinstance(raw_p, list):
                    p_names = [str(x).strip() for x in raw_p if isinstance(x, str) and x.strip() and not str(x).startswith(("body:", "hdr:", "__"))]
            except Exception:
                p_names = []
            if pu.query:
                for qk in urllib.parse.parse_qs(pu.query, keep_blank_values=True):
                    if qk and qk not in p_names:
                        p_names.append(qk)
            if not p_names:
                continue
            base_ep_u = urllib.parse.urlunparse((pu.scheme or "https", pu.netloc, pu.path or "/", "", "", ""))
            q_str = urllib.parse.urlencode({pn: "deadhand1" for pn in p_names[:3]})
            cand_u = f"{base_ep_u}?{q_str}"
            sig_df = f"{base_ep_u}?{','.join(sorted(p_names)[:3])}"
            if sig_df not in seen_df:
                seen_df.add(sig_df)
                df_urls.append(cand_u)
                ep_inputs.append({
                    "url": base_ep_u,
                    "method": "GET",
                    "category": str(ep.get("category") or "web_page"),
                    "params": p_names[:4],
                })
            if len(df_urls) >= max_df:
                break
        if not df_urls or self._is_aborted(project_id):
            return
        log_fn(f"[DEADHAND-Web -> Native Reflection Verifier] {len(df_urls)} ta parametrli URL ustida Go/Rust kontekstli refleksiya tahlili...")
        rep_df = fast_go_run_active_dast(
            {
                "endpoints": ep_inputs,
                "vhost_ip_map": vh_map,
                "auth_headers": dast_ctx.get("auth_headers") or {},
                "in_scope_hosts": dast_ctx.get("in_scope_hosts") or [],
                "out_of_scope": dast_ctx.get("out_of_scope") or [],
                "proxy_url": prx_u,
                "concurrency": 6,
                "timeout_ms": 3500,
            },
            timeout_s=22.0,
        )
        ref_findings = [
            f for f in (rep_df.get("findings") or [])
            if isinstance(f, dict) and str(f.get("cwe") or "") == "CWE-79"
        ]
        self._store_native_dast_findings(project_id, ref_findings, log_fn)
        self.db.log_task(
            project_id, "DEADHAND-Web", "deadhand_reflection_ast", "COMPLETED",
            f"native:go_reflection_ast ({len(df_urls)} urls)",
            f"Inspected {len(df_urls)} parameterized endpoints via Go/Rust context-aware reflection verifier ({len(ref_findings)} verified CWE-79 hits)",
        )

    def _audit_cms_and_enterprise_apps(self, project_id: int, log_fn):
        b_cur = self.db.get_project_bundle(project_id)
        sc_g = self.http_engine.scope
        svcs_cur = [
            s for s in b_cur.get("http_services", [])
            if sc_g is None or not sc_g.in_scope or sc_g.is_in_scope(str(s.get("url") or ""))[0]
        ]
        handled_combined = False
        if svcs_cur and is_native_eligible_engine(self.http_engine) and get_go_indexer_bin() is not None:
            cms_cands = select_cms_nvt_candidates(svcs_cur, self.http_engine)[:10]
            ai_cands = select_ai_llm_origin_targets(svcs_cur, self.http_engine)[:12]
            ai_orig_set = {orig for orig, _ in ai_cands}
            covered_ai: set[str] = set()
            covered_hm: set[str] = set()
            merged_targets: list[dict] = []
            for u_c, _, svc_c in cms_cands:
                pu_c = urllib.parse.urlparse(u_c)
                orig_c = f"{pu_c.scheme.lower()}://{pu_c.netloc.lower()}" if pu_c.scheme and pu_c.netloc else u_c.lower()
                do_ai = orig_c in ai_orig_set and orig_c not in covered_ai
                if do_ai:
                    covered_ai.add(orig_c)
                do_hm = orig_c not in covered_hm
                if do_hm:
                    covered_hm.add(orig_c)
                merged_targets.append({
                    "url": u_c,
                    "title": str(svc_c.get("title") or ""),
                    "server": str(svc_c.get("server") or ""),
                    "tech_stack": str(svc_c.get("tech_stack") or ""),
                    "status_code": int(svc_c.get("status_code") or 200),
                    "skip_ai_llm": not do_ai,
                    "skip_http_methods": not do_hm,
                })
            for orig_a, _ in ai_cands:
                orig_al = orig_a.lower()
                if orig_a not in covered_ai:
                    covered_ai.add(orig_a)
                    do_hm = orig_al not in covered_hm
                    if do_hm:
                        covered_hm.add(orig_al)
                    merged_targets.append({"url": orig_a, "skip_cms": True, "skip_http_methods": not do_hm})
            for svc_m in svcs_cur[:12]:
                if self._is_redirect_or_stub_service(svc_m):
                    continue
                u_m = str(svc_m.get("url") or "").strip().rstrip("/")
                if not u_m or self.http_engine.is_host_dead(u_m):
                    continue
                pu_m = urllib.parse.urlparse(u_m)
                orig_m = f"{pu_m.scheme.lower()}://{pu_m.netloc.lower()}" if pu_m.scheme and pu_m.netloc else u_m.lower()
                if orig_m not in covered_hm:
                    covered_hm.add(orig_m)
                    merged_targets.append({"url": u_m, "skip_cms": True, "skip_ai_llm": True})
            eps_by_orig: dict[str, list[str]] = {}
            for ep_c in b_cur.get("endpoints", []):
                eu_c = str(ep_c.get("url") or "").strip()
                if not eu_c:
                    continue
                pu_ep = urllib.parse.urlparse(eu_c)
                if pu_ep.scheme and pu_ep.netloc:
                    ok_ep = f"{pu_ep.scheme.lower()}://{pu_ep.netloc.lower()}"
                    lst_ep = eps_by_orig.setdefault(ok_ep, [])
                    if len(lst_ep) < 48:
                        lst_ep.append(eu_c)
            for mt_row in merged_targets:
                pu_mt = urllib.parse.urlparse(str(mt_row.get("url") or ""))
                orig_mt = f"{pu_mt.scheme.lower()}://{pu_mt.netloc.lower()}" if pu_mt.scheme and pu_mt.netloc else ""
                if orig_mt and orig_mt in eps_by_orig:
                    mt_row["endpoints"] = eps_by_orig[orig_mt]
            if not merged_targets:
                handled_combined = True
            else:
                self.http_engine.extra_auth_headers = dict(self.role_a_headers or {})
                ctx_comb = build_engine_posture_transport_ctx(
                    self.db, self.http_engine, project_id, extra_auth_headers=self.role_a_headers
                )
                rep_comb = fast_go_run_web_posture_batch(
                    {
                        **ctx_comb,
                        "proxy_url": str(ctx_comb.get("proxy_url") or ""),
                        "targets": merged_targets,
                        "checks": ["cms", "ai_llm", "http_methods", "discovered_exposures"],
                        "timeout_ms": 2800,
                    },
                    timeout_s=28.0,
                )
                if int(rep_comb.get("abi") or 0) == 1000:
                    comb_hits = persist_go_web_posture_report(self.db, project_id, rep_comb)
                    hm_map = getattr(self, "_coalesced_http_methods_by_proj", None)
                    if hm_map is None:
                        self._coalesced_http_methods_by_proj = {}
                        hm_map = self._coalesced_http_methods_by_proj
                    hm_map.setdefault(project_id, set()).update(covered_hm)
                    if comb_hits and log_fn:
                        log_fn(f"  [CMS/AI-POSTURE-BATCH] Go klasterlangan tekshiruv: {comb_hits} ta tasdiqlangan CMS/Enterprise/AI holati topildi.")
                    handled_combined = True

        if not handled_combined:
            self.http_engine.extra_auth_headers = dict(self.role_a_headers or {})
            run_cms_and_enterprise_nvts(self.db, self.http_engine, project_id, svcs_cur, log_fn)
            audit_ai_llm_web_surface(self.db, self.http_engine, project_id, svcs_cur, log_fn)
        run_declarative_nvt_catalog(self.db, self.http_engine, project_id, svcs_cur, log_fn)
        if svcs_cur and is_native_eligible_engine(self.http_engine) and get_go_indexer_bin() is not None:
            ports_cur = b_cur.get("ports", [])
            dom_ip_v3 = {
                str(d.get("domain") or "").strip().lower(): str(d.get("ip") or "").split(",")[0].strip().lower()
                for d in b_cur.get("domains", [])
                if isinstance(d, dict) and d.get("domain")
            }
            host_ports_v3: dict[str, set[int]] = {}
            for pr_v3 in ports_cur:
                if not isinstance(pr_v3, dict) or str(pr_v3.get("protocol") or "tcp").lower() != "tcp":
                    continue
                try:
                    p_num_v3 = int(pr_v3.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if 0 < p_num_v3 <= 65535:
                    for hk_v3 in (str(pr_v3.get("host") or "").strip("[]").lower(), str(pr_v3.get("ip") or "").strip("[]").lower()):
                        if hk_v3:
                            host_ports_v3.setdefault(hk_v3, set()).add(p_num_v3)
            has_lsc_verified = any(
                "lsc" in str(f.get("category") or "").lower()
                or "package" in str(f.get("confidence") or "").lower()
                for f in b_cur.get("findings", [])
            )
            from agents import recon_stage36_native

            prx_v3 = self._extract_fail_closed_proxy_url()
            in_sc_v3, out_sc_v3 = recon_stage36_native.serialize_scope_lists(sc_g) if sc_g is not None else ([], [])
            seen_v3_orig: set[str] = set()
            for svc_v3 in svcs_cur[:8]:
                if self._is_redirect_or_stub_service(svc_v3):
                    continue
                u_v3 = str(svc_v3.get("url") or "").strip().rstrip("/")
                if not u_v3 or self.http_engine.is_host_dead(u_v3):
                    continue
                pu_v3 = urllib.parse.urlparse(u_v3)
                orig_v3 = f"{pu_v3.scheme.lower()}://{pu_v3.netloc.lower()}" if pu_v3.scheme and pu_v3.netloc else u_v3.lower()
                if orig_v3 in seen_v3_orig:
                    continue
                seen_v3_orig.add(orig_v3)
                hn_v3 = (pu_v3.hostname or "").strip("[]").lower()
                scoped_pts_v3 = set(host_ports_v3.get(hn_v3, set()))
                if hn_v3 in dom_ip_v3 and dom_ip_v3[hn_v3]:
                    scoped_pts_v3.update(host_ports_v3.get(dom_ip_v3[hn_v3], set()))
                raw_kb = build_host_kb_facts(svc_v3, open_ports=scoped_pts_v3)
                init_kb: dict[str, list[str]] = {
                    str(k): [str(x) for x in (v if isinstance(v, (list, set, tuple)) else [v]) if str(x)]
                    for k, v in raw_kb.items()
                    if v
                }
                if has_lsc_verified:
                    init_kb["lsc/verified"] = ["true"]
                run_hostkb_nvt_v3_dag_audit(
                    self.db,
                    project_id,
                    orig_v3,
                    initial_host_kb=init_kb,
                    proxy_url=prx_v3,
                    in_scope_hosts=in_sc_v3,
                    out_of_scope=out_sc_v3,
                    resolve_detected_cpes=True,
                    log_fn=log_fn,
                )

    def _audit_active_socket_protocols(self, project_id: int, log_fn, kb=None):
        b_cur = self.db.get_project_bundle(project_id)
        run_active_protocol_verifiers(
            self.db,
            self.http_engine,
            project_id,
            b_cur.get("ports", []),
            b_cur.get("domains", []),
            log_fn,
            kb=kb,
        )

    def run_assessment(
        self,
        project_id: int,
        log_fn,
        enable_cli: bool = True,
        progress_fn=None,
        cancel_event: threading.Event | None = None,
        active_dast: bool = True,
        socket_audit: bool = True,
        active_tool_ids: list[str] | set[str] | None = None,
        *,
        resume_skip_completed: bool = False,
        since_git_ref: str = "",
        skip_whitebox_sast: bool = False,
    ):
        from agents.recon_agent import _ACTIVE_VHOST_SCOPE, set_virtual_host_scope
        tok_vh = set_virtual_host_scope(str(project_id))
        try:
            return self._run_assessment_scoped(
                project_id,
                log_fn,
                enable_cli=enable_cli,
                progress_fn=progress_fn,
                cancel_event=cancel_event,
                active_dast=active_dast,
                socket_audit=socket_audit,
                active_tool_ids=active_tool_ids,
                resume_skip_completed=resume_skip_completed,
                since_git_ref=since_git_ref,
                skip_whitebox_sast=skip_whitebox_sast,
            )
        finally:
            _ACTIVE_VHOST_SCOPE.reset(tok_vh)

    def _run_assessment_scoped(
        self,
        project_id: int,
        log_fn,
        enable_cli: bool = True,
        progress_fn=None,
        cancel_event: threading.Event | None = None,
        active_dast: bool = True,
        socket_audit: bool = True,
        active_tool_ids: list[str] | set[str] | None = None,
        *,
        resume_skip_completed: bool = False,
        since_git_ref: str = "",
        skip_whitebox_sast: bool = False,
    ):
        bundle = self.db.get_project_bundle(project_id)
        proj = bundle.get("project", {})
        if not proj:
            log_fn("[ERR] Loyiha topilmadi.")
            return
        self.abort_flags.discard(project_id)
        if cancel_event is not None:
            self.cancel_events[project_id] = cancel_event
        if self._is_aborted(project_id):
            self.db.update_project_status(project_id, "ABORTED")
            return
        sg_cur = ScopeGuard(str(proj.get("in_scope", "")), str(proj.get("out_of_scope", "")))
        self.http_engine.scope = sg_cur
        if hasattr(self.http_engine, "session") and self.http_engine.session is not None:
            self.http_engine.session.scope = sg_cur
        self.http_engine.extra_auth_headers = dict(self.role_a_headers or {})
        self.http_engine.reset()
        if hasattr(self, "_coalesced_http_methods_by_proj"):
            self._coalesced_http_methods_by_proj.pop(project_id, None)
        from agents.recon_agent import register_virtual_host_ip
        for d_row in bundle.get("domains", []):
            d_host = str(d_row.get("domain") or "").strip().lower()
            d_ip = str(d_row.get("ip") or "").split(",")[0].strip()
            if d_host and d_ip and not d_row.get("cdn_waf"):
                register_virtual_host_ip(d_host, d_ip, scope_id=str(project_id))
        from core.models import get_scan_profile
        stored_prof = str(proj.get("scan_profile") or "").strip().lower()
        fallback_prof = "deep_web_dast" if (active_dast and not socket_audit) else ("external_easm" if active_dast else "credentialed_compliance")
        prof_v = get_scan_profile(stored_prof if (stored_prof and active_dast == bool(get_scan_profile(stored_prof).get("active_dast", True))) else fallback_prof)
        self._profile_id = str(prof_v.get("id") or "external_easm")
        self._profile_max_bola = int(prof_v.get("max_bola_endpoints") or 48)
        self._profile_max_nvt = int(prof_v.get("max_nvt_targets") or 8)
        self._profile_nvt_timeout = float(prof_v.get("nvt_timeout_s") or 24.0)
        self._profile_max_reflection = 20 if str(prof_v.get("id") or "") == "enterprise_deep" else (12 if str(prof_v.get("id") or "") == "deep_web_dast" else 8)
        self.db.update_project_status(project_id, "RUNNING_VULN_AUDIT")

        kb = ScanContextKB(project_id, str(proj.get("primary_target", "")))
        kb.hydrate_from_bundle(bundle, has_auth_a=bool(self.role_a_headers), has_auth_b=bool(self.role_b_headers))
        if resume_skip_completed:
            for svc_h in bundle.get("http_services", []):
                for cpe_h in extract_cpe_inventory(f"{svc_h.get('server', '')}\n{svc_h.get('tech_stack', '')}"):
                    kb.add_fact("CPE/inventory", cpe_h)
            for pt_h in bundle.get("ports", []):
                if str(pt_h.get("source") or "").strip().lower() != "shodan_internetdb":
                    for cpe_h in extract_cpe_inventory(f"{pt_h.get('service', '')}\n{pt_h.get('version', '')}\n{pt_h.get('banner', '')}"):
                        kb.add_fact("CPE/inventory", cpe_h)

        log_fn(f"--- [PHASE 2] DEADHAND v0.1.0 KB-GATED CVE, NVT, AI/MCP & BOLA AUDIT ({proj['name']}) ---")
        has_scope_rules = bool(str(proj.get("in_scope") or "").strip())
        http_svcs = [
            s for s in bundle.get("http_services", [])
            if not has_scope_rules or sg_cur.is_in_scope(str(s.get("url") or ""))[0]
        ]
        ports = bundle.get("ports", [])
        eps = [
            e for e in bundle.get("endpoints", [])
            if not has_scope_rules or sg_cur.is_in_scope(str(e.get("url") or ""))[0]
        ]
        js_list = bundle.get("js_assets", [])

        orch = PhaseOrchestrator(self.db, project_id, kb, log_fn=log_fn)
        sock_deps = ["nvt_active_socket_verifiers"] if socket_audit else []
        if socket_audit:
            orch.register(
                "nvt_active_socket_verifiers",
                ScanPhase.ACT_GATHER_INFO,
                self._audit_active_socket_protocols,
                project_id,
                log_fn,
                kb,
                require_any_keys=["Ports/tcp", "Ports/udp"],
            )
        orch.register(
            "nvt_http_headers_cors", ScanPhase.ACT_GATHER_INFO, self._audit_http_services,
            project_id, http_svcs, log_fn, active_dast=bool(active_dast),
            require_keys=["Services/www"], depends_on=sock_deps,
        )
        if active_dast:
            orch.register(
                "nvt_cms_enterprise_suite", ScanPhase.ACT_GATHER_INFO, self._audit_cms_and_enterprise_apps,
                project_id, log_fn, require_keys=["Services/www"], depends_on=sock_deps,
            )
        orch.register(
            "nvt_tls_cache_posture", ScanPhase.ACT_GATHER_INFO, self._audit_tls_and_cache_posture,
            project_id, http_svcs, log_fn, require_keys=["Services/www"], depends_on=sock_deps,
        )
        orch.register(
            "nvt_network_ports",
            ScanPhase.ACT_GATHER_INFO,
            self._audit_open_ports,
            project_id,
            ports,
            log_fn,
            bundle.get("domains", []),
            require_any_keys=["Ports/tcp", "Ports/udp"],
            depends_on=sock_deps,
        )
        orch.register(
            "nvt_semantic_cve_engine",
            ScanPhase.ACT_GATHER_INFO,
            self._audit_version_cve_advisories,
            project_id,
            http_svcs,
            ports,
            log_fn,
            bundle.get("domains", []),
            kb,
            require_any_keys=["Services/www", "Ports/tcp", "Ports/udp", "Tech/detected"],
            depends_on=sock_deps,
        )
        orch.register("nvt_endpoints_js_sinks", ScanPhase.ACT_GATHER_INFO, self._audit_endpoints_and_js, project_id, eps, js_list, log_fn, require_any_keys=["Endpoints/all", "JS/assets"])
        eff_since_git_ref = str(since_git_ref or self.since_git_ref or "").strip()
        diff_scope = (
            self._resolve_differential_git_scope(str(proj.get("source_code_path") or ""), eff_since_git_ref, log_fn)
            if (eff_since_git_ref and proj.get("source_code_path"))
            else None
        )
        if proj.get("source_code_path") and not skip_whitebox_sast:
            orch.register(
                "nvt_whitebox_sast",
                ScanPhase.ACT_GATHER_INFO,
                self._run_sast_scan,
                project_id,
                proj["source_code_path"],
                log_fn,
                diff_scope,
                require_keys=["Source/local_path"],
            )

        if active_dast:
            orch.register("nvt_http_methods", ScanPhase.ACT_VERIFY, self._audit_http_methods_and_overrides, project_id, http_svcs, log_fn, require_keys=["Services/www"])
            orch.register(
                "nvt_proxy_oidc_parity",
                ScanPhase.ACT_VERIFY,
                self._audit_proxy_and_oidc_parity,
                project_id,
                http_svcs,
                eps,
                log_fn,
                require_any_keys=["Services/www", "Endpoints/all"],
            )
            has_bola_spec_cfg = bool(
                getattr(self, "openapi_json", "")
                or getattr(self, "postman_json", "")
                or getattr(self, "proxy_har_json", "")
            )
            if has_bola_spec_cfg:
                orch.register(
                    "nvt_multi_role_bola",
                    ScanPhase.ACT_VERIFY,
                    self._audit_multi_role_access_control,
                    project_id,
                    eps,
                    log_fn,
                )
            else:
                orch.register(
                    "nvt_multi_role_bola",
                    ScanPhase.ACT_VERIFY,
                    self._audit_multi_role_access_control,
                    project_id,
                    eps,
                    log_fn,
                    require_keys=["Endpoints/api"],
                )
            orch.register("nvt_differential_verifier", ScanPhase.ACT_VERIFY, self._audit_safe_differential_verifiers, project_id, eps, log_fn, require_keys=["Endpoints/parameterized"])
            if str(getattr(self, "canary_listen", "") or "").strip():
                orch.register(
                    "nvt_egress_canary",
                    ScanPhase.ACT_VERIFY,
                    self._audit_egress_canary_posture,
                    project_id,
                    http_svcs,
                    eps,
                    log_fn,
                    require_any_keys=["Services/www", "Endpoints/all"],
                )
            orch.register(
                "nvt_cli_scanners",
                ScanPhase.ACT_VERIFY,
                self._run_cli_vuln_scanners,
                project_id,
                bundle,
                log_fn,
                enable_cli=enable_cli,
                active_tool_ids=active_tool_ids,
                require_any_keys=["Services/www", "Endpoints/all"],
            )
        orch.execute_all(
            progress_fn=progress_fn,
            start_frac=0.89,
            end_frac=0.95,
            resume_skip_completed=resume_skip_completed,
            abort_check=lambda: self._is_aborted(project_id),
        )
        if self._is_aborted(project_id):
            self.db.update_project_status(project_id, "ABORTED")
            return

        done_v_waves = (
            {str(w) for w in ((self.db.get_project_checkpoint(project_id) or {}).get("completed_waves") or [])}
            if (resume_skip_completed and hasattr(self.db, "get_project_checkpoint"))
            else set()
        )
        if not (resume_skip_completed and "vuln_enrichment" in done_v_waves):
            if progress_fn:
                progress_fn(0.95, "Phase 2: SourceMap SAST, Polyglot SCA, IaC & CISA KEV Enrichment...")
            rt_root = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
            smap_dir = rt_root / "workspaces" / "sourcemaps" / f"project_{project_id}"
            if smap_dir.is_dir() and any(smap_dir.rglob("*")):
                log_fn(f"  [SOURCEMAP->SAST] Tiklangan asl manba kodlari ({smap_dir.name}) 6-tilli Taint SAST orqali tekshirilmoqda...")
                self._run_sast_scan(project_id, str(smap_dir), log_fn)

            sess_px = dict(self.session.proxies) if self.session.proxies else None
            src_code_p = str(proj.get("source_code_path") or "").strip()
            smap_code_p = str(smap_dir) if smap_dir.is_dir() else ""
            diff_only_rel = (
                set(diff_scope.get("changed_rel") or set())
                if (diff_scope is not None and diff_scope.get("ok"))
                else None
            )
            if src_code_p and not skip_whitebox_sast:
                run_sca_dependency_audit(
                    self.db, project_id, [src_code_p], log_fn,
                    allow_online_osv=enable_cli, proxies=sess_px, only_rel_files=diff_only_rel,
                )
                run_iac_security_audit(self.db, project_id, [src_code_p], log_fn, only_rel_files=diff_only_rel)
                run_cicd_and_registry_audit(self.db, project_id, [src_code_p], log_fn, only_rel_files=diff_only_rel)
                audit_ai_code_and_mcp_configs(self.db, project_id, [src_code_p], log_fn, only_rel_files=diff_only_rel)
            if smap_code_p:
                run_sca_dependency_audit(self.db, project_id, [smap_code_p], log_fn, allow_online_osv=enable_cli, proxies=sess_px)
                run_iac_security_audit(self.db, project_id, [smap_code_p], log_fn)
                run_cicd_and_registry_audit(self.db, project_id, [smap_code_p], log_fn)
                audit_ai_code_and_mcp_configs(self.db, project_id, [smap_code_p], log_fn)
            run_web_and_js_sca_audit(self.db, self.http_engine, project_id, eps, log_fn, allow_online_osv=enable_cli, active_fetch=bool(active_dast))

            enrich_project_findings_with_kev(self.db, project_id, log_fn, allow_online_epss=enable_cli, proxies=sess_px)
            if hasattr(self.db, "save_project_checkpoint"):
                v_hosts = [
                    str(d.get("domain") or "").strip().lower()
                    for d in bundle.get("domains", [])
                    if str(d.get("domain") or "").strip()
                ] or [str(proj.get("primary_target") or "project_global").strip().lower()]
                self.db.save_project_checkpoint(
                    project_id,
                    "vuln_enrichment",
                    v_hosts,
                    meta={"cpe_count": len(kb.get_facts("CPE/inventory")), "executed_plugins": kb.executed_plugins},
                )
        cpe_cnt = len(kb.get_facts("CPE/inventory"))
        log_fn(f"  [KB-GATEKEEPER] Executed: {kb.executed_plugins} | Skipped (0 ms): {kb.skipped_plugins} | CPE 2.3 Inventory: {cpe_cnt}")
        self.db.update_project_status(project_id, "VULN_AUDIT_COMPLETED")
        try:
            from agents.active_web_auditor import _DEDUP_LOCK, _SEEN_SOURCEMAPS_BY_PROJ
            with _DEDUP_LOCK:
                _SEEN_SOURCEMAPS_BY_PROJ.pop(project_id, None)
        except Exception:
            pass
        release_runtime_memory(self.db)
        log_fn("--- [PHASE 2] ZAIFLIKLAR VA AVTORIZATSIYA TAHLILI YAKUNLANDI ---")


VulnAssessmentSuperAgent = DeadHandVulnAuditor



