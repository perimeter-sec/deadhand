import ast
import base64
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import urllib.parse
from pathlib import Path
import requests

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
from core.models import resolve_writable_runtime_dir, walk_safe_repo_files
from core.native_bridge import (
    fast_go_run_active_dast, fast_go_run_stateful_authz, fast_go_run_web_posture_batch,
    fast_rust_audit_http_posture, fast_rust_audit_jwt_and_oidc, fast_rust_audit_open_ports,
    fast_rust_consolidate_cpe, fast_rust_consolidate_js_surface, fast_rust_verify_reflection_context,
    fast_sast_prefilter_mask, get_go_indexer_bin, is_native_eligible_engine,
    persist_go_web_posture_report,
)
from core.nvt_declarative_engine import run_declarative_nvt_catalog
from core.plugin_runner import PhaseOrchestrator, QoD, ScanContextKB, ScanPhase
from core.protocol_verifiers import run_active_protocol_verifiers
from core.scope_guard import ScopeGuard
from core.cicd_workflow_auditor import run_cicd_and_registry_audit
from core.iac_auditor import run_iac_security_audit
from core.sast_ast_engine import (
    analyze_go_java_taint_flow, analyze_js_ts_taint_flow, analyze_php_csharp_taint_flow,
    analyze_python_ast_taint, analyze_sharp_edges_and_timing, analyze_toctou_race_patterns,
    analyze_unauthenticated_entry_points, is_sanitized_sast_line,
)
from core.sca_engine import run_sca_dependency_audit, run_web_and_js_sca_audit


class VulnAssessmentSuperAgent:
    """
    Phase 2 Engine: KB-Gated Vulnerability Assessment, Socket NVT, AI/MCP, SCA & SAST Auditor.
    1. HTTP Security Headers, CORS, TLS va Cookie bayroqlarini audit qiladi.
    2. Topilgan endpoint va parametrlarni IDOR, SSRF, Injection va Business Logic bo'yicha saralaydi.
    3. JS DOM Sink va API hujjatlaridagi xavflarni tahlil qiladi.
    4. White-box (SAST): Loyiha kodidagi xavfli funksiyalarni qatorigacha topadi.
    5. JWT Token strukturasini tekshiradi.
    """

    SAST_RULES = [
        {"title": "Potential SQL Injection (Raw Query Concatenation)", "category": "Injection (SAST)", "severity": "High", "cvss": 8.6, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", "cwe": "CWE-89", "owasp": "A03:2021 - Injection", "pattern": re.compile(r"""(?i)(execute|query|raw)\s*\(\s*f?['"`]\s*(SELECT|INSERT|UPDATE|DELETE).*(\{|\+|\%s|\$[a-zA-Z_])"""), "remediation": "Parametrlangan so'rovlar (Prepared Statements / ORM parameter binding) ishlating."},
        {"title": "Potential OS Command Injection Sink", "category": "RCE / Command Injection (SAST)", "severity": "Critical", "cvss": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-78", "owasp": "A03:2021 - Injection", "pattern": re.compile(r"""(?i)(os\.system|subprocess\.(?:popen|call|run).*shell\s*=\s*True|(?<!\.)\bexec\s*\(|shell_exec\s*\(|child_process\.exec)"""), "remediation": "shell=True ishlatmang; foydalanuvchi kiritmasini argumentlar ro'yxati sifatida uzating va oq ro'yxat (allowlist) bilan tekshiring."},
        {"title": "Unsafe Deserialization / Code Eval Sink", "category": "Insecure Deserialization (SAST)", "severity": "High", "cvss": 8.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L", "cwe": "CWE-502", "owasp": "A08:2021 - Software and Data Integrity Failures", "pattern": re.compile(r"""(?i)(pickle\.loads|yaml\.load\s*\([^,)]*\)|unserialize\s*\(|(?<!\.)\beval\s*\()"""), "remediation": "yaml.safe_load() yoki JSON formatidan foydalaning; ishonchsiz ma'lumotlarda eval/pickle ishlatmang."},
        {"title": "Hardcoded Credential or Secret Key in Source", "category": "Cryptographic / Secret Exposure (SAST)", "severity": "High", "cvss": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-798", "owasp": "A07:2021 - Identification and Authentication Failures", "pattern": re.compile(r"""(?i)(api_key|secret_key|jwt_secret|password|private_key)\s*=\s*['"][a-zA-Z0-9_\-\.!@#\$%\^&\*]{10,}['"]"""), "remediation": "Maxfiy kalitlarni kod ichida emas, Environment Variables (.env / Vault) orqali yuklang."},
        {"title": "Potential Server-Side Request Forgery (SSRF) Sink", "category": "SSRF (SAST)", "severity": "High", "cvss": 8.2, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N", "cwe": "CWE-918", "owasp": "A10:2021 - Server-Side Request Forgery", "pattern": re.compile(r"""(?i)(requests\.(?:get|post|request)|urllib\.request\.urlopen|curl_exec|file_get_contents|http\.Get)\s*\(\s*(?:request\.|req\.|\$_(?:GET|POST|REQUEST)|params\[)"""), "remediation": "Foydalanuvchi kiritgan URL manzillarini oq ro'yxat (allowlist) bilan tekshiring va ichki IP (127.0.0.1, 169.254.169.254, RFC1918) manzillarni bloklang."},
        {"title": "Potential Local File Inclusion / Path Traversal Sink", "category": "LFI / Path Traversal (SAST)", "severity": "High", "cvss": 7.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-22", "owasp": "A01:2021 - Broken Access Control", "pattern": re.compile(r"""(?i)(send_file|open|include|require|include_once|require_once|readFileSync)\s*\(\s*.*(?:request\.|req\.|\$_(?:GET|POST|REQUEST))"""), "remediation": "Fayl yo'llarini os.path.basename() yoki realpath() orqali asosiy katalog ichida ekanligini tekshiring."},
        {"title": "Server-Side Template Injection (SSTI) Sink", "category": "Injection / SSTI (SAST)", "severity": "Critical", "cvss": 9.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-1336", "owasp": "A03:2021 - Injection", "pattern": re.compile(r"""(?i)(render_template_string|Template\s*\(\s*(?:request\.|req\.)|Twig_Loader_String)"""), "remediation": "Foydalanuvchi kiritmasini shablon kodi sifatida kompilatsiya qilmang; statik shablon fayllariga kontekst o'zgaruvchisi sifatida uzating."},
        {"title": "Weak Cryptographic Hash Algorithm (MD5 / SHA1) for Security", "category": "Cryptographic Failure (SAST)", "severity": "Medium", "cvss": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "cwe": "CWE-328", "owasp": "A02:2021 - Cryptographic Failures", "pattern": re.compile(r"""(?i)(hashlib\.(?:md5|sha1)\s*\(|md5\s*\(\s*\$_(?:POST|GET|REQUEST)|sha1\s*\(\s*\$_)"""), "remediation": "Parollar uchun Argon2id yoki bcrypt, xeshlar uchun SHA-256 / SHA-3 ishlating."},
        {"title": "DOM-Based XSS Sink in Source Code (innerHTML / dangerouslySetInnerHTML)", "category": "Cross-Site Scripting (SAST)", "severity": "High", "cvss": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "cwe": "CWE-79", "owasp": "A03:2021 - Injection", "pattern": re.compile(r"""(?i)(\.(?:innerHTML|outerHTML)\s*=(?!\s*['"`][^$+{<]*['"`]\s*[;,\r\n])|dangerouslySetInnerHTML|document\.write\s*\((?!\s*['"`][^$+{<]*['"`]\s*\))|v-html\s*=|bypassSecurityTrust(?:Html|Script|ResourceUrl))"""), "remediation": "innerHTML o'rniga textContent ishlating yoki DOMPurify orqali HTML kiritmani sanitizatsiya qiling."},
        {"title": "Disabled TLS Certificate Verification in Application Code", "category": "Cryptographic Failure (SAST)", "severity": "Medium", "cvss": 5.9, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", "cwe": "CWE-295", "owasp": "A02:2021 - Cryptographic Failures", "pattern": re.compile(r"""(?i)(InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0))"""), "remediation": "Chiquvchi HTTPS ulanishlarda sertifikat tekshiruvini o'chirmang; xususiy CA sertifikat zanjirini yuklang."},
        {"title": "Unsafe XML External Entity (XXE) Parser Configuration", "category": "XXE / Parser Configuration (SAST)", "severity": "High", "cvss": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-611", "owasp": "A05:2021 - Security Misconfiguration", "pattern": re.compile(r"""(?i)(resolve_entities\s*=\s*True|LIBXML_NOENT|setFeature\([^)]*disallow-doctype-decl[^)]*false)"""), "remediation": "XML parserda tashqi entity (`resolve_entities=False`) va DTD yuklashni o'chiring (`defusedxml` ishlating)."},
    ]

    def __init__(self, db: DatabaseManager, shared_session: requests.Session | None = None):
        self.db = db
        self.session = shared_session or requests.Session()
        if shared_session is None:
            self.session.headers.update({"User-Agent": "SPECTRE-VulnAgent/3.3"})
        self.http_engine = RateLimitedHttpEngine(self.session, max_rps_per_host=10.0, fail_threshold=4)
        self.admin_headers: dict[str, str] = {}
        self.role_a_headers: dict[str, str] = {}
        self.role_b_headers: dict[str, str] = {}
        self.admin_login_spec: dict | None = None
        self.role_a_login_spec: dict | None = None
        self.role_b_login_spec: dict | None = None
        self.race_candidates: list[dict] = []
        self.abort_flags: set[int] = set()
        self.cancel_events: dict[int, threading.Event] = {}
        self.active_procs: dict[int, list[subprocess.Popen]] = {}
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
            procs = list(self.active_procs.pop(project_id, []))
        for p in procs:
            if p.poll() is None:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGTERM)
                except Exception:
                    pass
        if log_fn:
            log_fn("[ABORT] Zaifliklar tahlili jarayoni to'xtatildi.")

    @staticmethod
    def _parse_auth_header(raw_auth: str) -> dict[str, str]:
        s = (raw_auth or "").strip()
        if not s:
            return {}
        if ":" in s:
            k, v = s.split(":", 1)
            return {k.strip(): v.strip()}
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
    ) -> None:
        self.admin_headers = self._parse_auth_header(admin_auth)
        self.role_a_headers = self._parse_auth_header(primary_auth)
        self.role_b_headers = self._parse_auth_header(secondary_auth)
        self.admin_login_spec = dict(admin_login) if isinstance(admin_login, dict) else None
        self.role_a_login_spec = dict(role_a_login) if isinstance(role_a_login, dict) else None
        self.role_b_login_spec = dict(role_b_login) if isinstance(role_b_login, dict) else None
        self.race_candidates = list(race_candidates) if isinstance(race_candidates, list) else []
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
                str(f.get("agent") or "SPECTRE-Web"),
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

    def _audit_http_services(self, project_id: int, http_services: list[dict], log_fn, active_dast: bool = True):
        rs_rep = fast_rust_audit_http_posture(http_services, mode="HTTP")
        self._store_rust_posture_findings(project_id, rs_rep.get("findings") or [])
        for jc in rs_rep.get("jwt_cookies") or []:
            ck_name = str(jc.get("name") or "session")
            url_j = str(jc.get("url") or "")
            j_res = self.audit_jwt_token(str(jc.get("jwt") or ""), asset_url=url_j)
            crit_iss = [x for x in j_res.get("issues", []) if x.startswith("CRITICAL")]
            if crit_iss:
                self.db.upsert_finding(
                    project_id, "SPECTRE-Schema", f"[CONFIRMED] Weak JWT Cryptographic Posture in '{ck_name}' Cookie",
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
            key=lambda s: (1 if (urllib.parse.urlparse(str(s.get("url") or "")).hostname or "").lower().startswith("www.") else 0),
        )
        ctx_cors = build_engine_posture_transport_ctx(self.db, self.http_engine, project_id)
        vh_cors = ctx_cors.get("vhost_ip_map") or {}
        px_cors = bool(ctx_cors.get("proxy_url"))
        cors_candidates: list[str] = []
        for svc in ordered_svcs:
            url = svc["url"]
            scode = int(svc.get("status_code") or 0)
            if scode in (301, 302, 303, 307, 308):
                continue
            host_only = (urllib.parse.urlparse(url).hostname or "").lower()
            if not host_only:
                continue
            if not px_cors and host_only not in vh_cors and (
                host_only in ("example.org", "example.com", "example.net")
                or host_only.endswith((".example.org", ".example.com", ".example.net", ".invalid", ".test", ".corp.local"))
            ):
                continue
            raw_title_c = str(svc.get("title") or "").strip()[:50]
            cors_tpl = (str(svc.get("server") or ""), raw_title_c or f"api:{host_only}", int(svc.get("content_length") or 0) // 2048)
            if cors_tpl not in seen_cors_templates and host_only not in cors_dead_hosts and not self.http_engine.is_host_dead(url):
                seen_cors_templates.add(cors_tpl)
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
                host_only = (urllib.parse.urlparse(url).hostname or "").lower()
                if host_only in cors_dead_hosts or self.http_engine.is_host_dead(url):
                    continue
                try:
                    r_cors = self.http_engine.request(
                        "GET", url, headers={"Origin": "https://cors-check.example.org"}, timeout=(2.5, 3.5), allow_redirects=False
                    )
                    ref_acao = r_cors.headers.get("Access-Control-Allow-Origin", "")
                    ref_acac = r_cors.headers.get("Access-Control-Allow-Credentials", "").lower()
                    if ref_acao == "https://cors-check.example.org":
                        sev_c = "Critical" if ref_acac == "true" else "Medium"
                        cvss_c = 8.8 if ref_acac == "true" else 5.3
                        self.db.upsert_finding(
                            project_id, "SPECTRE-Origin", f"[CONFIRMED] Arbitrary CORS Origin Reflection ({url})",
                            "CORS Origin Reflection", sev_c, cvss_c, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                            "CWE-942", "A05:2021 - Security Misconfiguration", url,
                            f"Sent Origin: https://cors-check.example.org -> Reflected ACAO: {ref_acao} | ACAC: {ref_acac}",
                            "Server har qanday tashqi Origin sarlavhasini Access-Control-Allow-Origin ichida aks ettirmoqda.",
                            "Origin sarlavhasini avtomatik aks ettirmang; qat'iy oq ro'yxat (allowlist) tekshiruvini o'rnating.",
                            confidence=QoD.ACTIVE_VERIFIED,
                        )
                except requests.exceptions.RequestException:
                    cors_dead_hosts.add(host_only)
                except Exception:
                    pass


        log_fn(f"  [+] {len(http_services)} ta HTTP servis, Server versiyalari va Active CORS Reflection tekshirildi.")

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
                distro_hosts.add(dh)
                host_os_map.setdefault(dh, "linux")
            elif dh and any(wk in blob_p.lower() for wk in ("windows", "microsoft-iis", "win32")):
                host_os_map.setdefault(dh, "windows")

        grouped: dict[tuple[str, str], dict] = {}

        for svc in http_services:
            url = svc.get("url", "")
            raw_h = (urllib.parse.urlparse(url).hostname or url).lower()
            origin_ip = non_cdn_dom_ip.get(raw_h, "")
            dedup_host = origin_ip or ip_to_primary_dom.get(raw_h, raw_h)
            if dedup_host and distro_re.search(str(svc.get("server") or "")):
                distro_hosts.add(dedup_host)
                host_os_map.setdefault(dedup_host, "linux")
            hdrs_l = {str(k).lower(): str(v) for k, v in json.loads(svc.get("headers_json") or "{}").items()}
            segments = [
                str(svc.get("server") or ""),
                hdrs_l.get("x-powered-by", ""),
                hdrs_l.get("x-generator", ""),
                hdrs_l.get("x-aspnet-version", ""),
                hdrs_l.get("via", ""),
                *[str(t) for t in json.loads(svc.get("tech_stack") or "[]")],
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
                    grouped[sig] = {"adv": adv, "primary_asset": f"{disp_host}:{pnum}", "vhosts": [disp_host], "banner": combined.replace("\n", " | ")[:120], "is_port": True, "shodan_only": is_shodan_pt}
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
                project_id, "SPECTRE-Web", f"{adv['title']}{host_sfx} [{cve_id}]",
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
        rs_rep = fast_rust_audit_http_posture(http_services, mode="TLS")
        self._store_rust_posture_findings(project_id, rs_rep.get("findings") or [])




    def _audit_endpoints_and_js(self, project_id: int, endpoints: list[dict], js_assets: list[dict], log_fn):
        import urllib.parse

        idor_by_host: dict[str, list[str]] = {}
        ssrf_by_host: dict[str, list[str]] = {}
        biz_by_host: dict[str, list[str]] = {}

        for ep in endpoints:
            tags = json.loads(ep.get("risk_tags_json") or "[]")
            params = json.loads(ep.get("params_json") or "[]")
            url = ep["url"]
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
                project_id, "SPECTRE-Intel", "idor_surface_guide", "COMPLETED", host,
                f"Object-ID Routes ({len(routes)}): {' | '.join(routes[:4])[:200]}",
            )
        for host, routes in ssrf_by_host.items():
            self.db.log_task(
                project_id, "SPECTRE-Intel", "redirect_ssrf_surface", "COMPLETED", host,
                f"URL/Redirect Params ({len(routes)}): {' | '.join(routes[:4])[:200]}",
            )
        for host, routes in biz_by_host.items():
            self.db.log_task(
                project_id, "SPECTRE-Intel", "business_logic_surface", "COMPLETED", host,
                f"Role/Numeric Params ({len(routes)}): {' | '.join(routes[:4])[:200]}",
            )

        ex_findings = self.db.get_project_bundle(project_id).get("findings", [])
        rs_js_findings = fast_rust_consolidate_js_surface(js_assets, existing_findings=ex_findings)
        self._store_rust_posture_findings(project_id, rs_js_findings)


    @staticmethod
    def _py_ast_dynamic_sink_lines(src_text: str) -> set[int]:
        """Returns 1-based line numbers in Python source where sink calls receive dynamic (non-constant) arguments."""
        try:
            tree = ast.parse(src_text)
        except Exception:
            return set(range(1, len(src_text.splitlines()) + 1))
        dyn_lines: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if node.args and all(isinstance(a, ast.Constant) for a in node.args):
                    continue
                dyn_lines.add(node.lineno)
            elif isinstance(node, ast.Assign):
                if not isinstance(node.value, ast.Constant) or isinstance(node.value.value, str) and len(node.value.value) >= 10:
                    dyn_lines.add(node.lineno)
        return dyn_lines

    def _run_sast_scan(self, project_id: int, code_path_str: str, log_fn):
        if not code_path_str:
            return
        root = Path(code_path_str)
        if not root.exists():
            log_fn(f"  [!] SAST: Ko'rsatilgan kod papkasi topilmadi ({code_path_str})")
            return
        log_fn(f"[SAST] White-box Source Code tahlili boshlandi: {root}")
        exts = {".py", ".php", ".cs", ".js", ".ts", ".tsx", ".jsx", ".vue", ".go", ".java", ".rb", ".env"}
        static_dom_re = re.compile(r"""\.(?:inner|outer)HTML\s*\+?=\s*(?:""|''|``|"[^"$+{]*"|'[^'$+{]*')\s*(?:[;,\)\}\n]|$)""")
        files = [
            p for p in walk_safe_repo_files(root, max_files=360)
            if p.suffix.lower() in exts and not p.name.endswith((".spec.js", ".test.js", ".spec.ts", ".test.ts"))
        ][:180]
        hits = 0
        rule_counts: dict[str, int] = {}
        for fpath in files:
            try:
                raw_src = fpath.read_text(encoding="utf-8", errors="ignore")
                sfx = fpath.suffix.lower()
                is_py = sfx == ".py"
                py_dyn = self._py_ast_dynamic_sink_lines(raw_src) if is_py else None
                if is_py:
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
                lines = raw_src.splitlines()
                ast_reported_lines: set[int] = set()
                for af in ast_flows:
                    a_ln = int(af["lineno"])
                    r_title = af["title"]
                    if rule_counts.get(r_title, 0) >= 5 or not (1 <= a_ln <= len(lines)):
                        continue
                    rule_counts[r_title] = rule_counts.get(r_title, 0) + 1
                    ast_reported_lines.add(a_ln)
                    self.db.upsert_finding(
                        project_id, "SPECTRE-SAST", r_title,
                        af["category"], af["severity"], af["cvss"], af["vector"],
                        af["cwe"], af["owasp"], f"{fpath}:{a_ln}",
                        f"Line {a_ln}: {lines[a_ln - 1].strip()[:160]}",
                        f"AST ma'lumotlar oqimi (taint-flow) tahlili {a_ln}-qatordagi xavfli chaqiruvga tashqi o'zgaruvchi yetib kelganini tasdiqladi.",
                        af["remediation"],
                        confidence=QoD.STATIC_SAST,
                    )
                    hits += 1
                for idx, line in enumerate(lines, start=1):
                    s_line = line.strip()
                    if not s_line or len(s_line) > 900 or s_line.startswith(("//", "#", "/*", "*")) or idx in ast_reported_lines:
                        continue
                    if py_dyn is not None and idx not in py_dyn:
                        continue
                    for rule in self.SAST_RULES:
                        r_title = rule["title"]
                        if rule_counts.get(r_title, 0) >= 5:
                            continue
                        if idx in safe_sast_lns and ("SQL Injection" in r_title or "DOM-Based XSS" in r_title):
                            continue
                        if "DOM-Based XSS" in r_title and static_dom_re.search(line):
                            continue
                        if is_sanitized_sast_line(line, r_title):
                            continue
                        if rule["pattern"].search(line):
                            rule_counts[r_title] = rule_counts.get(r_title, 0) + 1
                            self.db.upsert_finding(
                                project_id, "SPECTRE-SAST", r_title,
                                rule["category"], rule["severity"], rule["cvss"], rule["vector"],
                                rule["cwe"], rule["owasp"], f"{fpath}:{idx}",
                                f"Line {idx}: {line.strip()[:160]}",
                                f"Kodning {idx}-qatorida dinamik o'zgaruvchi qatnashgan xavfli konstruksiya aniqlandi.",
                                rule["remediation"],
                                confidence=QoD.STATIC_SAST,
                            )
                            hits += 1
            except Exception:
                pass
        log_fn(f"  [+] SAST yakunlandi: {len(files)} ta fayl tekshirildi, {hits} ta xavfli qator topildi.")

    def _build_native_dast_context(self, project_id: int) -> dict:
        b_cur = self.db.get_project_bundle(project_id)
        vh_map: dict[str, str] = {}
        for d in b_cur.get("domains", []):
            dom_s = str(d.get("domain") or "").strip().lower()
            ip_s = str(d.get("ip") or "").strip()
            if dom_s and ip_s and not d.get("cdn_waf"):
                vh_map[dom_s] = ip_s.split(",")[0].strip()
        sg = getattr(self.http_engine, "scope", None)
        in_sc = list(getattr(sg, "in_scope_rules", None) or getattr(sg, "in_scope", None) or [])
        out_sc = list(getattr(sg, "out_of_scope_rules", None) or getattr(sg, "out_of_scope", None) or [])
        return {
            "vhost_ip_map": vh_map,
            "auth_headers": dict(self.role_a_headers or {}),
            "in_scope_hosts": [str(x) for x in in_sc if str(x).strip()],
            "out_of_scope": [str(x) for x in out_sc if str(x).strip()],
            "proxy_url": str(getattr(self, "proxy_url", "") or self.session.proxies.get("http") or ""),
        }

    def _store_native_dast_findings(self, project_id: int, findings: list[dict], log_fn) -> None:
        for f in findings:
            if not isinstance(f, dict) or not f.get("title"):
                continue
            qod_v = max(50, min(99, int(f.get("qod") or 95)))
            self.db.upsert_finding(
                project_id,
                str(f.get("agent") or "SPECTRE-Web"),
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
                confidence=f"Confirmed (QoD: {qod_v}%)",
            )
            log_fn(f"  [NATIVE-DAST] {f['title']} (QoD: {qod_v}%)")

    def _audit_http_methods_and_overrides(self, project_id: int, http_services: list[dict], log_fn):
        svc_urls = [str(s["url"]) for s in http_services[:12] if s.get("url")]
        if svc_urls:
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

    def _audit_safe_differential_verifiers(self, project_id: int, endpoints: list[dict], log_fn):
        def _ep_prio(item: dict) -> tuple[int, int]:
            cat_s = str(item.get("category") or "")
            m_s = str(item.get("method") or "GET").upper()
            p_rank = 0 if cat_s in ("api_endpoint", "high_value_endpoint") else (1 if m_s != "GET" else 2)
            return (p_rank, len(str(item.get("url") or "")))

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

        native_ep_inputs: list[dict] = []
        per_h_nat: dict[str, int] = {}
        for ep in cand_eps[:45]:
            raw_u = str(ep.get("url") or "")
            u_norm = raw_u.replace("{param}", "1")
            p_norm = urllib.parse.urlparse(u_norm)
            hk_n = (p_norm.hostname or "").lower()
            if per_h_nat.get(hk_n, 0) >= 10:
                continue
            p_list = json.loads(ep.get("params_json") or "[]")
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
            and (
                e.get("category") in ("api_endpoint", "high_value_endpoint")
                or "IDOR_Candidate" in (e.get("risk_tags_json") or "")
                or "race_candidate" in (e.get("risk_tags_json") or "").lower()
            )
        ][:max_bola_cap]
        if not api_cands and not self.race_candidates:
            return
        proxy_str = str((self.session.proxies or {}).get("https") or (self.session.proxies or {}).get("http") or "").strip()
        ctx_base = self._build_native_dast_context(project_id)
        b_cur = self.db.get_project_bundle(project_id)
        svc_urls = [str(s.get("url") or "") for s in b_cur.get("http_services", [])[:8] if s.get("url")]
        ep_inputs = [
            {
                "url": str(e.get("url") or ""),
                "method": str(e.get("method") or "GET").upper(),
                "category": str(e.get("category") or "API"),
                "risk_tags": json.loads(e.get("risk_tags_json") or "[]"),
            }
            for e in api_cands
            if e.get("url")
        ]
        auto_races = list(self.race_candidates or [])
        has_auth_ctx = bool(self.role_a_headers or self.role_a_login_spec or self.admin_headers or self.admin_login_spec)
        if has_auth_ctx and len(auto_races) < 6:
            seen_rc = {str(r.get("url") or "") for r in auto_races if isinstance(r, dict)}
            for e_rc in endpoints:
                u_rc = str(e_rc.get("url") or "")
                m_rc = str(e_rc.get("method") or "GET").upper()
                if m_rc == "POST" and u_rc and u_rc not in seen_rc and "{" not in u_rc:
                    ul_rc = u_rc.lower()
                    if any(k in ul_rc for k in ("/redeem", "/claim", "/coupon", "/voucher", "/gift", "/withdraw")):
                        seen_rc.add(u_rc)
                        auto_races.append({"url": u_rc, "method": "POST", "workers": 6})
                        if len(auto_races) >= 6:
                            break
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

    def _run_cli_vuln_scanners(self, project_id: int, bundle: dict, log_fn, enable_cli: bool = True):
        if not enable_cli:
            return
        env = os.environ.copy()
        home_bins = f"{Path.home() / 'go' / 'bin'}:{Path.home() / '.local' / 'bin'}"
        env["PATH"] = f"{home_bins}:/usr/local/bin:/usr/bin:" + env.get("PATH", "")
        nuc_bin = shutil.which("nuclei", path=env["PATH"])
        svcs: list[str] = []
        seen_nuc_origins: set[tuple[str, str, int]] = set()
        for s in bundle.get("http_services", []):
            if int(s.get("status_code") or 0) not in (200, 401, 403) or self.http_engine.is_host_dead(s["url"]):
                continue
            pu = urllib.parse.urlparse(s["url"])
            hn = (pu.hostname or "").lower()
            if not hn or hn in ("127.0.0.1", "localhost"):
                continue
            orig_k = (pu.scheme or "https", hn, pu.port or (443 if pu.scheme == "https" else 80))
            if orig_k not in seen_nuc_origins:
                seen_nuc_origins.add(orig_k)
                svcs.append(s["url"])
            if len(svcs) >= int(getattr(self, "_profile_max_nuclei", 6) or 6):
                break
        if nuc_bin and svcs:
            log_fn(f"[SPECTRE-Web -> Nuclei Audit] {len(svcs)} ta faol veb-servisda miskonfiguratsiya va CVE shablonlari tekshirilmoqda...")
            proc = None
            timer_nuc = None
            with tempfile.TemporaryDirectory(prefix=f"spectre_nuc_{project_id}_") as nuc_tmp:
                nuc_file = str(Path(nuc_tmp) / "targets.txt")
                Path(nuc_file).write_text("\n".join(svcs) + "\n", encoding="utf-8")
                try:
                    nuc_cmd = [
                        nuc_bin, "-l", nuc_file,
                        "-tags", "exposure,panel,token",
                        "-etags", "intrusive,fuzz,dos,headless,ssl,network,tech",
                        "-severity", "medium,high,critical",
                        "-duc", "-ni", "-nc", "-silent", "-jsonl",
                        "-timeout", "3", "-retries", "0", "-max-host-error", "8",
                        "-c", "30", "-bs", "25", "-rl", "120",
                    ]
                    prx_u = str(getattr(self, "proxy_url", "") or self.session.proxies.get("https") or self.session.proxies.get("http") or "").strip()
                    if prx_u:
                        nuc_cmd.extend(["-p", prx_u])
                    proc = subprocess.Popen(
                        nuc_cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        env=env,
                        start_new_session=True,
                    )
                    with self._proc_lock:
                        self.active_procs.setdefault(project_id, []).append(proc)

                    def _kill_nuc() -> None:
                        if proc is not None and proc.poll() is None:
                            try:
                                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                            except Exception:
                                pass

                    timer_nuc = threading.Timer(float(getattr(self, "_profile_nuclei_timeout", 24.0) or 24.0), _kill_nuc)
                    timer_nuc.daemon = True
                    timer_nuc.start()

                    if proc.stdout is not None:
                        for nl in proc.stdout:
                            if self._is_aborted(project_id):
                                _kill_nuc()
                                break
                            if not nl.strip().startswith("{"):
                                continue
                            try:
                                nobj = json.loads(nl.strip())
                            except Exception:
                                continue
                            t_id = nobj.get("template-id", "nuclei-hit")
                            info = nobj.get("info", {})
                            n_name = info.get("name", t_id)
                            n_sev = str(info.get("severity", "medium")).capitalize()
                            matched_at = nobj.get("matched-at", svcs[0])
                            cvss_map = {"Critical": 9.3, "High": 8.1, "Medium": 6.1, "Low": 3.7}
                            if n_sev in cvss_map:
                                self.db.upsert_finding(
                                    project_id, "SPECTRE-Web", f"[CONFIRMED] Nuclei: {n_name} ({t_id})",
                                    "Nuclei Template Verification", n_sev, cvss_map[n_sev], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                    "CWE-200", "A05:2021 - Security Misconfiguration", matched_at,
                                    f"Template: {t_id} | Matched: {matched_at}",
                                    info.get("description") or f"Nuclei '{t_id}' shabloni bo'yicha zaiflik tasdiqlandi.",
                                    info.get("remediation") or "Nuclei tavsiyasiga asosan konfiguratsiya kamchiligini bartaraf eting.",
                                    confidence=QoD.ACTIVE_VERIFIED,
                                )
                                log_fn(f"  [NUCLEI HIT] [{n_sev}] {n_name} -> {matched_at}")
                    proc.wait(timeout=2)
                    self.db.log_task(project_id, "SPECTRE-Web", "nuclei", "COMPLETED", f"nuclei ({len(svcs)} targets)", "Completed active template verification")
                except Exception:
                    if proc is not None and proc.poll() is None:
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        except Exception:
                            pass
                finally:
                    if timer_nuc is not None:
                        timer_nuc.cancel()
                    if proc is not None:
                        with self._proc_lock:
                            plist = self.active_procs.get(project_id)
                            if plist and proc in plist:
                                plist.remove(proc)
                        if proc.poll() is None:
                            try:
                                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                                proc.wait(timeout=1)
                            except Exception:
                                pass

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
            merged_targets: list[dict] = []
            for u_c, _, svc_c in cms_cands:
                pu_c = urllib.parse.urlparse(u_c)
                orig_c = f"{pu_c.scheme}://{pu_c.netloc}" if pu_c.scheme and pu_c.netloc else u_c
                do_ai = orig_c in ai_orig_set and orig_c not in covered_ai
                if do_ai:
                    covered_ai.add(orig_c)
                merged_targets.append({
                    "url": u_c,
                    "title": str(svc_c.get("title") or ""),
                    "server": str(svc_c.get("server") or ""),
                    "tech_stack": str(svc_c.get("tech_stack") or ""),
                    "status_code": int(svc_c.get("status_code") or 200),
                    "skip_ai_llm": not do_ai,
                })
            for orig_a, _ in ai_cands:
                if orig_a not in covered_ai:
                    covered_ai.add(orig_a)
                    merged_targets.append({"url": orig_a, "skip_cms": True})
            if not merged_targets:
                handled_combined = True
            else:
                ctx_comb = build_engine_posture_transport_ctx(self.db, self.http_engine, project_id)
                rep_comb = fast_go_run_web_posture_batch(
                    {
                        **ctx_comb,
                        "targets": merged_targets,
                        "checks": ["cms", "ai_llm"],
                        "timeout_ms": 2800,
                    },
                    timeout_s=28.0,
                )
                if int(rep_comb.get("abi") or 0) == 1000:
                    comb_hits = persist_go_web_posture_report(self.db, project_id, rep_comb)
                    if comb_hits and log_fn:
                        log_fn(f"  [CMS/AI-POSTURE-BATCH] Go klasterlangan tekshiruv: {comb_hits} ta tasdiqlangan CMS/Enterprise/AI holati topildi.")
                    handled_combined = True

        if not handled_combined:
            run_cms_and_enterprise_nvts(self.db, self.http_engine, project_id, svcs_cur, log_fn)
            audit_ai_llm_web_surface(self.db, self.http_engine, project_id, svcs_cur, log_fn)
        run_declarative_nvt_catalog(self.db, self.http_engine, project_id, svcs_cur, log_fn)

    def _audit_active_socket_protocols(self, project_id: int, log_fn):
        b_cur = self.db.get_project_bundle(project_id)
        run_active_protocol_verifiers(
            self.db,
            self.http_engine,
            project_id,
            b_cur.get("ports", []),
            b_cur.get("domains", []),
            log_fn,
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
        self.http_engine.reset()
        from core.models import get_scan_profile
        stored_prof = str(proj.get("scan_profile") or "").strip().lower()
        fallback_prof = "deep_web_dast" if (active_dast and not socket_audit) else ("external_easm" if active_dast else "credentialed_compliance")
        prof_v = get_scan_profile(stored_prof if (stored_prof and active_dast == bool(get_scan_profile(stored_prof).get("active_dast", True))) else fallback_prof)
        self._profile_max_bola = int(prof_v.get("max_bola_endpoints") or 48)
        self._profile_max_nuclei = int(prof_v.get("max_nuclei_targets") or 6)
        self._profile_nuclei_timeout = float(prof_v.get("nuclei_timeout_s") or 24.0)
        self.db.update_project_status(project_id, "RUNNING_VULN_AUDIT")

        kb = ScanContextKB(project_id, str(proj.get("primary_target", "")))
        kb.hydrate_from_bundle(bundle, has_auth_a=bool(self.role_a_headers), has_auth_b=bool(self.role_b_headers))

        log_fn(f"--- [PHASE 2] SPECTRE v10.1.0 KB-GATED CVE, NVT, AI/MCP & BOLA AUDIT ({proj['name']}) ---")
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
                require_any_keys=["Ports/tcp", "Ports/udp"],
            )
        orch.register("nvt_http_headers_cors", ScanPhase.ACT_GATHER_INFO, self._audit_http_services, project_id, http_svcs, log_fn, active_dast=bool(active_dast), require_keys=["Services/www"])
        if active_dast:
            orch.register("nvt_cms_enterprise_suite", ScanPhase.ACT_GATHER_INFO, self._audit_cms_and_enterprise_apps, project_id, log_fn, require_keys=["Services/www"])
        orch.register("nvt_tls_cache_posture", ScanPhase.ACT_GATHER_INFO, self._audit_tls_and_cache_posture, project_id, http_svcs, log_fn, require_keys=["Services/www"])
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
        if proj.get("source_code_path"):
            orch.register("nvt_whitebox_sast", ScanPhase.ACT_GATHER_INFO, self._run_sast_scan, project_id, proj["source_code_path"], log_fn, require_keys=["Source/local_path"])

        if active_dast:
            orch.register("nvt_http_methods", ScanPhase.ACT_VERIFY, self._audit_http_methods_and_overrides, project_id, http_svcs, log_fn, require_keys=["Services/www"])
            orch.register("nvt_multi_role_bola", ScanPhase.ACT_VERIFY, self._audit_multi_role_access_control, project_id, eps, log_fn, require_keys=["Endpoints/api"])
            orch.register("nvt_differential_verifier", ScanPhase.ACT_VERIFY, self._audit_safe_differential_verifiers, project_id, eps, log_fn, require_keys=["Endpoints/parameterized"])
            orch.register("nvt_cli_scanners", ScanPhase.ACT_VERIFY, self._run_cli_vuln_scanners, project_id, bundle, log_fn, enable_cli=enable_cli, require_keys=["Services/www"])
        orch.execute_all(progress_fn=progress_fn, start_frac=0.89, end_frac=0.95)
        if self._is_aborted(project_id):
            self.db.update_project_status(project_id, "ABORTED")
            return

        if progress_fn:
            progress_fn(0.95, "Phase 2: SourceMap SAST, Polyglot SCA, IaC & CISA KEV Enrichment...")
        rt_root = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
        smap_dir = rt_root / "workspaces" / "sourcemaps" / f"project_{project_id}"
        if smap_dir.is_dir() and any(smap_dir.rglob("*")):
            log_fn(f"  [SOURCEMAP->SAST] Tiklangan asl manba kodlari ({smap_dir.name}) 6-tilli Taint SAST orqali tekshirilmoqda...")
            self._run_sast_scan(project_id, str(smap_dir), log_fn)

        sess_px = dict(self.session.proxies) if self.session.proxies else None
        sca_dirs = [p_s for p_s in (proj.get("source_code_path", ""), str(smap_dir) if smap_dir.is_dir() else "") if p_s]
        if sca_dirs:
            run_sca_dependency_audit(self.db, project_id, sca_dirs, log_fn, allow_online_osv=enable_cli, proxies=sess_px)
            run_iac_security_audit(self.db, project_id, sca_dirs, log_fn)
            run_cicd_and_registry_audit(self.db, project_id, sca_dirs, log_fn)
            audit_ai_code_and_mcp_configs(self.db, project_id, sca_dirs, log_fn)
        run_web_and_js_sca_audit(self.db, self.http_engine, project_id, eps, log_fn, allow_online_osv=enable_cli, active_fetch=bool(active_dast))

        enrich_project_findings_with_kev(self.db, project_id, log_fn, allow_online_epss=enable_cli, proxies=sess_px)
        cpe_cnt = len(kb.get_facts("CPE/inventory"))
        log_fn(f"  [KB-GATEKEEPER] Executed: {kb.executed_plugins} | Skipped (0 ms): {kb.skipped_plugins} | CPE 2.3 Inventory: {cpe_cnt}")
        self.db.update_project_status(project_id, "VULN_AUDIT_COMPLETED")
        log_fn("--- [PHASE 2] ZAIFLIKLAR VA AVTORIZATSIYA TAHLILI YAKUNLANDI ---")



