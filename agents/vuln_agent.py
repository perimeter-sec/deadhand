import ast
import base64
import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import urllib.parse
from pathlib import Path
import requests

from core.advisory_kb import extract_cpe_inventory, match_version_advisories
from core.ai_llm_auditor import audit_ai_code_and_mcp_configs, audit_ai_llm_web_surface
from core.cms_enterprise_nvts import run_cms_and_enterprise_nvts
from core.database import DatabaseManager
from core.feed_updater import enrich_project_findings_with_kev
from core.http_engine import RateLimitedHttpEngine
from core.models import resolve_writable_runtime_dir, walk_safe_repo_files
from core.native_bridge import (
    fast_cpp_mad_latency_us,
    fast_go_run_active_dast,
    fast_go_run_stateful_authz,
    fast_rust_audit_jwt_and_oidc,
    fast_rust_consolidate_cpe,
    fast_rust_verify_access_diff,
    fast_rust_verify_reflection_context,
    fast_sast_prefilter_mask,
)
from core.nvt_declarative_engine import run_declarative_nvt_catalog
from core.plugin_runner import PhaseOrchestrator, QoD, ScanContextKB, ScanPhase
from core.protocol_verifiers import run_active_protocol_verifiers
from core.scope_guard import ScopeGuard
from core.cicd_workflow_auditor import run_cicd_and_registry_audit
from core.iac_auditor import run_iac_security_audit
from core.sast_ast_engine import (
    analyze_go_java_taint_flow,
    analyze_js_ts_taint_flow,
    analyze_php_csharp_taint_flow,
    analyze_python_ast_taint,
    analyze_sharp_edges_and_timing,
    analyze_toctou_race_patterns,
    analyze_unauthenticated_entry_points,
    is_sanitized_sast_line,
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
        {
            "title": "Potential SQL Injection (Raw Query Concatenation)",
            "category": "Injection (SAST)",
            "severity": "High",
            "cvss": 8.6,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
            "cwe": "CWE-89",
            "owasp": "A03:2021 - Injection",
            "pattern": re.compile(r"""(?i)(execute|query|raw)\s*\(\s*f?['"`]\s*(SELECT|INSERT|UPDATE|DELETE).*(\{|\+|\%s|\$[a-zA-Z_])"""),
            "remediation": "Parametrlangan so'rovlar (Prepared Statements / ORM parameter binding) ishlating.",
        },
        {
            "title": "Potential OS Command Injection Sink",
            "category": "RCE / Command Injection (SAST)",
            "severity": "Critical",
            "cvss": 9.8,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe": "CWE-78",
            "owasp": "A03:2021 - Injection",
            "pattern": re.compile(r"""(?i)(os\.system|subprocess\.(?:popen|call|run).*shell\s*=\s*True|(?<!\.)\bexec\s*\(|shell_exec\s*\(|child_process\.exec)"""),
            "remediation": "shell=True ishlatmang; foydalanuvchi kiritmasini argumentlar ro'yxati sifatida uzating va oq ro'yxat (allowlist) bilan tekshiring.",
        },
        {
            "title": "Unsafe Deserialization / Code Eval Sink",
            "category": "Insecure Deserialization (SAST)",
            "severity": "High",
            "cvss": 8.8,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
            "cwe": "CWE-502",
            "owasp": "A08:2021 - Software and Data Integrity Failures",
            "pattern": re.compile(r"""(?i)(pickle\.loads|yaml\.load\s*\([^,)]*\)|unserialize\s*\(|(?<!\.)\beval\s*\()"""),
            "remediation": "yaml.safe_load() yoki JSON formatidan foydalaning; ishonchsiz ma'lumotlarda eval/pickle ishlatmang.",
        },
        {
            "title": "Hardcoded Credential or Secret Key in Source",
            "category": "Cryptographic / Secret Exposure (SAST)",
            "severity": "High",
            "cvss": 7.5,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-798",
            "owasp": "A07:2021 - Identification and Authentication Failures",
            "pattern": re.compile(r"""(?i)(api_key|secret_key|jwt_secret|password|private_key)\s*=\s*['"][a-zA-Z0-9_\-\.!@#\$%\^&\*]{10,}['"]"""),
            "remediation": "Maxfiy kalitlarni kod ichida emas, Environment Variables (.env / Vault) orqali yuklang.",
        },
        {
            "title": "Potential Server-Side Request Forgery (SSRF) Sink",
            "category": "SSRF (SAST)",
            "severity": "High",
            "cvss": 8.2,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
            "cwe": "CWE-918",
            "owasp": "A10:2021 - Server-Side Request Forgery",
            "pattern": re.compile(r"""(?i)(requests\.(?:get|post|request)|urllib\.request\.urlopen|curl_exec|file_get_contents|http\.Get)\s*\(\s*(?:request\.|req\.|\$_(?:GET|POST|REQUEST)|params\[)"""),
            "remediation": "Foydalanuvchi kiritgan URL manzillarini oq ro'yxat (allowlist) bilan tekshiring va ichki IP (127.0.0.1, 169.254.169.254, RFC1918) manzillarni bloklang.",
        },
        {
            "title": "Potential Local File Inclusion / Path Traversal Sink",
            "category": "LFI / Path Traversal (SAST)",
            "severity": "High",
            "cvss": 7.8,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-22",
            "owasp": "A01:2021 - Broken Access Control",
            "pattern": re.compile(r"""(?i)(send_file|open|include|require|include_once|require_once|readFileSync)\s*\(\s*.*(?:request\.|req\.|\$_(?:GET|POST|REQUEST))"""),
            "remediation": "Fayl yo'llarini os.path.basename() yoki realpath() orqali asosiy katalog ichida ekanligini tekshiring.",
        },
        {
            "title": "Server-Side Template Injection (SSTI) Sink",
            "category": "Injection / SSTI (SAST)",
            "severity": "Critical",
            "cvss": 9.3,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe": "CWE-1336",
            "owasp": "A03:2021 - Injection",
            "pattern": re.compile(r"""(?i)(render_template_string|Template\s*\(\s*(?:request\.|req\.)|Twig_Loader_String)"""),
            "remediation": "Foydalanuvchi kiritmasini shablon kodi sifatida kompilatsiya qilmang; statik shablon fayllariga kontekst o'zgaruvchisi sifatida uzating.",
        },
        {
            "title": "Weak Cryptographic Hash Algorithm (MD5 / SHA1) for Security",
            "category": "Cryptographic Failure (SAST)",
            "severity": "Medium",
            "cvss": 5.3,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "cwe": "CWE-328",
            "owasp": "A02:2021 - Cryptographic Failures",
            "pattern": re.compile(r"""(?i)(hashlib\.(?:md5|sha1)\s*\(|md5\s*\(\s*\$_(?:POST|GET|REQUEST)|sha1\s*\(\s*\$_)"""),
            "remediation": "Parollar uchun Argon2id yoki bcrypt, xeshlar uchun SHA-256 / SHA-3 ishlating.",
        },
        {
            "title": "DOM-Based XSS Sink in Source Code (innerHTML / dangerouslySetInnerHTML)",
            "category": "Cross-Site Scripting (SAST)",
            "severity": "High",
            "cvss": 7.5,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "cwe": "CWE-79",
            "owasp": "A03:2021 - Injection",
            "pattern": re.compile(r"""(?i)(\.(?:innerHTML|outerHTML)\s*=(?!\s*['"`][^$+{<]*['"`]\s*[;,\r\n])|dangerouslySetInnerHTML|document\.write\s*\((?!\s*['"`][^$+{<]*['"`]\s*\))|v-html\s*=|bypassSecurityTrust(?:Html|Script|ResourceUrl))"""),
            "remediation": "innerHTML o'rniga textContent ishlating yoki DOMPurify orqali HTML kiritmani sanitizatsiya qiling.",
        },
        {
            "title": "Disabled TLS Certificate Verification in Application Code",
            "category": "Cryptographic Failure (SAST)",
            "severity": "Medium",
            "cvss": 5.9,
            "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
            "cwe": "CWE-295",
            "owasp": "A02:2021 - Cryptographic Failures",
            "pattern": re.compile(r"""(?i)(InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0))"""),
            "remediation": "Chiquvchi HTTPS ulanishlarda sertifikat tekshiruvini o'chirmang; xususiy CA sertifikat zanjirini yuklang.",
        },
        {
            "title": "Unsafe XML External Entity (XXE) Parser Configuration",
            "category": "XXE / Parser Configuration (SAST)",
            "severity": "High",
            "cvss": 7.5,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-611",
            "owasp": "A05:2021 - Security Misconfiguration",
            "pattern": re.compile(r"""(?i)(resolve_entities\s*=\s*True|LIBXML_NOENT|setFeature\([^)]*disallow-doctype-decl[^)]*false)"""),
            "remediation": "XML parserda tashqi entity (`resolve_entities=False`) va DTD yuklashni o'chiring (`defusedxml` ishlating).",
        },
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
        self.session.proxies.clear()
        if proxy_url.strip():
            self.session.proxies.update({"http": proxy_url.strip(), "https": proxy_url.strip()})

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

    def _audit_http_services(self, project_id: int, http_services: list[dict], log_fn):
        seen_header_sigs: set[tuple[str, str]] = set()
        missing_header_items: list[tuple[str, list[str]]] = []
        srv_disclosure_items: list[tuple[str, str]] = []
        seen_cookie_names: set[str] = set()
        seen_cors_templates: set[tuple[str, str, int]] = set()
        cors_dead_hosts: set[str] = set()
        ordered_svcs = sorted(
            http_services,
            key=lambda s: (1 if (urllib.parse.urlparse(str(s.get("url") or "")).hostname or "").lower().startswith("www.") else 0),
        )
        for svc in ordered_svcs:
            url = svc["url"]
            scode = int(svc.get("status_code") or 0)
            sec = json.loads(svc.get("security_headers_json") or "{}")
            cookies = json.loads(svc.get("cookies_json") or "[]")

            acao = sec.get("Access-Control-Allow-Origin", "")
            acac = sec.get("Access-Control-Allow-Credentials", "").lower()
            if acao == "*" and acac == "true":
                self.db.upsert_finding(
                    project_id, "Agent-2 (VulnAudit)", "Critical CORS Misconfiguration (Wildcard + Credentials)",
                    "CORS / Access Control", "High", 8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                    "CWE-942", "A05:2021 - Security Misconfiguration", url,
                    f"Access-Control-Allow-Origin: {acao} | Allow-Credentials: {acac}",
                    "Server barcha tashqi domenlarga autentifikatsiya ma'lumotlari bilan so'rov yuborishga ruxsat bermoqda.",
                    "Access-Control-Allow-Origin qiymatini faqat ishonchli domenlar oq ro'yxati bilan cheklang.",
                    confidence=QoD.HEADER_CONFIG,
                )
            elif acao == "*" and ("cors_star", svc.get("server", "")) not in seen_header_sigs:
                seen_header_sigs.add(("cors_star", svc.get("server", "")))
                self.db.upsert_finding(
                    project_id, "Agent-2 (VulnAudit)", "Permissive CORS Policy (Access-Control-Allow-Origin: *)",
                    "Security Misconfiguration", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-942", "A05:2021 - Security Misconfiguration", url,
                    "Header: Access-Control-Allow-Origin: *",
                    "Barcha tashqi originlar uchun javoblarni o'qish ruxsat etilgan.",
                    "Agar API ommaviy bo'lmasa, ruxsat berilgan originlarni qat'iy belgilang.",
                    confidence=QoD.HEADER_CONFIG,
                )

            if scode in (301, 302, 303, 307, 308):
                continue

            # Active Dynamic Origin Reflection Probe (deduplicated across identical vhost templates)
            host_only = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].lower()
            cors_tpl = (str(svc.get("server") or ""), str(svc.get("title") or "")[:50], int(svc.get("content_length") or 0) // 2048)
            if cors_tpl not in seen_cors_templates and host_only not in cors_dead_hosts and not self.http_engine.is_host_dead(url):
                seen_cors_templates.add(cors_tpl)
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
                            project_id, "Agent-2 (Active-CORS)", f"[CONFIRMED] Arbitrary CORS Origin Reflection ({url})",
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

            missing_headers = [
                h for h in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options")
                if not sec.get(h)
            ]
            hdr_sig = (svc.get("server", ""), ",".join(missing_headers))
            if missing_headers and hdr_sig not in seen_header_sigs:
                seen_header_sigs.add(hdr_sig)
                missing_header_items.append((url, missing_headers))

            csrf_ck_tokens = ("xsrf-token", "csrftoken", "_csrf", "csrf_token", "csrf-token", "antiforgery")
            analytics_ck_prefixes = (
                "_ym_", "_ga", "_gid", "_gat", "_fbp", "_fbc", "_gcl_", "__utm", "_pk_",
                "mp_", "amplitude_", "cf_clearance", "__cf_bm", "intercom-", "_hj", "_clck", "_clsk",
                "__ddg", "qrator_", "incap_ses_", "visid_incap_", "ak_bmsc", "bm_sz",
                "cachestatus", "x-cache", "lang", "locale", "theme", "currency", "timezone",
                "cookie_consent", "cookieconsent",
            )
            is_https = url.lower().startswith("https://")
            for ck in cookies:
                ck_name = str(ck.get("name") or "session")
                ck_raw = str(ck.get("raw") or "")
                m_jwt = re.search(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)", ck_raw)
                if m_jwt and f"jwt:{ck_name}" not in seen_cookie_names:
                    seen_cookie_names.add(f"jwt:{ck_name}")
                    j_res = self.audit_jwt_token(m_jwt.group(1), asset_url=url)
                    crit_iss = [x for x in j_res.get("issues", []) if x.startswith("CRITICAL")]
                    if crit_iss:
                        self.db.upsert_finding(
                            project_id, "Agent-2 (JWT-Crypto)", f"[CONFIRMED] Weak JWT Cryptographic Posture in '{ck_name}' Cookie",
                            "Cryptographic Failure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            "CWE-347", "A02:2021 - Cryptographic Failures", url,
                            " | ".join(crit_iss),
                            "Sessiya cookie ichidagi JWT token zaif HMAC kalit yoki xavfsiz bo'lmagan algoritm bilan imzolangan.",
                            "Kamida 256-bitli kriptografik tasodifiy kalit yoki RS256/EdDSA asimmetrik imzoga o'ting.",
                            confidence=QoD.ACTIVE_VERIFIED,
                        )
                ck_low = ck_name.lower()
                if ck_low.startswith(analytics_ck_prefixes):
                    continue
                is_csrf_ck = any(ct in ck_low for ct in csrf_ck_tokens)
                needs_flag = (is_https and not ck.get("secure")) if is_csrf_ck else (not ck.get("httponly") or (is_https and not ck.get("secure")))
                if needs_flag and ck_name not in seen_cookie_names:
                    seen_cookie_names.add(ck_name)
                    self.db.upsert_finding(
                        project_id, "Agent-2 (VulnAudit)", f"Insecure Cookie Flags ({ck_name})",
                        "Session Management", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                        "CWE-614", "A07:2021 - Identification and Authentication Failures", url,
                        f"Cookie: {ck.get('raw', '')}",
                        "Session cookie'da HttpOnly yoki Secure bayrog'i o'rnatilmagan.",
                        "Set-Cookie headeriga 'HttpOnly; Secure; SameSite=Strict' atributlarini qo'shing.",
                        confidence=QoD.HEADER_CONFIG,
                    )

            # Server Version Disclosure (exclude generic OS-family IIS 10.0/8.5 banners; consolidate multi-profile)
            srv = str(svc.get("server") or "").strip()
            is_family_only = bool(re.match(r"(?i)^microsoft-iis/(?:10\.0|8\.5)$", srv))
            if srv and not is_family_only and re.search(r"\d+\.\d+", srv) and ("srv_disc", srv) not in seen_header_sigs:
                seen_header_sigs.add(("srv_disc", srv))
                srv_disclosure_items.append((url, srv))

        if srv_disclosure_items:
            first_su, first_sv = srv_disclosure_items[0]
            if len(srv_disclosure_items) == 1:
                sv_title = f"Web Server Version Information Disclosure ({first_sv})"
                sv_ev = f"Server Header: {first_sv}"
            else:
                sv_title = f"Web Server Version Information Disclosure ({len(srv_disclosure_items)} Server Profiles)"
                sv_ev = " | ".join(
                    f"{urllib.parse.urlparse(u_s).netloc or u_s}: {s_v}"
                    for u_s, s_v in srv_disclosure_items[:8]
                )
            self.db.upsert_finding(
                project_id, "Agent-2 (VulnAudit)", sv_title,
                "Information Disclosure", "Low", 3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "CWE-200", "A05:2021 - Security Misconfiguration", first_su,
                sv_ev,
                "Veb-server o'zining aniq versiyasini HTTP javob headerida oshkor qilmoqda.",
                "Nginx da 'server_tokens off;' yoki Apache da 'ServerTokens Prod' sozlamasini yoqing.",
                confidence=QoD.HEADER_CONFIG,
            )

        if missing_header_items:
            first_u, first_mh = missing_header_items[0]
            if len(missing_header_items) == 1:
                mh_title = "Missing HTTP Security Hardening Headers"
                mh_ev = f"Yetishmayotgan headerlar: {', '.join(first_mh)}"
            else:
                mh_title = f"Missing HTTP Security Hardening Headers ({len(missing_header_items)} Service Profiles)"
                mh_ev = " | ".join(
                    f"{urllib.parse.urlparse(u_i).netloc or u_i}: {', '.join(mh_i)}"
                    for u_i, mh_i in missing_header_items[:6]
                )
            self.db.upsert_finding(
                project_id, "Agent-2 (VulnAudit)", mh_title,
                "Security Misconfiguration", "Low", 3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                "CWE-693", "A05:2021 - Security Misconfiguration", first_u,
                mh_ev,
                "Veb-server javobida himoya headerlari (CSP, HSTS, XFO, XCTO) sozlanmagan.",
                "Nginx/Apache yoki ilova darajasida HSTS, CSP, X-Frame-Options: DENY va X-Content-Type-Options: nosniff qo'shing.",
                confidence=QoD.HEADER_CONFIG,
            )
        log_fn(f"  [+] {len(http_services)} ta HTTP servis, Server versiyalari va Active CORS Reflection tekshirildi.")

    def _audit_open_ports(self, project_id: int, ports: list[dict], log_fn, domains: list[dict] | None = None):
        fresh_b = self.db.get_project_bundle(project_id)
        if fresh_b.get("ports"):
            ports = fresh_b["ports"]
        socket_nvt_hp: set[tuple[str, int]] = set()
        for ex_f in fresh_b.get("findings", []):
            if str(ex_f.get("agent") or "") == "Agent-2 (Socket-NVT)":
                a_raw = str(ex_f.get("asset") or "").strip()
                if a_raw.startswith(("http://", "https://")):
                    pu_a = urllib.parse.urlparse(a_raw)
                    if pu_a.hostname and pu_a.port:
                        socket_nvt_hp.add((pu_a.hostname.lower(), int(pu_a.port)))
                else:
                    cl_a = a_raw[:-4] if a_raw.endswith("/udp") else a_raw
                    if ":" in cl_a:
                        ah, ap = cl_a.rsplit(":", 1)
                        if ap.isdigit():
                            socket_nvt_hp.add((ah.strip().lower(), int(ap)))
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

        data_store_ports = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 11211: "Memcached", 27017: "MongoDB", 9200: "Elasticsearch"}
        seen_port_checks: set[tuple[str, str, int, str]] = set()
        ssh_exposed_items: list[tuple[str, int, str, str]] = []
        cleartext_by_proto: dict[str, list[tuple[str, int, str, str]]] = {}

        def _mark(target_k: str, proto_s: str, p_num: int, check_id: str) -> bool:
            key = (target_k, proto_s, p_num, check_id)
            if key in seen_port_checks:
                return False
            seen_port_checks.add(key)
            return True

        for pt in ports:
            pnum = int(pt.get("port") or 0)
            proto = str(pt.get("protocol") or "tcp").lower()
            raw_h = str(pt.get("host") or pt.get("ip") or "").strip().lower()
            pt_ip = str(pt.get("ip") or "").strip()
            if not raw_h or pnum <= 0:
                continue
            dedup_k = non_cdn_dom_ip.get(raw_h, "") or pt_ip or ip_to_primary_dom.get(raw_h, raw_h)
            disp_host = ip_to_primary_dom.get(raw_h, raw_h)
            b_full = " ".join(x for x in (str(pt.get("service") or ""), str(pt.get("version") or ""), str(pt.get("banner") or "")) if x).strip()
            b_low = b_full.lower()

            if proto == "udp" and pnum == 161:
                if _mark(dedup_k, proto, pnum, "udp_snmp"):
                    self.db.upsert_finding(
                        project_id, "Agent-2 (ProtocolAudit)", f"Exposed UDP SNMP Management Service ({disp_host}:161/udp)",
                        "Network Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-284", "A05:2021 - Security Misconfiguration", f"{disp_host}:161/udp",
                        f"Port 161/udp open | Info: {b_full[:160]}",
                        "UDP 161 (SNMP) monitoring xizmati tashqi tarmoq uchun ochiq qoldirilgan.",
                        "SNMP portini tashqi interfeysdan Firewall orqali yoping va SNMPv3 autentifikatsiyasiga o'ting.",
                        confidence=QoD.PROTOCOL_VERIFIED,
                    )
            elif pnum in (22, 1022):
                if _mark(dedup_k, proto, pnum, "ssh_exposed"):
                    ssh_exposed_items.append((disp_host, pnum, proto, b_full[:120]))
                weak_ssh = ("ssh-1.99", "ssh-1.5", "arcfour", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "ssh-dss", "3des-cbc", "hmac-md5")
                if any(wk in b_low for wk in weak_ssh) and _mark(dedup_k, proto, pnum, "ssh_weak_algo"):
                    self.db.upsert_finding(
                        project_id, "Agent-2 (ProtocolAudit)", f"[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm ({disp_host}:{pnum})",
                        "Cryptographic Failure", "Medium", 5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-327", "A02:2021 - Cryptographic Failures", f"{disp_host}:{pnum}",
                        f"SSH Banner / Negotiated Info: {b_full[:160]}",
                        "SSH xizmatida eskirgan protokol yoki zaif shifrlash algoritmi yoqilgan.",
                        "sshd_config ichida zamonaviy Curve25519 KEX va ChaCha20-Poly1305 / AES-GCM shifrlarini qoldiring.",
                        confidence=QoD.PROTOCOL_VERIFIED,
                    )
            elif pnum in data_store_ports:
                if (disp_host, pnum) in socket_nvt_hp or (raw_h, pnum) in socket_nvt_hp:
                    continue
                self._audit_data_store_port(project_id, data_store_ports[pnum], pnum, proto, dedup_k, disp_host, b_full, b_low, _mark)
            else:
                if pnum in (139, 445) and ((disp_host, pnum) in socket_nvt_hp or (raw_h, pnum) in socket_nvt_hp):
                    if _mark(dedup_k, proto, pnum, "mgmt_smb_exposed"):
                        self.db.upsert_finding(
                            project_id, "Agent-2 (NetworkAudit)", f"Exposed Critical Management / SMB Port ({disp_host}:{pnum})",
                            "Network Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            "CWE-284", "A05:2021 - Security Misconfiguration", f"{disp_host}:{pnum}",
                            f"Port {pnum}/{proto} open | Service: {b_full[:160]}",
                            "SMB/RDP/VNC boshqaruv porti tashqi internet uchun ochiq qoldirilgan.",
                            "Ushbu portni tashqi interfeysdan Firewall orqali yoping (faqat VPN orqali ruxsat bering).",
                            confidence=QoD.HEADER_CONFIG,
                        )
                    continue
                self._audit_legacy_and_infra_port(project_id, pnum, proto, dedup_k, disp_host, b_full, b_low, _mark, cleartext_by_proto)

        if len(ssh_exposed_items) == 1:
            dh, pn, pr, bf = ssh_exposed_items[0]
            self.db.upsert_finding(
                project_id, "Agent-2 (NetworkAudit)", f"Publicly Exposed SSH Service ({dh}:{pn})",
                "Network Exposure", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "CWE-284", "A05:2021 - Security Misconfiguration", f"{dh}:{pn}",
                f"Port {pn}/{pr} open | Service: {bf}",
                "SSH boshqaruv porti tashqi internet uchun ochiq qoldirilgan.",
                "SSH portini faqat VPN yoki Firewall allowlist uchun oching va PasswordAuthentication ni o'chiring.",
                confidence=QoD.HEADER_CONFIG,
            )
        elif len(ssh_exposed_items) > 1:
            dh0, pn0, _, bf0 = ssh_exposed_items[0]
            hosts_s = ", ".join(f"{dh}:{pn}" for dh, pn, _, _ in ssh_exposed_items[:10])
            self.db.upsert_finding(
                project_id, "Agent-2 (NetworkAudit)", f"Publicly Exposed SSH Service ({len(ssh_exposed_items)} Cluster Hosts)",
                "Network Exposure", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "CWE-284", "A05:2021 - Security Misconfiguration", f"{dh0}:{pn0}",
                f"Exposed SSH Hosts ({len(ssh_exposed_items)}): {hosts_s} | Sample: {bf0}",
                "Bir nechta serverlarda SSH boshqaruv porti tashqi internet uchun ochiq qoldirilgan.",
                "SSH portini faqat VPN yoki Bastion Firewall allowlist uchun oching va PasswordAuthentication ni o'chiring.",
                confidence=QoD.HEADER_CONFIG,
            )

        for pr_name, c_items in cleartext_by_proto.items():
            dh0, pn0, pr0, bf0 = c_items[0]
            if len(c_items) == 1:
                c_title = f"Cleartext Legacy Service Exposed ({pr_name} on {dh0}:{pn0})"
                c_ev = f"Port {pn0}/{pr0} ({pr_name}) open | Banner: {bf0}"
            else:
                hosts_s = ", ".join(f"{dh}:{pn}" for dh, pn, _, _ in c_items[:10])
                c_title = f"Cleartext Legacy Service Exposed ({pr_name} Across {len(c_items)} Hosts)"
                c_ev = f"Affected Hosts ({len(c_items)}): {hosts_s} | Sample Banner: {bf0}"
            self.db.upsert_finding(
                project_id, "Agent-2 (ProtocolAudit)", c_title,
                "Cleartext Transmission / Network Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "CWE-319", "A02:2021 - Cryptographic Failures", f"{dh0}:{pn0}",
                c_ev,
                f"Shifrlanmagan {pr_name} protokoli tashqi tarmoq uchun ochiq qoldirilgan.",
                f"{pr_name} o'rniga SFTP/SSH ishlating va portni tashqi interfeysdan Firewall orqali yoping.",
                confidence=QoD.PROTOCOL_VERIFIED,
            )

    def _audit_data_store_port(self, project_id: int, ds_name: str, pnum: int, proto: str, dedup_k: str, disp_host: str, b_full: str, b_low: str, _mark):
        unauth_markers = ("redis_version:", '"cluster_name"', "stat pid", "mongodb server information", "authentication: disabled")
        if any(um in b_low for um in unauth_markers):
            if _mark(dedup_k, proto, pnum, "ds_unauth"):
                self.db.upsert_finding(
                    project_id, "Agent-2 (ProtocolAudit)", f"[CONFIRMED] Unauthenticated Backend Data Store Access ({ds_name} on {disp_host}:{pnum})",
                    "Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    "CWE-306", "A05:2021 - Security Misconfiguration", f"{disp_host}:{pnum}",
                    f"Port {pnum}/{proto} ({ds_name}) unauthenticated metadata: {b_full[:160]}",
                    f"{ds_name} ma'lumotlar ombori autentifikatsiyasiz tizim ma'lumotlarini qaytarmoqda.",
                    f"{ds_name} xizmatida kuchli parol/ACL yoqing va portni faqat `127.0.0.1` / ichki VPC ga bog'lang.",
                    confidence=QoD.ACTIVE_VERIFIED,
                )
        elif _mark(dedup_k, proto, pnum, "ds_exposed"):
            self.db.upsert_finding(
                project_id, "Agent-2 (ProtocolAudit)", f"Exposed Backend Data Store Port ({ds_name} on {disp_host}:{pnum})",
                "Database / Cache Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                "CWE-284", "A05:2021 - Security Misconfiguration", f"{disp_host}:{pnum}",
                f"Port {pnum}/{proto} ({ds_name}) open | Banner: {b_full[:160]}",
                f"{ds_name} ma'lumotlar ombori porti tashqi tarmoq interfeysida ochiq qoldirilgan.",
                f"{ds_name} xizmatini `127.0.0.1` / ichki VPC ga bog'lang, kuchli autentifikatsiya va TLS yoqing.",
                confidence=QoD.PROTOCOL_VERIFIED,
            )


    def _audit_legacy_and_infra_port(self, project_id: int, pnum: int, proto: str, dedup_k: str, disp_host: str, b_full: str, b_low: str, _mark, cleartext_by_proto: dict | None = None):
        legacy_cleartext_ports = {21: "FTP", 23: "Telnet", 873: "Rsync"}
        if pnum in legacy_cleartext_ports:
            pr_name = legacy_cleartext_ports[pnum]
            if pnum == 21 and ("anonymous ftp login allowed" in b_low or ("ftp-anon" in b_low and "allowed" in b_low) or "230 anonymous" in b_low):
                if _mark(dedup_k, proto, pnum, "ftp_anon"):
                    self.db.upsert_finding(
                        project_id, "Agent-2 (ProtocolAudit)", f"[CONFIRMED] Anonymous FTP Access Enabled ({disp_host}:21)",
                        "Authentication Bypass", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        "CWE-287", "A07:2021 - Identification and Authentication Failures", f"{disp_host}:21",
                        f"FTP Banner / NSE: {b_full[:160]}",
                        "FTP serverda parolsiz anonim kirish (Anonymous Login) yoqib qo'yilgan.",
                        "FTP konfiguratsiyasida `anonymous_enable=NO` o'rnating va SFTP ga o'ting.",
                        confidence=QoD.ACTIVE_VERIFIED,
                    )
            if _mark(dedup_k, proto, pnum, "cleartext_legacy"):
                if cleartext_by_proto is not None:
                    cleartext_by_proto.setdefault(pr_name, []).append((disp_host, pnum, proto, b_full[:140]))
                else:
                    self.db.upsert_finding(
                        project_id, "Agent-2 (ProtocolAudit)", f"Cleartext Legacy Service Exposed ({pr_name} on {disp_host}:{pnum})",
                        "Cleartext Transmission / Network Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-319", "A02:2021 - Cryptographic Failures", f"{disp_host}:{pnum}",
                        f"Port {pnum}/{proto} ({pr_name}) open | Banner: {b_full[:160]}",
                        f"Shifrlanmagan {pr_name} protokoli tashqi tarmoq uchun ochiq qoldirilgan.",
                        f"{pr_name} o'rniga SFTP/SSH ishlating va portni tashqi interfeysdan Firewall orqali yoping.",
                        confidence=QoD.PROTOCOL_VERIFIED,
                    )
        elif pnum in (25, 465, 587):
            if pnum in (25, 587) and ("open relay" in b_low or ("vrfy" in b_low and "250 " in b_low)) and _mark(dedup_k, proto, pnum, "smtp_relay_vrfy"):
                self.db.upsert_finding(
                    project_id, "Agent-2 (ProtocolAudit)", f"[CONFIRMED] Permissive SMTP VRFY / Relay Configuration ({disp_host}:{pnum})",
                    "SMTP Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", f"{disp_host}:{pnum}",
                    f"SMTP Info: {b_full[:160]}",
                    "Pochta serverida VRFY foydalanuvchi tekshiruvi yoki ochiq relay konfiguratsiyasi aniqlandi.",
                    "Postfix/Exim da `disable_vrfy_command = yes` va qat'iy `mynetworks` cheklovini o'rnating.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
            if pnum in (25, 587) and ("auth plain" in b_low or "auth login" in b_low) and "starttls" not in b_low and _mark(dedup_k, proto, pnum, "smtp_no_starttls"):
                self.db.upsert_finding(
                    project_id, "Agent-2 (ProtocolAudit)", f"[CONFIRMED] SMTP Cleartext Auth Advertised Without STARTTLS ({disp_host}:{pnum})",
                    "Cleartext Transmission", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-319", "A02:2021 - Cryptographic Failures", f"{disp_host}:{pnum}",
                    f"SMTP Capabilities: {b_full[:160]}",
                    "SMTP serveri STARTTLS shifrlashsiz ochiq matnda AUTH PLAIN/LOGIN e'lon qilmoqda.",
                    "`smtpd_tls_auth_only = yes` sozlamasini yoqing.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
        elif pnum == 53 and ("axfr" in b_low or "recursion enabled" in b_low or "open resolver" in b_low) and _mark(dedup_k, proto, pnum, "dns_posture"):
            self.db.upsert_finding(
                project_id, "Agent-2 (ProtocolAudit)", f"[CONFIRMED] Permissive DNS Zone Transfer / Open Recursion ({disp_host}:53/{proto})",
                "DNS Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "CWE-200", "A05:2021 - Security Misconfiguration", f"{disp_host}:53/{proto}",
                f"DNS Service Info: {b_full[:160]}",
                "DNS xizmatida ochiq rekursiya yoki ruxsatsiz zona uzatish (AXFR) belgisi aniqlandi.",
                "`allow-recursion` va `allow-transfer` ro'yxatlarini faqat ichki/ikkilamchi serverlar bilan cheklang.",
                confidence=QoD.PROTOCOL_VERIFIED,
            )
        elif pnum in (137, 139, 445, 3389, 5900):
            if _mark(dedup_k, proto, pnum, "mgmt_smb_exposed"):
                self.db.upsert_finding(
                    project_id, "Agent-2 (NetworkAudit)", f"Exposed Critical Management / SMB Port ({disp_host}:{pnum})",
                    "Network Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-284", "A05:2021 - Security Misconfiguration", f"{disp_host}:{pnum}",
                    f"Port {pnum}/{proto} open | Service: {b_full[:160]}",
                    "SMB/RDP/VNC boshqaruv porti tashqi internet uchun ochiq qoldirilgan.",
                    "Ushbu portni tashqi interfeysdan Firewall orqali yoping (faqat VPN orqali ruxsat bering).",
                    confidence=QoD.HEADER_CONFIG,
                )
            if pnum in (139, 445) and any(sk in b_low for sk in ("signing:false", "message signing enabled but not required", "smbv1", "nt lm 0.12")) and _mark(dedup_k, proto, pnum, "smb_signing_weak"):
                self.db.upsert_finding(
                    project_id, "Agent-2 (ProtocolAudit)", f"[CONFIRMED] SMB Signing Not Required or Legacy SMBv1 ({disp_host}:{pnum})",
                    "Network Protocol Misconfiguration", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    "CWE-300", "A05:2021 - Security Misconfiguration", f"{disp_host}:{pnum}",
                    f"SMB Protocol Info: {b_full[:160]}",
                    "SMB xizmatida raqamli imzo (Signing) majburiy emas yoki eskirgan SMBv1 yoqilgan.",
                    "`server signing = mandatory` o'rnating va SMBv1 protokolini o'chiring.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )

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
                    grouped[sig] = {"adv": adv, "primary_asset": url, "vhosts": [raw_h], "banner": combined.replace("\n", " | ")[:120], "is_port": False}
                elif raw_h not in grouped[sig]["vhosts"]:
                    grouped[sig]["vhosts"].append(raw_h)

        for pt in ports:
            raw_h = str(pt.get("host") or pt.get("ip") or "").lower()
            pt_ip = str(pt.get("ip") or "").strip()
            dedup_host = non_cdn_dom_ip.get(raw_h, "") or pt_ip or ip_to_primary_dom.get(raw_h, raw_h)
            disp_host = ip_to_primary_dom.get(raw_h, raw_h)
            pnum = int(pt.get("port") or 0)
            combined = "\n".join(x for x in (str(pt.get("service") or ""), str(pt.get("version") or ""), str(pt.get("banner") or "")) if x)
            if kb is not None:
                for cpe_item in extract_cpe_inventory(combined):
                    kb.add_fact("CPE/inventory", cpe_item)
                for rs_row in fast_rust_consolidate_cpe(combined):
                    if isinstance(rs_row, dict) and rs_row.get("cpe23"):
                        kb.add_fact("CPE/inventory", str(rs_row["cpe23"]))
            for adv in match_version_advisories(combined, host_os_hint=host_os_map.get(dedup_host, "")):
                sig = (dedup_host, adv["cve"])
                if sig not in grouped:
                    grouped[sig] = {"adv": adv, "primary_asset": f"{disp_host}:{pnum}", "vhosts": [disp_host], "banner": combined.replace("\n", " | ")[:120], "is_port": True}
                elif disp_host not in grouped[sig]["vhosts"]:
                    grouped[sig]["vhosts"].append(disp_host)

        # Consolidate identical CVEs across multi-node clusters while preserving all affected hosts
        by_cve: dict[str, dict] = {}
        distro_pkg_prods = {"openssh", "exim", "apache", "apache_http_server", "nginx", "postfix", "dovecot", "proftpd", "vsftpd", "mariadb", "postgresql", "php"}
        for (dedup_h, cve_id), item in grouped.items():
            adv = item["adv"]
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
                }
            else:
                for vh in item["vhosts"]:
                    if vh not in by_cve[cve_id]["vhosts"]:
                        by_cve[cve_id]["vhosts"].append(vh)
                if is_bp:
                    by_cve[cve_id]["is_bp"] = True
        for item_c in by_cve.values():
            vh_set = set(item_c["vhosts"])
            item_c["vhosts"] = [vh for vh in item_c["vhosts"] if not (vh.startswith("www.") and vh[4:] in vh_set)] or item_c["vhosts"]

        for cve_id, item in by_cve.items():
            adv = item["adv"]
            vhosts = item["vhosts"]
            if kb is not None:
                kb.add_fact("CVE/detected", cve_id)
            bp_note = " [OS Distro Backport Possible — verify dpkg/rpm patch level]" if item["is_bp"] else ""
            vh_note = f" | Shared Origin VHosts ({len(vhosts)}): {', '.join(vhosts[:8])}" if len(vhosts) > 1 else ""
            conf_qod = QoD.HEURISTIC if item["is_bp"] else QoD.BANNER_CVE
            src_lbl = "Tarmoq porti" if item["is_port"] else "HTTP servis"
            host_sfx = f" ({len(vhosts)} Hosts)" if len(vhosts) > 1 else ""
            self.db.upsert_finding(
                project_id, "Agent-2 (CVE-Engine)", f"{adv['title']}{host_sfx} [{cve_id}]",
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
        seen_tls: set[str] = set()
        for svc in http_services:
            url = svc.get("url", "")
            host_k = (urllib.parse.urlparse(url).hostname or url).lower()
            tls = json.loads(svc.get("tls_json") or "{}")
            hdrs = {str(k).lower(): str(v) for k, v in json.loads(svc.get("headers_json") or "{}").items()}
            proto_ver = str(tls.get("protocol") or tls.get("version") or "").strip()
            cipher_s = str(tls.get("cipher") or "").strip()
            if proto_ver and proto_ver.upper() in ("SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1") and host_k not in seen_tls:
                seen_tls.add(host_k)
                self.db.upsert_finding(
                    project_id, "Agent-2 (TLS-Audit)", f"[CONFIRMED] Deprecated TLS Protocol Negotiated ({proto_ver})",
                    "Cryptographic Failure", "Medium", 6.5, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    "CWE-326", "A02:2021 - Cryptographic Failures", url,
                    f"Negotiated TLS Version: {proto_ver}",
                    "Server eskirgan TLSv1.0/TLSv1.1 yoki SSL protokolini qo'llab-quvvatlamoqda.",
                    "Faqat TLSv1.2 va TLSv1.3 protokollarini qoldiring (`ssl_protocols TLSv1.2 TLSv1.3;`).",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
            if cipher_s and any(wc in cipher_s.upper() for wc in ("RC4", "3DES", "DES-CBC3", "NULL", "EXPORT")) and f"cip:{host_k}" not in seen_tls:
                seen_tls.add(f"cip:{host_k}")
                self.db.upsert_finding(
                    project_id, "Agent-2 (TLS-Audit)", f"[CONFIRMED] Weak TLS Cipher Suite Negotiated ({cipher_s})",
                    "Cryptographic Failure", "Medium", 5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-327", "A02:2021 - Cryptographic Failures", url,
                    f"Negotiated Cipher: {cipher_s} ({proto_ver})",
                    "TLS seansida kriptografik jihatdan eskirgan RC4/3DES/NULL shifr oilasi tanlandi.",
                    "Serverda faqat AEAD (AES-GCM, ChaCha20-Poly1305) shifrlar to'plamini qoldiring.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
            acao = hdrs.get("access-control-allow-origin", "")
            vary = hdrs.get("vary", "")
            if acao and acao != "*" and "origin" not in vary.lower():
                self.db.upsert_finding(
                    project_id, "Agent-2 (Cache-Audit)", "Dynamic CORS Header Without 'Vary: Origin' Cache Isolation",
                    "Cache & CORS Misconfiguration", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    "CWE-525", "A05:2021 - Security Misconfiguration", url,
                    f"Access-Control-Allow-Origin: {acao} | Vary: {vary or '(missing)'}",
                    "Dinamik ACAO sarlavhasi qaytarilganda 'Vary: Origin' ko'rsatilmagan — kesh noto'g'ri Origin javobini saqlab qolishi mumkin.",
                    "Dinamik CORS javoblariga har doim 'Vary: Origin' sarlavhasini qo'shing.",
                    confidence=QoD.HEADER_CONFIG,
                )
            pna = hdrs.get("access-control-allow-private-network", "").lower()
            if pna == "true" and acao in ("*", "null") and f"pna:{host_k}" not in seen_tls:
                seen_tls.add(f"pna:{host_k}")
                self.db.upsert_finding(
                    project_id, "Agent-2 (CORS-PNA)", f"Permissive Private Network Access CORS Header ({host_k})",
                    "CORS / Private Network Exposure", "High", 7.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    "CWE-942", "A05:2021 - Security Misconfiguration", url,
                    f"Access-Control-Allow-Private-Network: true with ACAO: {acao}",
                    "Tashqi veb-sahifalarga foydalanuvchi brauzeri orqali lokal/ichki tarmoq resursiga murojaat qilishga ruxsat berilgan.",
                    "`Access-Control-Allow-Private-Network` sarlavhasini faqat aniq ichki korporativ Origin bilan cheklang.",
                    confidence=QoD.HEADER_CONFIG,
                )
            xfo_val = hdrs.get("x-frame-options", "").upper()
            if "ALLOWALL" in xfo_val and f"xfo:{host_k}" not in seen_tls:
                seen_tls.add(f"xfo:{host_k}")
                self.db.upsert_finding(
                    project_id, "Agent-2 (Header-Audit)", f"Explicitly Disabled Clickjacking Protection (X-Frame-Options: ALLOWALL on {host_k})",
                    "UI Redressing / Clickjacking", "Medium", 4.7, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                    "CWE-1021", "A05:2021 - Security Misconfiguration", url,
                    f"X-Frame-Options: {xfo_val}",
                    "Ilova `X-Frame-Options: ALLOWALL` orqali har qanday uchinchi tomon iframe ichida ochilishga ochiq ruxsat bermoqda.",
                    "`X-Frame-Options: SAMEORIGIN` yoki `CSP: frame-ancestors 'self'` o'rnating.",
                    confidence=QoD.HEADER_CONFIG,
                )
            not_after = str(tls.get("notAfter") or "").strip()
            if not_after and f"exp:{host_k}" not in seen_tls:
                try:
                    import datetime as _dt
                    exp_dt = _dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
                    days_rem = (exp_dt - _dt.datetime.now(_dt.timezone.utc)).days
                    if days_rem < 0:
                        seen_tls.add(f"exp:{host_k}")
                        self.db.upsert_finding(
                            project_id, "Agent-2 (TLS-Audit)", f"[CONFIRMED] Expired X.509 TLS Certificate ({host_k})",
                            "Cryptographic / Certificate Misconfiguration", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                            "CWE-298", "A02:2021 - Cryptographic Failures", url,
                            f"Certificate notAfter: {not_after} (expired {-days_rem} days ago)",
                            "Xizmatning X.509 TLS sertifikati amal qilish muddati tugagan.",
                            "ACME/Certbot avtomatik yangilash xizmatini sozlang va sertifikatni yangilang.",
                            confidence=QoD.PROTOCOL_VERIFIED,
                        )
                except Exception:
                    pass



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

        sink_bundles: list[tuple[str, str, list[str]]] = []
        secret_bundles: list[tuple[str, str, list[str]]] = []
        seen_js_fnames: set[str] = set()
        for js in js_assets:
            js_u = str(js.get("js_url") or "")
            fname = js_u.split("/")[-1].split("?")[0] or js_u
            if fname in seen_js_fnames:
                continue
            seen_js_fnames.add(fname)
            sinks = json.loads(js.get("sinks_json") or "[]")
            secrets = json.loads(js.get("secrets_hints_json") or "[]")
            if sinks:
                sink_bundles.append((fname, js_u, sinks))
            if secrets:
                secret_bundles.append((fname, js_u, secrets))

        if len(sink_bundles) == 1:
            fname, js_u, sinks = sink_bundles[0]
            self.db.upsert_finding(
                project_id, "Agent-2 (JS-Auditor)", f"DOM XSS Sink in {fname}",
                "Cross-Site Scripting (DOM Review)", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "CWE-79", "A03:2021 - Injection", js_u,
                f"Topilgan xavfli DOM sinklar: {', '.join(sinks)}",
                "JavaScript faylda ma'lumotlarni DOM ga xavfsiz tozalashsiz yozishi mumkin bo'lgan metodlar ishlatilgan.",
                "innerHTML/document.write o'rniga textContent ishlating yoki DOMPurify orqali sanitizatsiya qiling.",
                confidence=QoD.STATIC_SAST,
            )
        elif len(sink_bundles) > 1:
            ev_parts = [f"{fn} ({', '.join(sk[:4])})" for fn, _, sk in sink_bundles[:10]]
            self.db.upsert_finding(
                project_id, "Agent-2 (JS-Auditor)", f"DOM XSS Sinks Identified Across {len(sink_bundles)} JS Bundles",
                "Cross-Site Scripting (DOM Review)", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "CWE-79", "A03:2021 - Injection", sink_bundles[0][1],
                f"Topilgan JS paketlar ({len(sink_bundles)}): {' | '.join(ev_parts)}",
                "Bir nechta JavaScript paketlarda ma'lumotlarni DOM ga xavfsiz tozalashsiz yozishi mumkin bo'lgan metodlar aniqlandi.",
                "innerHTML/document.write/dangerouslySetInnerHTML o'rniga textContent ishlating yoki DOMPurify orqali sanitizatsiya qiling.",
                confidence=QoD.STATIC_SAST,
            )

        existing_sec_tokens: set[str] = set()
        for ex_f in self.db.get_project_bundle(project_id).get("findings", []):
            if "secret" in str(ex_f.get("category", "")).lower() or "api key" in str(ex_f.get("title", "")).lower():
                for tok in re.findall(r"[A-Za-z0-9_\-]{20,}", str(ex_f.get("evidence", ""))):
                    existing_sec_tokens.add(tok[:48])

        filtered_secret_bundles = []
        for fn, js_u, secrets in secret_bundles:
            novel_s = [s for s in secrets if not any(tok[:48] in existing_sec_tokens for tok in re.findall(r"[A-Za-z0-9_\-]{20,}", str(s)))]
            if novel_s:
                filtered_secret_bundles.append((fn, js_u, novel_s))
        secret_bundles = filtered_secret_bundles

        if len(secret_bundles) == 1:
            fname, js_u, secrets = secret_bundles[0]
            self.db.upsert_finding(
                project_id, "Agent-2 (JS-Auditor)", f"Sensitive Config / API Key Pattern in {fname}",
                "Sensitive Data Exposure in JS", "Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "CWE-312", "A02:2021 - Cryptographic Failures", js_u,
                f"Topilgan kalit/konfiguratsiya satrlari: {', '.join(secrets[:5])}",
                "Mijozga yuklanadigan JS bundle ichida API baseURL, token yoki konfiguratsiya kalitlari aniqlandi.",
                "JS bundle ichida maxfiy tokenlar yo'qligini tekshiring va ularni backend proksi orqali yashiring.",
                confidence=QoD.STATIC_SAST,
            )
        elif len(secret_bundles) > 1:
            ev_parts = [f"{fn} ({', '.join(sc[:3])})" for fn, _, sc in secret_bundles[:8]]
            self.db.upsert_finding(
                project_id, "Agent-2 (JS-Auditor)", f"Sensitive Config / API Key Patterns Across {len(secret_bundles)} JS Bundles",
                "Sensitive Data Exposure in JS", "Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "CWE-312", "A02:2021 - Cryptographic Failures", secret_bundles[0][1],
                f"Topilgan JS paketlar ({len(secret_bundles)}): {' | '.join(ev_parts)}",
                "Mijozga yuklanadigan bir nechta JS bundle ichida API baseURL, token yoki konfiguratsiya kalitlari aniqlandi.",
                "JS bundle ichida maxfiy tokenlar yo'qligini tekshiring va ularni backend proksi orqali yashiring.",
                confidence=QoD.STATIC_SAST,
            )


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
                        project_id, "Agent-2 (WhiteBox-SAST)", r_title,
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
                                project_id, "Agent-2 (WhiteBox-SAST)", r_title,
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

    _DEBUG_TRACE_SIGNATURES: tuple[tuple[str, str, str], ...] = (
        ("Python Stack Trace", "Traceback (most recent call last):", "Medium"),
        ("Django DEBUG=True Mode", "You're seeing this error because you have <code>DEBUG = True", "High"),
        ("Laravel Debug / Ignition", "Whoops, looks like something went wrong", "Medium"),
        ("Spring Boot Whitelabel Error", "<h1>Whitelabel Error Page</h1>", "Low"),
        ("PHP Uncaught Fatal Error", "Fatal error: Uncaught ", "Medium"),
        ("Database Driver Error", "SQLSTATE[", "High"),
        ("PostgreSQL Driver Warning", "pg_query(): Query failed:", "High"),
        ("MySQL Driver Warning", "You have an error in your SQL syntax", "High"),
        ("Oracle Database Error", "ORA-01756:", "High"),
        ("ASP.NET Detailed Error", "Server Error in '/' Application", "Medium"),
    )

    def _inspect_verbose_debug_trace(self, project_id: int, url: str, host_k: str, status_code: int, body_text: str, seen_debug: set[tuple[str, str]], log_fn) -> None:
        if not body_text:
            return
        sample = body_text[:65536]
        for label, marker, sev in self._DEBUG_TRACE_SIGNATURES:
            if marker in sample and (host_k, label) not in seen_debug:
                seen_debug.add((host_k, label))
                cvss_v = 7.5 if sev == "High" else (5.3 if sev == "Medium" else 3.7)
                self.db.upsert_finding(
                    project_id, "Agent-2 (Debug-Audit)", f"[CONFIRMED] Verbose {label} Disclosed ({host_k})",
                    "Information Disclosure / Debug Mode", sev, cvss_v, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-209", "A05:2021 - Security Misconfiguration", url,
                    f"HTTP {status_code} matched signature '{marker[:50]}' on {url}",
                    f"Server javobida ochiq {label} ma'lumotlari foydalanuvchiga qaytarilmoqda.",
                    "Production muhitida DEBUG rejimini o'chiring va ichki xatoliklarni umumiy xabar bilan yashiring.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
                log_fn(f"  [CONFIRMED DEBUG TRACE] {url} -> {label}")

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
        }

    def _store_native_dast_findings(self, project_id: int, findings: list[dict], log_fn) -> None:
        for f in findings:
            if not isinstance(f, dict) or not f.get("title"):
                continue
            qod_v = max(50, min(99, int(f.get("qod") or 95)))
            self.db.upsert_finding(
                project_id,
                str(f.get("agent") or "Agent-2 (Differential-Verifier)"),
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
                return
        seen_xfh_hosts: set[str] = set()
        xfh_probe = "diag-host.spectre.invalid"
        xfh_attr_re = re.compile(r'(?i)(?:href|src|action|content)\s*=\s*["\'][^"\']*' + re.escape(xfh_probe))

        for svc in http_services[:10]:
            url = svc["url"]
            if self.http_engine.is_host_dead(url):
                continue
            host_k = (urllib.parse.urlparse(url).hostname or "").lower()
            try:
                r_opt = self.http_engine.request("OPTIONS", url, allow_redirects=False)
                allow_hdr = (r_opt.headers.get("Allow") or r_opt.headers.get("Public") or "").upper()
                allowed_set = {x.strip() for x in allow_hdr.split(",") if x.strip()}
                risky = [m for m in ("PUT", "DELETE", "TRACE") if m in allowed_set]
                if risky:
                    self.db.upsert_finding(
                        project_id, "Agent-2 (Method-Audit)", f"Unsafe HTTP Methods Advertised ({', '.join(risky)})",
                        "HTTP Protocol Configuration", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        "CWE-749", "A05:2021 - Security Misconfiguration", url,
                        f"OPTIONS Allow Header: {allow_hdr}",
                        "Veb-server root yo'lida xavfli HTTP metodlar (PUT/DELETE/TRACE) ruxsat etilgan sifatida e'lon qilingan.",
                        "Veb-serverda keraksiz PUT, DELETE va TRACE metodlarini o'chiring.",
                        confidence=QoD.HEADER_CONFIG,
                    )
            except Exception:
                pass

            if host_k and host_k not in seen_xfh_hosts and not self.http_engine.is_host_dead(url):
                seen_xfh_hosts.add(host_k)
                try:
                    r_xfh = self.http_engine.request("GET", url, headers={"X-Forwarded-Host": xfh_probe}, allow_redirects=False)
                    loc_h = (urllib.parse.urlparse(r_xfh.headers.get("Location", "")).hostname or "").lower()
                    ctype_x = r_xfh.headers.get("Content-Type", "").lower()
                    in_redir = r_xfh.status_code in (301, 302, 303, 307, 308) and loc_h == xfh_probe
                    in_attr = r_xfh.status_code == 200 and "text/html" in ctype_x and bool(xfh_attr_re.search((r_xfh.text or "")[:65536]))
                    if in_redir or in_attr:
                        vec_desc = f"Location: {r_xfh.headers.get('Location', '')}" if in_redir else "HTML link attribute (href/src/action/content)"
                        self.db.upsert_finding(
                            project_id, "Agent-2 (Header-Verifier)", f"[CONFIRMED] Unvalidated X-Forwarded-Host Link/Redirect Generation ({host_k})",
                            "Host Header / Cache Poisoning Risk", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                            "CWE-346", "A05:2021 - Security Misconfiguration", url,
                            f"Sent X-Forwarded-Host: {xfh_probe} -> Reflected in {vec_desc} (HTTP {r_xfh.status_code})",
                            "Ilova tekshirilmagan X-Forwarded-Host sarlavhasidan mutlaq havola yoki yo'naltirish manzili yasashda foydalanmoqda.",
                            "Reverse-proxy da X-Forwarded-Host sarlavhasini qat'iy asosiy domen bilan qayta yozing va ALLOWED_HOSTS oq ro'yxatini yoqing.",
                            confidence=QoD.PROTOCOL_VERIFIED,
                        )
                        log_fn(f"  [CONFIRMED XFH] {url} -> {vec_desc}")
                except Exception:
                    pass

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
        redir_params = {"url", "redirect", "redirect_uri", "next", "return", "returnurl", "return_to", "goto", "dest", "destination", "continue"}
        seen_auth_cache_hosts: set[str] = set()
        seen_debug_hosts: set[tuple[str, str]] = set()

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
                return

        form_defaults_by_host: dict[str, dict[str, str]] = {}
        per_host_counts: dict[str, int] = {}
        for ep in cand_eps[:35]:
            if self._is_aborted(project_id):
                return
            raw_u = ep["url"]
            u = raw_u.replace("{param}", "1")
            if self.http_engine.is_host_dead(u):
                continue
            params = json.loads(ep.get("params_json") or "[]")
            if not params and "{param}" in raw_u:
                params = ["id"]
            if not params:
                continue
            method_ep = str(ep.get("method") or "GET").upper()
            is_api_ep = str(ep.get("category") or "") == "api_endpoint"
            p_parsed = urllib.parse.urlparse(u)
            host_k = (p_parsed.hostname or "").lower()
            if per_host_counts.get(host_k, 0) >= 8:
                continue
            per_host_counts[host_k] = per_host_counts.get(host_k, 0) + 1
            origin_u = f"{p_parsed.scheme}://{p_parsed.netloc}/"

            form_defaults: dict[str, str] = {}
            if method_ep in ("POST", "PUT", "PATCH") and not is_api_ep and host_k:
                if host_k not in form_defaults_by_host:
                    try:
                        r_frm = self.http_engine.request("GET", origin_u, headers=self.role_a_headers or None, allow_redirects=True)
                        form_defaults_by_host[host_k] = self._extract_hidden_form_defaults(r_frm.text or "")
                    except Exception:
                        form_defaults_by_host[host_k] = {}
                form_defaults = form_defaults_by_host.get(host_k, {})

            base_text = ""
            base_loc = ""
            try:
                if method_ep in ("POST", "PUT", "PATCH"):
                    base_payload = dict(form_defaults)
                    for pk in params[:6]:
                        base_payload[pk] = "spectrebase1"
                    if is_api_ep:
                        r_base = self.http_engine.request(method_ep, u, json=base_payload, headers=self.role_a_headers or None, allow_redirects=False)
                    else:
                        r_base = self.http_engine.request(method_ep, u, data=base_payload, headers=self.role_a_headers or None, allow_redirects=False)
                else:
                    r_base = self.http_engine.request("GET", u, headers=self.role_a_headers or None, allow_redirects=False)
                base_text = r_base.text or ""
                self._inspect_verbose_debug_trace(project_id, u, host_k, r_base.status_code, base_text, seen_debug_hosts, log_fn)
                if r_base.status_code >= 500:
                    continue
                base_loc = r_base.headers.get("Location", "")
                base_ctype = r_base.headers.get("Content-Type", "").lower()
                if self.role_a_headers and r_base.status_code == 200 and "application/json" in base_ctype and host_k not in seen_auth_cache_hosts:
                    cc_hdr = r_base.headers.get("Cache-Control", "").lower()
                    if "no-store" not in cc_hdr and "private" not in cc_hdr and len(base_text) > 25:
                        seen_auth_cache_hosts.add(host_k)
                        self.db.upsert_finding(
                            project_id, "Agent-2 (Cache-Audit)", f"Authenticated API Response Missing 'Cache-Control: no-store' ({host_k})",
                            "Cache Control Misconfiguration", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
                            "CWE-524", "A05:2021 - Security Misconfiguration", u,
                            f"Authenticated JSON 200 OK | Cache-Control: {r_base.headers.get('Cache-Control') or '(missing)'}",
                            "Avtorizatsiyalangan JSON API javobida 'Cache-Control: no-store' ko'rsatilmagan.",
                            "Maxfiy API javoblariga 'Cache-Control: no-store, private' sarlavhasini qo'shing.",
                            confidence=QoD.HEADER_CONFIG,
                        )
            except Exception:
                continue

            if method_ep in ("POST", "PUT", "PATCH"):
                try:
                    diag_body = {pk: ('sp7x"<>' if i == 0 else "spectrediag1") for i, pk in enumerate(params[:6])}
                    r_post = (
                        self.http_engine.request(method_ep, u, json=diag_body, headers=self.role_a_headers or None, allow_redirects=False)
                        if is_api_ep
                        else self.http_engine.request(method_ep, u, data={**form_defaults, **diag_body}, headers=self.role_a_headers or None, allow_redirects=False)
                    )
                    self._inspect_verbose_debug_trace(project_id, u, host_k, r_post.status_code, r_post.text or "", seen_debug_hosts, log_fn)
                    if r_post.status_code == 200 and "text/html" in r_post.headers.get("Content-Type", "").lower() and 'sp7x"<>' in (r_post.text or "") and 'sp7x"<>' not in base_text:
                        p0 = params[0]
                        self.db.upsert_finding(
                            project_id, "Agent-2 (Differential-Verifier)", f"[CONFIRMED] Unencoded HTML Output Reflection via POST '{p0}' Parameter",
                            "Output Encoding / XSS Verification", "High", 7.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            "CWE-79", "A03:2021 - Injection", u,
                            f"Diagnostic marker reflected unencoded in POST text/html body via '{p0}'.",
                            f"POST '{p0}' parametriga berilgan HTML ajratuvchi belgilar entity-encoding qilinmasdan qaytarilmoqda.",
                            "Barcha chiqish nuqtalarida kontekstli HTML/JS encoding qo'llang va qat'iy CSP o'rnating.",
                            confidence=QoD.ACTIVE_VERIFIED,
                        )
                    if is_api_ep and "application/json" in r_post.headers.get("Content-Type", "").lower() and (host_k, "json_exc") not in seen_debug_hosts:
                        j_obj = json.loads(r_post.text or "{}")
                        if isinstance(j_obj, dict):
                            leak_keys = [k for k in ("stackTrace", "sqlState", "exceptionClass", "debugTrace") if k in j_obj and k not in base_text]
                            if leak_keys:
                                seen_debug_hosts.add((host_k, "json_exc"))
                                self.db.upsert_finding(
                                    project_id, "Agent-2 (Differential-Verifier)", f"Verbose JSON Diagnostic Exception Keys Exposed ({host_k})",
                                    "Information Exposure Through Error Message", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                                    "CWE-209", "A05:2021 - Security Misconfiguration", u,
                                    f"HTTP {r_post.status_code} JSON keys exposed: {', '.join(leak_keys)}",
                                    "API javobida ichki istisno sxema kalitlari tashqariga uzatilmoqda.",
                                    "Production muhitda stackTrace/sqlState maydonlarini yashiring.",
                                    confidence=QoD.ACTIVE_VERIFIED,
                                )
                except Exception:
                    pass
                continue

            for p_name in params[:3]:
                qs = urllib.parse.parse_qs(p_parsed.query, keep_blank_values=True)
                if p_name.lower() in redir_params:
                    if (urllib.parse.urlparse(base_loc).hostname or "").lower() == "example.org":
                        continue
                    qs[p_name] = ["https://example.org/spectre_check"]
                    test_u = urllib.parse.urlunparse(p_parsed._replace(query=urllib.parse.urlencode(qs, doseq=True)))
                    try:
                        r = self.http_engine.request("GET", test_u, headers=self.role_a_headers or None, allow_redirects=False)
                        loc = r.headers.get("Location", "")
                        if r.status_code in (301, 302, 303, 307, 308) and (urllib.parse.urlparse(loc).hostname or "").lower() == "example.org":
                            self.db.upsert_finding(
                                project_id, "Agent-2 (Differential-Verifier)", f"[CONFIRMED] Verified Open Redirect via '{p_name}' Parameter",
                                "Open Redirect (Validated PoC)", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                "CWE-601", "A01:2021 - Broken Access Control", u,
                                f"Parameter: {p_name} -> HTTP {r.status_code} Location: {loc} (Baseline status: {r_base.status_code})",
                                f"'{p_name}' parametri tashqi domenga tekshiruvsiz yo'naltirishi kalibratsiya bilan tasdiqlandi.",
                                "Yo'naltirish parametrlarini qat'iy ichki yo'llar oq ro'yxati bilan cheklang.",
                                confidence=QoD.ACTIVE_VERIFIED,
                            )
                            log_fn(f"  [CONFIRMED REDIRECT] {u} ({p_name}) -> {loc}")
                    except Exception:
                        pass
                else:
                    self._verify_param_output_encoding(project_id, u, p_parsed, qs, p_name, base_text, seen_debug_hosts, log_fn)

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

    def _verify_param_output_encoding(self, project_id: int, u: str, p_parsed, qs: dict, p_name: str, base_text: str, seen_tracker: set, log_fn):
        canary = "spectrecheck9182"
        diag_marker = 'sp7x"<>'
        if canary in base_text:
            return
        host_k = (p_parsed.hostname or "").lower().removeprefix("www.")
        host_origin = f"{p_parsed.scheme}://{p_parsed.netloc}" if p_parsed.scheme and p_parsed.netloc else u
        qs_c = dict(qs)
        qs_c[p_name] = [canary]
        test_u = urllib.parse.urlunparse(p_parsed._replace(query=urllib.parse.urlencode(qs_c, doseq=True)))
        try:
            r = self.http_engine.request("GET", test_u, headers=self.role_a_headers or None, allow_redirects=False)
            if r.status_code != 200 or "text/html" not in r.headers.get("Content-Type", "").lower() or canary not in r.text:
                return
            in_script_ctx = self._has_exec_script_canary(r.text, canary)
            qs_d = dict(qs)
            qs_d[p_name] = [diag_marker]
            test_diag_u = urllib.parse.urlunparse(p_parsed._replace(query=urllib.parse.urlencode(qs_d, doseq=True)))
            r_diag = self.http_engine.request("GET", test_diag_u, headers=self.role_a_headers or None, allow_redirects=False)
            if r_diag.status_code == 200 and diag_marker in r_diag.text and diag_marker not in base_text:
                if (host_k, f"unenc_refl:{p_name}") in seen_tracker:
                    return
                seen_tracker.add((host_k, f"unenc_refl:{p_name}"))
                ctx_lbl = "inline script context" if in_script_ctx else "text/html body"
                self.db.upsert_finding(
                    project_id, "Agent-2 (Differential-Verifier)", f"[CONFIRMED] Unencoded HTML Output Reflection via '{p_name}' Parameter ({host_k})",
                    "Output Encoding / XSS Verification", "High", 7.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    "CWE-79", "A03:2021 - Injection", host_origin,
                    f"Diagnostic marker reflected unencoded in {ctx_lbl} via '{p_name}' on {u}.",
                    f"'{p_name}' parametriga berilgan maxsus ajratuvchi belgilar entity-encoding qilinmasdan ({ctx_lbl}) qaytarilmoqda.",
                    "Barcha chiqish nuqtalarida kontekstli HTML/JS encoding qo'llang va qat'iy CSP o'rnating.",
                    confidence=QoD.ACTIVE_VERIFIED,
                )
                log_fn(f"  [CONFIRMED UNENCODED REFLECTION] {u} ({p_name}) in {ctx_lbl}")
            elif (
                in_script_ctx
                and r_diag.status_code == 200
                and self._has_unescaped_script_quote(r_diag.text, "sp7x")
                and (host_k, f"sc_refl:{p_name}") not in seen_tracker
            ):
                seen_tracker.add((host_k, f"sc_refl:{p_name}"))
                self.db.upsert_finding(
                    project_id, "Agent-2 (Differential-Verifier)", f"[CONFIRMED] Parameter Reflection Inside Inline Script ({host_k}: '{p_name}')",
                    "Script Context Reflection", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    "CWE-79", "A03:2021 - Injection", host_origin,
                    f"Unescaped script delimiter reflected inside inline <script> block via '{p_name}' on {u}.",
                    f"'{p_name}' parametri <script> bloki ichida JS string ajratuvchilarini ekranlashtirmasdan aks etmoqda.",
                    "Foydalanuvchi ma'lumotlarini inline <script> ichiga joylashtirmang; `JSON.stringify` yoki `data-*` atributlaridan foydalaning.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
        except Exception:
            pass

    def _audit_multi_role_access_control(self, project_id: int, endpoints: list[dict], log_fn):
        api_cands = [
            e for e in endpoints
            if str(e.get("method") or "GET").upper() in ("GET", "DELETE", "PUT", "PATCH", "POST")
            and (
                e.get("category") in ("api_endpoint", "high_value_endpoint")
                or "IDOR_Candidate" in (e.get("risk_tags_json") or "")
                or "race_candidate" in (e.get("risk_tags_json") or "").lower()
            )
        ][:32]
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
            "endpoints": ep_inputs,
        })
        if rep_az.get("ABI") == 1000:
            self._store_native_dast_findings(project_id, rep_az.get("findings") or [], log_fn)
            mad_v = float(rep_az.get("mad_latency_us") or 0.0)
            if mad_v > 0.0:
                log_fn(f"  [CPP-TELEMETRY] Authz Matrix MAD Latency Spread: {mad_v:.1f} us")
            return
        err_markers = ('"unauthorized"', '"unauthenticated"', '"forbidden"', '"access denied"', '"error":true', '"status":401', '"status":403', '"login required"')
        public_ignore = ("/health", "/ping", "/version", "/config", "/public", "/openapi", "/swagger", "/i18n", "/locale")
        priv_keywords = ("/admin", "/internal", "/users", "/account", "/orders", "/profile", "/me", "/settings", "/logs", "/baza/", "/sites", "/jobs", "/export", "/backup")

        guest_sess = requests.Session()
        guest_sess.headers.update({"User-Agent": self.session.headers.get("User-Agent", "SPECTRE-VulnAgent/3.3")})
        guest_sess.proxies = dict(self.session.proxies)
        guest_eng = RateLimitedHttpEngine(guest_sess, max_rps_per_host=8.0, fail_threshold=4, scope=self.http_engine.scope)

        role_b_eng: RateLimitedHttpEngine | None = None
        if self.role_b_headers:
            rb_sess = requests.Session()
            rb_sess.headers.update({"User-Agent": self.session.headers.get("User-Agent", "SPECTRE-VulnAgent/3.3"), **self.role_b_headers})
            rb_sess.proxies = dict(self.session.proxies)
            role_b_eng = RateLimitedHttpEngine(rb_sess, max_rps_per_host=8.0, fail_threshold=4, scope=self.http_engine.scope)

        if not self.role_a_headers:
            priv_cands = [e for e in api_cands if any(pk in e["url"].lower() for pk in priv_keywords)][:16]
            if not priv_cands:
                return
            log_fn(f"[Agent-2 -> Guest API Exposure Audit] {len(priv_cands)} ta ichki API yo'li autentifikatsiyasiz ochiq qolganlikka tekshirilmoqda...")
            cal_by_origin: dict[str, tuple[int, int]] = {}
            for ep in priv_cands:
                if self._is_aborted(project_id):
                    return
                u = ep["url"].replace("{param}", "1")
                if any(pi in u.lower() for pi in public_ignore) or guest_eng.is_host_dead(u):
                    continue
                pu = urllib.parse.urlparse(u)
                orig = f"{pu.scheme}://{pu.netloc}"
                if orig not in cal_by_origin:
                    try:
                        rc = guest_eng.request("GET", f"{orig}/api/spectre-nonexistent-authz-99182", allow_redirects=False)
                        cal_by_origin[orig] = (rc.status_code, len(rc.text))
                    except Exception:
                        cal_by_origin[orig] = (-1, -1)
                cal_st, cal_ln = cal_by_origin[orig]
                try:
                    r_guest = guest_eng.request("GET", u, allow_redirects=False)
                    if r_guest.status_code != 200 or "application/json" not in r_guest.headers.get("Content-Type", "").lower() or len(r_guest.text) < 25:
                        continue
                    if cal_st == 200 and abs(len(r_guest.text) - cal_ln) < 40:
                        continue
                    if any(em in r_guest.text.lower() for em in err_markers):
                        continue
                    obj_g = r_guest.json()
                    if not isinstance(obj_g, (dict, list)) or not obj_g:
                        continue
                    keys_g = sorted(obj_g.keys()) if isinstance(obj_g, dict) else [f"list[{len(obj_g)}]"]
                    self.db.upsert_finding(
                        project_id, "Agent-2 (Authz-Matrix)", f"[CONFIRMED] Unauthenticated Access to Sensitive API Route ({u})",
                        "Missing Function-Level Access Control", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-306", "A01:2021 - Broken Access Control", u,
                        f"Guest HTTP 200 JSON ({len(r_guest.text)}B, keys={keys_g[:6]}) without Authorization header",
                        "Ichki/ma'muriy API yo'li autentifikatsiya sarlavhasisiz (Guest) to'g'ridan-to'g'ri JSON ma'lumot qaytarmoqda.",
                        "Ushbu route ustiga autentifikatsiya va rol tekshiruvi (RBAC middleware) o'rnating.",
                        confidence=QoD.ACTIVE_VERIFIED,
                    )
                    log_fn(f"  [CONFIRMED GUEST API EXPOSURE] {u} -> HTTP 200 JSON ({len(r_guest.text)}B)")
                except Exception:
                    pass
            return

        log_fn(f"[Agent-2 -> Multi-Role Authz Matrix] {len(api_cands[:16])} ta API/IDOR route da avtorizatsiya matritsasi solishtirilmoqda...")
        lat_samples_us: list[int] = []
        for ep in api_cands[:16]:
            if self._is_aborted(project_id):
                return
            raw_ep_url = str(ep.get("url") or "")
            u = raw_ep_url.replace("{param}", "1")
            if any(pi in u.lower() for pi in public_ignore) or self.http_engine.is_host_dead(u):
                continue
            try:
                r_a = self.http_engine.request("GET", u, headers=self.role_a_headers, allow_redirects=False)
                lat_samples_us.append(int(r_a.elapsed.total_seconds() * 1_000_000))
                if r_a.status_code != 200 or "application/json" not in r_a.headers.get("Content-Type", "").lower() or len(r_a.text) < 25:
                    continue
                if any(em in r_a.text.lower() for em in err_markers):
                    continue
                obj_a = r_a.json()
                keys_a = sorted(obj_a.keys()) if isinstance(obj_a, dict) else ["_list"]

                r_guest = guest_eng.request("GET", u, allow_redirects=False)
                if r_guest.status_code == 200 and "application/json" in r_guest.headers.get("Content-Type", "").lower():
                    if abs(len(r_guest.text) - len(r_a.text)) < 40 and not any(em in r_guest.text.lower() for em in err_markers):
                        if any(priv_k in u.lower() for priv_k in ("/admin", "/internal", "/users", "/account", "/orders", "/profile", "/me")):
                            if fast_rust_verify_access_diff(urllib.parse.urlparse(raw_ep_url).path or "/me", r_a.text, r_guest.text) or r_guest.text.strip() == r_a.text.strip():
                                self.db.upsert_finding(
                                    project_id, "Agent-2 (Authz-Matrix)", f"[CONFIRMED] Unauthenticated Access to Sensitive API Route ({u})",
                                    "Missing Function-Level Access Control", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    "CWE-306", "A01:2021 - Broken Access Control", u,
                                    f"Role-A HTTP 200 ({len(r_a.text)}B, keys={keys_a[:6]}) == Guest HTTP 200 ({len(r_guest.text)}B)",
                                    "Sezgir API yo'li avtorizatsiya sarlavhasisiz (Guest) ham Role-A bilan bir xil JSON ma'lumot qaytarmoqda.",
                                    "Ushbu route ustiga autentifikatsiya va rol tekshiruvi (RBAC middleware) o'rnating.",
                                    confidence=QoD.ACTIVE_VERIFIED,
                                )
                                log_fn(f"  [CONFIRMED AUTHZ BYPASS] {u} -> Guest == Role-A (HTTP 200 JSON)")
                                continue

                if role_b_eng is not None and r_guest.status_code in (401, 403):
                    r_b = role_b_eng.request("GET", u, allow_redirects=False)
                    if r_b.status_code == 200 and "application/json" in r_b.headers.get("Content-Type", "").lower() and not any(em in r_b.text.lower() for em in err_markers):
                        obj_b = r_b.json()
                        keys_b = sorted(obj_b.keys()) if isinstance(obj_b, dict) else ["_list"]
                        raw_path = urllib.parse.urlparse(raw_ep_url).path
                        from core.native_bridge import fast_go_verify_access_matrix
                        go_mat = fast_go_verify_access_matrix([{
                            "endpoint": raw_path or u,
                            "method": "GET",
                            "user_a_status": r_a.status_code,
                            "user_a_body": r_a.text[:4096],
                            "user_b_status": r_b.status_code,
                            "user_b_body": r_b.text[:4096],
                            "anon_status": r_guest.status_code,
                            "anon_body": r_guest.text[:2048],
                        }])
                        if (keys_a == keys_b and fast_rust_verify_access_diff(raw_path, r_a.text, r_b.text)) or bool(go_mat):
                            self.db.upsert_finding(
                                project_id, "Agent-2 (BOLA-Matrix)", f"[CONFIRMED] Cross-Role BOLA / IDOR Data Exposure ({u})",
                                "Broken Object Level Authorization (BOLA)", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                                "CWE-639", "A01:2021 - Broken Access Control", u,
                                f"Guest={r_guest.status_code} | Role-A=200 ({len(r_a.text)}B) | Role-B=200 ({len(r_b.text)}B, keys={keys_b[:6]})",
                                "Guest uchun yopiq (401/403) bo'lgan obyekt endpointi ikkinchi foydalanuvchi (Role-B) sessiyasi orqali Role-A ga tegishli aynan bir xil resurs identifikatorini qaytarmoqda.",
                                "Backendda obyekt egasini joriy foydalanuvchi identifikatori bilan qat'iy solishtiring.",
                                confidence=QoD.ACTIVE_VERIFIED,
                            )
                            log_fn(f"  [CONFIRMED BOLA] {u} -> Guest {r_guest.status_code}, Role-B matched Role-A object ID!")
            except Exception:
                pass
        if len(lat_samples_us) >= 2:
            mad_us = fast_cpp_mad_latency_us(lat_samples_us)
            log_fn(f"  [CPP-TELEMETRY] Authz Matrix MAD Latency Spread: {mad_us:.1f} us ({len(lat_samples_us)} probes)")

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
            if len(svcs) >= 4:
                break
        if nuc_bin and svcs:
            log_fn(f"[Agent-2 -> Nuclei Audit] {len(svcs)} ta faol veb-servisda miskonfiguratsiya va CVE shablonlari tekshirilmoqda...")
            proc = None
            timer_nuc = None
            with tempfile.TemporaryDirectory(prefix=f"spectre_nuc_{project_id}_") as nuc_tmp:
                nuc_file = str(Path(nuc_tmp) / "targets.txt")
                Path(nuc_file).write_text("\n".join(svcs) + "\n", encoding="utf-8")
                try:
                    proc = subprocess.Popen(
                        [
                            nuc_bin, "-l", nuc_file,
                            "-tags", "exposure,panel,token",
                            "-etags", "intrusive,fuzz,dos,headless,ssl,network,tech",
                            "-severity", "medium,high,critical",
                            "-duc", "-ni", "-nc", "-silent", "-jsonl",
                            "-timeout", "3", "-retries", "0", "-max-host-error", "8",
                            "-c", "30", "-bs", "25", "-rl", "120",
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        env=env,
                        start_new_session=True,
                    )

                    def _kill_nuc() -> None:
                        if proc is not None and proc.poll() is None:
                            try:
                                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                            except Exception:
                                pass

                    timer_nuc = threading.Timer(18.0, _kill_nuc)
                    timer_nuc.daemon = True
                    timer_nuc.start()

                    if proc.stdout is not None:
                        for nl in proc.stdout:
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
                                    project_id, "Agent-2 (Nuclei)", f"[CONFIRMED] Nuclei: {n_name} ({t_id})",
                                    "Nuclei Template Verification", n_sev, cvss_map[n_sev], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                    "CWE-200", "A05:2021 - Security Misconfiguration", matched_at,
                                    f"Template: {t_id} | Matched: {matched_at}",
                                    info.get("description") or f"Nuclei '{t_id}' shabloni bo'yicha zaiflik tasdiqlandi.",
                                    info.get("remediation") or "Nuclei tavsiyasiga asosan konfiguratsiya kamchiligini bartaraf eting.",
                                    confidence=QoD.ACTIVE_VERIFIED,
                                )
                                log_fn(f"  [NUCLEI HIT] [{n_sev}] {n_name} -> {matched_at}")
                    proc.wait(timeout=2)
                    self.db.log_task(project_id, "SPECTRE-Agent2", "nuclei", "COMPLETED", f"nuclei ({len(svcs)} targets)", "Completed active template verification")
                except Exception:
                    if proc is not None and proc.poll() is None:
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        except Exception:
                            pass
                finally:
                    if timer_nuc is not None:
                        timer_nuc.cancel()
                    if proc is not None and proc.poll() is None:
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                            proc.wait(timeout=1)
                        except Exception:
                            pass

    def _audit_cms_and_enterprise_apps(self, project_id: int, log_fn):
        b_cur = self.db.get_project_bundle(project_id)
        svcs_cur = b_cur.get("http_services", [])
        run_cms_and_enterprise_nvts(
            self.db,
            self.http_engine,
            project_id,
            svcs_cur,
            log_fn,
        )
        run_declarative_nvt_catalog(
            self.db,
            self.http_engine,
            project_id,
            svcs_cur,
            log_fn,
        )
        audit_ai_llm_web_surface(
            self.db,
            self.http_engine,
            project_id,
            svcs_cur,
            log_fn,
        )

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
        self.db.update_project_status(project_id, "RUNNING_VULN_AUDIT")

        kb = ScanContextKB(project_id, str(proj.get("primary_target", "")))
        kb.hydrate_from_bundle(bundle, has_auth_a=bool(self.role_a_headers), has_auth_b=bool(self.role_b_headers))

        log_fn(f"--- [PHASE 2] SPECTRE v10.0.0 KB-GATED CVE, NVT, AI/MCP & BOLA AUDIT ({proj['name']}) ---")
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
        orch.register("nvt_http_headers_cors", ScanPhase.ACT_GATHER_INFO, self._audit_http_services, project_id, http_svcs, log_fn, require_keys=["Services/www"])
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

        sca_dirs = [p_s for p_s in (proj.get("source_code_path", ""), str(smap_dir) if smap_dir.is_dir() else "") if p_s]
        if sca_dirs:
            run_sca_dependency_audit(self.db, project_id, sca_dirs, log_fn, allow_online_osv=enable_cli)
            run_iac_security_audit(self.db, project_id, sca_dirs, log_fn)
            run_cicd_and_registry_audit(self.db, project_id, sca_dirs, log_fn)
            audit_ai_code_and_mcp_configs(self.db, project_id, sca_dirs, log_fn)
        run_web_and_js_sca_audit(self.db, self.http_engine, project_id, eps, log_fn, allow_online_osv=enable_cli)

        enrich_project_findings_with_kev(self.db, project_id, log_fn, allow_online_epss=enable_cli)
        cpe_cnt = len(kb.get_facts("CPE/inventory"))
        log_fn(f"  [KB-GATEKEEPER] Executed: {kb.executed_plugins} | Skipped (0 ms): {kb.skipped_plugins} | CPE 2.3 Inventory: {cpe_cnt}")
        self.db.update_project_status(project_id, "VULN_AUDIT_COMPLETED")
        log_fn("--- [PHASE 2] ZAIFLIKLAR VA AVTORIZATSIYA TAHLILI YAKUNLANDI ---")



