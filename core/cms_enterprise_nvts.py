"""
DEADHAND CMS, Framework & Enterprise Application NVT Verifiers
=============================================================
Baseline-calibrated, non-destructive verification for Moodle, WordPress,
1C-Bitrix, DataLife Engine, Spring Boot Actuator, Laravel Ignition/Telescope,
Grafana, Zabbix, MinIO, and Jenkins.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import urllib.parse
from typing import Any

from core.native_bridge import (
    fast_go_run_web_posture_batch,
    fast_structural_hash,
    get_go_indexer_bin,
    is_native_eligible_engine,
    persist_go_web_posture_report,
)
from core.plugin_runner import QoD


def _body_sig(text: str) -> str:
    return hashlib.sha256((text or "")[:4096].encode("utf-8", errors="ignore")).hexdigest()[:16]


def _is_soft_200(resp: Any, cal_status: int, cal_len: int, cal_sig: str, cal_skel: int = 0, cal_jit: int = 0) -> bool:
    if resp.status_code != 200:
        return True
    txt = resp.text or ""
    if cal_status == 200:
        if _body_sig(txt) == cal_sig:
            return True
        if cal_skel and fast_structural_hash(txt[:16384]) == cal_skel and abs(len(txt) - cal_len) < max(512, cal_jit * 4, int(cal_len * 0.35)):
            return True
    return False


def _audit_cms_paths(
    db: Any,
    http_engine: Any,
    project_id: int,
    base_url: str,
    tech_blob: str,
    cal: tuple[int, ...],
    existing_confirmed: set[str] | None = None,
) -> int:
    hits = 0
    existing_c = existing_confirmed or set()
    cal_st, cal_ln, cal_sg, cal_sk = cal[:4]
    cal_jit = int(cal[4]) if len(cal) > 4 else 0
    host_lbl = urllib.parse.urlparse(base_url).hostname or base_url

    if ("wordpress" in tech_blob or "wp-" in tech_blob) and f"{base_url}/wp-json/wp/v2/users".lower() not in existing_c:
        try:
            r_wp = http_engine.request("GET", f"{base_url}/wp-json/wp/v2/users?per_page=5", timeout=(2.5, 3.5), allow_redirects=False, max_bytes=32768)
            if not _is_soft_200(r_wp, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and r_wp.text.lstrip().startswith("[") and '"slug"' in r_wp.text:
                arr = json.loads(r_wp.text)
                slugs = [str(u.get("slug") or "") for u in arr if isinstance(u, dict) and u.get("slug")]
                if slugs:
                    db.upsert_finding(
                        project_id, "DEADHAND-Web", f"[CONFIRMED] WordPress REST API User Enumeration ({host_lbl})",
                        "Information Disclosure", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        "CWE-200", "A01:2021 - Broken Access Control", f"{base_url}/wp-json/wp/v2/users",
                        f"Exposed User Slugs ({len(slugs)}): {', '.join(slugs[:6])}",
                        "WordPress REST API foydalanuvchi loginlarini autentifikatsiyasiz oshkor qilmoqda.",
                        "`rest_endpoints` filtrida `/wp/v2/users` yo'lini anonim foydalanuvchilar uchun yoping.",
                        confidence=QoD.ACTIVE_VERIFIED,
                    )
                    hits += 1
        except Exception:
            pass
        try:
            xml_pl = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
            r_xr = http_engine.request("POST", f"{base_url}/xmlrpc.php", data=xml_pl, headers={"Content-Type": "text/xml"}, timeout=(2.5, 3.5), allow_redirects=False, max_bytes=32768)
            if r_xr.status_code == 200 and "wp.getUsersBlogs" in r_xr.text and "system.multicall" in r_xr.text:
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"[CONFIRMED] WordPress XML-RPC Multicall Surface Enabled ({host_lbl})",
                    "Brute-Force Amplification / Attack Surface", "Low", 3.7, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
                    "CWE-307", "A07:2021 - Identification and Authentication Failures", f"{base_url}/xmlrpc.php",
                    "XML-RPC methods active: system.multicall, wp.getUsersBlogs",
                    "WordPress xmlrpc.php multicall parol terish va pingback SSRF xavfini oshiradi.",
                    "Veb-server darajasida `/xmlrpc.php` ga kirishni cheklang.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
                hits += 1
        except Exception:
            pass

    if "moodle" in tech_blob or "moodle" in base_url.lower():
        try:
            r_md = http_engine.request("GET", f"{base_url}/lib/upgrade.txt", timeout=(2.2, 3.2), allow_redirects=False, max_bytes=24576)
            if not _is_soft_200(r_md, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and "moodle" in r_md.text[:800].lower() and "===" in r_md.text[:600]:
                m_mv = re.search(r"===\s*([345]\.\d+(?:\.\d+)?)\s*===", r_md.text[:1500])
                ver_m = m_mv.group(1) if m_mv else ""
                if ver_m:
                    db.merge_http_tech_stack(project_id, base_url, [f"Moodle {ver_m}"])
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"Exposed Moodle Upgrade Changelog ({host_lbl})",
                    "Information Disclosure", "Low", 3.7, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", f"{base_url}/lib/upgrade.txt",
                    f"Detected Moodle branch: {ver_m or 'confirmed'} via /lib/upgrade.txt",
                    "Moodle relizlar tarixi fayli tashqi foydalanuvchilar uchun ochiq qoldirilgan.",
                    "`/lib/upgrade.txt` va `/composer.json` fayllariga tashqi kirishni yoping.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
                hits += 1
        except Exception:
            pass

    if "bitrix" in tech_blob:
        try:
            r_bx = http_engine.request("GET", f"{base_url}/bitrix/tools/composite_data.php", timeout=(2.2, 3.0), allow_redirects=False, max_bytes=16384)
            if not _is_soft_200(r_bx, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and "server_tz_offset" in r_bx.text.lower():
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"1C-Bitrix Composite Diagnostic Endpoint Exposed ({host_lbl})",
                    "Information Disclosure", "Low", 3.7, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", f"{base_url}/bitrix/tools/composite_data.php",
                    f"HTTP 200 JSON: {r_bx.text[:100]}",
                    "1C-Bitrix yordamchi diagnostika skripti tashqi so'rovlar uchun ochiq qoldirilgan.",
                    "`/bitrix/tools/` va `/bitrix/backup/` yo'llariga kirishni WAF/Nginx orqali cheklang.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
                hits += 1
        except Exception:
            pass

    if "datalife" in tech_blob or re.search(r"\bdle\b", tech_blob):
        try:
            r_dle = http_engine.request("GET", f"{base_url}/upgrade/index.php", timeout=(2.2, 3.0), allow_redirects=False, max_bytes=16384)
            if not _is_soft_200(r_dle, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and "datalife engine" in r_dle.text.lower():
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"[CONFIRMED] Exposed DataLife Engine Upgrade Script ({host_lbl})",
                    "Security Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
                    "CWE-284", "A05:2021 - Security Misconfiguration", f"{base_url}/upgrade/index.php",
                    "HTTP 200 DataLife Engine /upgrade/index.php accessible",
                    "CMS yangilash skripti production serverdan o'chirilmagan.",
                    "`/upgrade/` katalogini production serverdan o'chiring.",
                    confidence=QoD.ACTIVE_VERIFIED,
                )
                hits += 1
        except Exception:
            pass
        try:
            r_adm = http_engine.request("GET", f"{base_url}/admin.php", timeout=(2.2, 3.0), allow_redirects=False, max_bytes=24576)
            adm_low = r_adm.text.lower()
            if not _is_soft_200(r_adm, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and "<form" in adm_low and ("password" in adm_low or "datalife" in adm_low or "username" in adm_low):
                has_rl = any(k.lower() in ("x-ratelimit-limit", "ratelimit-limit", "retry-after") for k in r_adm.headers.keys())
                rl_note = "Rate-Limit Headers: Present" if has_rl else "Rate-Limit Headers: Absent"
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"Exposed DataLife Engine Administrative Interface ({host_lbl}/admin.php)",
                    "Administrative Interface Exposure", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-284", "A05:2021 - Security Misconfiguration", f"{base_url}/admin.php",
                    f"HTTP 200 Login Interface ({len(r_adm.text)}B) | {rl_note}",
                    "CMS ma'muriy boshqaruv kirish sahifasi (`/admin.php`) standart nom bilan tashqi tarmoq uchun ochiq qoldirilgan.",
                    "CMS sozlamalarida `admin.php` fayl nomini o'zgartiring va Nginx/Apache orqali faqat ishonchli IP manzillarga ruxsat bering.",
                    confidence=QoD.PROTOCOL_VERIFIED,
                )
                hits += 1
        except Exception:
            pass
    return hits


def _audit_enterprise_panels(
    db: Any,
    http_engine: Any,
    project_id: int,
    base_url: str,
    tech_blob: str,
    cal: tuple[int, ...],
    existing_confirmed: set[str] | None = None,
) -> int:
    hits = 0
    existing_confirmed = existing_confirmed or set()
    cal_st, cal_ln, cal_sg, cal_sk = cal[:4]
    cal_jit = int(cal[4]) if len(cal) > 4 else 0
    host_lbl = urllib.parse.urlparse(base_url).netloc or base_url

    if any(k in tech_blob for k in ("spring", "java", "tomcat", "jetty")) or any(p in base_url for p in (":808", ":809", ":8443", ":900")):
        for act_p in ("/actuator/env", "/env"):
            act_full = f"{base_url}{act_p}"
            if act_full.rstrip("/").lower() in existing_confirmed:
                break
            try:
                r_ac = http_engine.request("GET", act_full, timeout=(2.2, 3.0), allow_redirects=False, max_bytes=32768)
                if not _is_soft_200(r_ac, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and ("propertySources" in r_ac.text or "activeProfiles" in r_ac.text):
                    db.upsert_finding(
                        project_id, "DEADHAND-Web", f"[CONFIRMED] Unauthenticated Spring Boot Actuator Environment ({host_lbl})",
                        "Sensitive Data Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        "CWE-200", "A05:2021 - Security Misconfiguration", act_full,
                        f"Actuator JSON keys confirmed ({len(r_ac.text)}B)",
                        "Spring Boot Actuator `/actuator/env` tizim o'zgaruvchilari va konfiguratsiyani parolsiz qaytarmoqda.",
                        "`management.endpoints.web.exposure.include=health` bilan cheklang va Actuator portini tashqi tarmoqdan yoping.",
                        confidence=QoD.ACTIVE_VERIFIED,
                    )
                    hits += 1
                    break
            except Exception:
                pass

    if ("laravel" in tech_blob or "php" in tech_blob) and f"{base_url}/_ignition/health-check".lower() not in existing_confirmed:
        try:
            r_ig = http_engine.request("GET", f"{base_url}/_ignition/health-check", timeout=(2.2, 3.0), allow_redirects=False, max_bytes=8192)
            if not _is_soft_200(r_ig, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and '"can_execute_commands"' in r_ig.text:
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"[CONFIRMED] Exposed Laravel Ignition Debug Endpoint ({host_lbl})",
                    "Debug Mode Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    "CWE-489", "A05:2021 - Security Misconfiguration", f"{base_url}/_ignition/health-check",
                    f"Ignition JSON: {r_ig.text[:120]}",
                    "Production serverda Laravel Ignition debug endpointi yoqib qoldirilgan.",
                    "`.env` faylida `APP_DEBUG=false` o'rnating va Ignition paketini productiondan chiqaring.",
                    confidence=QoD.ACTIVE_VERIFIED,
                )
                hits += 1
        except Exception:
            pass

    # Grafana /api/health (version feed) & /api/datasources
    try:
        r_gf = http_engine.request("GET", f"{base_url}/api/health", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=8192)
        if not _is_soft_200(r_gf, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and '"database"' in r_gf.text and '"version"' in r_gf.text:
            gf_obj = json.loads(r_gf.text)
            gf_ver = str(gf_obj.get("version") or "")
            if re.match(r"^\d+\.\d+", gf_ver):
                db.merge_http_tech_stack(project_id, base_url, [f"Grafana {gf_ver}"])
            r_ds = http_engine.request("GET", f"{base_url}/api/datasources", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=16384)
            if r_ds.status_code == 200 and r_ds.text.lstrip().startswith("[") and '"type"' in r_ds.text:
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"[CONFIRMED] Anonymous Grafana Datasource API Access ({host_lbl})",
                    "Broken Access Control", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-306", "A01:2021 - Broken Access Control", f"{base_url}/api/datasources",
                    f"Grafana {gf_ver} anonymous /api/datasources exposed",
                    "Grafana instansiyasida anonim kirish (`auth.anonymous.enabled`) yoqib qo'yilgan.",
                    "`grafana.ini` ichida `[auth.anonymous] enabled = false` o'rnating.",
                    confidence=QoD.ACTIVE_VERIFIED,
                )
                hits += 1
    except Exception:
        pass

    # MinIO Cluster Metrics, Jenkins Unauthenticated API, Zabbix Guest Mode, ASP.NET ELMAH/Trace & Debug Logs
    php_cal: tuple[int, ...] | None = None
    for ep_u, sig_s, f_title, sev_s, cvss_f, rem_s in (
        ("/minio/v2/metrics/cluster", "minio_cluster_", "Exposed MinIO Cluster Prometheus Metrics", "Medium", 5.8, "MinIO metrikalarini `MINIO_PROMETHEUS_AUTH_TYPE=jwt` rejimiga o'tkazing."),
        ("/api/json", '"jobs":[', "Unauthenticated Jenkins Dashboard API", "High", 8.2, "Jenkins Global Security bo'limida anonim o'qish huquqini o'chiring."),
        ("/zabbix.php?action=dashboard.view", "zabbix", "Zabbix Guest Dashboard Access Enabled", "High", 7.8, "Zabbix Users -> Guest guruhini o'chiring."),
        ("/elmah.axd", "errorlogfor", "Exposed ASP.NET ELMAH Error Log Interface", "High", 7.5, "`web.config` ichida `elmah.axd` ga masofaviy kirishni (`allowRemoteAccess=false`) o'chiring."),
        ("/trace.axd", "applicationtrace", "Exposed ASP.NET Application Trace (`trace.axd`)", "High", 7.5, "`web.config` ichida `<trace enabled=\"false\" />` o'rnating."),
        ("/wp-content/debug.log", "php", "Exposed WordPress PHP Debug Log (`debug.log`)", "High", 7.5, "`wp-config.php` da `WP_DEBUG_LOG` ni o'chiring va `debug.log` faylini o'chiring."),
        ("/storage/logs/laravel.log", ".error:", "Exposed Laravel Application Log (`laravel.log`)", "High", 8.1, "Veb-server ildizini faqat `/public` katalogiga yo'naltiring va `/storage` kirishini bloklang."),
        ("/telescope/requests", "telescope", "Exposed Laravel Telescope Debug Dashboard", "High", 8.2, "`TelescopeServiceProvider::gate()` orqali production kirishni cheklang."),
    ):
        try:
            r_ep = http_engine.request("GET", f"{base_url}{ep_u}", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=24576)
            norm_b = r_ep.text.lower().replace(" ", "")
            stripped_b = norm_b.replace(ep_u.lower().replace(" ", ""), "").replace(ep_u.split("?", 1)[0].lower().replace(" ", ""), "")
            if not _is_soft_200(r_ep, cal_st, cal_ln, cal_sg, cal_sk, cal_jit) and sig_s in stripped_b:
                if ep_u.startswith("/zabbix"):
                    if "sign-in" in norm_b or 'name="password"' in norm_b:
                        continue
                    if not any(zk in stripped_b for zk in ("zbx_", "zabbix-server", "<title>dashboard", "zabbixsia", "jsrpc.php")):
                        continue
                    if php_cal is None:
                        try:
                            rp1 = http_engine.request("GET", f"{base_url}/deadhand-cal-nvt-8821.php", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=16384)
                            rp2 = http_engine.request("GET", f"{base_url}/deadhand-cal-nvt-9932.php", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=16384)
                            rp_t = rp1.text or ""
                            php_cal = (rp1.status_code, len(rp_t), _body_sig(rp_t), fast_structural_hash(rp_t[:16384]), abs(len(rp_t) - len(rp2.text or "")))
                        except Exception:
                            php_cal = (-1, -1, "", 0, 0)
                    if _is_soft_200(r_ep, php_cal[0], php_cal[1], php_cal[2], php_cal[3], php_cal[4]):
                        continue
                if ep_u.startswith("/telescope"):
                    stripped_tel = stripped_b.replace("telescope", "")
                    is_tel_json = r_ep.text.lstrip().startswith(("{", "[")) and ('"entries"' in norm_b or '"requests"' in stripped_tel)
                    is_tel_app = "laravel" in stripped_tel or 'id="telescope"' in norm_b or "window.telescope" in norm_b
                    if not (is_tel_json or is_tel_app):
                        continue
                if ep_u.endswith("debug.log") and not any(k in r_ep.text for k in ("PHP Notice", "PHP Warning", "PHP Fatal", "Stack trace:")):
                    continue
                db.upsert_finding(
                    project_id, "DEADHAND-Web", f"[CONFIRMED] {f_title} ({host_lbl})",
                    "Broken Access Control / Information Disclosure", sev_s, cvss_f, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", f"{base_url}{ep_u}",
                    f"Signature `{sig_s}` confirmed on {ep_u} ({len(r_ep.text)}B)",
                    f"`{ep_u}` diagnostika yoki log manzili autentifikatsiyasiz ochiq qoldirilgan.",
                    rem_s,
                    confidence=QoD.ACTIVE_VERIFIED,
                )
                hits += 1
        except Exception:
            pass
    return hits


def select_cms_nvt_candidates(
    http_services: list[dict[str, Any]],
    http_engine: Any = None,
) -> list[tuple[str, str, dict[str, Any]]]:
    candidates: list[tuple[str, str, dict[str, Any]]] = []
    seen_tpl: set[tuple[str, str, int]] = set()
    for svc in (http_services or []):
        sc = int(svc.get("status_code") or 0)
        if sc not in (200, 401, 403):
            continue
        title_s = str(svc.get("title") or "").strip()
        clen = int(svc.get("content_length") or 0)
        if title_s.startswith(("Redirect (", "External Redirect", "Meta-Refresh ->")):
            continue
        if sc == 200 and clen < 200 and ("nginx" in title_s.lower() or not title_s):
            continue
        if sc == 403 and (
            (0 < clen < 64)
            or (0 < clen < 2048 and "cloudflare" in f"{svc.get('server', '')} {svc.get('waf', '')}".lower())
            or any(bk in title_s.lower() for bk in ("attention required", "just a moment", "not your business", "403 forbidden"))
        ):
            continue
        url = str(svc.get("url") or "").rstrip("/")
        if not url or (http_engine is not None and hasattr(http_engine, "is_host_dead") and http_engine.is_host_dead(url)):
            continue
        tpl = (str(svc.get("server") or ""), title_s[:50], clen // 2048)
        if tpl in seen_tpl and len(candidates) >= 1:
            continue
        seen_tpl.add(tpl)
        t_blob = f"{title_s} {svc.get('server', '')} {svc.get('tech_stack', '')}".lower()
        candidates.append((url, t_blob, svc))
    return candidates


def build_engine_posture_transport_ctx(
    db: Any,
    http_engine: Any,
    project_id: int,
    extra_auth_headers: dict[str, str] | None = None,
    target_urls: list[str] | None = None,
) -> dict[str, Any]:
    sess = getattr(http_engine, "session", None)
    px_map = getattr(sess, "proxies", None) or {}
    proxy_url = ""
    if isinstance(px_map, dict) and px_map:
        proxy_url = str(px_map.get("https") or px_map.get("http") or px_map.get("all") or next(iter(px_map.values()), "")).strip()
        if not proxy_url or not proxy_url.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
            proxy_url = "http://127.0.0.1:1"
    auth_hdrs: dict[str, str] = {}
    for hk, hv in (getattr(sess, "headers", None) or {}).items():
        if str(hk).lower() in ("authorization", "cookie", "x-api-key") and hv:
            auth_hdrs[str(hk)] = str(hv)
    jar = getattr(sess, "cookies", None)
    if jar and "Cookie" not in auth_hdrs and "cookie" not in auth_hdrs:
        try:
            from core.http_engine import serialize_cookie_jar_for_urls
            eff_urls = list(target_urls or [])
            if not eff_urls and db is not None and hasattr(db, "get_project_bundle"):
                bnd_ck = db.get_project_bundle(project_id) or {}
                eff_urls = [
                    str(s.get("url") or "")
                    for s in (bnd_ck.get("http_services") or [])
                    if isinstance(s, dict) and s.get("url")
                ][:16]
            ck_hdr = serialize_cookie_jar_for_urls(jar, eff_urls, limit=25)
            if ck_hdr:
                auth_hdrs["Cookie"] = ck_hdr
        except Exception:
            pass
    for src_auth in (getattr(http_engine, "extra_auth_headers", None), extra_auth_headers):
        if isinstance(src_auth, dict):
            for ak, av in src_auth.items():
                if ak and av:
                    auth_hdrs[str(ak)] = str(av)
    scope_obj = getattr(http_engine, "scope", None)
    in_scope_hosts: list[str] = []
    out_of_scope: list[str] = []
    if scope_obj is not None:
        if hasattr(scope_obj, "serialize_native_lists"):
            in_scope_hosts, out_of_scope = scope_obj.serialize_native_lists()
        else:
            in_scope_hosts = [str(s).removeprefix("*.") for s in (getattr(scope_obj, "in_scope", None) or []) if s]
            out_of_scope = [str(s).removeprefix("*.") for s in (getattr(scope_obj, "out_of_scope", None) or []) if s]

    existing_confirmed: list[str] = []
    vhost_ip_map: dict[str, str] = {}
    if db is not None and hasattr(db, "get_project_bundle"):
        try:
            bnd = db.get_project_bundle(project_id)
            if scope_obj is None:
                proj_row = bnd.get("project") or {}
                if proj_row.get("in_scope") or proj_row.get("out_of_scope"):
                    from core.scope_guard import ScopeGuard
                    sg_fb = ScopeGuard(str(proj_row.get("in_scope") or ""), str(proj_row.get("out_of_scope") or ""))
                    in_scope_hosts, out_of_scope = sg_fb.serialize_native_lists()
            for ex_f in bnd.get("findings", []):
                if "[CONFIRMED]" in str(ex_f.get("title") or ""):
                    ex_u = str(ex_f.get("asset") or "").split("?", 1)[0].rstrip("/").lower()
                    if ex_u:
                        existing_confirmed.append(ex_u)
            for d_row in bnd.get("domains", []):
                dn = str(d_row.get("domain") or "").strip().lower()
                dip = str(d_row.get("ip") or "").split(",")[0].strip()
                if dn and dip and not d_row.get("cdn_waf"):
                    vhost_ip_map[dn] = dip
        except Exception:
            pass
    return {
        "existing_confirmed": sorted(set(existing_confirmed)),
        "vhost_ip_map": vhost_ip_map,
        "auth_headers": auth_hdrs,
        "proxy_url": proxy_url,
        "in_scope_hosts": in_scope_hosts,
        "out_of_scope": out_of_scope,
    }


def run_cms_and_enterprise_nvts(
    db: Any,
    http_engine: Any,
    project_id: int,
    http_services: list[dict[str, Any]],
    log_fn: Any,
) -> int:
    cand_full = select_cms_nvt_candidates(http_services, http_engine)
    if not cand_full:
        return 0

    if is_native_eligible_engine(http_engine) and get_go_indexer_bin() is not None:
        ctx = build_engine_posture_transport_ctx(db, http_engine, project_id)
        go_targets = [
            {
                "url": u,
                "title": str(svc.get("title") or ""),
                "server": str(svc.get("server") or ""),
                "tech_stack": str(svc.get("tech_stack") or ""),
                "status_code": int(svc.get("status_code") or 200),
            }
            for u, _, svc in cand_full[:10]
        ]
        rep = fast_go_run_web_posture_batch(
            {**ctx, "targets": go_targets, "checks": ["cms"], "timeout_ms": 2800},
            timeout_s=24.0,
        )
        if int(rep.get("abi") or 0) == 1000:
            total_go = persist_go_web_posture_report(db, project_id, rep)
            if total_go and log_fn:
                log_fn(f"  [CMS/ENTERPRISE-NVT] Kalibratsiyalangan dasturiy tekshiruv: {total_go} ta tasdiqlangan holat topildi.")
            return total_go

    candidates = [(u, tb) for u, tb, _ in cand_full]
    existing_confirmed: set[str] = set()
    if hasattr(db, "get_project_bundle"):
        try:
            for ex_f in db.get_project_bundle(project_id).get("findings", []):
                if "[CONFIRMED]" in str(ex_f.get("title") or ""):
                    ex_u = str(ex_f.get("asset") or "").split("?", 1)[0].rstrip("/").lower()
                    if ex_u:
                        existing_confirmed.add(ex_u)
        except Exception:
            pass

    def _run_one(item: tuple[str, str]) -> int:
        b_url, tb = item
        cal: tuple[int, ...] = (-1, -1, "", 0, 0)
        try:
            rc1 = http_engine.request("GET", f"{b_url}/deadhand-cal-nvt-8821", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=16384)
            rc2 = http_engine.request("GET", f"{b_url}/deadhand-cal-nvt-9932", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=16384)
            rc_t = rc1.text or ""
            cal_jit = abs(len(rc_t) - len(rc2.text or ""))
            cal = (rc1.status_code, len(rc_t), _body_sig(rc_t), fast_structural_hash(rc_t[:16384]), cal_jit)
        except Exception:
            return 0
        return (
            _audit_cms_paths(db, http_engine, project_id, b_url, tb, cal, existing_confirmed)
            + _audit_enterprise_panels(db, http_engine, project_id, b_url, tb, cal, existing_confirmed)
        )

    total_hits = 0
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(candidates)))
    futs = [ex.submit(_run_one, c) for c in candidates[:10]]
    done, _ = concurrent.futures.wait(futs, timeout=15.0)
    ex.shutdown(wait=False, cancel_futures=True)
    for fut in done:
        try:
            total_hits += int(fut.result() or 0)
        except Exception:
            pass
    if total_hits and log_fn:
        log_fn(f"  [CMS/ENTERPRISE-NVT] Kalibratsiyalangan dasturiy tekshiruv: {total_hits} ta tasdiqlangan holat topildi.")
    return total_hits


