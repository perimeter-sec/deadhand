"""
SPECTRE — Headless V8 DOM, IPv6 Dual-Stack, CSP Nonce, UDP & WASM Modules
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import socket
import subprocess
import threading
import urllib.parse
from typing import Any

import dns.resolver
from bs4 import BeautifulSoup
from core.http_engine import fetch_cached_text, is_unsafe_redirect_target

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent


# 1. HEADLESS CHROME V8 RUNTIME DOM & LAZY-ROUTE INTERCEPTOR

_V8_RENDER_LOCK = threading.Lock()
_V8_RENDER_COUNTS: dict[int, int] = {}


def headless_chrome_dom_and_route_renderer(db, session, project_id: int, base_url: str, js_urls: list[str], log_fn) -> int:
    chrome_bin = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome_bin:
        return 0

    from core.scope_guard import ScopeGuard
    proj = db.get_project(project_id) or {}
    scope = ScopeGuard(proj.get("in_scope") or "", proj.get("out_of_scope") or "")
    target_h = ScopeGuard.extract_host(base_url)
    if not target_h or (scope.in_scope and not scope.is_in_scope(base_url)[0]):
        return 0

    with _V8_RENDER_LOCK:
        used_v8 = _V8_RENDER_COUNTS.get(int(project_id), 0)
        if used_v8 >= 4:
            return 0
        _V8_RENDER_COUNTS[int(project_id)] = used_v8 + 1

    resolver_rules = ["MAP 169.254.169.254 0.0.0.0", "MAP 100.100.100.200 0.0.0.0", "MAP [fd00:ec2::254] 0.0.0.0"]
    if target_h not in ("127.0.0.1", "localhost", "::1"):
        resolver_rules.extend(["MAP localhost 0.0.0.0", "MAP 127.0.0.1 0.0.0.0", "MAP [::1] 0.0.0.0"])
    if re.match(r"^[a-z0-9.-]+$", target_h.lower()) and target_h not in ("127.0.0.1", "localhost", "::1"):
        try:
            import ipaddress as _ipa_v8
            from agents.recon_agent import _lookup_scoped_vhost_ip
            vh_ip = _lookup_scoped_vhost_ip(target_h)
            if vh_ip:
                ip_obj = _ipa_v8.ip_address(vh_ip)
                allow_priv = bool(ScopeGuard.classify_target(str(proj.get("primary_target") or "")).get("is_private"))
                if not ip_obj.is_link_local and not ip_obj.is_unspecified and not ip_obj.is_multicast and (
                    allow_priv or (not ip_obj.is_loopback and not ip_obj.is_private)
                ):
                    resolver_rules.append(f"MAP {target_h.lower()} {vh_ip}")
        except Exception:
            pass

    cmd_args = [
        chrome_bin,
        "--headless=new",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-background-networking",
        "--virtual-time-budget=4000",
        f"--host-resolver-rules={', '.join(resolver_rules)}",
        "--dump-dom",
    ]
    sess_px = getattr(session, "proxies", None) or {}
    px_chrome = str(sess_px.get("https") or sess_px.get("http") or "").strip() if isinstance(sess_px, dict) else ""
    if px_chrome:
        px_norm = px_chrome.replace("socks5h://", "socks5://")
        cmd_args.append(f"--proxy-server={px_norm}")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        cmd_args.append("--no-sandbox")
    cmd_args.extend(["--", base_url])

    proc = None
    rendered_html = ""
    try:
        proc = subprocess.Popen(
            cmd_args,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
        out_s, _ = proc.communicate(timeout=12)
        rendered_html = out_s or ""
    except subprocess.TimeoutExpired:
        return 0
    except Exception:
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass

    if len(rendered_html) < 50:
        return 0

    soup = BeautifulSoup(rendered_html[:250000], "html.parser")
    new_discoveries = 0
    for sc in soup.find_all("script", src=True):
        full_js = urllib.parse.urljoin(base_url, sc["src"].strip())
        if full_js.endswith(".js") and full_js not in js_urls:
            if not scope.in_scope or scope.is_in_scope(full_js)[0]:
                js_urls.append(full_js)
                db.upsert_endpoint(project_id, full_js, method="GET", params=[], category="javascript", source="headless_v8_dom")
                new_discoveries += 1

    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith("/") and len(href) > 2 and not href.startswith("//"):
            full_ep = urllib.parse.urljoin(base_url, href.split("?")[0])
            if not scope.in_scope or scope.is_in_scope(full_ep)[0]:
                db.upsert_endpoint(project_id, full_ep, method="GET", params=[], category="web_page", source="headless_v8_dom")
                new_discoveries += 1

    api_re = re.compile(r"""['"`]((?:/api/v\d+/|/api/|/v1/|/v2/|/graphql)[a-zA-Z0-9_\-/\.?=&{}]+)['"`]""")
    for rt in set(api_re.findall(rendered_html[:200000])):
        full_rt = urllib.parse.urljoin(base_url, rt)
        if not scope.in_scope or scope.is_in_scope(full_rt)[0]:
            db.upsert_endpoint(project_id, full_rt, method="GET", params=[], category="api_endpoint", source="headless_v8_dom")
            new_discoveries += 1

    if new_discoveries:
        log_fn(f"  [HEADLESS-V8-DOM] {base_url} -> Chromium V8 ijrosidan so'ng {new_discoveries} ta dinamik JS/route ushlandi!")
    return new_discoveries


# 2. DUAL-STACK IPV6 (AAAA) RESOLVER & ORIGIN WAF-BYPASS PROBER

def resolve_and_probe_ipv6_dual_stack(db, session, project_id: int, apex_domain: str, primary_host: str, log_fn) -> int:
    from core.scope_guard import ScopeGuard
    if bool(getattr(session, "proxies", None)) or bool(ScopeGuard.classify_target(apex_domain).get("is_private")):
        return 0
    bundle = db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    try:
        sys_ns_v6 = list(dns.resolver.Resolver().nameservers)
    except Exception:
        sys_ns_v6 = []
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(dict.fromkeys(sys_ns_v6 + ["8.8.8.8", "1.1.1.1", "9.9.9.9"]))
    resolver.timeout = 1.5
    resolver.lifetime = 2.0

    ipv6_hits = 0
    v6_lock = threading.Lock()

    def _check_one_v6(d: dict):
        nonlocal ipv6_hits
        dom_name = d["domain"]
        if bool(ScopeGuard.classify_target(dom_name).get("is_private")):
            return
        try:
            ans = resolver.resolve(dom_name, "AAAA")
            v6_list = [str(r).strip() for r in ans if ":" in str(r)]
            if not v6_list:
                return
            with v6_lock:
                ipv6_hits += 1
            recs = json.loads(d.get("records_json") or "{}")
            recs["AAAA"] = v6_list
            db.upsert_domain(
                project_id, dom_name, ip=d.get("ip", ""), cname=d.get("cname", ""),
                records=recs, cdn_waf=d.get("cdn_waf", ""), source=d.get("source", "ipv6_enum"),
            )
            v6_addr = v6_list[0]
            for sch in ("https", "http"):
                try:
                    r6 = session.get(f"{sch}://[{v6_addr}]/", headers={"Host": dom_name}, timeout=3.0, verify=False, allow_redirects=False)
                    if r6.status_code in (200, 301, 302, 401, 403):
                        srv6 = r6.headers.get("Server", "")
                        is_cf_v4 = "cloudflare" in (d.get("cdn_waf") or "").lower()
                        is_cf_v6 = "cloudflare" in srv6.lower() or "cf-ray" in {k.lower() for k in r6.headers.keys()}
                        if is_cf_v4 and not is_cf_v6:
                            db.upsert_finding(
                                project_id, "SPECTRE-Runtime (IPv6-DualStack)",
                                f"[CONFIRMED] IPv6 Dual-Stack Origin Direct Access ({dom_name} -> [{v6_addr}])",
                                "WAF / CDN Bypass via IPv6", "High", 7.8,
                                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-284", "A05:2021 - Security Misconfiguration",
                                f"{dom_name} ([{v6_addr}])",
                                f"IPv4 is behind CDN/WAF ({d.get('cdn_waf')}), but IPv6 [{v6_addr}] responds directly (HTTP {r6.status_code}, Server: {srv6})",
                                "Domenning IPv4 manzili WAF ortida bo'lsa-da, IPv6 (AAAA) manzili to'g'ridan-to'g'ri origin serverga ochiq qolgan.",
                                "ip6tables / Cloud Firewall orqali IPv6 interfeysda ham faqat CDN subnetlariga ruxsat bering.",
                            )
                        break
                except Exception:
                    pass
        except Exception:
            pass

    ex_v6 = concurrent.futures.ThreadPoolExecutor(max_workers=10)
    futs_v6 = [ex_v6.submit(_check_one_v6, d_row) for d_row in domains[:30]]
    concurrent.futures.wait(futs_v6, timeout=8)
    ex_v6.shutdown(wait=False, cancel_futures=True)

    if ipv6_hits:
        log_fn(f"  [IPv6-DUAL-STACK] {ipv6_hits} ta subdomenda AAAA (IPv6) yozuvlari aniqlandi va tekshirildi!")
    return ipv6_hits


# 3. DEEP CSP DIRECTIVE MINER & STATIC NONCE REUSE AUDITOR

def audit_csp_deep_and_static_nonce(db, session, project_id: int, base_url: str, apex_domain: str, log_fn) -> int:
    from agents.active_web_auditor import _ensure_go_web_suite_host_data

    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url, apex_domain=apex_domain)
    if go_hd is not None:
        return int(go_hd.get("csp_issues_count") or 0)
    nonce_re = re.compile(r"'nonce-([A-Za-z0-9+/=_\-]{6,})'")
    host_re = re.compile(r"(?:https?|wss?)://([a-zA-Z0-9.\-_]+(?::\d+)?(?:/[^\s;,'\"]*)?)")
    issues = 0

    try:
        r1 = session.get(base_url, timeout=5, verify=False)
        csp1 = r1.headers.get("Content-Security-Policy") or r1.headers.get("Content-Security-Policy-Report-Only") or ""
        if not csp1:
            return 0
        r2 = session.get(base_url, headers={"Cache-Control": "no-cache", "Pragma": "no-cache"}, timeout=5, verify=False, _bypass_cache=True)
        csp2 = r2.headers.get("Content-Security-Policy") or r2.headers.get("Content-Security-Policy-Report-Only") or ""
        cache_hdr_blob = " ".join(
            str(r2.headers.get(hk) or "")
            for hk in ("CF-Cache-Status", "X-Cache", "X-Cache-Hits", "Age")
        ).upper()
        is_cdn_cached = "HIT" in cache_hdr_blob or (str(r2.headers.get("Age") or "0").isdigit() and int(r2.headers.get("Age") or "0") > 0)

        nonces1 = set(nonce_re.findall(csp1))
        nonces2 = set(nonce_re.findall(csp2))
        reused_nonces = [] if is_cdn_cached else sorted(nonces1 & nonces2)

        if reused_nonces:
            issues += 1
            db.upsert_finding(
                project_id, "SPECTRE-Runtime (CSP-Auditor)",
                f"[CONFIRMED] Static / Reusable CSP Nonce Detected ({reused_nonces[0][:18]})",
                "Content-Security-Policy Weakness", "High", 7.4,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-330", "A05:2021 - Security Misconfiguration",
                base_url, f"Static Nonce across multiple HTTP requests: 'nonce-{reused_nonces[0]}'",
                "Content-Security-Policy sarlavhasidagi 'nonce' qiymati har bir so'rovda yangilanmasdan statik qaytmoqda — bu CSP himoyasini bekor qiladi.",
                "CSP nonce qiymatini har bir HTTP javob uchun kriptografik tasodifiy (CSPRNG) generatsiya qiling.",
            )
            log_fn(f"  [STATIC-CSP-NONCE] {base_url} -> Statik CSP nonce aniqlandi: {reused_nonces[0][:16]}!")

        from core.scope_guard import ScopeGuard
        proj_c = db.get_project(project_id) or {}
        scope_c = ScopeGuard(proj_c.get("in_scope") or "", proj_c.get("out_of_scope") or "")
        csp_subs = set()
        ws_eps = set()
        for raw_match in host_re.findall(csp1):
            h_only = raw_match.split("/")[0].split(":")[0].lower().lstrip("*.")
            if (h_only == apex_domain or h_only.endswith("." + apex_domain)) and (not scope_c.in_scope or scope_c.is_in_scope(h_only)[0]):
                csp_subs.add(h_only)
                db.upsert_domain(project_id, h_only, source="csp_directive")
        for ws_m in re.findall(r"(wss?://[a-zA-Z0-9.\-_:/]+)", csp1):
            ws_http = "https://" + ws_m.split("://", 1)[1]
            if not scope_c.in_scope or scope_c.is_in_scope(ws_http)[0]:
                ws_eps.add(ws_m)
                db.upsert_endpoint(project_id, ws_m, method="GET", params=[], category="api_endpoint", risk_tags=["csp_websocket"], source="csp_connect_src")

        for rep_m in re.findall(r"(?:report-uri|report-to)\s+([^\s;]+)", csp1):
            if rep_m.startswith("/") or rep_m.startswith("http"):
                full_rep = urllib.parse.urljoin(base_url, rep_m)
                if not scope_c.in_scope or scope_c.is_in_scope(full_rep)[0]:
                    db.upsert_endpoint(project_id, full_rep, method="POST", params=[], category="api_endpoint", risk_tags=["csp_collector"], source="csp_report_uri")

        if csp_subs or ws_eps:
            log_fn(f"  [CSP-MINER] {base_url} -> {len(csp_subs)} ta subdomen va {len(ws_eps)} ta WebSocket CSP ichidan ajratib olindi!")
    except Exception:
        pass
    return issues


# 4. CORPORATE BGPVIEW ASN & MULTI-SIGNAL BACKEND CORRELATOR

def build_corporate_org_and_backend_correlation_graph(db, session, project_id: int, apex_domain: str, log_fn) -> dict[str, Any]:
    bundle = db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    services = bundle.get("http_services", [])

    # Part A: Multi-Signal Backend Server Correlation (Direct Origin IP + Server + WAF, excluding CDN Anycast edges)
    cdn_edge_kw = ("cloudflare", "cloudfront", "akamai", "fastly", "imperva", "incapsula", "qrator", "ddos-guard", "sucuri", "gcore")
    ip_by_host = {
        d["domain"]: d.get("ip", "")
        for d in domains
        if d.get("ip") and not any(ck in str(d.get("cdn_waf") or "").lower() for ck in cdn_edge_kw)
    }
    backend_groups: dict[str, list[str]] = {}
    for svc in services:
        u = svc.get("url", "")
        h = (urllib.parse.urlparse(u).hostname or "").lower()
        ip_v = ip_by_host.get(h, "")
        if not ip_v:
            continue
        srv = (svc.get("server") or "unknown").lower()
        waf = (svc.get("waf") or "direct").lower()
        if any(ck in f"{srv} {waf}" for ck in cdn_edge_kw):
            continue
        subnet = ".".join(ip_v.split(".")[:3]) + ".0/24" if ip_v.count(".") == 3 else ip_v
        sig = f"{subnet}|{srv}|{waf}"
        if subnet:
            backend_groups.setdefault(sig, []).append(h)

    shared_backends = {k: sorted(set(v)) for k, v in backend_groups.items() if len(set(v)) > 1}
    if shared_backends:
        summary_parts = [f"[{sig} -> {', '.join(hosts[:5])} ({len(hosts)} hosts)]" for sig, hosts in list(shared_backends.items())[:5]]
        db.log_task(
            project_id,
            "SPECTRE-Intel",
            "shared_backend_graph",
            "COMPLETED",
            apex_domain,
            ("Shared Backend Clusters: " + " ; ".join(summary_parts))[:240],
        )
        log_fn(f"  [BACKEND-CORRELATOR] {len(shared_backends)} ta umumiy backend klasteri aniqlandi!")
    return shared_backends


# 5. CALIBRATED SEMANTIC REST API ENDPOINT PREDICTOR

def predict_and_verify_semantic_rest_endpoints(db, session, project_id: int, base_url: str, log_fn) -> int:
    from agents.active_web_auditor import _ensure_go_web_suite_host_data

    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url)
    if go_hd is not None:
        return int(go_hd.get("semantic_routes_count") or 0)
    bundle = db.get_project_bundle(project_id)
    res_re = re.compile(r"((?:/api)?/v\d+/[a-zA-Z0-9_\-]+)$")
    base_resources: set[str] = set()

    for ep in bundle.get("endpoints", []):
        u = ep.get("url", "")
        if u.startswith(base_url):
            p = urllib.parse.urlparse(u).path.rstrip("/")
            m = res_re.search(p)
            if m:
                base_resources.add(m.group(1))

    if not base_resources:
        return 0

    cal_hash, cal_len, cal_status, cal_jitter = "", -1, -1, 0
    try:
        rc1 = session.get(urllib.parse.urljoin(base_url, "/api/v999_spectre_nonexistent/check"), timeout=4, verify=False, allow_redirects=False)
        rc2 = session.get(urllib.parse.urljoin(base_url, "/api/v998_spectre_nonexistent/verify"), timeout=4, verify=False, allow_redirects=False)
        cal_status = rc1.status_code
        cal_len = len(rc1.text)
        cal_jitter = abs(cal_len - len(rc2.text))
        cal_hash = hashlib.sha256(rc1.text.encode("utf-8", errors="ignore")).hexdigest()
    except Exception:
        pass

    tol_sem = max(25, cal_jitter * 4, int(max(0, cal_len) * 0.12))
    verified_preds: list[str] = []
    pred_lock = threading.Lock()
    sem_pairs = [
        (f"{res_p}/{action}", urllib.parse.urljoin(base_url, f"{res_p}/{action}"))
        for res_p in sorted(base_resources)[:5]
        for action in ("me", "search", "export", "config", "stats", "list")
    ]

    def _probe_sem_pair(pair: tuple[str, str]):
        cand_p, cand_u = pair
        try:
            r = session.get(cand_u, timeout=3.5, verify=False, allow_redirects=False)
            if r.status_code == 200 and len(r.text) > 20 and "application/json" in r.headers.get("Content-Type", "").lower():
                rh = hashlib.sha256(r.text.encode("utf-8", errors="ignore")).hexdigest()
                low_t = r.text.lower()
                is_diff = (cal_status != 200) or (rh != cal_hash and abs(len(r.text) - cal_len) > tol_sem)
                if is_diff and '"not found"' not in low_t and '"status":404' not in low_t:
                    with pred_lock:
                        verified_preds.append(cand_p)
                    db.upsert_endpoint(project_id, cand_u, method="GET", params=[], category="api_endpoint", risk_tags=["semantic_predicted"], status_code=200, source="semantic_predictor")
        except Exception:
            pass

    ex_sem = concurrent.futures.ThreadPoolExecutor(max_workers=6)
    futs_sem = [ex_sem.submit(_probe_sem_pair, sp) for sp in sem_pairs]
    concurrent.futures.wait(futs_sem, timeout=8.5)
    ex_sem.shutdown(wait=False, cancel_futures=True)

    if verified_preds:
        db.upsert_finding(
            project_id, "SPECTRE-Runtime (Semantic-Predictor)",
            f"[CONFIRMED] Undocumented Semantic REST Endpoints Discovered ({len(verified_preds)} routes)",
            "Hidden API Surface", "Medium", 5.3,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200", "A05:2021 - Security Misconfiguration",
            base_url, f"Verified Semantic Routes: {', '.join(verified_preds[:10])}",
            "Mavjud API resurs nomlaridan semantik bashorat (/export, /search, /config, /me) orqali hujjatlashtirilmagan faol JSON endpointlar topildi.",
            "Ichki export/config/stats endpointlarida qat'iy avtorizatsiya tekshiruvini o'rnating.",
        )
        log_fn(f"  [SEMANTIC-API] {base_url} -> {len(verified_preds)} ta yashirin REST endpoint topildi: {', '.join(verified_preds[:5])}")
    return len(verified_preds)


# 6. NON-ROOT PURE-PYTHON UDP SERVICE INSPECTOR (161/SNMP & 123/NTP)

SNMP_PUBLIC_SYSDESCR_PKT = bytes.fromhex("302902010104067075626c6963a01c02041a2b3c4d020100020100300e300c06082b060102010101000500")
NTP_MODE3_PKT = b"\x1b" + (47 * b"\x00")


def probe_udp_services_safe(db, project_id: int, log_fn, session=None) -> int:
    if session is not None and getattr(session, "proxies", None):
        return 0
    bundle = db.get_project_bundle(project_id)
    cdn_keywords = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula")
    target_ips = []
    for d in bundle.get("domains", []):
        ip = (d.get("ip") or "").strip()
        cdn = (d.get("cdn_waf") or "").lower()
        if ip and "." in ip and not any(k in cdn for k in cdn_keywords) and ip not in target_ips:
            target_ips.append(ip)

    hits = 0
    for ip in target_ips[:4]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s_udp:
                s_udp.settimeout(1.8)
                s_udp.sendto(SNMP_PUBLIC_SYSDESCR_PKT, (ip, 161))
                data, _ = s_udp.recvfrom(2048)
                has_snmp_exc = any(tag in data for tag in (b"\x80\x00", b"\x81\x00", b"\x82\x00"))
                if data and len(data) > 28 and b"public" in data and b"\xa2" in data and not has_snmp_exc:
                    ascii_sys = "".join(chr(b) if 32 <= b < 127 else " " for b in data[24:]).strip()
                    if len(ascii_sys) >= 4:
                        hits += 1
                        db.upsert_port(project_id, ip, 161, "udp", ip=ip, service="snmp", version=ascii_sys[:120], source="udp_prober")
                        db.upsert_finding(
                            project_id, "SPECTRE-Runtime (UDP-Inspector)",
                            f"[CONFIRMED] Exposed SNMP Service with Default 'public' Community ({ip}:161/udp)",
                            "Network Service Exposure", "Critical", 9.1,
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-287", "A05:2021 - Security Misconfiguration",
                            f"{ip}:161/udp", f"SNMPv2c community 'public' sysDescr.0: {ascii_sys[:180]}",
                            "Serverda UDP 161 (SNMP) porti standart 'public' kaliti bilan tashqi internet uchun ochiq qoldirilgan.",
                            "SNMP xizmatini tashqi interfeysdan Firewall orqali yoping va SNMPv3 autentifikatsiyasiga o'ting.",
                        )
                        log_fn(f"  [UDP-SNMP-HIT] {ip}:161/udp -> 'public' sysDescr: {ascii_sys[:80]}!")
        except Exception:
            pass

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s_ntp:
                s_ntp.settimeout(1.5)
                s_ntp.sendto(NTP_MODE3_PKT, (ip, 123))
                ndata, _ = s_ntp.recvfrom(1024)
                if ndata and len(ndata) >= 48:
                    hits += 1
                    db.upsert_port(project_id, ip, 123, "udp", ip=ip, service="ntp", version="NTPv3/v4", source="udp_prober")
                    log_fn(f"  [UDP-NTP] {ip}:123/udp ochiq (NTP javob olindi).")
        except Exception:
            pass
    return hits


# 7. WEBASSEMBLY (.WASM) BINARY STRING EXTRACTOR & SERVER-TIMING MINER

_SEEN_TIMING_LOCK = threading.Lock()
_SEEN_TIMING_BY_PROJ: dict[int, set[tuple[str, ...]]] = {}


def clear_project_dedup_state(project_id: int) -> None:
    with _SEEN_TIMING_LOCK:
        _SEEN_TIMING_BY_PROJ.pop(project_id, None)
    with _V8_RENDER_LOCK:
        _V8_RENDER_COUNTS.pop(int(project_id), None)


def _persist_server_timing_leak(
    db,
    project_id: int,
    base_url: str,
    st_hdr: str,
    services_leaked: list[str],
    log_fn,
) -> int:
    if not services_leaked:
        return 0
    sig_t = tuple(sorted(s.lower() for s in services_leaked[:8]))
    with _SEEN_TIMING_LOCK:
        seen_t = _SEEN_TIMING_BY_PROJ.setdefault(project_id, set())
        is_first_t = sig_t not in seen_t
        if is_first_t:
            seen_t.add(sig_t)
    if not is_first_t:
        return 0
    db.upsert_finding(
        project_id, "SPECTRE-Runtime",
        f"Internal Microservice Metrics Disclosed in Server-Timing Header ({', '.join(services_leaked[:3])})",
        "Information Disclosure", "Low", 3.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200", "A05:2021 - Security Misconfiguration",
        base_url, f"Server-Timing: {st_hdr[:180]} | Services: {', '.join(services_leaked[:8])}",
        "HTTP javobidagi Server-Timing sarlavhasi ichki mikroservis nomlari va ma'lumotlar bazasi vaqtlarini oshkor qilmoqda.",
        "Production reverse-proxy darajasida Server-Timing sarlavhasini tashqi foydalanuvchilardan yashiring.",
    )
    log_fn(f"  [SERVER-TIMING] {base_url} -> {st_hdr[:100]}")
    return 1


def analyze_wasm_binaries_and_server_timing(db, session, project_id: int, base_url: str, js_urls: list[str], log_fn) -> int:
    from agents.active_web_auditor import _ensure_go_web_suite_host_data

    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url, js_urls=js_urls)
    if go_hd is not None:
        st_added = _persist_server_timing_leak(
            db,
            project_id,
            base_url,
            str(go_hd.get("server_timing_raw") or ""),
            [str(s) for s in (go_hd.get("server_timing_services") or []) if s],
            log_fn,
        )
        return int(go_hd.get("wasm_hits_count") or 0) + st_added
    hits = 0
    wasm_urls: set[str] = set()
    wasm_re = re.compile(r"""['"`]([^'"`]+\.wasm(?:\?[^'"`]*)?)['"`]""")
    from core.scope_guard import ScopeGuard
    proj_w = (db.get_project(project_id) if hasattr(db, "get_project") else None) or {}
    wasm_scope = ScopeGuard(proj_w.get("in_scope") or "", proj_w.get("out_of_scope") or "")
    px_w = bool(getattr(session, "proxies", None))

    try:
        r = session.get(base_url, timeout=5, verify=False)
        st_hdr = r.headers.get("Server-Timing", "")
        if st_hdr:
            cdn_timing_ignore = {
                "cfcachestatus", "cfedge", "cforigin", "cdn-cache", "cdn", "ak_p",
                "fastly", "varnish", "cache", "edge", "miss", "hit", "host", "co_id",
                "req_id", "request_id", "trace", "ats", "envoy", "haproxy", "pop", "dc", "rtt", "edge-cache",
            }
            services_leaked: list[str] = []
            for seg in st_hdr.split(","):
                seg_s = seg.strip()
                if ";" not in seg_s:
                    continue
                tok = seg_s.split(";", 1)[0].strip()
                tl = tok.lower()
                if not tok or tl in cdn_timing_ignore or tl.startswith(("cf", "ak_", "cdn", "edge")):
                    continue
                if re.search(r'desc=["\']?(?:hit|miss|pass|cp\d+)', seg_s, re.I):
                    continue
                if tok not in services_leaked:
                    services_leaked.append(tok)
            if services_leaked:
                sig_t = tuple(sorted(s.lower() for s in services_leaked[:8]))
                with _SEEN_TIMING_LOCK:
                    seen_t = _SEEN_TIMING_BY_PROJ.setdefault(project_id, set())
                    is_first_t = sig_t not in seen_t
                    if is_first_t:
                        seen_t.add(sig_t)
                if is_first_t:
                    hits += 1
                    db.upsert_finding(
                        project_id, "SPECTRE-Runtime",
                        f"Internal Microservice Metrics Disclosed in Server-Timing Header ({', '.join(services_leaked[:3])})",
                        "Information Disclosure", "Low", 3.1,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200", "A05:2021 - Security Misconfiguration",
                        base_url, f"Server-Timing: {st_hdr[:180]} | Services: {', '.join(services_leaked[:8])}",
                        "HTTP javobidagi Server-Timing sarlavhasi ichki mikroservis nomlari va ma'lumotlar bazasi vaqtlarini oshkor qilmoqda.",
                        "Production reverse-proxy darajasida Server-Timing sarlavhasini tashqi foydalanuvchilardan yashiring.",
                    )
                    log_fn(f"  [SERVER-TIMING] {base_url} -> {st_hdr[:100]}")
        for wm in wasm_re.findall(r.text[:200000]):
            nxt = urllib.parse.urljoin(base_url, wm)
            if not is_unsafe_redirect_target(nxt, wasm_scope, proxy_active=px_w):
                wasm_urls.add(nxt)
    except Exception:
        pass

    for ju in js_urls[:12]:
        try:
            j_txt = fetch_cached_text(session, project_id, ju, timeout=4.5, max_chars=250000)
            if j_txt:
                for wm in wasm_re.findall(j_txt):
                    nxt = urllib.parse.urljoin(ju, wm)
                    if not is_unsafe_redirect_target(nxt, wasm_scope, proxy_active=px_w):
                        wasm_urls.add(nxt)
        except Exception:
            pass

    str_re = re.compile(rb"((?:/api/v\d+/|/api/|/v1/|/v2/|https?://)[a-zA-Z0-9_\-/\.?=&:]{4,100})")
    for wu in sorted(wasm_urls)[:5]:
        try:
            rw = session.get(wu, timeout=6, verify=False)
            if rw.status_code == 200 and rw.content.startswith(b"\x00asm"):
                wasm_eps = sorted({m.decode("ascii", errors="ignore") for m in str_re.findall(rw.content[:500000])})
                for wep in wasm_eps:
                    db.upsert_endpoint(project_id, urllib.parse.urljoin(base_url, wep), method="GET", params=[], category="api_endpoint", risk_tags=["wasm_binary"], source="wasm_extractor")
                hits += 1
                db.log_task(
                    project_id,
                    "SPECTRE-Intel",
                    "wasm_deconstructed",
                    "COMPLETED",
                    wu,
                    f"WASM ({len(rw.content)}B, {len(wasm_eps)} routes): {', '.join(wasm_eps[:8])}",
                )
                log_fn(f"  [WASM-BINARY] {wu} -> {len(wasm_eps)} ta endpoint tiklandi!")
        except Exception:
            pass
    return hits


from core.plugin_runner import ScanPhase, run_plugin_safely


def run_runtime_network_suite(agent, project_id: int, apex_domain: str, primary_host: str, base_url: str, js_urls: list[str], log_fn) -> None:
    log_fn(f"  [Runtime-Network-Suite] {base_url} ustida Headless V8, CSP Nonce, Semantic REST va WASM modullari ishga tushirildi...")
    db = agent.db
    session = agent.session

    run_plugin_safely(db, project_id, "rt_headless_v8", headless_chrome_dom_and_route_renderer, db, session, project_id, base_url, js_urls, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "rt_csp_nonce", audit_csp_deep_and_static_nonce, db, session, project_id, base_url, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "rt_semantic_rest", predict_and_verify_semantic_rest_endpoints, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "rt_wasm_timing", analyze_wasm_binaries_and_server_timing, db, session, project_id, base_url, js_urls, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    from core.scope_guard import ScopeGuard
    if ScopeGuard.extract_host(base_url).lower() == ScopeGuard.extract_host(primary_host).lower():
        run_plugin_safely(db, project_id, "rt_backend_correlator", build_corporate_org_and_backend_correlation_graph, db, session, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_END)
    db.log_task(project_id, "SPECTRE-Runtime", "runtime_network_suite", "COMPLETED", f"runtime_suite {base_url}", f"Executed Runtime & Network Suite on {base_url}")




