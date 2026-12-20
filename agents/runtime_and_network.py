"""
DEADHAND — Native Rust HTML5 DOM/Route Lexer, IPv6 Dual-Stack, CSP Nonce, UDP & WASM Modules
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import socket
import threading
import urllib.parse
from typing import Any

from core.http_engine import fetch_cached_text, is_unsafe_redirect_target
from core.native_bridge import (
    fast_go_fetch_js_batch,
    fast_go_probe_http_batch,
    fast_go_query_dns_batch,
    fast_rust_extract_html_surface,
    fast_rust_extract_js_surface,
    get_go_indexer_bin,
    is_native_eligible_session,
    is_vendor_js_or_map_py,
)

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent


# 1. NATIVE GO/RUST HTML5 DOM & LAZY-CHUNK ROUTE INSPECTOR

_DOM_LEXER_LOCK = threading.Lock()
_DOM_LEXER_COUNTS: dict[int, int] = {}


def inspect_native_dom_and_lazy_routes(db, session, project_id: int, base_url: str, js_urls: list[str], log_fn) -> int:
    from agents import cli_orchestrator, recon_stage36_native
    from core.scope_guard import ScopeGuard

    proj = db.get_project(project_id) or {}
    scope = ScopeGuard(proj.get("in_scope") or "", proj.get("out_of_scope") or "")
    target_h = ScopeGuard.extract_host(base_url)
    if not target_h or (scope.in_scope and not scope.is_in_scope(base_url)[0]):
        return 0

    proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, js_cdir = recon_stage36_native.build_session_transport_ctx(
        db, session, project_id, scope=scope
    )
    if proxy_str and not cli_orchestrator._verify_proxy_fail_closed(proxy_str):
        return 0

    with _DOM_LEXER_LOCK:
        used_dom = _DOM_LEXER_COUNTS.get(int(project_id), 0)
        if used_dom >= 4:
            return 0
        _DOM_LEXER_COUNTS[int(project_id)] = used_dom + 1

    rendered_html = ""
    if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        pu = urllib.parse.urlparse(base_url)
        sch = (pu.scheme or "https").lower()
        h_low = (pu.hostname or "").lower()
        pt = int(pu.port or (443 if sch == "https" else 80))
        rep_dom = fast_go_probe_http_batch(
            {
                "hosts": [{"domain": h_low, "is_hv": True, "candidates": [{"scheme": sch, "url": base_url, "port": pt, "known_live": True}]}],
                "primary_host": h_low,
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "proxy_url": proxy_str,
                "custom_headers": auth_hdrs,
                "js_cache_dir": js_cdir,
                "concurrency": 2,
                "timeout_ms": 4000,
            },
            timeout_s=12.0,
        )
        hit_obj = (rep_dom.get("live_hosts") or {}).get(h_low) or {}
        cf_p = str(hit_obj.get("cache_file") or "")
        if cf_p and pathlib.Path(cf_p).is_file() and not pathlib.Path(cf_p).is_symlink():
            rendered_html = pathlib.Path(cf_p).read_text(encoding="utf-8", errors="ignore")
        if not rendered_html:
            rendered_html = str(hit_obj.get("body") or "")
    if not rendered_html and session is not None:
        rendered_html = fetch_cached_text(session, project_id, base_url, timeout=4.5, max_chars=250000)

    if len(rendered_html) < 40:
        return 0

    surf = fast_rust_extract_html_surface(rendered_html[:80000])
    new_discoveries = 0
    cand_js: list[str] = []
    px_dom = bool(proxy_str)
    base_h_dom = target_h.lower()

    def _is_dom_url_allowed(u_chk: str) -> bool:
        if scope.in_scope:
            if not scope.is_in_scope(u_chk)[0]:
                return False
        else:
            if ScopeGuard.extract_host(u_chk).lower() != base_h_dom:
                return False
        return not is_unsafe_redirect_target(u_chk, scope, proxy_active=px_dom)

    for raw_sc in list(surf.get("scripts") or []) + list(surf.get("preload_scripts") or []):
        sc_src = str(raw_sc.get("src") or "") if isinstance(raw_sc, dict) else str(raw_sc or "")
        if not sc_src.strip():
            continue
        full_js = urllib.parse.urljoin(base_url, sc_src.strip())
        clean_js = full_js.split("?", 1)[0].lower()
        if clean_js.endswith((".js", ".mjs")) and _is_dom_url_allowed(full_js):
            if full_js not in js_urls:
                js_urls.append(full_js)
                db.upsert_endpoint(project_id, full_js, method="GET", params=[], category="javascript", source="native_dom_surface")
                new_discoveries += 1
            if not is_vendor_js_or_map_py(full_js) and full_js not in cand_js:
                cand_js.append(full_js)

    for raw_href in list(surf.get("anchors") or []) + list(surf.get("forms") or []) + list(surf.get("inline_routes") or []):
        if isinstance(raw_href, dict):
            href = str(raw_href.get("href") or raw_href.get("action") or "").strip()
        else:
            href = str(raw_href or "").strip()
        if not href or href.startswith(("#", "//", "javascript:", "mailto:", "tel:")):
            continue
        full_ep = urllib.parse.urljoin(base_url, href.split("#", 1)[0])
        if _is_dom_url_allowed(full_ep):
            ep_cat = "api_endpoint" if any(k in full_ep.lower() for k in ("/api/", "/v1/", "/v2/", "/graphql", "/trpc")) else "web_page"
            db.upsert_endpoint(project_id, full_ep.split("?", 1)[0], method="GET", params=[], category=ep_cat, source="native_dom_surface")
            new_discoveries += 1

    first_party_js = (cand_js + [u for u in js_urls if not is_vendor_js_or_map_py(u)])[:4]
    if first_party_js and is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        js_rep = fast_go_fetch_js_batch(
            {
                "urls": first_party_js,
                "js_cache_dir": js_cdir,
                "vhost_ip_map": vhost_map,
                "proxy_url": proxy_str,
                "custom_headers": auth_hdrs,
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "concurrency": 4,
                "timeout_ms": 4500,
            },
            timeout_s=12.0,
        )
        for j_it in js_rep.get("fetched") or []:
            if not isinstance(j_it, dict):
                continue
            ju = str(j_it.get("url") or "")
            j_body = ""
            j_cf = str(j_it.get("cache_file") or "")
            if j_cf and pathlib.Path(j_cf).is_file() and not pathlib.Path(j_cf).is_symlink():
                j_body = pathlib.Path(j_cf).read_text(encoding="utf-8", errors="ignore")
            if not j_body:
                j_body = str(j_it.get("body") or "")
            j_surf = fast_rust_extract_js_surface(j_body, ju) if j_body else None
            if not isinstance(j_surf, dict) or j_surf.get("is_vendor"):
                continue
            for rt in list(j_surf.get("routes") or []) + list(j_surf.get("grpc_web_routes") or []):
                rt_s = str(rt or "")
                if rt_s.startswith("//"):
                    continue
                full_rt = urllib.parse.urljoin(base_url, rt_s)
                if _is_dom_url_allowed(full_rt):
                    db.upsert_endpoint(project_id, full_rt.split("?", 1)[0], method="GET", params=[], category="api_endpoint", source="native_dom_surface")
                    new_discoveries += 1
            for chk in j_surf.get("chunks") or []:
                chk_s = str(chk or "")
                if chk_s.startswith("//"):
                    continue
                full_ck = urllib.parse.urljoin(ju or base_url, chk_s)
                if full_ck.split("?", 1)[0].lower().endswith((".js", ".mjs")) and full_ck not in js_urls:
                    if _is_dom_url_allowed(full_ck):
                        js_urls.append(full_ck)
                        db.upsert_endpoint(project_id, full_ck, method="GET", params=[], category="javascript", source="native_dom_surface")
                        new_discoveries += 1

    db.log_task(
        project_id, "DEADHAND-Runtime", "deadhand_dom_route_lexer", "COMPLETED",
        f"native:rust_dom_route_lexer {base_url}", f"Extracted {new_discoveries} DOM/JS routes and lazy chunks",
    )
    if new_discoveries:
        log_fn(f"  [NATIVE-DOM-ROUTES] {base_url} -> Go/Rust HTML5+JS tahlilidan {new_discoveries} ta dinamik JS/route ushlandi!")
    return new_discoveries


# 2. DUAL-STACK IPV6 (AAAA) RESOLVER & ORIGIN WAF-BYPASS PROBER

def resolve_and_probe_ipv6_dual_stack(db, session, project_id: int, apex_domain: str, primary_host: str, log_fn) -> int:
    from core.scope_guard import ScopeGuard
    if bool(getattr(session, "proxies", None)) or bool(ScopeGuard.classify_target(apex_domain).get("is_private")):
        return 0
    bundle = db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    cand_rows = [
        d for d in domains[:30]
        if d.get("domain") and not bool(ScopeGuard.classify_target(str(d["domain"])).get("is_private"))
    ]
    if not cand_rows:
        return 0
    dns_rep = fast_go_query_dns_batch(
        [{"target": str(d["domain"]), "qtype": "AAAA"} for d in cand_rows],
        concurrency=12,
        timeout_ms=1600,
    )
    import ipaddress as _ipa6

    def _is_public_routable_ipv6(addr_s: str) -> bool:
        try:
            ip6 = _ipa6.IPv6Address(str(addr_s or "").strip())
        except ValueError:
            return False
        if ScopeGuard.is_cloud_metadata_or_nonroutable_ip(ip6):
            return False
        eff = ScopeGuard._unwrap_ip(ip6)
        return bool(
            eff.is_global
            and not (
                eff.is_private
                or eff.is_loopback
                or eff.is_link_local
                or eff.is_reserved
                or eff.is_multicast
                or eff.is_unspecified
            )
        )

    aaaa_by_dom: dict[str, list[str]] = {}
    for res_it in dns_rep.get("results") or []:
        if isinstance(res_it, dict) and res_it.get("target"):
            v6s = [
                str(r).strip()
                for r in (res_it.get("records") or [])
                if ":" in str(r) and _is_public_routable_ipv6(str(r).strip())
            ]
            if v6s:
                aaaa_by_dom[str(res_it["target"]).lower()] = v6s
    if not aaaa_by_dom:
        return 0

    ipv6_hits = 0
    v6_lock = threading.Lock()

    def _check_one_v6(d: dict):
        nonlocal ipv6_hits
        dom_name = str(d["domain"])
        v6_list = aaaa_by_dom.get(dom_name.lower()) or []
        if not v6_list:
            return
        try:
            with v6_lock:
                ipv6_hits += 1
            try:
                raw_recs = json.loads(d.get("records_json") or "{}")
                recs = raw_recs if isinstance(raw_recs, dict) else {}
            except Exception:
                recs = {}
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
                                project_id, "DEADHAND-Runtime (IPv6-DualStack)",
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
    futs_v6 = [ex_v6.submit(_check_one_v6, d_row) for d_row in cand_rows if str(d_row["domain"]).lower() in aaaa_by_dom]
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
                project_id, "DEADHAND-Runtime (CSP-Auditor)",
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
            if (
                (h_only == apex_domain or h_only.endswith("." + apex_domain))
                and (scope_c.is_in_scope(h_only)[0] if scope_c.in_scope else not scope_c.is_out_of_scope(h_only, proxy_active=True)[0])
            ):
                csp_subs.add(h_only)
                db.upsert_domain(project_id, h_only, source="csp_directive")
        px_csp = bool(getattr(session, "proxies", None))
        for ws_m in re.findall(r"(wss?://[a-zA-Z0-9.\-_:/]+)", csp1):
            ws_http = "https://" + ws_m.split("://", 1)[1]
            if (not scope_c.in_scope or scope_c.is_in_scope(ws_http)[0]) and not is_unsafe_redirect_target(ws_http, scope_c, proxy_active=px_csp):
                ws_eps.add(ws_m)
                db.upsert_endpoint(project_id, ws_m, method="GET", params=[], category="api_endpoint", risk_tags=["csp_websocket"], source="csp_connect_src")

        for rep_m in re.findall(r"(?:report-uri|report-to)\s+([^\s;]+)", csp1):
            if (rep_m.startswith("/") and not rep_m.startswith("//")) or rep_m.startswith(("http://", "https://")):
                full_rep = urllib.parse.urljoin(base_url, rep_m)
                if (not scope_c.in_scope or scope_c.is_in_scope(full_rep)[0]) and not is_unsafe_redirect_target(full_rep, scope_c, proxy_active=px_csp):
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
            "DEADHAND-Intel",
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

    from core.native_bridge import fast_structural_hash

    cal_hash, cal_shash, cal_len, cal_status, cal_jitter = "", 0, -1, -1, 0
    try:
        rc1 = session.get(urllib.parse.urljoin(base_url, "/api/v999_deadhand_nonexistent/check"), timeout=4, verify=False, allow_redirects=False)
        rc2 = session.get(urllib.parse.urljoin(base_url, "/api/v998_deadhand_nonexistent/verify"), timeout=4, verify=False, allow_redirects=False)
        cal_status = rc1.status_code
        cal_len = (len(rc1.text) + len(rc2.text)) // 2
        cal_jitter = abs(len(rc1.text) - len(rc2.text))
        cal_hash = hashlib.sha256(rc1.text.encode("utf-8", errors="ignore")).hexdigest()
        cal_shash = fast_structural_hash(rc1.text[:16384])
    except Exception:
        pass

    tol_sem = max(500, cal_jitter * 4, int(max(0, cal_len) * 0.12))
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
                r_shash = fast_structural_hash(r.text[:16384])
                low_t = r.text.lower()
                is_diff = (cal_status != 200) or (
                    rh != cal_hash
                    and (not cal_shash or r_shash != cal_shash)
                    and abs(len(r.text) - cal_len) > tol_sem
                )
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
            project_id, "DEADHAND-Runtime (Semantic-Predictor)",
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
    from core.native_bridge import fast_go_probe_udp_sockets, get_go_indexer_bin
    from core.scope_guard import ScopeGuard

    if session is not None and getattr(session, "proxies", None):
        return 0
    if get_go_indexer_bin() is None:
        return 0
    bundle = db.get_project_bundle(project_id)
    proj = bundle.get("project") or {}
    sg = ScopeGuard(str(proj.get("in_scope") or ""), str(proj.get("out_of_scope") or ""))
    cdn_keywords = (
        "cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva",
        "ddos-guard", "servicepipe", "stormwall", "variti", "gcore", "sucuri", "qrator", "external-parking",
    )
    target_ips: list[str] = []
    for d in bundle.get("domains", []):
        if d.get("in_scope") is False or d.get("in_scope") == 0:
            continue
        ip = str(d.get("ip") or "").split(",")[0].strip()
        cdn = str(d.get("cdn_waf") or "").lower()
        if not ip or "." not in ip or any(k in cdn for k in cdn_keywords) or ip in target_ips:
            continue
        if sg.out_of_scope and sg.is_out_of_scope(ip, proxy_active=True)[0]:
            continue
        target_ips.append(ip)

    hits = 0
    for ip in target_ips[:4]:
        u_items = fast_go_probe_udp_sockets(ip, ip, [(161, 161), (123, 123)], timeout_ms=1600) or []
        for it in u_items:
            if not isinstance(it, dict):
                continue
            p_num = int(it.get("port") or 0)
            svc_nm = str(it.get("classified_service") or it.get("service") or "").strip()
            ver_s = str(it.get("version") or it.get("banner") or "").strip()
            if p_num > 0 and svc_nm:
                hits += 1
                db.upsert_port(project_id, ip, p_num, "udp", ip=ip, service=svc_nm, version=ver_s[:120], source="udp_prober")
            if it.get("has_finding"):
                db.upsert_finding(
                    project_id,
                    "DEADHAND-Runtime (UDP-Inspector)",
                    str(it.get("title") or f"[CONFIRMED] Exposed UDP Service ({ip}:{p_num}/udp)"),
                    str(it.get("category") or "Network Service Exposure"),
                    str(it.get("severity") or "High"),
                    float(it.get("cvss") or 7.5),
                    str(it.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                    str(it.get("cwe") or "CWE-287"),
                    str(it.get("owasp") or "A05:2021 - Security Misconfiguration"),
                    f"{ip}:{p_num}/udp",
                    str(it.get("evidence") or ver_s)[:220],
                    str(it.get("description") or "UDP servis tashqi interfeysda ochiq qoldirilgan."),
                    str(it.get("remediation") or "UDP xizmatni Firewall orqali cheklang."),
                )
                log_fn(f"  [UDP-HIT] {ip}:{p_num}/udp -> {it.get('title') or svc_nm}")
    return hits


# 7. WEBASSEMBLY (.WASM) BINARY STRING EXTRACTOR & SERVER-TIMING MINER

_SEEN_TIMING_LOCK = threading.Lock()
_SEEN_TIMING_BY_PROJ: dict[int, set[tuple[str, ...]]] = {}


def clear_project_dedup_state(project_id: int) -> None:
    with _SEEN_TIMING_LOCK:
        _SEEN_TIMING_BY_PROJ.pop(project_id, None)
    with _DOM_LEXER_LOCK:
        _DOM_LEXER_COUNTS.pop(int(project_id), None)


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
        project_id, "DEADHAND-Runtime",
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
                        project_id, "DEADHAND-Runtime",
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

    base_h_wasm = (urllib.parse.urlparse(base_url).hostname or "").lower()
    str_re = re.compile(rb"((?:/api/v\d+/|/api/|/v1/|/v2/|https?://)[a-zA-Z0-9_\-/\.?=&:]{4,100})")
    for wu in sorted(wasm_urls)[:5]:
        try:
            rw = session.get(wu, timeout=6, verify=False)
            if rw.status_code == 200 and rw.content.startswith(b"\x00asm"):
                wasm_eps = sorted({m.decode("ascii", errors="ignore") for m in str_re.findall(rw.content[:500000])})
                kept_wasm_eps: list[str] = []
                for wep in wasm_eps:
                    if wep.startswith("//"):
                        continue
                    full_wep = urllib.parse.urljoin(base_url, wep)
                    if wasm_scope.in_scope:
                        if not wasm_scope.is_in_scope(full_wep)[0]:
                            continue
                    else:
                        if (urllib.parse.urlparse(full_wep).hostname or "").lower() != base_h_wasm:
                            continue
                    if is_unsafe_redirect_target(full_wep, wasm_scope, proxy_active=px_w):
                        continue
                    kept_wasm_eps.append(wep)
                    db.upsert_endpoint(project_id, full_wep, method="GET", params=[], category="api_endpoint", risk_tags=["wasm_binary"], source="wasm_extractor")
                hits += 1
                db.log_task(
                    project_id,
                    "DEADHAND-Intel",
                    "wasm_deconstructed",
                    "COMPLETED",
                    wu,
                    f"WASM ({len(rw.content)}B, {len(kept_wasm_eps)} routes): {', '.join(kept_wasm_eps[:8])}",
                )
                log_fn(f"  [WASM-BINARY] {wu} -> {len(kept_wasm_eps)} ta endpoint tiklandi!")
        except Exception:
            pass
    return hits


from core.plugin_runner import ScanPhase, run_plugin_safely


def run_runtime_network_suite(agent, project_id: int, apex_domain: str, primary_host: str, base_url: str, js_urls: list[str], log_fn) -> None:
    log_fn(f"  [Runtime-Network-Suite] {base_url} ustida Rust DOM Route Lexer, CSP Nonce, Semantic REST va WASM modullari ishga tushirildi...")
    db = agent.db
    session = agent.session

    run_plugin_safely(db, project_id, "rt_dom_route_lexer", inspect_native_dom_and_lazy_routes, db, session, project_id, base_url, js_urls, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "rt_csp_nonce", audit_csp_deep_and_static_nonce, db, session, project_id, base_url, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "rt_semantic_rest", predict_and_verify_semantic_rest_endpoints, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "rt_wasm_timing", analyze_wasm_binaries_and_server_timing, db, session, project_id, base_url, js_urls, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    from core.scope_guard import ScopeGuard
    if ScopeGuard.extract_host(base_url).lower() == ScopeGuard.extract_host(primary_host).lower():
        run_plugin_safely(db, project_id, "rt_backend_correlator", build_corporate_org_and_backend_correlation_graph, db, session, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_END)
    db.log_task(project_id, "DEADHAND-Runtime", "runtime_network_suite", "COMPLETED", f"runtime_suite {base_url}", f"Executed Runtime & Network Suite on {base_url}")




