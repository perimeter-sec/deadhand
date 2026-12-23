import concurrent.futures
import difflib
import hashlib
import io
import json
import re
import socket
import ssl
import threading
import urllib.parse
import zipfile
from typing import Any
from core.http_engine import fetch_cached_text, is_unsafe_redirect_target
from core.native_bridge import fast_go_query_dns_batch
from core.scope_guard import ScopeGuard


# --- / WAF ORIGIN IP UNMASKER (TRUE TLS SNI + HOST INJECTION) ---
def _raw_sni_https_get(ip_addr: str, host_name: str, path: str = "/", timeout: float = 4.0, proxy_url: str = "") -> tuple[int, bytes, list[str]]:
    import ipaddress
    from core.native_bridge import fast_go_http_exchange

    if str(proxy_url or "").strip():
        return 0, b"", []
    try:
        ip_obj = ipaddress.ip_address(str(ip_addr or "").strip().strip("[]"))
        if ScopeGuard.is_cloud_metadata_or_nonroutable_ip(ip_obj):
            return 0, b"", []
        clean_host = str(host_name or "").strip().strip("[]")
        target_u = (
            f"https://{ScopeGuard.format_url_host(clean_host)}{path}"
            if clean_host
            else f"https://{ScopeGuard.format_url_host(str(ip_obj))}{path}"
        )
        vh_map = {clean_host.lower(): str(ip_obj)} if clean_host else {}
        in_sc = [clean_host.lower(), str(ip_obj)] if clean_host else [str(ip_obj)]
        rep = fast_go_http_exchange(
            "GET",
            target_u,
            headers={"Host": clean_host or str(ip_obj), "User-Agent": "Mozilla/5.0 (X11; Ubuntu; Linux x86_64)"},
            vhost_ip_map=vh_map,
            in_scope_hosts=in_sc,
            verify_tls=False,
            follow_redirects=False,
            max_bytes=65536,
            timeout_ms=max(1000, int(timeout * 1000)),
        )
        if isinstance(rep, dict) and rep.get("ok"):
            return int(rep.get("status_code") or 0), bytes(rep.get("body_bytes") or b""), []
    except Exception:
        pass
    return 0, b"", []


def unmask_cloudflare_origin_ips(db, session: Any, project_id: int, apex_domain: str, primary_host: str, log_fn):
    bundle = db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    if not domains:
        return

    cdn_keywords = (
        "cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva",
        "ddos-guard", "servicepipe", "stormwall", "variti", "gcore", "sucuri", "qrator",
    )
    svc_by_host = {
        (urllib.parse.urlparse(s.get("url", "")).hostname or "").lower(): s
        for s in bundle.get("http_services", [])
    }
    primary_direct_ips: set[str] = set()
    for d in domains:
        if str(d.get("domain") or "").lower() in (primary_host.lower(), apex_domain.lower(), f"www.{apex_domain.lower()}"):
            if d.get("ip"):
                primary_direct_ips.add(str(d["ip"]).strip())
            try:
                recs_p = json.loads(d.get("records_json") or "{}")
                for a_ip in recs_p.get("A", []) or []:
                    if a_ip:
                        primary_direct_ips.add(str(a_ip).strip())
            except Exception:
                pass

    prim_dom_row = next((d for d in domains if str(d.get("domain") or "").lower() == primary_host.lower()), None)
    prim_svc = svc_by_host.get(primary_host.lower()) or {}
    prim_title_l = str(prim_svc.get("title") or "").strip().lower()
    if prim_dom_row and prim_svc and not prim_title_l.startswith(("redirect (", "external redirect")):
        prim_blob = f"{prim_dom_row.get('cdn_waf', '')} {prim_svc.get('waf', '')} {prim_svc.get('server', '')}".lower()
        primary_is_behind_cdn = any(k in prim_blob for k in cdn_keywords)
    else:
        primary_is_behind_cdn = any(
            any(
                k in (str(d.get("cdn_waf", "")) + " " + str((svc_by_host.get(str(d.get("domain", "")).lower()) or {}).get("waf", ""))).lower()
                for k in cdn_keywords
            )
            for d in domains
            if str(d.get("domain") or "").lower() in (primary_host.lower(), apex_domain.lower())
        )
    if not primary_is_behind_cdn:
        return

    log_fn(f"[DEADHAND Origin IP Unmasker] {primary_host} uchun True TLS SNI + Host Injection orqali Origin IP tekshirilmoqda...")

    import ipaddress as _ipa_spf
    is_priv_prim = bool(ScopeGuard.classify_target(primary_host).get("is_private"))
    candidate_ips = set()
    for d in domains:
        ip = d.get("ip", "")
        cdn = str(d.get("cdn_waf", "")).lower()
        if ip and ip not in primary_direct_ips and not any(k in cdn for k in cdn_keywords) and "external-parking" not in cdn:
            candidate_ips.add(ip)
        recs = json.loads(d.get("records_json") or "{}")
        for txt_val in recs.get("TXT", []):
            for m_ip in re.findall(r"ip4:(\d+\.\d+\.\d+\.\d+)", str(txt_val)):
                if m_ip not in primary_direct_ips:
                    try:
                        ip_spf = _ipa_spf.ip_address(m_ip)
                    except ValueError:
                        continue
                    if ScopeGuard.is_cloud_metadata_or_nonroutable_ip(ip_spf):
                        continue
                    if ip_spf.is_loopback or ip_spf.is_link_local or ip_spf.is_multicast or ip_spf.is_unspecified:
                        continue
                    if ip_spf.is_private and not is_priv_prim:
                        continue
                    candidate_ips.add(m_ip)

    try:
        from core.native_bridge import fast_go_osint_pivot_graph, fast_mmh3_signed
        pivot_nodes = []
        for d in domains:
            dom_nm = str(d.get("domain") or "").lower()
            svc = svc_by_host.get(dom_nm) or {}
            tls_info = json.loads(svc.get("tls_json") or "{}") if isinstance(svc.get("tls_json"), str) else {}
            hdr_info = json.loads(svc.get("headers_json") or "{}") if isinstance(svc.get("headers_json"), str) else {}
            raw_t = str(svc.get("title") or "").strip().lower()
            t_hash = int(fast_mmh3_signed(raw_t.encode("utf-8"), 0)) if raw_t and not raw_t.startswith(("redirect (", "external redirect")) else 0
            pivot_nodes.append({
                "domain": dom_nm,
                "ip": str(d.get("ip") or ""),
                "cdn_waf": str(d.get("cdn_waf") or svc.get("waf") or ""),
                "cert_serial": str(tls_info.get("serialNumber") or ""),
                "cert_sans": list(tls_info.get("sans") or []),
                "favicon_mmh3": 0,
                "etag": str(hdr_info.get("ETag") or hdr_info.get("etag") or ""),
                "title_hash": t_hash,
            })
        piv_rep = fast_go_osint_pivot_graph(pivot_nodes)
        for cand in (piv_rep or {}).get("unmask_candidates") or []:
            c_ip = str(cand.get("candidate_origin_ip") or "").strip()
            if c_ip and c_ip not in primary_direct_ips:
                candidate_ips.add(c_ip)
    except Exception:
        pass

    if not candidate_ips:
        return

    from core.native_bridge import (
        fast_go_run_web_posture_batch,
        get_go_indexer_bin,
        is_native_eligible_session,
        persist_go_web_posture_report,
    )
    if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        from agents import recon_stage36_native

        proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, _ = recon_stage36_native.build_session_transport_ctx(
            db, session, project_id, domains_rows=domains,
        )
        rep_orig = fast_go_run_web_posture_batch(
            {
                "targets": [],
                "checks": ["origin_unmask"],
                "primary_host": primary_host,
                "candidate_ips": sorted(candidate_ips)[:25],
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "auth_headers": auth_hdrs,
                "proxy_url": proxy_str,
                "timeout_ms": 3800,
            },
            timeout_s=24.0,
        )
        if int(rep_orig.get("abi") or 0) == 1000:
            persist_go_web_posture_report(db, project_id, rep_orig)
            return
        if proxy_str:
            return

    base_title = ""
    base_body = ""
    base_len = 0
    canon_host = primary_host
    has_proxy = bool(getattr(session, "proxies", None))
    for scheme in ("https", "http"):
        try:
            r = session.get(f"{scheme}://{ScopeGuard.format_url_host(primary_host)}", timeout=6, verify=False)
            if r.status_code == 200 and len(r.content) > 100:
                base_len = len(r.content)
                canon_host = urllib.parse.urlparse(r.url).hostname or primary_host
                txt_dec = r.content.decode("utf-8", errors="ignore")
                m_t = re.search(r"<title[^>]*>(.*?)</title>", txt_dec, re.I | re.S)
                base_title = m_t.group(1).strip() if m_t else ""
                base_body = re.sub(r"\s+", " ", txt_dec[:25000])
                break
        except Exception:
            pass
    if not base_body:
        return

    def check_candidate_ip(ip_addr: str):
        code, body_b = (0, b"")
        if not has_proxy:
            code, body_b, _ = _raw_sni_https_get(ip_addr, canon_host, "/")
        scheme_used = "https"
        if code not in (200, 301, 302) or len(body_b) < 200:
            try:
                ip_u_fmt = f"[{ip_addr}]" if (":" in ip_addr and not ip_addr.startswith("[")) else ip_addr
                r = session.get(
                    f"http://{ip_u_fmt}/",
                    headers={"Host": canon_host, "User-Agent": "Mozilla/5.0"},
                    timeout=4.0,
                    allow_redirects=False,
                )
                code = r.status_code
                body_b = r.content
                scheme_used = "http"
            except Exception:
                return

        txt_dec = body_b.decode("utf-8", errors="ignore")
        body_clean = re.sub(r"\s+", " ", txt_dec[:25000])
        m_t = re.search(r"<title[^>]*>(.*?)</title>", txt_dec, re.I | re.S)
        cand_title = m_t.group(1).strip() if m_t else ""
        sim_ratio = difflib.SequenceMatcher(None, base_body[:8000], body_clean[:8000]).ratio() if base_body else 0.0
        title_match = bool(base_title and len(base_title) >= 4 and cand_title == base_title)
        len_match = bool(base_len > 500 and code == 200 and abs(len(body_b) - base_len) / float(base_len) < 0.20)

        if title_match or sim_ratio >= 0.65 or (len_match and sim_ratio >= 0.48):
            reasons = []
            if title_match:
                reasons.append(f"Exact Title Match ('{cand_title[:40]}')")
            if sim_ratio >= 0.65:
                reasons.append(f"HTML Similarity {int(sim_ratio * 100)}%")
            if len_match:
                reasons.append(f"Content-Length Match ({len(body_b)}B)")
            log_fn(f"  [ORIGIN-IP-UNMASKED] {ip_addr} -> {primary_host} ({', '.join(reasons)})")
            with orig_lock:
                found_origins.append((ip_addr, scheme_used, reasons, code, len(body_b)))

    import threading as _th_orig
    orig_lock = _th_orig.Lock()
    found_origins: list[tuple[str, str, list[str], int, int]] = []
    ex_o = concurrent.futures.ThreadPoolExecutor(max_workers=10)
    futs_o = [ex_o.submit(check_candidate_ip, ip_c) for ip_c in sorted(candidate_ips)[:25]]
    concurrent.futures.wait(futs_o, timeout=16)
    ex_o.shutdown(wait=False, cancel_futures=True)

    if found_origins:
        found_origins.sort(key=lambda x: x[0])
        ip0, sch0, rsn0, code0, len0 = found_origins[0]
        ip0_fmt = f"[{ip0}]" if (":" in ip0 and not ip0.startswith("[")) else ip0
        if len(found_origins) == 1:
            o_title = f"Direct Origin Server IP Confirmed: {ip0} ({primary_host})"
            o_asset = f"{sch0}://{ip0_fmt} (Host: {primary_host})"
            o_ev = (
                f"Origin Proof: {', '.join(rsn0)} | HTTP {code0} ({len0}B)\n"
                f"PoC: curl -k -i --resolve {primary_host}:443:{ip0} https://{primary_host}/"
            )
        else:
            ip_list_s = ", ".join(x[0] for x in found_origins[:8])
            o_title = f"Direct Origin Server IPs Confirmed ({len(found_origins)} Nodes for {primary_host})"
            o_asset = f"{sch0}://{ip0_fmt} (+{len(found_origins) - 1} nodes, Host: {primary_host})"
            o_ev = (
                f"Confirmed Origin Nodes ({len(found_origins)}): {ip_list_s} | Sample Proof: {', '.join(rsn0)} | HTTP {code0} ({len0}B)\n"
                f"PoC: curl -k -i --resolve {primary_host}:443:{ip0} https://{primary_host}/"
            )
        db.upsert_finding(
            project_id, "DEADHAND-Origin (SNI-Unmasker)", o_title,
            "Origin IP Exposure / WAF Bypass Vector", "Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "CWE-200", "A05:2021 - Security Misconfiguration", o_asset, o_ev,
            f"Asosiy domen ({primary_host}) ga xizmat ko'rsatuvchi to'g'ridan-to'g'ri Origin server IP manzili tasdiqlandi.",
            "Serverda faqat ruxsat etilgan WAF/Proxy IP manzillaridan keluvchi trafikni qabul qilishni sozlang.",
        )


# --- /24 SUBNET NEIGHBOR PTR & INFRASTRUCTURE SWEEPER ---
def sweep_subnet_neighbors_and_ptr(db, project_id: int, apex_domain: str, scope, log_fn, session=None):
    if session is not None and getattr(session, "proxies", None):
        return 0
    bundle = db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    non_cdn_ips = [
        d.get("ip")
        for d in domains
        if d.get("ip")
        and not str(d.get("cdn_waf") or "").strip()
        and not str(d.get("ip")).strip().startswith(("127.", "169.254.", "0."))
        and str(d.get("ip")).strip() not in ("::1", "0.0.0.0", "localhost")
    ]
    if not non_cdn_ips:
        return 0

    neighbor_set = set()
    for ip in sorted(set(non_cdn_ips))[:5]:
        parts = ip.split(".")
        if len(parts) == 4 and parts[3].isdigit():
            pref = ".".join(parts[:3])
            oct_val = int(parts[3])
            for d_oct in list(range(max(1, oct_val - 20), min(255, oct_val + 21))) + [1, 2, 5, 10, 50, 100, 150, 156, 200, 250, 253, 254]:
                neighbor_set.add(f"{pref}.{d_oct}")
    neighbor_candidates = sorted(neighbor_set)
    if not neighbor_candidates:
        return 0

    log_fn(f"[DEADHAND /24 Subnet PTR Sweeper] {len(neighbor_candidates)} ta qo'shni IP manzilda Reverse-DNS (PTR) tekshirilmoqda...")
    ptr_map = {}
    from core.scope_guard import ScopeGuard
    from agents.recon_agent import register_virtual_host_ip
    t_cls = ScopeGuard.classify_target(apex_domain)
    apex_is_domain = t_cls.get("kind") == "domain"
    is_priv_apex = bool(t_cls.get("is_private"))
    ptr_rep = fast_go_query_dns_batch(
        [{"target": str(ip_c), "qtype": "PTR"} for ip_c in neighbor_candidates],
        private_only=is_priv_apex,
        concurrency=20,
        timeout_ms=1400,
        timeout_s=16.0,
    )
    for it_p in ptr_rep.get("results") or []:
        if not isinstance(it_p, dict):
            continue
        n_ip = str(it_p.get("target") or "").strip()
        for raw_ptr in it_p.get("records") or []:
            ptr_host = str(raw_ptr or "").strip().rstrip(".").lower()
            if not n_ip or not ptr_host:
                continue
            ptr_map[n_ip] = ptr_host
            is_apex_sub = (not apex_is_domain) or (ptr_host == apex_domain or ptr_host.endswith("." + apex_domain))
            if is_apex_sub and scope.is_in_scope(ptr_host)[0]:
                register_virtual_host_ip(ptr_host, n_ip, scope_id=str(project_id))
                db.upsert_domain(project_id, ptr_host, ip=n_ip, records={"PTR": [ptr_host]}, source="subnet_ptr_sweep")
                log_fn(f"  [PTR-Hit] {n_ip} -> {ptr_host}")

    if ptr_map:
        sample_ptrs = [f"{k} -> {v}" for k, v in sorted(ptr_map.items())[:12]]
        log_fn(f"  [Neighborhood-PTR-Map] Jami {len(ptr_map)} ta qo'shni server PTR yozuvi aniqlandi: {', '.join(sample_ptrs[:6])}")
        db.log_task(
            project_id,
            "DEADHAND-Intel",
            "subnet_ptr_map",
            "COMPLETED",
            apex_domain,
            f"Datacenter /24 PTR Neighbors ({len(ptr_map)}): {', '.join(sample_ptrs[:8])}",
        )
    return len(ptr_map)


# --- .JS / NUXT / VITE / WEBPACK MANIFEST & SSR DECONSTRUCTOR ---
def _match_target_url_host(url_str: str, target_host: str) -> bool:
    if not target_host:
        return True
    hn = (urllib.parse.urlparse(str(url_str or "")).hostname or "").strip().lower()
    return hn == target_host.strip().lower()


_STAGE6_STUB_TITLES = (
    "welcome to nginx",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "iis windows server",
    "test page for the nginx",
    "403 forbidden",
    "404 not found",
    "attention required",
    "just a moment",
)


def _filter_stage6_services(services: list[dict], *, allow_same_host_redirect: bool = False) -> list[dict]:
    filtered: list[dict] = []
    for s in services:
        if not s.get("url"):
            continue
        sc = int(s.get("status_code") or 0)
        cl = int(s.get("content_length") or 0)
        tl = str(s.get("title") or "").strip()
        tl_low = tl.lower()
        if sc in (400, 404, 410) or sc >= 500:
            continue
        if sc in (301, 302, 303, 307, 308):
            if not allow_same_host_redirect or tl.startswith("External Redirect"):
                continue
        if tl.startswith(("Redirect (", "External Redirect", "Meta-Refresh ->")):
            continue
        if 0 < cl < 64 and sc not in (301, 302, 303, 307, 308):
            continue
        if any(st in tl_low for st in _STAGE6_STUB_TITLES):
            continue
        filtered.append(s)
    filtered.sort(key=lambda r: -int(r.get("priority_score") or 0))
    return filtered


def deconstruct_spa_manifests_and_ssr_state(db, session: Any, project_id: int, scope, log_fn, record_url_fn=None, target_host: str = ""):
    bundle = db.get_project_bundle(project_id)
    services = _filter_stage6_services([s for s in bundle.get("http_services", []) if _match_target_url_host(s.get("url", ""), target_host)])
    if not services:
        return

    log_fn("[DEADHAND SPA Manifest & SSR State Deconstructor] Next.js/Nuxt/Vite manifestlari va SSR JSON obyektlari tekshirilmoqda...")

    from core.native_bridge import (
        fast_go_run_web_posture_batch,
        get_go_indexer_bin,
        is_native_eligible_session,
        persist_go_web_posture_report,
    )
    if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        from agents import recon_stage36_native

        proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, js_cdir = recon_stage36_native.build_session_transport_ctx(
            db, session, project_id, scope=scope, domains_rows=bundle.get("domains", []),
        )
        rep_spa = fast_go_run_web_posture_batch(
            {
                "targets": [{"url": str(s["url"])} for s in services[:8] if s.get("url")],
                "checks": ["spa_manifests", "spa_rsc"],
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "auth_headers": auth_hdrs,
                "proxy_url": proxy_str,
                "js_cache_dir": js_cdir,
                "timeout_ms": 3800,
            },
            timeout_s=24.0,
        )
        if int(rep_spa.get("abi") or 0) == 1000:
            persist_go_web_posture_report(db, project_id, rep_spa)
            if record_url_fn:
                for rec in rep_spa.get("recorded_urls") or []:
                    if isinstance(rec, dict) and rec.get("raw_url"):
                        record_url_fn(project_id, str(rec["raw_url"]), str(rec.get("base_url") or ""), scope, str(rec.get("source") or "spa_manifest_json"))
            return
        if proxy_str:
            return

    manifest_paths = [
        "/asset-manifest.json",
        "/manifest.json",
        "/build-manifest.json",
        "/.vite/manifest.json",
        "/mix-manifest.json",
    ]

    for svc in services[:8]:
        base_url = svc["url"]
        try:
            html = fetch_cached_text(session, project_id, base_url, timeout=6.0, max_chars=120000)
            if not html:
                continue

            # 0. Rust Native RSC Flight / Multi-Framework Hydration Prop & Server-Action Audit
            from core.native_bridge import fast_rust_audit_spa_hydration_rsc

            rsc_fb = fast_rust_audit_spa_hydration_rsc({"html": html})
            for na_id in (rsc_fb.get("next_actions") or [])[:16]:
                db.upsert_endpoint(
                    project_id,
                    base_url,
                    method="POST",
                    params=[],
                    category="api_endpoint",
                    risk_tags=["NEXT_SERVER_ACTION", f"next-action:{na_id}"],
                    source="nextjs_rsc_action",
                )
            for rf in rsc_fb.get("findings") or []:
                if isinstance(rf, dict) and rf.get("key_path"):
                    fw_s = str(rf.get("framework") or "SPA-RSC")
                    kp_s = str(rf["key_path"])
                    rid_s = str(rf.get("rule_id") or "RSC_SERVER_SECRET_EXPOSURE")
                    cwe_s = str(rf.get("cwe") or "CWE-200")
                    cvss_s = float(rf.get("cvss") or 8.4)
                    qod_s = int(rf.get("qod") or 95)
                    f_title = (
                        f"[CONFIRMED] {fw_s} User Credential / MFA Prop Over-Serialization ({kp_s})"
                        if rid_s == "RSC_USER_CREDENTIAL_HASH_LEAK"
                        else (
                            f"[CONFIRMED] {fw_s} Sensitive PII Prop Over-Exposure ({kp_s})"
                            if rid_s == "RSC_SENSITIVE_PII_PROP_OVEREXPOSURE"
                            else f"[CONFIRMED] {fw_s} Hydration / RSC Prop Secret Exposure ({kp_s})"
                        )
                    )
                    db.upsert_finding(
                        project_id,
                        "DEADHAND-Web (SPA-RSC-Auditor)",
                        f_title,
                        "Next.js RSC / SPA Hydration Prop Exposure",
                        str(rf.get("severity") or "High"),
                        cvss_s,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N" if cvss_s >= 8.0 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        cwe_s,
                        "A04:2021 - Insecure Design" if cwe_s == "CWE-359" else "A05:2021 - Security Misconfiguration",
                        base_url,
                        f"Rule={rid_s} | Framework={fw_s} | Path={kp_s} | Value={rf.get('redacted_preview') or '<REDACTED>'} | {rf.get('reason') or ''}",
                        "SSR/RSC hydration daraxtida server siri yoki sezgir prop mijozga serializatsiya qilingan.",
                        "Client Component prop'larini minimal DTO bilan cheklang va `import 'server-only'` qo'llang.",
                        confidence=f"Confirmed (QoD: {qod_s}%)",
                        rule_id=rid_s,
                    )

            # 1. Next.js __NEXT_DATA__ SSR extraction
            m_next = re.search(r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>', html, re.I | re.S)
            if m_next:
                try:
                    nd = json.loads(m_next.group(1).strip())
                    build_id = nd.get("buildId", "")
                    runtime_cfg = nd.get("runtimeConfig") or nd.get("publicRuntimeConfig") or {}
                    log_fn(f"  [Next.js-SSR] {base_url} -> buildId={build_id} | runtimeConfig keys={list(runtime_cfg.keys())}")
                    if build_id:
                        bm_url = urllib.parse.urljoin(base_url, f"/_next/static/{build_id}/_buildManifest.js")
                        bm_txt = fetch_cached_text(session, project_id, bm_url, timeout=5.0, max_chars=350000)
                        if bm_txt:
                            routes = re.findall(r'["\'](/[a-zA-Z0-9_\-\[\]/\.]+)["\']', bm_txt)
                            for rt in set(routes):
                                if not rt.endswith(".js") and not rt.endswith(".css") and record_url_fn:
                                    record_url_fn(project_id, rt, base_url, scope, "nextjs_build_manifest")
                            log_fn(f"  [Next.js-BuildManifest] {len(set(routes))} ta yashirin frontend route ajratib olindi!")
                except Exception:
                    pass

            # 2. CMS & SPA Global State Variables (DLE, WordPress, Laravel, Nuxt, Custom Config)
            cms_vars = []
            for var_rgx, v_label in [
                (r"var\s+dle_(?:root|admin|login_hash|group|skin)\s*=\s*['\"]([^'\"]*)['\"]", "DLE State"),
                (r"window\.__NUXT__\s*=\s*(\{[^\n;]{5,180})", "Nuxt SSR State"),
                (r"wpApiSettings\s*=\s*(\{[^\n;]{5,180})", "WordPress REST API Config"),
                (r"window\.(?:__INITIAL_STATE__|__APP_CONFIG__|ENV)\s*=\s*(\{\s*['\"][a-zA-Z0-9_]+['\"]\s*:[^\n;]{5,180})", "SPA Global Config"),
            ]:
                for m_v in re.finditer(var_rgx, html):
                    val_str = m_v.group(0)[:90]
                    if "function(" not in val_str and "createElement" not in val_str:
                        cms_vars.append(f"{v_label}: {val_str}")
            if cms_vars:
                log_fn(f"  [Frontend-CMS-State] {base_url} -> {' | '.join(cms_vars[:4])}")
                if any("dle_" in x for x in cms_vars) and record_url_fn:
                    for dle_ep in ("/engine/ajax/controller.php", "/engine/ajax/search.php", "/index.php?do=register", "/index.php?do=lostpassword", "/admin.php"):
                        record_url_fn(project_id, dle_ep, base_url, scope, "dle_cms_deconstructor")

            # 3. Manifest JSON files
            for mp in manifest_paths:
                m_url = urllib.parse.urljoin(base_url, mp)
                try:
                    rm = session.get(m_url, timeout=4, verify=False)
                    if rm.status_code == 200 and rm.text.strip().startswith("{"):
                        for path_hit in re.findall(r'["\']((?:/|static/|assets/)[a-zA-Z0-9_\-\./]+\.js)["\']', rm.text)[:30]:
                            if record_url_fn:
                                record_url_fn(project_id, "/" + path_hit.lstrip("/"), base_url, scope, "spa_manifest_json")
                except Exception:
                    pass
        except Exception:
            pass


# --- 2 (TELEGRAM BOT, PAYME/CLICK/UZUM, FIREBASE, AWS, WSS) ---
def hunt_deep_secrets_and_uz_ecosystem(db, session: Any, project_id: int, log_fn, target_host: str = ""):
    bundle = db.get_project_bundle(project_id)
    js_assets = [j for j in bundle.get("js_assets", []) if _match_target_url_host(j.get("js_url", ""), target_host)]
    services = _filter_stage6_services([s for s in bundle.get("http_services", []) if _match_target_url_host(s.get("url", ""), target_host)])
    if not js_assets and not services:
        return

    log_fn("[DEADHAND Secret Scanner] Telegram Bot, Payme/Click/Uzum, AWS, Firebase va WSS sirlari tekshirilmoqda...")

    patterns = [
        ("Telegram Bot Token", "Critical", 9.1, r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b"),
        ("AWS Access Key ID", "High", 8.2, r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        ("Google Cloud / Firebase API Key", "Medium", 6.5, r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        ("Stripe Live Secret/Restricted Key", "High", 7.5, r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b"),
        ("GitHub Personal Access Token", "Critical", 9.0, r"\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b"),
        ("Slack Webhook / Bot Token", "High", 7.5, r"\b(xox[baprs]-[0-9a-zA-Z-]{10,48})\b"),
        ("Sentry DSN Endpoint", "Low", 3.7, r"(https://[a-f0-9]{32}@[a-z0-9.]+\.ingest\.sentry\.io/\d+)"),
        ("Uzbekistan Fintech / Payment Merchant Key (Payme/Click/Uzum)", "Medium", 5.8, r"(?i)\b((?:payme_(?:id|key|merchant|secret|token)|paycom_(?:id|key|secret)|click_(?:merchant|service|secret)_?(?:id|key)?|uzum_(?:merchant|secret|api)_?(?:id|key)?)\s*[:=]\s*['\"][a-zA-Z0-9_\-]{6,64}['\"])"),
    ]

    def _mask_secret_hit(raw_val: str) -> str:
        s = (raw_val or "").strip()
        if len(s) > 14:
            return f"{s[:8]}***{s[-4:]}"
        if len(s) > 5:
            return f"{s[:4]}***"
        return "***"

    from core.native_bridge import fast_is_authentic_secret, fast_rust_verify_token_checksum

    targets_to_scan = [j["js_url"] for j in js_assets[:25]] + [s["url"] for s in services[:8]]
    seen_hits = set()

    for t_url in targets_to_scan:
        try:
            body = fetch_cached_text(session, project_id, t_url, timeout=6.0, max_chars=350000)
            if not body:
                continue
            for label, sev, cvss, rgx in patterns:
                for m in re.findall(rgx, body)[:4]:
                    val = m if isinstance(m, str) else m[0]
                    if not fast_is_authentic_secret(val):
                        continue
                    extra_note = ""
                    conf_tok = "High"
                    if label == "GitHub Personal Access Token" and len(val) == 40:
                        chk = fast_rust_verify_token_checksum(val)
                        if chk and not chk[0].get("valid_checksum"):
                            continue
                        if chk and chk[0].get("valid_checksum"):
                            extra_note = " [CRC32 VERIFIED — QoD: 99%]"
                            conf_tok = "QoD: 99% (IEEE CRC32 Checksum)"
                    elif label == "AWS Access Key ID" and len(val) == 20:
                        chk = fast_rust_verify_token_checksum(val)
                        if chk and not chk[0].get("valid_checksum"):
                            continue
                        if chk and chk[0].get("valid_checksum"):
                            acct_id = chk[0].get("aws_account_id", "")
                            extra_note = f" [AWS Account: {acct_id} — QoD: 96%]" if acct_id else " [CHECKSUM VERIFIED]"
                            conf_tok = "QoD: 96% (AWS 40-bit Account-ID)"
                    elif label == "Telegram Bot Token":
                        extra_note = " [FORMAT VERIFIED — OFFLINE PASSIVE CHECK]"

                    hit_key = f"{label}:{val}"
                    if hit_key in seen_hits:
                        continue
                    seen_hits.add(hit_key)

                    if val.startswith("AIza"):
                        short_asset = t_url.split("/")[-1] or t_url
                        log_fn(f"  [API-KEY-ADVISORY] Google Browser API Key: {val[:10]}... ({t_url})")
                        db.upsert_finding(
                            project_id,
                            "DEADHAND-Origin (Secret-Scanner)",
                            f"Client-Side Google Browser API Key Restriction Advisory ({val[:10]}...)",
                            "API Key Restriction Posture",
                            "Low",
                            3.7,
                            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                            "CWE-284",
                            "A05:2021 - Security Misconfiguration",
                            t_url,
                            f"Client-Side Google Browser API Key in {short_asset}: {val[:10]}...{val[-4:]}",
                            "Ochiq JS/HTML ichida mijoz tomonidagi Google Browser API kaliti (`AIza...`) topildi; HTTP Referrer va API kvota cheklovlari tekshirilishi zarur.",
                            "Google Cloud Console -> Credentials bo'limida ushbu `AIza...` kalit uchun HTTP Referrer allowlist va faqat kerakli API xizmatlari cheklovini o'rnating.",
                            confidence="Header-Config (QoD: 80%)",
                        )
                        continue

                    masked_val = _mask_secret_hit(val)
                    log_fn(f"  [SECRET-DETECTED] {label}: {masked_val} ({t_url}){extra_note}")
                    db.upsert_finding(
                        project_id,
                        "DEADHAND-Origin (Secret-Scanner)",
                        f"Exposed {label} in {t_url.split('/')[-1] or t_url}{extra_note}",
                        "Hardcoded Secret / Credential Exposure",
                        sev,
                        cvss,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        "CWE-798",
                        "A07:2021 - Identification and Authentication Failures",
                        t_url,
                        f"Matched {label}: {masked_val}{extra_note}",
                        f"Ochiq JS/HTML ichida {label} topildi.",
                        "Maxfiy kalit va tokenlarni darhol revoke qiling hamda backend .env orqali ishlating.",
                        confidence=conf_tok,
                    )
        except Exception:
            pass


# --- .WELL-KNOWN DEEP-LINK MINER ---
def mine_well_known_and_mobile_links(db, session: Any, project_id: int, scope, log_fn, record_url_fn=None, target_host: str = ""):
    bundle = db.get_project_bundle(project_id)
    services = _filter_stage6_services([s for s in bundle.get("http_services", []) if _match_target_url_host(s.get("url", ""), target_host)])
    if not services:
        return

    log_fn("[DEADHAND Mobile App & .well-known Miner] Android/iOS Deep-Link va OAuth2 OpenID konfiguratsiyalari tekshirilmoqda...")

    from core.native_bridge import (
        fast_go_run_web_posture_batch,
        get_go_indexer_bin,
        is_native_eligible_session,
        persist_go_web_posture_report,
    )
    if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        from agents import recon_stage36_native

        proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, js_cdir = recon_stage36_native.build_session_transport_ctx(
            db, session, project_id, scope=scope, domains_rows=bundle.get("domains", []),
        )
        wk_targets = [
            {
                "url": str(s["url"]),
                "status_code": int(s.get("status_code") or 0),
                "server": str(s.get("server") or ""),
                "title": str(s.get("title") or ""),
                "content_length": int(s.get("content_length") or 0),
            }
            for s in services
            if s.get("url")
        ]
        rep_wk = fast_go_run_web_posture_batch(
            {
                "targets": wk_targets,
                "checks": ["well_known"],
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "auth_headers": auth_hdrs,
                "proxy_url": proxy_str,
                "js_cache_dir": js_cdir,
                "timeout_ms": 3800,
            },
            timeout_s=24.0,
        )
        if int(rep_wk.get("abi") or 0) == 1000:
            persist_go_web_posture_report(db, project_id, rep_wk)
            if record_url_fn:
                for rec in rep_wk.get("recorded_urls") or []:
                    if isinstance(rec, dict) and rec.get("raw_url"):
                        record_url_fn(project_id, str(rec["raw_url"]), str(rec.get("base_url") or ""), scope, str(rec.get("source") or "well_known"))
            return
        if proxy_str:
            return

    wk_paths = [
        ("/.well-known/assetlinks.json", "Android Digital Asset Links"),
        ("/.well-known/apple-app-site-association", "iOS Universal App Links"),
        ("/apple-app-site-association", "iOS Universal App Links (Root)"),
        ("/.well-known/openid-configuration", "OAuth2 / OIDC Discovery Configuration"),
        ("/.well-known/oauth-authorization-server", "OAuth2 Authorization Server Metadata"),
    ]

    # Filter out cross-host redirect stubs and deduplicate identical catch-all vhost clones
    unique_services = []
    seen_svc_templates: set[tuple[str, str, int]] = set()
    for s in services:
        if int(s.get("status_code") or 0) in (301, 302, 303, 307, 308):
            continue
        tpl_k = (str(s.get("server") or ""), str(s.get("title") or "")[:50], int(s.get("content_length") or 0) // 2048)
        if tpl_k in seen_svc_templates and len(unique_services) >= 1:
            continue
        seen_svc_templates.add(tpl_k)
        unique_services.append(s)

    seen_wk_hashes: set[tuple[str, str]] = set()
    for svc in unique_services[:8]:
        base_url = svc["url"]
        try:
            r_rob = session.get(urllib.parse.urljoin(base_url, "/robots.txt"), timeout=3.5, verify=False, allow_redirects=False)
            if r_rob.status_code == 200 and "disallow:" in r_rob.text[:8192].lower() and "<html" not in r_rob.text[:512].lower():
                for ln_r in r_rob.text[:8192].splitlines():
                    if ln_r.strip().lower().startswith("disallow:"):
                        dp = ln_r.split(":", 1)[1].split("#", 1)[0].strip()
                        if dp.startswith("/") and len(dp) > 2 and "*" not in dp and not dp.endswith((".jpg", ".png", ".gif", ".css")):
                            if record_url_fn:
                                record_url_fn(project_id, urllib.parse.urljoin(base_url, dp), base_url, scope, "robots_disallow")
            r_sec = session.get(urllib.parse.urljoin(base_url, "/.well-known/security.txt"), timeout=3.5, verify=False, allow_redirects=False)
            if r_sec.status_code == 200 and "contact:" in r_sec.text[:4096].lower() and "<html" not in r_sec.text[:512].lower():
                sec_ln = " | ".join(x.strip() for x in r_sec.text[:1024].splitlines() if x.strip().lower().startswith(("contact:", "expires:", "policy:")))[:180]
                if sec_ln and ("security.txt", sec_ln) not in seen_wk_hashes:
                    seen_wk_hashes.add(("security.txt", sec_ln))
                    db.log_task(project_id, "DEADHAND-Intel", "security_txt", "COMPLETED", base_url, sec_ln)
        except Exception:
            pass
        for path, label in wk_paths:
            full_u = urllib.parse.urljoin(base_url, path)
            try:
                r = session.get(full_u, timeout=4.5, verify=False, allow_redirects=False)
                if r.status_code == 200 and r.text.strip().startswith(("{", "[")):
                    data = r.json()
                    summary = ""
                    if "assetlinks" in path and isinstance(data, list):
                        pkgs = [item.get("target", {}).get("package_name", "") for item in data if isinstance(item, dict)]
                        pkgs = [p for p in pkgs if p]
                        if pkgs:
                            summary = f"Android APK Package(s): {', '.join(pkgs)}"
                    elif "apple-app-site" in path and isinstance(data, dict):
                        applinks = data.get("applinks", {}).get("details", [])
                        if isinstance(applinks, list) and applinks:
                            summary = f"iOS App Details: {json.dumps(applinks)[:220]}"
                    elif ("openid" in path or "oauth" in path) and isinstance(data, dict) and data.get("issuer"):
                        eps = [data.get(k, "") for k in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri") if isinstance(data.get(k), str) and data.get(k)]
                        if eps:
                            for ep in eps:
                                if record_url_fn:
                                    record_url_fn(project_id, ep, base_url, scope, "oidc_discovery")
                            summary = f"Issuer: {data.get('issuer')} | OIDC Endpoints: {', '.join(eps[:4])}"

                    if summary:
                        canon_lbl = label.replace(" (Root)", "")
                        wk_sig = (canon_lbl, hashlib.sha256(summary.encode("utf-8", errors="ignore")).hexdigest()[:16])
                        if wk_sig in seen_wk_hashes:
                            continue
                        seen_wk_hashes.add(wk_sig)
                        log_fn(f"  [{label}] {full_u} -> {summary[:140]}")
                        db.log_task(
                            project_id,
                            "DEADHAND-Intel",
                            "well_known_manifest",
                            "COMPLETED",
                            full_u,
                            f"{canon_lbl}: {summary[:220]}",
                        )
            except Exception:
                pass


# --- -CHAIN & SSO/OAUTH PARAMETER TRACKER ---
def trace_redirect_chains_and_oauth_flows(db, session: Any, project_id: int, scope, log_fn, record_url_fn=None, target_host: str = ""):
    bundle = db.get_project_bundle(project_id)
    services = _filter_stage6_services(
        [s for s in bundle.get("http_services", []) if _match_target_url_host(s.get("url", ""), target_host)],
        allow_same_host_redirect=True,
    )
    if not services:
        return

    log_fn("[DEADHAND Redirect-Chain & SSO Tracker] 301/302 redirect zanjirlari va SSO/OAuth redirect_uri parametrlari kuzatilmoqda...")

    from core.native_bridge import (
        fast_go_run_web_posture_batch,
        get_go_indexer_bin,
        is_native_eligible_session,
        persist_go_web_posture_report,
    )
    if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        from agents import recon_stage36_native

        proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, _ = recon_stage36_native.build_session_transport_ctx(
            db, session, project_id, scope=scope, domains_rows=bundle.get("domains", []),
        )
        rep_oa = fast_go_run_web_posture_batch(
            {
                "targets": [{"url": str(s["url"])} for s in services[:6] if s.get("url")],
                "checks": ["oauth_redirects"],
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "auth_headers": auth_hdrs,
                "proxy_url": proxy_str,
                "timeout_ms": 3800,
            },
            timeout_s=24.0,
        )
        if int(rep_oa.get("abi") or 0) == 1000:
            persist_go_web_posture_report(db, project_id, rep_oa)
            if record_url_fn:
                for rec in rep_oa.get("recorded_urls") or []:
                    if isinstance(rec, dict) and rec.get("raw_url"):
                        record_url_fn(project_id, str(rec["raw_url"]), str(rec.get("base_url") or ""), scope, str(rec.get("source") or "redirect_chain_tracker"))
            return
        if proxy_str:
            return
    probe_routes = ["/", "/admin", "/login", "/dashboard", "/cabinet", "/auth", "/sso", "/profile"]

    seen_oauth_issues: set[tuple[str, str]] = set()
    for svc in services[:6]:
        base_url = svc["url"]
        for rt in probe_routes:
            cur_url = urllib.parse.urljoin(base_url, rt)
            hops = []
            try:
                for _ in range(4):
                    r = session.get(cur_url, timeout=4.0, verify=False, allow_redirects=False)
                    if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                        nxt = urllib.parse.urljoin(cur_url, r.headers["Location"])
                        hops.append(f"{r.status_code}:{nxt}")
                        nxt_l = nxt.lower()
                        if any(p in nxt_l for p in ("redirect_uri=", "returnurl=", "return_to=", "next=", "client_id=", "continue=")):
                            log_fn(f"  [OAuth-Redirect-Flow] {' -> '.join(hops)}")
                            if record_url_fn:
                                record_url_fn(project_id, nxt, base_url, scope, "redirect_chain_tracker")
                            p_nx = urllib.parse.urlparse(nxt)
                            q_nx = {k.lower(): v for k, v in urllib.parse.parse_qs(p_nx.query).items()}
                            ohost = p_nx.hostname or base_url
                            if "client_id" in q_nx and "redirect_uri" in q_nx:
                                if "state" not in q_nx and (ohost, "no_state") not in seen_oauth_issues:
                                    seen_oauth_issues.add((ohost, "no_state"))
                                    db.upsert_finding(
                                        project_id, "DEADHAND-OAuth-Auditor", f"OAuth2 Authorization Redirect Missing 'state' Parameter ({ohost})",
                                        "OAuth2 / SSO Misconfiguration", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                                        "CWE-352", "A07:2021 - Identification and Authentication Failures", cur_url,
                                        f"Redirect Location lacks 'state': {nxt[:160]}",
                                        "OAuth2 avtorizatsiya so'rovida CSRF himoyasi uchun majburiy 'state' parametri yuborilmagan.",
                                        "Har bir OAuth2 avtorizatsiya oqimida tasodifiy kriptografik 'state' va PKCE ('code_challenge') ishlating.",
                                    )
                                rtype = ",".join(q_nx.get("response_type", [])).lower()
                                if "token" in rtype.split() or rtype == "token":
                                    if (ohost, "implicit") not in seen_oauth_issues:
                                        seen_oauth_issues.add((ohost, "implicit"))
                                        db.upsert_finding(
                                            project_id, "DEADHAND-OAuth-Auditor", f"Deprecated OAuth2 Implicit Flow ('response_type=token') ({ohost})",
                                            "OAuth2 / SSO Misconfiguration", "Medium", 5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
                                            "CWE-522", "A07:2021 - Identification and Authentication Failures", cur_url,
                                            f"Implicit flow redirect: {nxt[:160]}",
                                            "OAuth2 Implicit Flow access tokenni URL fragmentida ochiq qaytaradi.",
                                            "Authorization Code + PKCE (`response_type=code`) oqimiga o'ting.",
                                        )
                        if is_unsafe_redirect_target(nxt, scope, proxy_active=bool(getattr(session, "proxies", None))):
                            break
                        cur_url = nxt
                    else:
                        break
            except Exception:
                pass


# --- (PDF / DOCX / XLSX) OSINT EXTRACTOR ---
def _unescape_pdf_literal_bytes(buf: bytes) -> bytes:
    out = bytearray()
    i, n = 0, len(buf)
    while i < n:
        b = buf[i]
        if b != 0x5C:
            out.append(b)
            i += 1
            continue
        if i + 1 >= n:
            break
        nxt = buf[i + 1]
        if 0x30 <= nxt <= 0x37:
            oct_end = i + 2
            while oct_end < min(i + 4, n) and 0x30 <= buf[oct_end] <= 0x37:
                oct_end += 1
            out.append(int(buf[i + 1 : oct_end].decode("ascii"), 8) & 0xFF)
            i = oct_end
        elif nxt == 0x0D:
            i += 3 if (i + 2 < n and buf[i + 2] == 0x0A) else 2
        elif nxt == 0x0A:
            i += 2
        elif nxt in (ord("n"), ord("r"), ord("t"), ord("b"), ord("f")):
            out.append({ord("n"): 0x0A, ord("r"): 0x0D, ord("t"): 0x09, ord("b"): 0x08, ord("f"): 0x0C}[nxt])
            i += 2
        else:
            out.append(nxt)
            i += 2
    return bytes(out)


def _decode_pdf_meta_bytes(raw_b: bytes) -> str:
    if not raw_b:
        return ""
    if raw_b.startswith(b"\xfe\xff"):
        txt = raw_b[2 : 2 + ((len(raw_b) - 2) // 2) * 2].decode("utf-16-be", errors="ignore")
    elif raw_b.startswith(b"\xff\xfe"):
        txt = raw_b[2 : 2 + ((len(raw_b) - 2) // 2) * 2].decode("utf-16-le", errors="ignore")
    elif raw_b.startswith(b"\xef\xbb\xbf"):
        txt = raw_b[3:].decode("utf-8", errors="ignore")
    else:
        n_pairs = len(raw_b) // 2
        even_hi = sum(1 for x in raw_b[0 : n_pairs * 2 : 2] if x in (0x00, 0x04)) if n_pairs >= 2 else 0
        odd_hi = sum(1 for x in raw_b[1 : n_pairs * 2 : 2] if x in (0x00, 0x04)) if n_pairs >= 2 else 0
        thresh = max(2, int(n_pairs * 0.6))
        if n_pairs >= 2 and even_hi >= thresh and even_hi > odd_hi:
            txt = raw_b[: n_pairs * 2].decode("utf-16-be", errors="ignore")
        elif n_pairs >= 2 and odd_hi >= thresh and odd_hi > even_hi:
            txt = raw_b[: n_pairs * 2].decode("utf-16-le", errors="ignore")
        else:
            ctrl_cnt = sum(1 for b in raw_b if (b < 0x20 and b not in (0x09, 0x0A, 0x0D)) or 0x7F <= b <= 0x9F)
            if ctrl_cnt > max(1, len(raw_b) // 6):
                return ""
            try:
                txt = raw_b.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                ascii_print = sum(1 for b in raw_b if 0x20 <= b <= 0x7E)
                if ascii_print < max(2, len(raw_b) // 2):
                    return ""
                txt = raw_b.decode("latin-1", errors="ignore")
    clean = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", txt)).strip()
    if sum(1 for ch in clean if ch.isalnum()) < max(2, len(clean) // 4):
        return ""
    return clean


def _extract_pdf_info_field(raw: bytes, key: str) -> str:
    is_encrypted = bool(re.search(rb"/Encrypt\b", raw))
    kb = key.encode("ascii")
    for m in re.finditer(rb"/" + kb + rb"\s*\(", raw):
        pos, depth, buf = m.end(), 1, bytearray()
        while pos < len(raw) and len(buf) < 512:
            b = raw[pos]
            if b == 0x5C:
                buf.append(b)
                if pos + 1 < len(raw):
                    buf.append(raw[pos + 1])
                    pos += 2
                    continue
                break
            if b == 0x28:
                depth += 1
            elif b == 0x29:
                depth -= 1
                if depth == 0:
                    break
            buf.append(b)
            pos += 1
        raw_lit = _unescape_pdf_literal_bytes(bytes(buf))
        if is_encrypted and not raw_lit.startswith((b"\xfe\xff", b"\xff\xfe", b"\xef\xbb\xbf")):
            continue
        val = _decode_pdf_meta_bytes(raw_lit)
        if len(val) >= 2:
            return val[:120]
    for mh in re.finditer(rb"/" + kb + rb"\s*<([0-9A-Fa-f\s]{4,1024})>", raw):
        hx = re.sub(rb"\s+", b"", mh.group(1)).decode("ascii")
        if len(hx) % 2 == 1:
            hx += "0"
        raw_hx = bytes.fromhex(hx)
        if is_encrypted and not raw_hx.startswith((b"\xfe\xff", b"\xff\xfe", b"\xef\xbb\xbf")):
            continue
        val = _decode_pdf_meta_bytes(raw_hx)
        if len(val) >= 2:
            return val[:120]
    return ""
def extract_document_metadata_osint(db, session: Any, project_id: int, apex_domain: str, log_fn):
    bundle = db.get_project_bundle(project_id)
    doc_urls = list(dict.fromkeys(
        e["url"]
        for e in bundle.get("endpoints", [])
        if any(e["url"].lower().split("?")[0].endswith(ext) for ext in (".pdf", ".docx", ".xlsx", ".pptx"))
    ))
    if not doc_urls:
        return

    log_fn(f"[DEADHAND Document Metadata OSINT] {len(doc_urls[:12])} ta PDF/DOCX/XLSX hujjat ichidan muallif va dastur metadatasi o'qilmoqda...")
    host_docs: dict[str, list[tuple[str, str, list[str]]]] = {}
    for d_url in doc_urls[:12]:
        try:
            with session.get(d_url, timeout=6, verify=False, stream=True) as r:
                raw = r.raw.read(262144, decode_content=True)
            meta_hits = []
            if raw.startswith(b"%PDF"):
                for k in ("Author", "Creator", "Producer", "Title"):
                    val = _extract_pdf_info_field(raw, k)
                    if val:
                        meta_hits.append(f"{k}: {val}")
            elif raw.startswith(b"PK\x03\x04"):
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    if "docProps/core.xml" in zf.namelist():
                        info = zf.getinfo("docProps/core.xml")
                        if info.file_size <= 524288:
                            with zf.open(info, "r") as zf_fp:
                                xml_txt = zf_fp.read(524288).decode("utf-8", errors="ignore")
                            for tag in ("dc:creator", "cp:lastModifiedBy"):
                                m = re.search(f"<{tag}>([^<]{{1,120}})</{tag}>", xml_txt)
                                if m:
                                    meta_hits.append(f"{tag}: {m.group(1).strip()}")
            if meta_hits:
                log_fn(f"  [Document-Metadata] {d_url} -> {' | '.join(meta_hits)}")
                host_k = (urllib.parse.urlparse(d_url).hostname or apex_domain or "unknown").lower()
                doc_name = d_url.split("?", 1)[0].rstrip("/").split("/")[-1] or d_url
                host_docs.setdefault(host_k, []).append((d_url, doc_name, meta_hits))
        except Exception:
            pass

    for host_k, docs_list in host_docs.items():
        if len(docs_list) == 1:
            d_url0, doc_name0, m_hits0 = docs_list[0]
            summary = f"Document Metadata ({doc_name0}): {' | '.join(m_hits0)[:220]}"
        else:
            doc_names = list(dict.fromkeys(dn for _, dn, _ in docs_list))
            uniq_meta = list(dict.fromkeys(mh for _, _, mhs in docs_list for mh in mhs))
            names_preview = ", ".join(doc_names[:4])
            summary = f"Document Metadata (Across {len(docs_list)} Documents on {host_k}: {names_preview}): {' | '.join(uniq_meta[:8])[:180]}"
        db.log_task(
            project_id,
            "DEADHAND-Intel",
            "doc_metadata_osint",
            "COMPLETED",
            docs_list[0][0],
            summary[:260],
        )


# --- -AWARE ADAPTIVE BRAIN (OBSERVE -> THINK -> ACT) ---
TECH_PLAYBOOKS = {
    "wordpress": {
        "triggers": ("wordpress", "wp-content", "wp-includes"),
        "paths": ["/wp-json/wp/v2/users", "/xmlrpc.php", "/wp-content/debug.log", "/wp-login.php", "/wp-json/"],
        "label": "WordPress CMS Playbook",
    },
    "dle": {
        "triggers": ("datalife", "dle_", "/engine/", "do=register", "do=feedback", "dle-"),
        "paths": ["/engine/ajax/controller.php", "/engine/opensearch.php", "/admin.php", "/index.php?do=stats", "/index.php?do=lastcomments"],
        "label": "DataLife Engine (DLE) Playbook",
    },
    "nuxt_next_spa": {
        "triggers": ("/_nuxt/", "__nuxt__", "/_next/", "__next_data__"),
        "paths": ["/api/health", "/api/config", "/api/auth/session", "/api/v1/config", "/_nuxt/", "/manifest.json"],
        "label": "Nuxt.js / Next.js Modern SPA Playbook",
    },
    "laravel": {
        "triggers": ("laravel", "xsrf-token", "laravel_session"),
        "paths": ["/_ignition/health-check", "/telescope/requests", "/storage/logs/laravel.log", "/.env", "/horizon/api/stats"],
        "label": "Laravel PHP Playbook",
    },
    "spring": {
        "triggers": ("spring", "whitelabel error", "x-application-context"),
        "paths": ["/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings", "/v2/api-docs", "/v3/api-docs", "/swagger-ui/index.html"],
        "label": "Java Spring Boot Playbook",
    },
    "django": {
        "triggers": ("django", "csrftoken", "wsgi"),
        "paths": ["/admin/login/", "/__debug__/", "/static/admin/css/base.css", "/api/schema/", "/api/docs/"],
        "label": "Python Django/DRF Playbook",
    },
    "bitrix": {
        "triggers": ("bitrix", "bx_", "/bitrix/"),
        "paths": ["/bitrix/admin/", "/bitrix/tools/oauth/", "/bitrix/services/main/ajax.php", "/bitrix/license_key.php"],
        "label": "1C-Bitrix Enterprise Playbook",
    },
}


def _extract_title_tag_low(html_text: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", (html_text or "")[:16384], re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip().lower() if m else ""


def _verify_playbook_sensitive_body(clean_p: str, body_txt: str, ctype_low: str) -> bool:
    if not body_txt or "text/html" in ctype_low:
        return False
    low = body_txt[:16384].strip().lower()
    if not low or low.startswith(("<!doctype", "<html", "<head", "<body")) or "<html" in low[:512]:
        return False
    if "accepts post requests only" in low:
        return False
    if clean_p.endswith("/users") or "wp/v2/users" in clean_p:
        if not low.startswith("["):
            return False
        try:
            arr = json.loads(body_txt)
            return isinstance(arr, list) and len(arr) > 0 and isinstance(arr[0], dict) and ("slug" in arr[0] or "username" in arr[0])
        except Exception:
            return False
    if "debug.log" in clean_p:
        return any(sig in low for sig in ("php notice", "php warning", "php fatal error", "php parse error", "stack trace:"))
    if "laravel.log" in clean_p:
        return any(sig in low for sig in (".error:", "[stacktrace]", "illuminate\\", "production.error", "local.error"))
    if "actuator/env" in clean_p:
        return "propertysources" in low or "activeprofiles" in low
    if "_ignition" in clean_p:
        return '"can_execute_commands"' in low
    if clean_p == "/.env":
        return bool(re.search(r"(?m)^(?:APP_KEY|DB_PASSWORD|AWS_SECRET_ACCESS_KEY|JWT_SECRET|SECRET_KEY)\s*=\s*\S+", body_txt[:4096]))
    return False


def run_adaptive_brain_strategy(db, session: Any, project_id: int, scope, log_fn, record_url_fn=None, target_host: str = ""):
    from core.native_bridge import fast_structural_hash

    bundle = db.get_project_bundle(project_id)
    services = _filter_stage6_services([s for s in bundle.get("http_services", []) if _match_target_url_host(s.get("url", ""), target_host)])
    if not services:
        return

    existing_confirmed: set[str] = {
        str(f.get("asset") or "").split("?", 1)[0].rstrip("/").lower()
        for f in bundle.get("findings", [])
        if "[CONFIRMED]" in str(f.get("title") or "") and f.get("asset")
    }

    log_fn("[DEADHAND Context-Aware Playbook Engine] Aniqlangan texnologiyalarga moslashtirilgan chuqur tekshiruv boshlandi...")

    for svc in services[:12]:
        base_url = svc["url"]
        tech_blob = f"{svc.get('tech_stack', '')} {svc.get('server', '')} {svc.get('cookies_json', '')} {svc.get('headers_json', '')}".lower()
        try:
            home_txt = fetch_cached_text(session, project_id, base_url, timeout=5.0, max_chars=40000)
            if home_txt:
                tech_blob += " " + home_txt.lower()
        except Exception:
            pass

        for pb_key, pb in TECH_PLAYBOOKS.items():
            if any(trig in tech_blob for trig in pb["triggers"]):
                log_fn(f"  [TECH-PLAYBOOK] {base_url} da '{pb['label']}' aniqlandi -> Maxsus {len(pb['paths'])} ta vektor tekshirilmoqda!")
                cal_len = -1
                cal_jitter = 0
                cal_sig = ""
                cal_skel = 0
                cal_title = ""
                try:
                    rc_pb1 = session.get(urllib.parse.urljoin(base_url, "/deadhand-pb-nonexistent-99182"), timeout=3.5, verify=False, allow_redirects=False)
                    rc_pb2 = session.get(urllib.parse.urljoin(base_url, "/deadhand-pb-nonexistent-88271"), timeout=3.5, verify=False, allow_redirects=False)
                    if rc_pb1.status_code == 200:
                        cal_len = len(rc_pb1.content)
                        cal_jitter = abs(cal_len - len(rc_pb2.content))
                        cal_sig = hashlib.sha256((rc_pb1.text or "")[:4096].encode("utf-8", errors="ignore")).hexdigest()[:16]
                        cal_skel = fast_structural_hash(rc_pb1.content[:16384])
                        cal_title = _extract_title_tag_low(rc_pb1.text or "")
                except Exception:
                    pass
                for clean_p in pb["paths"]:
                    target_u = urllib.parse.urljoin(base_url, clean_p)
                    norm_target_u = target_u.split("?", 1)[0].rstrip("/").lower()
                    try:
                        rp = session.get(target_u, timeout=4.5, verify=False, allow_redirects=False)
                        if cal_len >= 0 and rp.status_code == 200:
                            rp_txt = rp.text or ""
                            rp_sig = hashlib.sha256(rp_txt[:4096].encode("utf-8", errors="ignore")).hexdigest()[:16]
                            tol = max(500, cal_jitter * 4, int(cal_len * 0.12))
                            if (
                                rp_sig == cal_sig
                                or abs(len(rp.content) - cal_len) < tol
                                or (cal_skel and fast_structural_hash(rp.content[:16384]) == cal_skel)
                                or (cal_title and _extract_title_tag_low(rp_txt) == cal_title)
                            ):
                                continue
                        if rp.status_code in (200, 401, 403, 405) and len(rp.content) > 15:
                            if record_url_fn:
                                record_url_fn(project_id, target_u, base_url, scope, f"adaptive_{pb_key}_{rp.status_code}")
                            if (
                                rp.status_code == 200
                                and norm_target_u not in existing_confirmed
                                and any(x in clean_p for x in ("users", "debug.log", "laravel.log", "actuator/env", "_ignition", ".env"))
                            ):
                                ctype_pb = rp.headers.get("Content-Type", "").lower()
                                rp_text = rp.text or ""
                                if _verify_playbook_sensitive_body(clean_p, rp_text, ctype_pb):
                                    existing_confirmed.add(norm_target_u)
                                    body_sample = rp_text[:220].replace("\n", " ")
                                    db.upsert_finding(
                                        project_id, "DEADHAND-Origin (Tech-Playbook)", f"[CONFIRMED] Exposed {pb['label']} Sensitive Endpoint ({clean_p})",
                                        "Technology-Specific Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                        "CWE-200", "A05:2021 - Security Misconfiguration", target_u,
                                        f"HTTP {rp.status_code} ({len(rp.content)}B) | Sample: {body_sample[:140]}",
                                        f"Texnologiya playbooki tomonidan {pb['label']} uchun maxsus sezgir yo'l ({clean_p}) ochiq ekanligi tasdiqlandi.",
                                        f"{clean_p} manziliga tashqi kirishni veb-server yoki framework darajasida yoping.",
                                        confidence="Confirmed-PoC",
                                    )
                                    log_fn(f"    [CONFIRMED-HIT] {target_u} -> HTTP {rp.status_code} ({len(rp.content)}B)")
                    except Exception:
                        pass







