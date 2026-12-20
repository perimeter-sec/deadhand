import base64
import concurrent.futures
import hashlib
import hmac
import json
import re
import socket
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any
from core.native_bridge import (
    fast_dual_baseline_threshold,
    fast_rust_extract_html_surface,
)


def murmur3_32(data: bytes, seed: int = 0) -> int:
    from core.native_bridge import fast_mmh3_signed
    return fast_mmh3_signed(data, seed)


# --- -STANDARD WEB PORT PROBER ---
WEB_CANDIDATE_PORTS = {
    81, 1500, 1501, 2083, 2087, 3000, 4443, 5000, 5601, 7001, 8000, 8006, 8008, 8080, 8081,
    8083, 8086, 8087, 8088, 8090, 8181, 8443, 8444, 8880, 8888, 9000, 9001, 9080, 9090, 9100, 9200, 9443, 9999, 10000
}


def probe_nonstandard_web_ports(db, session, project_id: int, log_fn, target_host: str = ""):
    from core.native_bridge import fast_epoll_tcp_probe

    bundle = db.get_project_bundle(project_id)
    ports = bundle.get("ports", [])
    domains = bundle.get("domains", [])
    if target_host:
        th_low = target_host.strip().lower()
        domains = [d for d in domains if str(d.get("domain") or "").strip().lower() == th_low]
        th_ips = {str(d.get("ip") or "").strip() for d in domains if d.get("ip")}
        ports = [
            pt for pt in ports
            if str(pt.get("host") or "").strip().lower() == th_low
            or (pt.get("ip") and str(pt.get("ip")).strip() in th_ips)
        ]
    targets = []
    seen_ip_port = set()

    sorted_doms = sorted(
        domains,
        key=lambda d: (1 if str(d.get("domain") or "").lower().startswith("www.") else 0, len(str(d.get("domain") or "")), str(d.get("domain") or "")),
    )
    dom_to_ip: dict[str, str] = {}
    ip_to_canon_host: dict[str, str] = {}
    cdn_ips: set[str] = set()
    for d in sorted_doms:
        dip = str(d.get("ip") or "").strip()
        dom = str(d.get("domain") or "").strip()
        cw = str(d.get("cdn_waf") or "").strip()
        if dom and dip:
            dom_to_ip[dom.lower()] = dip
        if dip and cw:
            cdn_ips.add(dip)
        if dip and dom and not cw:
            ip_to_canon_host.setdefault(dip, dom)

    for pt in ports:
        pnum = int(pt.get("port", 0))
        host = (pt.get("host") or pt.get("ip") or "").strip()
        res_ip = (str(pt.get("ip") or "").strip() or dom_to_ip.get(host.lower(), ""))
        ip_key = res_ip or host.lower()
        if ip_key in cdn_ips and pnum in (2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880):
            continue
        if pnum in WEB_CANDIDATE_PORTS and host and (ip_key, pnum) not in seen_ip_port:
            seen_ip_port.add((ip_key, pnum))
            canon_h = ip_to_canon_host.get(res_ip, host) if res_ip else host
            targets.append((canon_h, pnum, res_ip))

    from core.scope_guard import ScopeGuard
    from agents.cli_orchestrator import _get_session_proxy_url
    proxy_u = _get_session_proxy_url(session)
    cand_port_list = sorted(WEB_CANDIDATE_PORTS)
    for dip, canon_h in list(ip_to_canon_host.items())[:6]:
        missing_pts = [p for p in cand_port_list if (dip, p) not in seen_ip_port]
        if not missing_pts:
            continue
        if proxy_u:
            from core.native_bridge import fast_go_probe_sockets
            go_open = fast_go_probe_sockets(dip, canon_h, [(p, p) for p in missing_pts[:24]], timeout_ms=1100, proxy_url=proxy_u) or []
            epoll_open = {int(it["port"]): str(it.get("banner") or "").encode("utf-8") for it in go_open if int(it.get("port") or 0) > 0}
        else:
            epoll_open = fast_epoll_tcp_probe(dip, missing_pts, timeout_ms=650)
        for op_p, raw_ban in epoll_open.items():
            if (dip, op_p) not in seen_ip_port:
                seen_ip_port.add((dip, op_p))
                ban_s = raw_ban.decode("utf-8", errors="ignore").strip()[:120] if raw_ban else ""
                db.upsert_port(project_id, canon_h, op_p, "tcp", ip=dip, service="http-alt", banner=ban_s, source="cpp_epoll")
                targets.append((canon_h, op_p, dip))

    if not targets:
        return
    log_fn(f"[DEADHAND Non-Standard Web Prober] {len(targets)} ta nostandart ochiq portda HTTP/HTTPS panellar tekshirilmoqda...")
    found_hits: list[dict] = []
    hits_lock = threading.Lock()

    def check_port(item):
        host, pnum, res_ip = item
        url_host = ScopeGuard.format_url_host(host)
        schemes = ("https", "http") if pnum in (1500, 2083, 2087, 4443, 8006, 8443, 8444, 9443, 10000) else ("http", "https")
        for sch in schemes:
            url = f"{sch}://{url_host}:{pnum}"
            try:
                r = session.get(url, timeout=(3.0, 3.5), verify=False, allow_redirects=False)
                code = r.status_code
                text_sample = (r.text or "")[:24576]
                if code == 400 and "plain http request was sent to https port" in text_sample.lower():
                    continue
                if code in (301, 302, 307, 308):
                    loc = r.headers.get("Location", "")
                    if loc.startswith(("http://", "https://")) and f":{pnum}" not in loc:
                        continue
                if code not in (200, 201, 401, 403, 405):
                    continue
                if len(r.content) < 64 and code not in (401,):
                    continue
                title = str(fast_rust_extract_html_surface(text_sample).get("title") or "").strip()
                srv = r.headers.get("Server", "")
                srv_l = srv.lower()
                t_low = title.lower()
                if any(ch_kw in t_low for ch_kw in ("one moment, please", "just a moment", "attention required", "ddos-guard", "security check")):
                    break
                if code == 403 and len(r.content) < 1024 and t_low in ("403 forbidden", "404 not found", "400 bad request", "access denied", ""):
                    break
                if any(w_kw in srv_l for w_kw in ("cloudflare", "ddos-guard", "qrator", "akamai", "cloudfront")) and pnum in (2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880):
                    break
                db.upsert_http_service(
                    project_id, url, code, title=title[:120], server=srv,
                    tech_stack=[srv] if srv else ["Custom-Port-Web"],
                    content_length=len(r.content), priority_score=85, source=f"port_{pnum}_probe"
                )
                if pnum == 9100 and "node exporter" in t_low:
                    log_fn(f"  [PORT-WEB] {url} -> Prometheus Node Exporter surface queued for Socket-NVT verification.")
                    break
                is_std_hosting = pnum in (1500, 2082, 2083, 2086, 2087, 2095, 2096) or "login" in t_low
                with hits_lock:
                    found_hits.append({
                        "url": url,
                        "host": host,
                        "res_ip": res_ip or dom_to_ip.get(host.lower(), "") or host.lower(),
                        "port": pnum,
                        "code": code,
                        "title": title[:60],
                        "server": srv,
                        "size": len(r.content),
                        "sev": "Low" if is_std_hosting else "Medium",
                        "cvss": 3.7 if is_std_hosting else 6.5,
                    })
                log_fn(f"  [PORT-WEB] {url} -> HTTP {code} | Title: '{title[:45]}' | Server: {srv}")
                break
            except Exception:
                pass

    ex_pw = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futs_pw = [ex_pw.submit(check_port, t_item) for t_item in targets]
    concurrent.futures.wait(futs_pw, timeout=12)
    ex_pw.shutdown(wait=False, cancel_futures=True)

    if not found_hits:
        return
    found_hits.sort(key=lambda h: (str(h["host"]).lower().startswith("www."), len(str(h["host"])), h["url"]))
    merged_clones: dict[tuple[str, int, int, str], dict] = {}
    for h_it in found_hits:
        ck = (str(h_it["res_ip"]), int(h_it["port"]), int(h_it["code"]), str(h_it["server"]).strip().lower())
        cur = merged_clones.get(ck)
        if cur is None:
            merged_clones[ck] = {**h_it, "aliases": []}
        elif h_it["host"] != cur["host"] and h_it["host"] not in cur["aliases"]:
            cur["aliases"].append(h_it["host"])

    distinct_svcs = sorted(merged_clones.values(), key=lambda x: (x["url"], int(x["port"])))
    if len(distinct_svcs) == 1:
        sv = distinct_svcs[0]
        als_note = f" | VHost Clones: {', '.join(sv['aliases'][:5])}" if sv["aliases"] else ""
        db.upsert_finding(
            project_id, "DEADHAND-Recon", f"Exposed Web Interface on Non-Standard Port ({sv['url']})",
            "Exposed Management / Web Port", sv["sev"], sv["cvss"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "CWE-284", "A05:2021 - Security Misconfiguration", sv["url"],
            f"HTTP {sv['code']} | Title: '{sv['title']}' | Server: {sv['server']} | Size: {sv['size']}B{als_note}",
            f"Nostandart {sv['port']}-portda ochiq HTTP/HTTPS servis yoki boshqaruv paneli aniqlandi.",
            f"{sv['port']}-portni tashqi internetdan Firewall orqali cheklang.",
        )
    else:
        top_cvss = max(float(s["cvss"]) for s in distinct_svcs)
        top_sev = "Medium" if top_cvss >= 6.0 else "Low"
        svc_summaries = [
            f"{s['url']} [HTTP {s['code']}, Title='{s['title'][:32]}', Server={s['server'] or 'n/a'}]"
            for s in distinct_svcs[:8]
        ]
        ports_csv = ", ".join(sorted({str(s["port"]) for s in distinct_svcs}, key=int))
        db.upsert_finding(
            project_id, "DEADHAND-Recon",
            f"Exposed Web Interface on Non-Standard Port (Across {len(distinct_svcs)} Non-Standard Services)",
            "Exposed Management / Web Port", top_sev, top_cvss, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "CWE-284", "A05:2021 - Security Misconfiguration",
            f"{distinct_svcs[0]['url']} (+{len(distinct_svcs) - 1} services)",
            f"Non-Standard Web Services ({len(distinct_svcs)}): {' ; '.join(svc_summaries)}",
            f"Bir nechta nostandart portlarda ({ports_csv}) ochiq HTTP/HTTPS servislar yoki boshqaruv panellari aniqlandi.",
            f"Nostandart veb portlarni ({ports_csv}) tashqi internetdan Firewall orqali cheklang.",
        )


# ---   ---
VHOST_PREFIXES = ["admin", "internal", "dev", "stage", "test", "api", "backend", "cp", "panel", "crm", "erp", "old", "git"]


def hunt_virtual_hosts(db, session, project_id: int, apex_domain: str, log_fn):
    from core.scope_guard import ScopeGuard
    if ScopeGuard.classify_target(apex_domain).get("kind") != "domain":
        return
    domains = db.get_project_bundle(project_id).get("domains", [])
    existing_hosts = {d["domain"] for d in domains}
    cdn_tokens = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva", "sucuri", "ddos-guard")
    unique_ips = sorted({
        d["ip"] for d in domains
        if d.get("ip") and not any(c in str(d.get("cdn_waf", "")).lower() for c in cdn_tokens)
    })[:5]
    if not unique_ips:
        return

    has_vh_proxy = bool(getattr(session, "proxies", None))
    if has_vh_proxy:
        return

    def _vhost_fetch(scheme: str, ip_a: str, host_hdr: str) -> tuple[int, bytes, str]:
        from core.native_bridge import fast_go_http_exchange

        fmt_ip = f"[{ip_a}]" if (":" in ip_a and not ip_a.startswith("[")) else ip_a
        rep_vh = fast_go_http_exchange(
            "GET",
            f"{scheme}://{fmt_ip}/",
            headers={
                "Host": host_hdr,
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) DEADHAND/0.1.0",
                "Accept": "text/html,*/*",
            },
            verify_tls=False,
            follow_redirects=False,
            max_bytes=131072,
            timeout_ms=3500,
        )
        if isinstance(rep_vh, dict) and rep_vh.get("ok"):
            body_b = bytes(rep_vh.get("body_bytes") or b"")
            return int(rep_vh.get("status_code") or 0), body_b, body_b[:50000].decode("utf-8", errors="ignore")
        return 0, b"", ""

    from core.native_bridge import fast_epoll_multi_host_probe
    open_web_by_ip = fast_epoll_multi_host_probe(unique_ips, [443, 80], timeout_ms=700, max_concurrency=16)
    live_vh_ips = [ip for ip in unique_ips if open_web_by_ip.get(ip)]
    if not live_vh_ips:
        return

    log_fn(f"[DEADHAND VHost Hunter] {len(live_vh_ips)} ta faol veb-IP serverda DNS'da yo'q yashirin VirtualHost'lar parallel tekshirilmoqda...")
    for ip in live_vh_ips:
        ip_open_pts = set((open_web_by_ip.get(ip) or {}).keys())
        cand_vh_schemes = tuple(s for s, p in (("https", 443), ("http", 80)) if p in ip_open_pts) or ("https", "http")
        base_sch = ""
        base_status = 0
        base_len = 0
        base_title = ""
        base_jitter = 0
        for sch in cand_vh_schemes:
            try:
                st1, b1, t1 = _vhost_fetch(sch, ip, f"nonexistent-99182.{apex_domain}")
                _, b2, _ = _vhost_fetch(sch, ip, f"nonexistent-44821.{apex_domain}")
                if st1 <= 0:
                    continue
                base_sch = sch
                base_status = st1
                base_len = len(b1)
                base_jitter = abs(len(b1) - len(b2))
                base_title = str(fast_rust_extract_html_surface(t1).get("title") or "").strip()
                break
            except Exception:
                continue
        if not base_sch:
            continue
        main_len = -1
        main_title = ""
        try:
            _, b_m, t_m = _vhost_fetch(base_sch, ip, apex_domain)
            main_len = len(b_m)
            main_title = str(fast_rust_extract_html_surface(t_m).get("title") or "").strip()
        except Exception:
            pass

        min_diff = fast_dual_baseline_threshold(base_len, base_jitter)

        def check_vhost(pref: str):
            cand_vhost = f"{pref}.{apex_domain}"
            if cand_vhost in existing_hosts:
                return
            try:
                st_c, b_c, t_c = _vhost_fetch(base_sch, ip, cand_vhost)
                if st_c == 200 and (st_c != base_status or abs(len(b_c) - base_len) > min_diff):
                    title = str(fast_rust_extract_html_surface(t_c).get("title") or "").strip()
                    if base_title and title == base_title and abs(len(b_c) - base_len) <= max(min_diff, int(base_len * 0.15)):
                        return
                    if main_len > 0 and title == main_title and abs(len(b_c) - main_len) <= max(500, int(main_len * 0.15)):
                        return
                    from agents.recon_agent import register_virtual_host_ip
                    register_virtual_host_ip(cand_vhost, ip, scope_id=str(project_id))
                    db.upsert_domain(project_id, cand_vhost, ip=ip, source="vhost_fuzz")
                    db.upsert_finding(
                        project_id, "DEADHAND-Origin", f"Hidden VirtualHost Discovered ({cand_vhost} on {ip})",
                        "Hidden Infrastructure (VHost)", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-200", "A05:2021 - Security Misconfiguration", f"{ip} (Host: {cand_vhost})",
                        f"HTTP {st_c} | Len: {len(b_c)} (Baseline: {base_len}) | Title: {title[:50]}",
                        "Ommaviy DNS'da yo'q bo'lgan, lekin serverda sozlangan yashirin VirtualHost aniqlandi.",
                        "Ichki VirtualHost'larni faqat ichki IP interfeyslarida tinglaydigan qiling.",
                    )
                    log_fn(f"  [HIDDEN-VHOST] {cand_vhost} @ {ip} -> HTTP {st_c} (Title: {title[:40]})")
            except Exception:
                pass

        ex = concurrent.futures.ThreadPoolExecutor(max_workers=10)
        futs = [ex.submit(check_vhost, p) for p in VHOST_PREFIXES]
        concurrent.futures.wait(futs, timeout=6.0)
        ex.shutdown(wait=False, cancel_futures=True)


# --- , UPLOAD & OPEN DIRECTORY HUNTER ---
def hunt_cloud_and_storage_buckets(db, session, project_id: int, apex_domain: str, log_fn):
    from core.native_bridge import fast_go_audit_cloud_posture
    from core.plugin_runner import QoD

    bundle = db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    endpoints = bundle.get("endpoints", [])
    storage_hosts = [
        d["domain"] for d in domains
        if any(k in d["domain"] for k in ("upload", "media", "static", "files", "s3", "minio", "vod", "content", "album", "cdn", "storage", "blob", "bucket"))
    ][:8]

    cloud_urls: list[str] = []
    cloud_sfx = ("s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net", "digitaloceanspaces.com", "r2.cloudflarestorage.com")
    for d in domains:
        cn = str(d.get("cname") or "").strip().lower().rstrip(".")
        if cn and any(cn.endswith(sf) or ("." + sf) in cn for sf in cloud_sfx):
            cloud_urls.append(f"https://{cn}/")
    for ep in endpoints:
        eu = str(ep.get("url") or "").strip()
        eh = (urllib.parse.urlparse(eu).hostname or "").lower()
        if eh and any(eh.endswith(sf) for sf in cloud_sfx):
            p_base = f"https://{eh}/"
            if p_base not in cloud_urls:
                cloud_urls.append(p_base)

    tasks = [(f"https://{shost}{path}", False) for shost in storage_hosts for path in ("/", "/uploads/", "/files/", "/media/")]
    for cu in cloud_urls[:8]:
        if "blob.core.windows.net" in cu:
            tasks.append((cu.rstrip("/") + "?restype=container&comp=list", True))
        else:
            tasks.append((cu, True))
            tasks.append((cu.rstrip("/") + "/?acl", True))
    if not tasks:
        return

    from core.native_bridge import (
        fast_go_run_web_posture_batch,
        get_go_indexer_bin,
        is_native_eligible_session,
        persist_go_web_posture_report,
    )
    if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        from agents import recon_stage36_native

        proxy_str, vhost_map, in_hosts, out_hosts, _, _ = recon_stage36_native.build_session_transport_ctx(
            db, session, project_id, domains_rows=domains,
        )
        rep_cb = fast_go_run_web_posture_batch(
            {
                "targets": [],
                "checks": ["cloud_buckets"],
                "storage_urls": [u for u, is_ext in tasks if not is_ext],
                "cloud_probe_urls": [u for u, is_ext in tasks if is_ext],
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "proxy_url": proxy_str,
                "timeout_ms": 3000,
            },
            timeout_s=20.0,
        )
        if int(rep_cb.get("abi") or 0) == 1000:
            persist_go_web_posture_report(db, project_id, rep_cb)
            return
        if proxy_str:
            return

    cloud_xml_Payloads: list[dict] = []
    xml_lock = concurrent.futures.ThreadPoolExecutor  # type-hint safe marker
    del xml_lock
    import threading as _th
    c_lock = _th.Lock()

    def check_storage(item):
        url, is_cloud_api = item
        try:
            with session.get(url, timeout=(2.5, 3.0), verify=False, stream=True) as r:
                chunk = next(r.iter_content(chunk_size=24576), b"").decode("utf-8", errors="ignore")
                status_c = r.status_code
                ct_hdr = str(r.headers.get("Content-Type") or "").lower()
            lead_low = chunk.lstrip()[:64].lower()
            is_html_doc = "text/html" in ct_hdr or lead_low.startswith(("<!doctype", "<html"))
            if status_c == 200 and not is_html_doc and ("<ListBucketResult" in chunk or "<EnumerationResults" in chunk or "<AccessControlPolicy" in chunk):
                with c_lock:
                    cloud_xml_Payloads.append({"asset": url, "kind": "bucket_xml", "content": chunk})
                if not is_cloud_api and ("<Contents>" in chunk or "<Blob>" in chunk):
                    db.upsert_finding(
                        project_id, "DEADHAND-Recon", f"[CONFIRMED] Open Cloud Bucket Object Listing ({url})",
                        "Storage / Bucket Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-284", "A05:2021 - Security Misconfiguration", url,
                        "Response contains verified S3/MinIO/Azure XML object listing (<Contents>/<Blob>).",
                        "Bulutli fayl omborida (S3/MinIO/Azure Blob) obyektlar ro'yxati anonim o'qish uchun ochiq qolgan.",
                        "S3 Block Public Access yoqing yoki bucket/container Public List ruxsatini o'chiring.",
                        confidence=QoD.ACTIVE_VERIFIED,
                    )
                return
            if status_c == 200 and re.search(r"<(?:title|h1)[^>]*>\s*(?:Index of /|Directory listing for)", chunk, re.I):
                db.upsert_finding(
                    project_id, "DEADHAND-Recon", f"Open Directory / Bucket Listing ({url})",
                    "Storage / Bucket Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-548", "A05:2021 - Security Misconfiguration", url,
                    "Response contains open directory autoindex listing.",
                    "Fayl yoki media serverda kataloglar ro'yxati (autoindex) ochiq qolgan.",
                    "Nginx da 'autoindex off;' yoki Apache da 'Options -Indexes' o'rnating.",
                )
                log_fn(f"  [BUCKET-DIR] Ochiq katalog aniqlandi: {url}")
        except Exception:
            pass

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=10)
    futs = [ex.submit(check_storage, t) for t in tasks]
    concurrent.futures.wait(futs, timeout=7.5)
    ex.shutdown(wait=False, cancel_futures=True)

    if cloud_xml_Payloads:
        for cf in fast_go_audit_cloud_posture(cloud_xml_Payloads):
            rid = str(cf.get("rule_id") or "")
            sev = str(cf.get("severity") or "High")
            cvss = 9.1 if sev == "Critical" else 7.8
            cwe = str(cf.get("cwe") or "CWE-284")
            db.upsert_finding(
                project_id,
                "DEADHAND-Recon",
                f"[CONFIRMED] {rid.replace('_', ' ').title()} ({cf.get('asset', '')})",
                "Cloud Storage / ACL Misconfiguration",
                sev,
                cvss,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" if sev == "Critical" else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                cwe,
                "A05:2021 - Security Misconfiguration",
                str(cf.get("asset") or ""),
                str(cf.get("detail") or ""),
                "Bulutli storage ACL yoki container siyosati tashqi foydalanuvchilarga ruxsatsiz o'qish/yozish imkonini bermoqda.",
                "AWS S3 BlockPublicAcls/BlockPublicPolicy yoki Azure `allowBlobPublicAccess: false` sozlamasini yoqing.",
                confidence=QoD.ACTIVE_VERIFIED,
            )




# --- (JWT/HMAC CRACKER) & CROSS-SUBDOMAIN COOKIE SCOPE ---
WEAK_SECRETS = [
    "secret", "123456", "12345678", "password", "admin", "jwt_secret", "changeme",
    "key", "supersecret", "laravel", "django", "secretkey", "mysecret", "test", "dev", "default"
]


def verify_jwt_weak_secret(token: str) -> str | None:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
    sig = parts[2]
    for sec in WEAK_SECRETS:
        digest = hmac.new(sec.encode("utf-8"), signing_input, hashlib.sha256).digest()
        calc = base64.urlsafe_b64encode(digest).decode("utf-8").rstrip("=")
        if hmac.compare_digest(calc, sig):
            return sec
    return None


def analyze_badsecrets_and_cookies(db, project_id: int, apex_domain: str, log_fn):
    from core.native_bridge import fast_rust_is_exempt_cookie

    if not apex_domain:
        return
    http_svcs = db.get_project_bundle(project_id).get("http_services", [])
    exempt_ck_prefixes = (
        "__ddg", "__cf_", "cf_", "_cf", "_ga", "_gid",
        "_gat", "_ym_", "_fbp", "_fbc", "_gcl_", "__utm", "_pk_", "qrator_",
        "incap_ses_", "visid_incap_", "ak_bmsc", "bm_sz", "xsrf-token", "csrftoken", "_csrf",
    )
    dom_attr_re = re.compile(r"(?:^|;)\s*domain\s*=\s*\.?" + re.escape(apex_domain.lower().strip(".")) + r"\s*(?:;|$)", re.I)
    wildcard_samples: list[tuple[str, str]] = []
    for svc in http_svcs:
        url = svc["url"]
        cookies = json.loads(svc.get("cookies_json") or "[]")
        for ck in cookies:
            raw = str(ck.get("raw") or "")
            ck_name = str(ck.get("name") or raw.split("=", 1)[0]).strip().lower()
            if not ck_name or ck_name.startswith(exempt_ck_prefixes) or fast_rust_is_exempt_cookie(ck_name):
                continue
            attr_part = raw.split(";", 1)[1] if ";" in raw else ""
            if attr_part and dom_attr_re.search(";" + attr_part):
                wildcard_samples.append((url, raw[:140]))
                break
    if wildcard_samples:
        u0, raw0 = wildcard_samples[0]
        extra_note = f" (+{len(wildcard_samples) - 1} hosts)" if len(wildcard_samples) > 1 else ""
        db.upsert_finding(
            project_id, "DEADHAND-Schema", f"Cross-Subdomain Wildcard Cookie Scope (.{apex_domain})",
            "Session Management / Subdomain Risk", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "CWE-565", "A07:2021 - Identification and Authentication Failures", apex_domain,
            f"Sample Host: {u0}{extra_note} | Cookie shared across all *.{apex_domain} subdomains: {raw0}",
            f"Cookie Domain=.{apex_domain} qilib belgilangani sababli barcha subdomenlarga yuboriladi.",
            "Sessiya cookie'larida Domain atributini faqat aniq host uchun cheklang (HostOnly cookie).",
        )
        log_fn(f"  [!] Wildcard Cookie Scope (.{apex_domain}) aniqlandi: {u0}{extra_note}")



# ---   ---
def build_custom_wordlist_and_params(db, project_id: int, apex_domain: str, log_fn) -> str:
    bundle = db.get_project_bundle(project_id)
    words = set()
    params = set()
    for d in bundle.get("domains", []):
        for part in d["domain"].replace("." + apex_domain, "").split("."):
            if len(part) > 2:
                words.add(part)
    for e in bundle.get("endpoints", []):
        parsed = urllib.parse.urlparse(e["url"])
        for seg in parsed.path.split("/"):
            clean_seg = re.sub(r"[^a-zA-Z0-9_\-]", "", seg)
            if 2 < len(clean_seg) < 32 and not clean_seg.isdigit():
                words.add(clean_seg)
        for p in json.loads(e.get("params_json") or "[]"):
            params.add(p)
    for j in bundle.get("js_assets", []):
        for p in json.loads(j.get("params_json") or "[]"):
            params.add(p)

    from core.models import resolve_writable_runtime_dir
    w_dir = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent) / "workspaces"
    w_dir.mkdir(parents=True, exist_ok=True)
    w_path = w_dir / f"project_{project_id}_custom_wordlist.txt"
    p_path = w_dir / f"project_{project_id}_custom_params.txt"
    p_clean = sorted(p for p in params if isinstance(p, str) and re.match(r"^[a-zA-Z0-9_\-]{1,40}$", p))
    combined = sorted(words | set(p_clean))
    if not w_path.is_symlink():
        w_path.write_text("\n".join(combined), encoding="utf-8")
    if p_clean and not p_path.is_symlink():
        p_path.write_text("\n".join(p_clean), encoding="utf-8")
    log_fn(f"[DEADHAND Wordlist Miner] Nishonga xos {len(combined)} ta unikal so'z va parametr lug'ati yaratildi: {w_path}")
    return str(w_path)


# ---   ---
def harvest_emails_and_osint(db, project_id: int, apex_domain: str, text_blobs: list[str], log_fn):
    email_regex = re.compile(rf"[a-zA-Z0-9._%+\-]+@(?:[a-zA-Z0-9\-]+\.)*{re.escape(apex_domain)}", re.IGNORECASE)
    found_emails = set()
    for blob in text_blobs:
        for em in email_regex.findall(blob or ""):
            found_emails.add(em.lower())
    if found_emails:
        sorted_em = sorted(found_emails)
        db.upsert_finding(
            project_id, "DEADHAND-Recon", f"Corporate Email Addresses Harvested ({len(sorted_em)} emails)",
            "OSINT / Reconnaissance", "Low", 2.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-200", "A05:2021 - Security Misconfiguration", apex_domain,
            f"Emails: {', '.join(sorted_em[:15])}",
            "Veb-sayt va JS kodlar ichidan tashkilotning korporativ elektron pochta manzillari yig'ildi.",
            "Korporativ pochta hisoblarida 2FA va SPF/DKIM/DMARC himoyasini kuchaytiring.",
        )
        log_fn(f"  [OSINT-EMAILS] {len(sorted_em)} ta korporativ email topildi: {', '.join(sorted_em[:6])}")


# --- (PERSISTENT SQLITE SNAPSHOTS) ---
def take_recon_snapshot(db, project_id: int) -> dict:
    prev = db.get_latest_snapshot(project_id) if hasattr(db, "get_latest_snapshot") else None
    if prev:
        return {
            "domains": set(json.loads(prev.get("domains_json") or "[]")),
            "ports": {tuple(x) for x in json.loads(prev.get("ports_json") or "[]")},
            "endpoints": set(json.loads(prev.get("endpoints_json") or "[]")),
            "from_db": True,
            "snapshot_date": prev.get("created_at", ""),
        }
    b = db.get_project_bundle(project_id)
    return {
        "domains": {d["domain"] for d in b.get("domains", [])},
        "ports": {(p["host"], p["port"]) for p in b.get("ports", [])},
        "endpoints": {e["url"] for e in b.get("endpoints", [])},
        "from_db": False,
        "snapshot_date": "Current Session",
    }


def log_incremental_diff(before: dict, db, project_id: int, log_fn):
    b = db.get_project_bundle(project_id)
    curr_doms = {d["domain"] for d in b.get("domains", [])}
    curr_ports = {(p["host"], p["port"]) for p in b.get("ports", [])}
    curr_eps = {e["url"] for e in b.get("endpoints", [])}

    new_doms = sorted(curr_doms - before["domains"])
    new_ports = sorted(curr_ports - before["ports"])
    new_eps = sorted(curr_eps - before["endpoints"])
    if new_doms or new_ports or new_eps:
        log_fn(f"[DEADHAND Persistent Diff vs {before.get('snapshot_date')}] Yangi subdomenlar: +{len(new_doms)} | Yangi portlar: +{len(new_ports)} | Yangi endpointlar: +{len(new_eps)}")
        for nd in new_doms[:8]:
            log_fn(f"  [NEW-SUBDOMAIN] {nd}")
        for nh, np in new_ports[:8]:
            log_fn(f"  [NEW-PORT] {nh}:{np}")

    if hasattr(db, "save_scan_snapshot"):
        db.save_scan_snapshot(project_id, sorted(curr_doms), [list(x) for x in sorted(curr_ports)], sorted(curr_eps))



# --- (PTT) & TARGET DOSSIER ---
def build_target_dossier(db, project_id: int, selected_domain: str = "") -> str:
    b = db.get_project_bundle(project_id)
    domains = b.get("domains", [])
    ports = b.get("ports", [])
    https = b.get("http_services", [])
    findings = b.get("findings", [])
    endpoints = b.get("endpoints", [])

    if not selected_domain and domains:
        selected_domain = domains[0]["domain"]

    dom_obj = next((d for d in domains if d["domain"] == selected_domain), {})
    ip = dom_obj.get("ip", "")
    co_hosted = [d["domain"] for d in domains if d.get("ip") == ip and ip and d["domain"] != selected_domain]
    raw_host_ports = [p for p in ports if p["host"] == selected_domain or (ip and (p.get("ip") == ip or p.get("host") == ip))]
    merged_ports_map: dict[tuple[int, str], dict] = {}
    for rp in raw_host_ports:
        pk = (int(rp.get("port") or 0), str(rp.get("protocol") or "tcp").lower())
        if pk not in merged_ports_map:
            merged_ports_map[pk] = dict(rp)
        else:
            cur = merged_ports_map[pk]
            v_old = str(cur.get("version") or "").strip()
            v_new = str(rp.get("version") or "").strip()
            if v_new and v_new not in v_old:
                cur["version"] = f"{v_old} | {v_new}".strip(" |") if v_old else v_new
            s_old = str(cur.get("source") or "").strip()
            s_new = str(rp.get("source") or "").strip()
            if s_new and s_new not in s_old:
                cur["source"] = f"{s_old},{s_new}".strip(",")
            if (not cur.get("service") or cur.get("service") in ("tcp-open", "shodan-port")) and rp.get("service"):
                cur["service"] = rp["service"]
    host_ports = list(merged_ports_map.values())
    host_https = [
        h for h in https
        if urllib.parse.urlparse(h["url"]).hostname in (selected_domain, f"www.{selected_domain}", ip)
    ]
    def _matches_asset_host(asset_val: str) -> bool:
        av = str(asset_val or "")
        if selected_domain and re.search(r"(?<![a-z0-9.\-])" + re.escape(selected_domain.lower()) + r"(?![a-z0-9\-])", av.lower()):
            return True
        if ip and re.search(r"(?<![0-9.])" + re.escape(ip) + r"(?![0-9.])", av):
            return True
        return False

    host_finds = [f for f in findings if _matches_asset_host(f.get("asset", ""))]

    rec_raw = dom_obj.get("records_json") or "{}"
    try:
        rec_dict = json.loads(rec_raw) if isinstance(rec_raw, str) else (rec_raw or {})
    except Exception:
        rec_dict = {}
    asn_info = rec_dict.get("asn_intel") if isinstance(rec_dict, dict) else None
    asn_str = "Aniqlanmagan"
    if isinstance(asn_info, dict) and asn_info.get("asn"):
        isp_clean = str(asn_info.get("isp", "")).replace('"', "")
        asn_str = f"{asn_info.get('asn')}  •  {isp_clean}  •  {asn_info.get('location', '')} ({asn_info.get('subnet', '')})"
    dns_types = [k for k in rec_dict.keys() if k != "asn_intel"] if isinstance(rec_dict, dict) else []

    lines = [
        f"◈ NISHON TEXNIK PASPORTI: {selected_domain}",
        "─" * 68,
        f"  IP Manzil       : {ip or 'Aniqlanmagan'}",
        f"  CNAME Yozuvi    : {dom_obj.get('cname') or 'Yo‘q'}   |   Manba: {dom_obj.get('source', '-')}",
        f"  Tarmoq / ASN    : {asn_str}",
        f"  Qo‘shni Hostlar : {len(co_hosted)} ta ({', '.join(co_hosted[:6]) or 'Yo‘q'})",
    ]
    if dns_types:
        lines.append(f"  DNS Yozuvlari   : {', '.join(dns_types)}")

    lines.append(f"\n◈ OCHIQ TARMOQ PORTLARI ({len(host_ports)} ta)")
    lines.append("─" * 68)
    if host_ports:
        for p in sorted(host_ports, key=lambda x: int(x.get("port", 0))):
            p_lbl = f"{p['port']}/{p['protocol']}"
            ver_s = (p.get("version") or "").split(",")[0][:36]
            lines.append(f"  • {p_lbl.ljust(10)} {str(p.get('service') or '-').ljust(15)} {ver_s}  [{p.get('source', '')}]")
    else:
        lines.append("  • Ochiq TCP/UDP portlar qayd etilmagan.")

    lines.append(f"\n◈ FAOL VEB SERVISLAR ({len(host_https)} ta)")
    lines.append("─" * 68)
    if host_https:
        for h in host_https:
            lines.append(f"  • [{h['status_code']}] {h['url']}  —  '{h['title'] or '-'}'  ({h['server'] or '-'})")
    else:
        lines.append("  • Standart portlarda faol veb-servis topilmadi.")

    real_host_finds = [f for f in host_finds if f.get("severity") != "Info"]
    info_host_finds = [f for f in host_finds if f.get("severity") == "Info"]
    from core.scope_guard import ScopeGuard
    apex_sel = ScopeGuard.extract_apex_domain(selected_domain) if selected_domain else ""
    intel_logs = []
    seen_ilg: set[str] = set()
    for lg in b.get("task_logs", []):
        if lg.get("agent") != "DEADHAND-Intel":
            continue
        cmd_s = str(lg.get("command") or "")
        if (not selected_domain) or (selected_domain in cmd_s) or (apex_sel and cmd_s == apex_sel) or cmd_s.startswith("project:"):
            k_ilg = f"{lg.get('tool')}:{lg.get('summary')}"
            if k_ilg not in seen_ilg:
                seen_ilg.add(k_ilg)
                intel_logs.append(lg)

    lines.append(f"\n◈ XAVFSIZLIK TOPILMALARI ({len(real_host_finds)} ta)")
    lines.append("─" * 68)
    if real_host_finds:
        for f in real_host_finds:
            lines.append(f"  • [{f['severity'].upper()} | CVSS {f['cvss_score']}] {f['title']}")
            lines.append(f"    Dalil: {f['evidence'][:120]}")
    else:
        lines.append("  • Ushbu xostda hozircha zaiflik qayd etilmagan.")

    if info_host_finds or intel_logs:
        lines.append(f"\n◈ ARXITEKTURA VA OSINT RAZVEDKA MA'LUMOTLARI ({len(info_host_finds) + len(intel_logs)} ta)")
        lines.append("─" * 68)
        for inf in info_host_finds[:6]:
            lines.append(f"  • {inf['title']} -> {inf['evidence'][:110]}")
        for ilg in intel_logs[:6]:
            lines.append(f"  • [{ilg['tool']}] {ilg['summary'][:120]}")

    lines.append("\n◈ AMALIY HIMOYAVIY DIAGNOSTIKA REJASI (TASK TREE)")
    lines.append("─" * 68)
    port_nums = {int(p["port"]) for p in host_ports}
    if 21 in port_nums:
        lines.append(f"  1. [FTP 21/tcp] Cleartext va anonim kirish holatini tekshirish: deadhand_proto_demux -> {ip or selected_domain}:21")
    if 445 in port_nums or 137 in port_nums:
        lines.append(f"  2. [SMB 445/tcp] SMBv2/v3 imzo talabi va NTLMSSP atributlarini tekshirish: deadhand_smb_ssh_wire -> {ip or selected_domain}:445")
    if port_nums & WEB_CANDIDATE_PORTS:
        custom_p = sorted(port_nums & WEB_CANDIDATE_PORTS)
        lines.append(f"  3. [Boshqaruv Portlari {custom_p}] Admin panellar ekspozitsiyasini ko‘zdan kechirish")
    api_list = [e["url"] for e in endpoints if e.get("category") in ("api_endpoint", "high_value_endpoint")][:4]
    if api_list:
        lines.append(f"  4. [API BOLA/AuthZ] 4-rolli Stateful BOLA/Repeater orqali avtorizatsiyani sinash: {', '.join(api_list[:2])}")
    lines.append(f"  5. [Marshrut Diagnostikasi] deadhand_route_cataloger -> https://{selected_domain}/ (Dual-Baseline catch-all kalibratsiyasi bilan)")
    return "\n".join(lines)


# ---   ---
def probe_api_versions_and_ghost_endpoints(db, project_id: int, log_fn, session: Any = None):
    bundle = db.get_project_bundle(project_id)
    endpoints = bundle.get("endpoints", [])

    versioned_eps = [e["url"] for e in endpoints if re.search(r"/v[1-3]/", e["url"])][:10]
    shadow_candidates = []
    for u in versioned_eps:
        for repl in ("/v0/", "/v1/", "/v2/", "/v3/", "/internal/", "/admin/"):
            mut_u = re.sub(r"/v[1-3]/", repl, u, count=1).replace("{param}", "1")
            if mut_u != u and (mut_u, u) not in shadow_candidates:
                shadow_candidates.append((mut_u, u))

    wayback_eps = [e["url"] for e in endpoints if e.get("source") == "wayback" and not e["url"].endswith(".js")][:15]
    if not shadow_candidates and not wayback_eps:
        return
    log_fn(f"[DEADHAND API Shadow & Ghost Prober] {len(shadow_candidates)} ta API versiya egizaklari va {len(wayback_eps)} ta tarixiy URL tekshirilmoqda...")

    from core.native_bridge import (
        fast_go_run_web_posture_batch,
        get_go_indexer_bin,
        is_native_eligible_session,
        persist_go_web_posture_report,
    )
    if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
        from agents import recon_stage36_native

        proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, _ = recon_stage36_native.build_session_transport_ctx(
            db, session, project_id, domains_rows=bundle.get("domains", []),
        )
        rep_gh = fast_go_run_web_posture_batch(
            {
                "targets": [],
                "checks": ["ghost_apis"],
                "shadow_pairs": [{"mut_url": m_u, "orig_url": o_u} for m_u, o_u in shadow_candidates],
                "wayback_urls": list(wayback_eps),
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "auth_headers": auth_hdrs,
                "proxy_url": proxy_str,
                "timeout_ms": 3000,
            },
            timeout_s=22.0,
        )
        if int(rep_gh.get("abi") or 0) == 1000:
            persist_go_web_posture_report(db, project_id, rep_gh)
            return
        if proxy_str:
            return

    if session is not None:
        http_client = session
        req_hdrs = None
    else:
        from core.http_engine import RateLimitedHttpEngine
        from core.scope_guard import ScopeGuard
        pr_gh = (db.get_project(project_id) if hasattr(db, "get_project") else None) or {}
        sg_gh = ScopeGuard(str(pr_gh.get("in_scope") or ""), str(pr_gh.get("out_of_scope") or ""))
        http_client = RateLimitedHttpEngine(scope=sg_gh).session
        req_hdrs = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        }

    from core.native_bridge import fast_structural_hash

    def _read_capped(resp, cap: int = 16384) -> tuple[bytes, str, int]:
        buf = bytearray()
        for part in resp.iter_content(chunk_size=4096):
            if not part:
                break
            buf.extend(part)
            if len(buf) >= cap:
                break
        b_out = bytes(buf[:cap])
        h_sig = hashlib.sha256(b_out[:4096]).hexdigest()[:16] if b_out else ""
        sk_sig = fast_structural_hash(b_out) if b_out else 0
        return b_out, h_sig, sk_sig

    # Calibrate each origin against a nonexistent path (Status + Capped Length + SHA-256 + C++17 Structural Hash)
    host_cal: dict[str, tuple[int, int, str, int, int]] = {}
    all_probe_urls = [mut_u for mut_u, _ in shadow_candidates] + list(wayback_eps)
    for probe_u in all_probe_urls:
        p_u = urllib.parse.urlparse(probe_u)
        origin = f"{p_u.scheme}://{p_u.netloc}"
        if origin and p_u.netloc and origin not in host_cal:
            try:
                with http_client.get(f"{origin}/deadhand-nonexistent-99182", headers=req_hdrs, timeout=3.0, verify=False, allow_redirects=False, stream=True) as rc:
                    cal_b, cal_h, cal_sk = _read_capped(rc)
                    st_c = rc.status_code
                with http_client.get(f"{origin}/deadhand-nonexistent-88271", headers=req_hdrs, timeout=3.0, verify=False, allow_redirects=False, stream=True) as rc2:
                    cal_b2, _, _ = _read_capped(rc2)
                cal_jit = abs(len(cal_b) - len(cal_b2))
                host_cal[origin] = (st_c, len(cal_b), cal_h, cal_sk, cal_jit)
            except Exception:
                host_cal[origin] = (-1, -1, "", 0, 0)

    def check_shadow(item):
        mut_url, orig_url = item
        p_u = urllib.parse.urlparse(mut_url)
        origin = f"{p_u.scheme}://{p_u.netloc}"
        cal_stat, cal_len, cal_hash, cal_sk, cal_jit = host_cal.get(origin, (-1, -1, "", 0, 0))
        tol_s = max(500, cal_jit * 4, int(max(0, cal_len) * 0.12))
        try:
            with http_client.get(mut_url, headers=req_hdrs, timeout=(2.5, 3.0), verify=False, allow_redirects=False, stream=True) as r:
                chunk_b, chunk_h, chunk_sk = _read_capped(r)
                ctype = r.headers.get("Content-Type", "").lower()
                code = r.status_code
            if code == cal_stat and ((cal_hash and chunk_h == cal_hash) or (cal_sk and chunk_sk == cal_sk) or abs(len(chunk_b) - cal_len) < tol_s):
                return
            chunk = chunk_b.decode("utf-8", errors="ignore")
            if code == 200 and len(chunk) > 20 and "text/html" not in ctype:
                low_c = chunk.lower()
                if '"not found"' in low_c or '"status":404' in low_c or '"status":401' in low_c:
                    return
                db.upsert_endpoint(project_id, mut_url, method="GET", category="api_endpoint", risk_tags=["API_Shadow_Twin"], status_code=code, source="shadow_twin")
                db.upsert_finding(
                    project_id, "DEADHAND-Schema", f"Active Shadow / Alternate API Version ({mut_url})",
                    "API Version Exposure", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    "CWE-200", "A09:2021 - Security Logging and Monitoring Failures", mut_url,
                    f"HTTP {code} on alternate version of {orig_url} | Sample: {chunk[:100]}",
                    "API endpointning boshqa versiyasi (v0/v2/v3/internal) serverda faol holatda javob qaytarmoqda.",
                    "Eskirgan yoki test API versiyalarini production gateway darajasida o'chiring.",
                )
                log_fn(f"  [SHADOW-API] {mut_url} -> HTTP {code}")
        except Exception:
            pass

    def check_ghost(wb_url: str):
        p_u = urllib.parse.urlparse(wb_url)
        origin = f"{p_u.scheme}://{p_u.netloc}"
        cal_stat, cal_len, cal_hash, cal_sk, cal_jit = host_cal.get(origin, (-1, -1, "", 0, 0))
        tol_g = max(500, cal_jit * 4, int(max(0, cal_len) * 0.12))
        try:
            with http_client.get(wb_url, headers=req_hdrs, timeout=(2.5, 3.0), verify=False, allow_redirects=False, stream=True) as r:
                chunk_b, chunk_h, chunk_sk = _read_capped(r)
                code = r.status_code
            if code == cal_stat and ((cal_hash and chunk_h == cal_hash) or (cal_sk and chunk_sk == cal_sk) or abs(len(chunk_b) - cal_len) < tol_g):
                return
            if code in (200, 401, 403, 405):
                db.upsert_endpoint(project_id, wb_url, method="GET", category="high_value_endpoint", risk_tags=["Zombie_Ghost_Endpoint"], status_code=code, source="wayback_verified")
                log_fn(f"  [GHOST-ENDPOINT] Tarixiy URL hali ham tirik ({code}): {wb_url}")
        except Exception:
            pass

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=10)
    futs = [ex.submit(check_shadow, sc) for sc in shadow_candidates] + [ex.submit(check_ghost, wu) for wu in wayback_eps]
    concurrent.futures.wait(futs, timeout=7.0)
    ex.shutdown(wait=False, cancel_futures=True)


# --- #6B AUTH PORTAL CLASSIFIER & MASS-ASSIGNMENT SCHEMA ---
DEFAULT_STUB_TITLES = (
    "welcome to nginx",
    "domain default page",
    "web server's default page",
    "default web site page",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "test page for the http server",
    " is ready. the content is to be added",
    "cgi-sys/defaultwebpage.cgi",
    "site successfully created",
    "404 not found",
    "403 forbidden",
)


def classify_auth_portals_and_schema(db, project_id: int, log_fn):
    bundle = db.get_project_bundle(project_id)
    portal_by_host: dict[str, tuple[str, str, str]] = {}
    spa_placeholder_titles = ("loading", "loading...", "loading…", "please wait", "redirecting", "redirecting...")
    cpanel_util_prefixes = ("cpcalendars.", "cpcontacts.", "webdisk.", "autodiscover.")
    for svc in bundle.get("http_services", []):
        sc = int(svc.get("status_code") or 0)
        if sc in (301, 302, 303, 307, 308, 403, 404, 500, 502, 503, 504, 526):
            continue
        u = svc["url"]
        pu_p = urllib.parse.urlparse(u)
        h_low = (pu_p.hostname or "").lower()
        if h_low.startswith(cpanel_util_prefixes):
            continue
        t = (svc.get("title") or "").strip()
        t_low = t.lower()
        if t_low.startswith(("redirect (", "external redirect", "meta-refresh ->")):
            continue
        if any(stub in t_low for stub in DEFAULT_STUB_TITLES + ("attention required", "just a moment", "not your business", "502 bad gateway")):
            continue
        title_is_auth = any(k in t_low for k in ("log in", "login", "sign in", "signin", "admin", "hosting", "panel", "auth", "sso"))
        url_is_auth = (
            any(k in u.lower() for k in ("login", "admin", "auth", "sso", ":8443"))
            and sc == 200
            and bool(t)
            and t_low not in spa_placeholder_titles
        )
        if title_is_auth or url_is_auth:
            h_key = f"{h_low}:{pu_p.port}" if pu_p.port and pu_p.port not in (80, 443) else (h_low or u.lower())
            prev_p = portal_by_host.get(h_key)
            if prev_p is None or (u.lower().startswith("https://") and not prev_p[0].lower().startswith("https://")):
                portal_by_host[h_key] = (u, t, str(svc.get("server") or ""))
                log_fn(f"  [AUTH-PORTAL] Kirish darvozasi tasniflandi: {u} ('{t}')")
    portal_hits = list(portal_by_host.values())
    if len(portal_hits) == 1:
        u0, t0, s0 = portal_hits[0]
        db.upsert_finding(
            project_id, "DEADHAND-Recon", f"Authentication / Login Portal Identified ({u0})",
            "Entry Point / Auth Surface", "Low", 3.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-287", "A07:2021 - Identification and Authentication Failures", u0,
            f"URL: {u0} | Title: '{t0}' | Server: {s0}",
            "Tashkilotning haqiqiy kirish / boshqaruv portali aniqlandi (2FA, Rate-limit va Default Creds tekshiruvi uchun asosiy nuqta).",
            "Barcha kirish portallarida MFA/2FA, Rate-Limiting va CAPTCHA himoyasini yoqing.",
        )
    elif len(portal_hits) > 1:
        u0 = portal_hits[0][0]
        ev_p = " | ".join(f"{u_i} ('{t_i[:40]}')" for u_i, t_i, _ in portal_hits[:8])
        db.upsert_finding(
            project_id, "DEADHAND-Recon", f"Authentication / Login Portals Identified ({len(portal_hits)} Hosts)",
            "Entry Point / Auth Surface", "Low", 3.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-287", "A07:2021 - Identification and Authentication Failures", u0,
            f"Portals ({len(portal_hits)}): {ev_p}",
            "Tashkilotning bir nechta kirish / boshqaruv portallari aniqlandi (2FA, Rate-limit va Default Creds tekshiruvi uchun asosiy nuqtalar).",
            "Barcha kirish portallarida MFA/2FA, Rate-Limiting va CAPTCHA himoyasini yoqing.",
        )


    priv_keys = set()
    strict_priv_keys = {
        "is_admin", "isadmin", "is_superuser", "is_staff", "user_role", "role_id",
        "permissions", "privilege", "privileges", "account_balance", "wallet_balance",
        "credit_limit", "tenant_id", "org_id", "discount_percent",
    }
    for js in bundle.get("js_assets", []):
        for p in json.loads(js.get("params_json") or "[]"):
            if str(p).strip().lower() in strict_priv_keys:
                priv_keys.add(p)
    if priv_keys:
        sorted_pk = sorted(priv_keys)
        p_targ = bundle.get("project", {}).get("primary_target", "") or f"project:{project_id}"
        db.log_task(
            project_id, "DEADHAND-Intel", "mass_assignment_schema", "COMPLETED", p_targ,
            f"Privileged DTO Keys ({len(sorted_pk)}): {', '.join(sorted_pk[:15])}",
        )
        log_fn(f"  [SCHEMA-MINER] {len(sorted_pk)} ta imtiyozli DTO kaliti qayd etildi: {', '.join(sorted_pk[:10])}")





