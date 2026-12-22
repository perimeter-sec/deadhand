"""
DEADHAND — Active Web Surface, API Parameter & Client-Side Security Modules
"""

from __future__ import annotations

import base64
import codecs
import concurrent.futures
import hashlib
import hmac
import json
import os
import pathlib
import re
import threading
import urllib.parse
from typing import Any

from core.http_engine import RateLimitedHttpEngine, fetch_cached_text, is_unsafe_redirect_target
from core.native_bridge import (
    fast_go_query_dns_batch,
    fast_rust_extract_html_surface,
    is_native_eligible_session,
)
from core.scope_guard import ScopeGuard

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent
_WEB_SUITE_CACHE_LOCK = threading.Lock()


def _write_nofollow_0600_text(pf: pathlib.Path, text_data: str) -> bool:
    if pf.is_symlink() or (pf.parent.exists() and pf.parent.is_symlink()):
        return False
    pf.parent.mkdir(parents=True, exist_ok=True)
    if pf.parent.is_symlink():
        return False
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(pf), flags, 0o600)
    fd_owned = True
    try:
        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "wb")
        fd_owned = False
        with fh:
            fh.write((text_data or "").encode("utf-8", errors="ignore"))
        return True
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        return False


def canonicalize_web_origin_url(raw_u: str, keep_subpath: bool = False) -> str:
    s = str(raw_u or "").strip()
    if not s:
        return ""
    if s.lower().startswith("apex:"):
        return "apex:" + s[5:].strip().lower().rstrip(".")
    try:
        pu = urllib.parse.urlsplit(s)
    except Exception:
        return s.rstrip("/")
    sch = (pu.scheme or "").strip().lower()
    host = (pu.hostname or "").strip().lower().rstrip(".")
    if sch not in ("http", "https") or not host:
        return s.rstrip("/")
    try:
        port = pu.port
    except ValueError:
        return s.rstrip("/")
    if (sch == "http" and port == 80) or (sch == "https" and port == 443):
        port = None
    disp_h = f"[{host}]" if ":" in host else host
    orig = f"{sch}://{disp_h}:{port}" if port else f"{sch}://{disp_h}"
    if keep_subpath:
        p_clean = (pu.path or "").rstrip("/")
        if p_clean and p_clean != "/":
            orig += p_clean
        if pu.query:
            orig += "?" + pu.query
    return orig


def _get_session_cache_lock(session: Any) -> threading.Lock:
    lk = getattr(session, "_web_posture_cache_lock", None)
    return lk if lk is not None else _WEB_SUITE_CACHE_LOCK


def _get_go_web_suite_cache(session: Any, project_id: int, base_url: str) -> dict[str, Any] | None:
    if session is None or not is_native_eligible_session(session):
        return None
    cache = getattr(session, "_web_posture_cache", None)
    if not isinstance(cache, dict):
        return None
    raw_k = str(base_url or "").rstrip("/")
    can_k = canonicalize_web_origin_url(base_url, keep_subpath=True)
    orig_k = canonicalize_web_origin_url(base_url, keep_subpath=False)
    with _get_session_cache_lock(session):
        hit = cache.get((int(project_id), can_k))
        if hit is None and orig_k and orig_k != can_k:
            hit = cache.get((int(project_id), orig_k))
        if hit is None and raw_k and raw_k not in (can_k, orig_k):
            hit = cache.get((int(project_id), raw_k))
    if not isinstance(hit, dict) or hit.get("_failed"):
        return None
    done = hit.get("checks_completed")
    if isinstance(done, list) and "web_suite" not in done:
        return None
    return hit


def _ensure_go_web_suite_host_data(
    db: Any,
    session: Any,
    project_id: int,
    base_url: str,
    apex_domain: str = "",
    js_urls: list[str] | None = None,
) -> dict[str, Any] | None:
    from core.native_bridge import (
        fast_go_run_web_posture_batch,
        get_go_indexer_bin,
        persist_go_web_posture_report,
    )
    from core.scope_guard import ScopeGuard
    from agents import recon_stage36_native

    if not is_native_eligible_session(session) or get_go_indexer_bin() is None:
        return None
    proj_active = (getattr(session, "_active_ids_by_proj", None) or {}).get(int(project_id))
    _web_suite_tool_ids = {
        "deadhand_openapi_schema", "deadhand_param_miner", "deadhand_websocket_cswsh",
        "deadhand_cloud_enum", "deadhand_acl_bypass", "deadhand_cors_preflight",
        "deadhand_client_supply_chain", "deadhand_web_suite",
    }
    if proj_active is not None and len(proj_active) > 0 and not (set(proj_active) & _web_suite_tool_ids) and "deadhand_openapi_schema" not in proj_active:
        # Preserve explicit opt-out when a test restricts _active_ids_by_proj to non-web tools only
        return None
    norm_u = canonicalize_web_origin_url(base_url, keep_subpath=True)
    orig_u = canonicalize_web_origin_url(base_url, keep_subpath=False)
    raw_u_trim = str(base_url or "").rstrip("/")
    if not norm_u:
        return None
    raw_cache = getattr(session, "_web_posture_cache", None)
    sess_lk = _get_session_cache_lock(session)
    if isinstance(raw_cache, dict):
        with sess_lk:
            existing_entry = (
                raw_cache.get((int(project_id), norm_u))
                or (raw_cache.get((int(project_id), orig_u)) if orig_u else None)
                or raw_cache.get((int(project_id), raw_u_trim))
            )
        if isinstance(existing_entry, dict):
            if existing_entry.get("_failed"):
                return None
            done_ex = existing_entry.get("checks_completed")
            if not isinstance(done_ex, list) or "web_suite" in done_ex:
                return existing_entry
    cached = _get_go_web_suite_cache(session, project_id, base_url)
    if cached is not None:
        return cached
    bundle = (db.get_project_bundle(project_id) if hasattr(db, "get_project_bundle") else None) or {}
    domains_rows = bundle.get("domains", [])
    proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, js_cdir = recon_stage36_native.build_session_transport_ctx(
        db, session, project_id, domains_rows=domains_rows,
    )
    host_only = ScopeGuard.extract_host(norm_u).lower()
    apex = apex_domain or ScopeGuard.extract_apex_domain(host_only)
    cdn_kw = (
        "cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva",
        "ddos-guard", "servicepipe", "stormwall", "variti", "gcore", "sucuri", "qrator", "external-parking",
    )
    dom_row = next((d for d in domains_rows if str(d.get("domain") or "").lower() == host_only), {})
    dom_ip = str(dom_row.get("ip") or "").split(",")[0].strip()
    is_cdn = any(k in str(dom_row.get("cdn_waf") or "").lower() for k in cdn_kw)
    if not is_cdn:
        for svc_r in bundle.get("http_services", []):
            if ScopeGuard.extract_host(str(svc_r.get("url") or "")).lower() == host_only:
                if any(k in f"{svc_r.get('waf', '')} {svc_r.get('server', '')}".lower() for k in cdn_kw):
                    is_cdn = True
                break
    cand_ips = sorted({
        str(d.get("ip") or "").split(",")[0].strip()
        for d in domains_rows
        if is_cdn
        and str(d.get("ip") or "").strip()
        and str(d.get("ip") or "").split(",")[0].strip() != dom_ip
        and "." in str(d.get("ip") or "")
        and not any(k in str(d.get("cdn_waf") or "").lower() for k in cdn_kw)
    })[:8]
    host_eps = [
        str(e.get("url") or "")
        for e in bundle.get("endpoints", [])
        if str(e.get("url") or "") == norm_u
        or str(e.get("url") or "").startswith((norm_u + "/", norm_u + "?"))
    ][:80]
    host_js = list(js_urls or [])[:20] or [
        str(j.get("js_url") or "")
        for j in bundle.get("js_assets", [])
        if str(j.get("js_url") or "").startswith(norm_u)
    ][:20]
    rep = fast_go_run_web_posture_batch(
        {
            "targets": [{
                "url": norm_u,
                "apex_domain": apex,
                "skip_apex_dns": True,
                "endpoints": host_eps,
                "js_urls": host_js,
                "candidate_ips": cand_ips,
            }],
            "checks": ["web_suite"],
            "in_scope_hosts": in_hosts,
            "out_of_scope": out_hosts,
            "vhost_ip_map": vhost_map,
            "auth_headers": auth_hdrs,
            "proxy_url": proxy_str,
            "js_cache_dir": js_cdir,
            "timeout_ms": 2800,
        },
        timeout_s=26.0,
    )
    cache = getattr(session, "_web_posture_cache", None)
    if int(rep.get("abi") or 0) != 1000:
        if isinstance(cache, dict):
            with sess_lk:
                fail_hd = {"_failed": True, "checks_completed": []}
                cache[(int(project_id), norm_u)] = fail_hd
                if orig_u and orig_u != norm_u:
                    cache[(int(project_id), orig_u)] = fail_hd
        return None
    persist_go_web_posture_report(db, project_id, rep)
    hr_map = rep.get("host_results") or {}
    hd = hr_map.get(norm_u) or (hr_map.get(orig_u) if orig_u else None) or hr_map.get(raw_u_trim) or {"checks_completed": ["web_suite"]}
    if isinstance(cache, dict):
        with sess_lk:
            cache[(int(project_id), norm_u)] = hd
            if orig_u and orig_u != norm_u:
                cache[(int(project_id), orig_u)] = hd
            if raw_u_trim and raw_u_trim not in (norm_u, orig_u):
                cache[(int(project_id), raw_u_trim)] = hd
    return hd

def _get_unauth_session(session: Any) -> Any:
    unauth = RateLimitedHttpEngine(max_rps_per_host=8.0).session
    unauth.headers.update({"User-Agent": "DEADHAND-Public-Registry-Check/0.1.0"})
    px_map = dict(getattr(session, "proxies", None) or {})
    if px_map:
        px_u = str(px_map.get("https") or px_map.get("http") or px_map.get("all") or next(iter(px_map.values()), "")).strip()
        if not px_u or not px_u.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
            unauth.proxies = {"http": "http://127.0.0.1:1", "https": "http://127.0.0.1:1"}
            return unauth
        unauth.proxies = px_map
    return unauth

KNOWN_FAVICON_HASHES: dict[int, str] = {
    116323821: "Spring Boot (Default Favicon)",
    81586312: "Jenkins CI/CD Server",
    981867722: "Atlassian Jira",
    -305179312: "Atlassian Confluence",
    1278323681: "GitLab Enterprise / CE",
    -1498185948: "Grafana Dashboard",
    -267431135: "Kibana Analytics",
    1768726119: "Microsoft Outlook Web App (OWA)",
    -1293291047: "Zimbra Collaboration Suite",
    -991427585: "Roundcube Webmail",
    -1333994158: "Plesk Control Panel",
    1993518473: "cPanel / WHM",
    -335242539: "F5 BIG-IP TMUI",
    945408572: "FortiGate SSL VPN",
    -1950415971: "Pulse Secure VPN",
    -1666561833: "Keycloak IAM / SSO",
    1485257654: "Metabase BI",
    -656811182: "1C-Bitrix CMS",
    -119764410: "WordPress Core",
    -297069493: "SonarQube Code Quality",
    -1205024243: "Harbor Container Registry",
    -1581907337: "MinIO Object Storage",
    516963061: "phpMyAdmin",
    -1695259674: "Hikvision IP Camera / NVR",
    -1742087623: "MikroTik RouterOS WebFig",
    -1409986931: "Proxmox Virtual Environment (PVE)",
    -1424036600: "Portainer Container Management",
    892542951: "Zabbix Monitoring",
    1065745209: "RabbitMQ Management Console",
    -1255326364: "VMware ESXi / vSphere",
    -631511155: "Palo Alto GlobalProtect Portal",
    1279085681: "ArgoCD Kubernetes GitOps",
    -1048569984: "HashiCorp Vault UI",
    -1566156368: "Sonatype Nexus Repository",
    -1997542297: "JFrog Artifactory",
    -1179873469: "Odoo ERP",
    1363895724: "FastAPI / Swagger UI",
}


def murmurhash3_32_signed(data: bytes, seed: int = 0) -> int:
    from core.native_bridge import fast_mmh3_signed
    return fast_mmh3_signed(data, seed)


def compute_shodan_favicon_hash(raw_bytes: bytes) -> int:
    return murmurhash3_32_signed(codecs.encode(raw_bytes, "base64"))


def _merge_offline_tech_fingerprints(db, project_id: int, base_url: str, html_body: str = "") -> None:
    if not hasattr(db, "get_project_bundle") or not hasattr(db, "merge_http_tech_stack"):
        return
    try:
        from core.threat_intel_pack import fingerprint_technologies_offline
        bundle = db.get_project_bundle(project_id) or {}
        norm_u = str(base_url or "").rstrip("/")
        svc_row = next(
            (s for s in (bundle.get("http_services") or []) if str(s.get("url") or "").rstrip("/") == norm_u),
            None,
        )
        hdrs = json.loads((svc_row or {}).get("headers_json") or "{}") if svc_row else {}
        ck_arr = json.loads((svc_row or {}).get("cookies_json") or "[]") if svc_row else []
        ck_blob = "; ".join(str(c.get("raw") or c.get("name") or "") for c in ck_arr if isinstance(c, dict))
        if not hdrs and not ck_blob and not html_body:
            return
        hits = fingerprint_technologies_offline(headers=hdrs, cookies=ck_blob, html_body=html_body)
        names = [str(h.get("name") or "").strip() for h in hits if h.get("name")]
        if names:
            db.merge_http_tech_stack(project_id, base_url, names)
    except Exception:
        pass


def _persist_favicon_observation(
    db,
    project_id: int,
    base_url: str,
    used_fav_url: str,
    fav_hash: int,
    matched_origins: list[str],
    log_fn,
    run_origin_probe_fn=None,
) -> dict[str, Any]:
    from core.native_bridge import fast_cpp_lookup_favicon_mmh3
    from core.threat_intel_pack import lookup_favicon_mmh3_offline

    matched_tech = (
        KNOWN_FAVICON_HASHES.get(fav_hash)
        or fast_cpp_lookup_favicon_mmh3(fav_hash)
        or lookup_favicon_mmh3_offline(fav_hash)
        or ""
    )
    shodan_dork = f"http.favicon.hash:{fav_hash}"
    log_fn(f"  [FAVICON-MMH3] {used_fav_url} -> Hash: {fav_hash} ({shodan_dork})" + (f" [{matched_tech}]" if matched_tech else ""))
    if matched_tech and hasattr(db, "merge_http_tech_stack"):
        db.merge_http_tech_stack(project_id, base_url, [matched_tech, f"Favicon:{matched_tech}"])

    with _DEDUP_LOCK:
        seen_favs = _SEEN_FAVICONS_BY_PROJ.setdefault(project_id, set())
        is_new_fav = str(fav_hash) not in seen_favs
        if is_new_fav:
            seen_favs.add(str(fav_hash))
    if not is_new_fav:
        return {"hash": fav_hash, "tech": matched_tech, "matched_origins": []}

    if run_origin_probe_fn is not None and not matched_origins:
        matched_origins = list(run_origin_probe_fn() or [])

    desc_extra = f" | Origin IP Match: {', '.join(matched_origins)}" if matched_origins else ""
    if matched_origins:
        db.upsert_finding(
            project_id, "DEADHAND-Web (Favicon-MMH3)",
            f"Favicon MurmurHash3 Origin Match ({fav_hash})" + (f" — {matched_tech}" if matched_tech else ""),
            "Reconnaissance & Shadow Asset Intelligence",
            "Medium", 5.3,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200", "A05:2021 - Security Misconfiguration",
            used_fav_url,
            f"Sample Favicon: {used_fav_url} | Shodan: {shodan_dork} | Censys: services.http.response.favicons.shodan_hash:{fav_hash}{desc_extra}",
            "Favicon MurmurHash3 xeshi orqali CDN ortidagi to'g'ridan-to'g'ri origin IP manzil tasdiqlandi.",
            "Origin serverlarda asosiy domen favicon faylini ochiq qoldirmang va IP kirishni faqat CDN subnetlariga cheklang.",
        )
    else:
        db.log_task(
            project_id,
            "DEADHAND-Intel",
            "favicon_mmh3",
            "COMPLETED",
            base_url,
            f"Favicon MMH3 ({fav_hash}){' [' + matched_tech + ']' if matched_tech else ''} | {shodan_dork}",
        )
    return {"hash": fav_hash, "tech": matched_tech, "matched_origins": matched_origins}


def fingerprint_favicon_hash_and_tech(db, session, project_id: int, base_url: str, log_fn) -> dict[str, Any]:
    _merge_offline_tech_fingerprints(db, project_id, base_url)
    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url)
    if go_hd is not None:
        if not go_hd.get("favicon_found"):
            return {}
        return _persist_favicon_observation(
            db,
            project_id,
            base_url,
            str(go_hd.get("favicon_url") or urllib.parse.urljoin(base_url, "/favicon.ico")),
            int(go_hd.get("favicon_mmh3") or 0),
            [str(x) for x in (go_hd.get("favicon_origin_ips") or []) if x],
            log_fn,
        )

    fav_urls = [urllib.parse.urljoin(base_url, "/favicon.ico")]
    try:
        r_home = session.get(base_url, timeout=6, verify=False)
        if r_home.status_code == 200:
            _merge_offline_tech_fingerprints(db, project_id, base_url, html_body=r_home.text[:80000])
        if r_home.status_code == 200 and "<link" in r_home.text.lower():
            surf_home = fast_rust_extract_html_surface(r_home.text[:80000])
            for link in surf_home.get("anchors") or []:
                if not isinstance(link, dict) or str(link.get("tag") or "") != "link":
                    continue
                rel_tokens = [rt.strip().lower() for rt in str(link.get("rel") or "").split() if rt.strip()]
                href_raw = str(link.get("href") or "").strip()
                if href_raw and ("icon" in rel_tokens or "shortcut" in rel_tokens) and "mask-icon" not in rel_tokens:
                    if href_raw.lower().split("?", 1)[0].endswith(".svg"):
                        continue
                    full_ico = urllib.parse.urljoin(base_url, href_raw)
                    if full_ico not in fav_urls:
                        fav_urls.insert(0, full_ico)
    except Exception:
        pass

    fav_hash, used_fav_url = None, ""
    base_h = (urllib.parse.urlparse(base_url).hostname or "").lower()
    from core.scope_guard import ScopeGuard
    proj_fav = (db.get_project(project_id) if hasattr(db, "get_project") else None) or {}
    fav_scope = ScopeGuard(proj_fav.get("in_scope") or "", proj_fav.get("out_of_scope") or "")
    px_fav = bool(getattr(session, "proxies", None))
    matched_origins: list[str] = []
    with _get_unauth_session(session) as ext_sess:
        for fu in fav_urls[:3]:
            try:
                fu_h = (urllib.parse.urlparse(fu).hostname or "").lower()
                if fu_h != base_h and is_unsafe_redirect_target(fu, fav_scope, proxy_active=px_fav):
                    continue
                cur_s = session if fu_h == base_h else ext_sess
                rf = cur_s.get(fu, timeout=6, verify=False, allow_redirects=False)
                ctype = rf.headers.get("Content-Type", "").lower()
                if rf.status_code == 200 and len(rf.content) > 32 and "text/html" not in ctype and "image/svg" not in ctype:
                    fav_hash = compute_shodan_favicon_hash(rf.content)
                    used_fav_url = fu
                    break
            except Exception:
                pass

        if fav_hash is None:
            return {}

        def _fallback_probe_origins() -> list[str]:
            found_ips: list[str] = []
            bundle = db.get_project_bundle(project_id)
            cdn_keywords = (
                "cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva",
                "ddos-guard", "servicepipe", "stormwall", "variti", "gcore", "sucuri", "qrator", "external-parking",
            )
            domains_rows = bundle.get("domains", [])
            base_dom_row = next((d for d in domains_rows if str(d.get("domain") or "").lower() == base_h), {})
            base_dom_ip = str(base_dom_row.get("ip") or "").strip()
            base_is_cdn = any(k in (base_dom_row.get("cdn_waf") or "").lower() for k in cdn_keywords)
            if not base_is_cdn:
                for svc_r in bundle.get("http_services", []):
                    if (urllib.parse.urlparse(str(svc_r.get("url") or "")).hostname or "").lower() == base_h:
                        if any(k in f"{svc_r.get('waf', '')} {svc_r.get('server', '')}".lower() for k in cdn_keywords):
                            base_is_cdn = True
                        break
            candidate_ips = sorted({
                (d.get("ip") or "").strip()
                for d in domains_rows
                if base_is_cdn
                and (d.get("ip") or "").strip()
                and (d.get("ip") or "").strip() != base_dom_ip
                and ("." in (d.get("ip") or "") or ":" in (d.get("ip") or ""))
                and not any(k in (d.get("cdn_waf") or "").lower() for k in cdn_keywords)
            })[:8]
            fav_path = urllib.parse.urlparse(used_fav_url).path or "/favicon.ico"

            def _probe_fav_ip(ip_addr: str) -> str:
                for scheme in ("https", "http"):
                    probe_u = f"{scheme}://{ScopeGuard.format_url_host(ip_addr)}{fav_path}"
                    if is_unsafe_redirect_target(probe_u, fav_scope, proxy_active=px_fav):
                        continue
                    try:
                        rip = ext_sess.get(
                            probe_u,
                            headers={"Host": base_h} if base_h else None,
                            timeout=2.5,
                            verify=False,
                            allow_redirects=False,
                        )
                        rip_ct = rip.headers.get("Content-Type", "").lower()
                        if (
                            rip.status_code == 200
                            and len(rip.content) > 32
                            and "text/html" not in rip_ct
                            and "image/svg" not in rip_ct
                            and compute_shodan_favicon_hash(rip.content) == fav_hash
                        ):
                            return ip_addr
                    except Exception:
                        pass
                return ""

            if candidate_ips:
                ex_fav = concurrent.futures.ThreadPoolExecutor(max_workers=6)
                futs_fav = [ex_fav.submit(_probe_fav_ip, ip_c) for ip_c in candidate_ips]
                concurrent.futures.wait(futs_fav, timeout=4.0)
                for ft in futs_fav:
                    if ft.done() and not ft.cancelled():
                        try:
                            res_ip = ft.result()
                            if res_ip:
                                found_ips.append(res_ip)
                        except Exception:
                            pass
                ex_fav.shutdown(wait=False, cancel_futures=True)
            return found_ips

        return _persist_favicon_observation(
            db, project_id, base_url, used_fav_url, fav_hash, matched_origins, log_fn, _fallback_probe_origins,
        )


# 2. JAVASCRIPT SOURCEMAP (*.js.map) UNPACKER & SOURCE CODE RECONSTRUCTOR

_DEDUP_LOCK = threading.RLock()
_SEEN_SOURCEMAPS_BY_PROJ: dict[int, set[str]] = {}
_SEEN_FAVICONS_BY_PROJ: dict[int, set[str]] = {}
_SEEN_SRI_BY_PROJ: dict[int, set[str]] = {}


def clear_project_dedup_state(project_id: int) -> None:
    with _DEDUP_LOCK:
        _SEEN_SOURCEMAPS_BY_PROJ.pop(project_id, None)
        _SEEN_FAVICONS_BY_PROJ.pop(project_id, None)
        _SEEN_SRI_BY_PROJ.pop(project_id, None)


def _is_vendor_js_or_map(url_or_path: str) -> bool:
    from core.native_bridge import is_vendor_js_or_map_py
    return is_vendor_js_or_map_py(url_or_path)


def unpack_js_sourcemaps(
    db,
    session,
    project_id: int,
    js_urls: list[str],
    base_url: str,
    log_fn,
    extra_map_urls: list[str] | None = None,
) -> int:
    if not js_urls and not extra_map_urls:
        return 0
    from core.native_bridge import JS_TOK_ROUTE, JS_TOK_SOURCEMAP, fast_js_token_mask

    unpacked_count = 0
    route_re = re.compile(r"""['"`]((?:/api/v\d+/|/api/|/v1/|/v2/|/internal/|/admin/|/graphql|/auth/)[a-zA-Z0-9_\-/\.?=&{}]+)['"`]""")
    from core.models import resolve_writable_runtime_dir
    out_dir = resolve_writable_runtime_dir(BASE_DIR) / "workspaces" / "sourcemaps" / f"project_{project_id}"
    if out_dir.is_symlink() or (out_dir.parent.exists() and out_dir.parent.is_symlink()):
        return 0
    out_root = out_dir.resolve()

    pnpm_pkg_re = re.compile(r"(?:\.pnpm|node_modules)/(@?[a-zA-Z0-9._\-]+(?:/[a-zA-Z0-9._\-]+)?)@(\d+\.\d+\.\d+(?:-[a-zA-Z0-9._\-]+)?)")
    from core.scope_guard import ScopeGuard
    proj_sm = (db.get_project(project_id) if hasattr(db, "get_project") else None) or {}
    sm_scope = ScopeGuard(proj_sm.get("in_scope") or "", proj_sm.get("out_of_scope") or "")
    px_sm = bool(getattr(session, "proxies", None))
    candidate_jobs: list[list[str]] = []
    for js_u in js_urls[:25]:
        if _is_vendor_js_or_map(js_u):
            continue
        map_candidates = [js_u + ".map"]
        try:
            j_txt = fetch_cached_text(session, project_id, js_u, timeout=5.0)
            if j_txt and (fast_js_token_mask(j_txt[-2000:]) & JS_TOK_SOURCEMAP):
                m_dir = re.search(r"//#\s*sourceMappingURL=([^\s'\"`]+)", j_txt[-2000:])
                if m_dir:
                    ref_map = m_dir.group(1).strip()
                    if not ref_map.startswith("data:"):
                        nxt = urllib.parse.urljoin(js_u, ref_map)
                        if not _is_vendor_js_or_map(nxt) and not is_unsafe_redirect_target(nxt, sm_scope, proxy_active=px_sm):
                            map_candidates.insert(0, nxt)
        except Exception:
            pass
        candidate_jobs.append(map_candidates[:2])
    base_origin = f"{urllib.parse.urlparse(base_url).scheme}://{urllib.parse.urlparse(base_url).netloc}".lower()
    seen_flat_cands = {u for grp in candidate_jobs for u in grp}
    for em_u in (extra_map_urls or [])[:20]:
        if em_u and not _is_vendor_js_or_map(em_u) and em_u.lower().startswith(base_origin) and em_u not in seen_flat_cands:
            seen_flat_cands.add(em_u)
            candidate_jobs.append([em_u])

    def _fetch_map_candidate(cands: list[str]):
        for map_u in cands:
            try:
                rm = session.get(map_u, timeout=5.5, verify=False)
                if rm.status_code == 200 and '"version"' in rm.text[:300] and '"sources"' in rm.text[:2000]:
                    return (map_u, rm.content, rm.text)
            except Exception:
                pass
        return None

    fetched_maps = []
    if candidate_jobs:
        from core.native_bridge import fast_go_fetch_js_batch, get_go_indexer_bin

        if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
            from agents import recon_stage36_native

            flat_urls: list[str] = []
            for cj in candidate_jobs:
                for u_m in cj:
                    if u_m and u_m not in flat_urls:
                        flat_urls.append(u_m)
            proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, js_cdir = recon_stage36_native.build_session_transport_ctx(
                db, session, project_id, scope=sm_scope,
            )
            map_cache_dir = pathlib.Path(js_cdir) if js_cdir else (out_root / "_cache")
            try:
                map_cache_dir.mkdir(parents=True, exist_ok=True)
            except Exception:
                pass
            rep_sm = fast_go_fetch_js_batch(
                {
                    "urls": flat_urls[:64],
                    "proxy_url": proxy_str,
                    "vhost_ip_map": vhost_map,
                    "in_scope_hosts": in_hosts,
                    "out_of_scope": out_hosts,
                    "custom_headers": auth_hdrs,
                    "js_cache_dir": str(map_cache_dir),
                    "max_bytes": 12_582_912,
                    "disable_mid_truncate": True,
                },
                timeout_s=28.0,
            )
            by_url: dict[str, tuple[bytes, str]] = {}
            for item in (rep_sm.get("fetched") or []) if isinstance(rep_sm, dict) else []:
                if not isinstance(item, dict) or not item.get("url"):
                    continue
                cfile = str(item.get("cache_file") or "")
                raw_b = b""
                if cfile:
                    cf_p = pathlib.Path(cfile)
                    if cf_p.is_file() and not cf_p.is_symlink():
                        raw_b = cf_p.read_bytes()
                elif item.get("body"):
                    raw_b = str(item["body"]).encode("utf-8", errors="ignore")
                if raw_b:
                    txt_s = raw_b.decode("utf-8", errors="ignore")
                    if '"version"' in txt_s[:300] and '"sources"' in txt_s[:2000]:
                        by_url[str(item["url"])] = (raw_b, txt_s)
            for cj in candidate_jobs:
                for u_m in cj:
                    if u_m in by_url:
                        b_m, t_m = by_url[u_m]
                        fetched_maps.append((u_m, b_m, t_m))
                        break
        else:
            ex_sm = concurrent.futures.ThreadPoolExecutor(max_workers=6)
            futs_sm = [ex_sm.submit(_fetch_map_candidate, cj) for cj in candidate_jobs]
            concurrent.futures.wait(futs_sm, timeout=12.0)
            for ft in futs_sm:
                if ft.done() and not ft.cancelled():
                    try:
                        r_item = ft.result()
                        if r_item:
                            fetched_maps.append(r_item)
                    except Exception:
                        pass
            ex_sm.shutdown(wait=False, cancel_futures=True)

    unpacked_summaries: list[tuple[str, int, int]] = []
    all_sample_sources: list[str] = []
    all_extracted_routes: set[str] = set()
    discovered_pnpm_pkgs: set[tuple[str, str]] = set()
    total_saved_files = 0
    lineage_file = out_root / "_sourcemap_lineage.json"
    sm_lineage_map: dict[str, str] = {}
    if lineage_file.is_file() and not lineage_file.is_symlink():
        try:
            loaded_lm = json.loads(lineage_file.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(loaded_lm, dict):
                sm_lineage_map.update({str(k): str(v) for k, v in loaded_lm.items() if k and v})
        except Exception:
            pass

    for map_u, rm_content, rm_text in fetched_maps:
        try:
            map_fname = urllib.parse.urlparse(map_u).path.split("/")[-1]
            map_sig = f"{map_fname}:{hashlib.sha256(rm_content[:65536]).hexdigest()[:16]}"
            with _DEDUP_LOCK:
                seen_maps = _SEEN_SOURCEMAPS_BY_PROJ.setdefault(project_id, set())
                if map_sig in seen_maps:
                    continue
                seen_maps.add(map_sig)
            data = json.loads(rm_text)
            sources = [str(s) for s in (data.get("sources") or []) if s]
            contents = [str(c) for c in (data.get("sourcesContent") or []) if c]
            from agents import recon_stage36_native
            rust_sm = recon_stage36_native.inspect_sourcemap_with_rust(rm_content)
            is_vendor_only_map = (
                _is_vendor_js_or_map(map_u)
                or bool((rust_sm or {}).get("vendor_only"))
                or (bool(sources) and all(_is_vendor_js_or_map(s) for s in sources))
            )
            if is_vendor_only_map:
                continue
            rust_safe_paths: list[str] = list((rust_sm or {}).get("safe_sources") or [])
            if rust_sm:
                rs_methods = {
                    str(k): str(v).upper()
                    for k, v in (rust_sm.get("methods") or {}).items()
                    if k and v
                }
                rs_params = [str(p) for p in (rust_sm.get("params") or []) if p][:20]
                for pkg_pair in rust_sm.get("pnpm_packages") or []:
                    if isinstance(pkg_pair, list) and len(pkg_pair) == 2 and pkg_pair[0] and pkg_pair[1]:
                        discovered_pnpm_pkgs.add((str(pkg_pair[0]).lower(), str(pkg_pair[1])))
                for rs_rt in rust_sm.get("routes") or []:
                    rt_s = str(rs_rt)
                    if rt_s.startswith("/") and not rt_s.startswith("//"):
                        all_extracted_routes.add(rt_s)
                        rt_method = rs_methods.get(rt_s, "GET")
                        rt_p = list(rs_params[:10])
                        if "{param}" in rt_s and "id" not in rt_p:
                            rt_p.append("id")
                        full_rt = urllib.parse.urljoin(base_url, rt_s)
                        parsed_rt = urllib.parse.urlparse(full_rt)
                        clean_rt = f"{parsed_rt.scheme}://{parsed_rt.netloc}{parsed_rt.path}"
                        db.upsert_endpoint(
                            project_id, clean_rt,
                            method=rt_method, params=rt_p, category="api_endpoint", source="sourcemap_rust_ast",
                        )
            for s_path in sources:
                for m_pkg, m_ver in pnpm_pkg_re.findall(s_path.replace("+", "/")):
                    pkg_clean = m_pkg.strip("/").lower()
                    if pkg_clean and m_ver:
                        discovered_pnpm_pkgs.add((pkg_clean, m_ver))
                if len(all_sample_sources) < 10 and s_path not in all_sample_sources:
                    all_sample_sources.append(s_path)
            saved_files = 0
            out_root.mkdir(parents=True, exist_ok=True)

            for idx_s, src_code in enumerate(contents[:60]):
                if not src_code or not isinstance(src_code, str):
                    continue
                raw_src_entry = sources[idx_s] if idx_s < len(sources) else ""
                if raw_src_entry and _is_vendor_js_or_map(raw_src_entry):
                    continue
                if idx_s < len(rust_safe_paths) and rust_safe_paths[idx_s]:
                    parts = [p for p in rust_safe_paths[idx_s].split("/") if p and p not in (".", "..")]
                else:
                    raw_name = raw_src_entry or f"module_{idx_s}.ts"
                    raw_clean = raw_name.replace("webpack://", "").replace("\\", "/")
                    parts = [
                        re.sub(r"[^a-zA-Z0-9_\-.]", "_", seg).strip(".")
                        for seg in raw_clean.split("/")
                        if seg and seg not in (".", "..")
                    ]
                    parts = [p for p in parts if p and p not in (".", "..")]
                if not parts:
                    parts = [f"unpacked_{idx_s}.ts"]
                rel_joined = "/".join(parts)
                if _is_vendor_js_or_map(rel_joined):
                    continue
                cur_anc = out_root
                has_sym_anc = out_root.is_symlink()
                for seg_chk in parts:
                    cur_anc = cur_anc / seg_chk
                    if cur_anc.is_symlink():
                        has_sym_anc = True
                        break
                if has_sym_anc:
                    continue
                dest_f = out_root.joinpath(*parts).resolve()
                if not dest_f.is_relative_to(out_root) or dest_f.is_symlink():
                    continue
                try:
                    if _write_nofollow_0600_text(dest_f, src_code[:400000]):
                        sm_lineage_map[rel_joined] = map_u
                        saved_files += 1
                except Exception:
                    pass
            if sm_lineage_map and out_root.is_dir() and not out_root.is_symlink():
                try:
                    _write_nofollow_0600_text(lineage_file, json.dumps(sm_lineage_map, ensure_ascii=False))
                except Exception:
                    pass
                if rust_sm is None and (fast_js_token_mask(src_code) & JS_TOK_ROUTE):
                    for rt in route_re.findall(src_code):
                        if rt.startswith("//"):
                            continue
                        all_extracted_routes.add(rt)
                        db.upsert_endpoint(project_id, urllib.parse.urljoin(base_url, rt), method="GET", params=[], category="api_endpoint", source="sourcemap_unpacked")

            unpacked_count += 1
            total_saved_files += saved_files
            unpacked_summaries.append((map_u, len(sources), saved_files))
            log_fn(f"  [SOURCEMAP-UNPACKED] {map_u} -> {saved_files} ta asl fayl '{out_dir.name}' ga tiklandi!")
        except Exception:
            pass

    if discovered_pnpm_pkgs and out_root.is_dir() and not out_root.is_symlink():
        try:
            meta_f = out_root / "_deadhand_sourcemap_deps.json"
            existing_pkgs: list[dict[str, str]] = []
            if meta_f.is_file() and not meta_f.is_symlink():
                existing_pkgs = json.loads(meta_f.read_text(encoding="utf-8", errors="ignore") or "[]")
            merged_map = {(d.get("pkg", ""), d.get("ver", "")) for d in existing_pkgs if isinstance(d, dict)}
            merged_map |= discovered_pnpm_pkgs
            if not meta_f.is_symlink():
                _write_nofollow_0600_text(
                    meta_f,
                    json.dumps([{"eco": "npm", "pkg": p, "ver": v} for p, v in sorted(merged_map) if p and v], indent=2),
                )
        except Exception:
            pass

    if unpacked_summaries:
        first_map_u, _, _ = unpacked_summaries[0]
        first_fname = urllib.parse.urlparse(first_map_u).path.split("/")[-1]
        base_host = urllib.parse.urlparse(base_url).hostname or base_url
        if len(unpacked_summaries) == 1:
            sm_title = f"[CONFIRMED] Exposed JavaScript SourceMap ({first_fname})"
        else:
            sm_title = f"[CONFIRMED] Exposed JavaScript SourceMaps ({len(unpacked_summaries)} Bundles on {base_host})"
        map_names = ", ".join(urllib.parse.urlparse(u).path.split("/")[-1] for u, _, _ in unpacked_summaries[:6])
        pkg_note = f" | Extracted npm Packages: {len(discovered_pnpm_pkgs)}" if discovered_pnpm_pkgs else ""
        db.upsert_finding(
            project_id, "DEADHAND-Web (SourceMap-Unpacker)",
            sm_title,
            "Source Code Exposure", "High", 7.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-540", "A05:2021 - Security Misconfiguration",
            first_map_u,
            f"Maps ({len(unpacked_summaries)}): {map_names} | Sample Sources: {', '.join(all_sample_sources[:6])} | Disk Reconstructed: {total_saved_files} files in {out_dir} | Hidden Routes: {len(all_extracted_routes)}{pkg_note}",
            "Production serverda .js.map (SourceMap) fayllari ochiq qolgan — dasturning asl TypeScript/JSX manba kodini 100% tiklash va SAST/SCA orqali tahlil qilish mumkin.",
            "Build jarayonida 'productionSourceMap: false' o'rnating yoki Nginx'da *.map fayllariga kirishni bloklang.",
        )
    return unpacked_count


# 3. 401/403 REVERSE-PROXY & PATH NORMALIZATION ACL AUDITOR

def audit_reverse_proxy_acl_misconfigs(db, session, project_id: int, base_url: str, log_fn) -> int:
    if _get_go_web_suite_cache(session, project_id, base_url) is not None:
        return 0
    candidate_paths = ["/admin", "/api/admin", "/actuator", "/metrics", "/swagger-ui.html", "/internal", "/console", "/debug"]
    bundle = db.get_project_bundle(project_id)
    for u in bundle.get("endpoints", []):
        p = urllib.parse.urlparse(u.get("url", "")).path
        if p and any(k in p.lower() for k in ("admin", "internal", "manage", "config", "debug", "actuator", "private")) and p not in candidate_paths:
            candidate_paths.append(p)

    from core.native_bridge import fast_structural_hash

    home_status, notfound_status = -1, -1
    home_len, notfound_len = -1, -1
    home_hash, notfound_hash = "", ""
    home_shash, notfound_shash = 0, 0
    nf_tol, home_tol = 500, 500
    supports_x_orig = False
    try:
        rh = session.get(base_url, timeout=5, verify=False, allow_redirects=False)
        home_status = int(rh.status_code)
        home_len = len(rh.text)
        home_hash = hashlib.sha256(rh.text.encode("utf-8", errors="ignore")).hexdigest()
        home_shash = fast_structural_hash(rh.text[:16384])
        home_tol = max(500, int(home_len * 0.12))
        rn = session.get(urllib.parse.urljoin(base_url, "/deadhand-acl-nonexistent-91827"), timeout=5, verify=False, allow_redirects=False)
        rn2 = session.get(urllib.parse.urljoin(base_url, "/deadhand-acl-nonexistent-48219"), timeout=5, verify=False, allow_redirects=False)
        notfound_status = int(rn.status_code)
        notfound_len = (len(rn.text) + len(rn2.text)) // 2
        base_jitter = abs(len(rn.text) - len(rn2.text))
        nf_tol = max(500, base_jitter * 4, int(notfound_len * 0.12))
        notfound_hash = hashlib.sha256(rn.text.encode("utf-8", errors="ignore")).hexdigest()
        notfound_shash = fast_structural_hash(rn.text[:16384])
        rx_cal = session.get(base_url, headers={"X-Original-URL": "/deadhand-acl-nonexistent-91827"}, timeout=5, verify=False, allow_redirects=False)
        if rx_cal.status_code in (400, 403, 404):
            supports_x_orig = True
    except Exception:
        return 0

    confirmed = 0
    acl_lock = threading.Lock()

    def _audit_one_acl_path(path: str):
        nonlocal confirmed
        full_u = urllib.parse.urljoin(base_url, path)
        try:
            r_base = session.get(full_u, timeout=3.5, verify=False, allow_redirects=False)
            if r_base.status_code not in (401, 403):
                return
            base_block_len = len(r_base.text)
            base_block_hash = hashlib.sha256(r_base.text.encode("utf-8", errors="ignore")).hexdigest()
            clean_p = path.lstrip("/")
            probes = [
                ("Header: X-Forwarded-For: 127.0.0.1", full_u, {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}),
                ("Path: /%2e/" + clean_p, urllib.parse.urljoin(base_url, f"/%2e/{clean_p}"), {}),
                ("Path: /" + clean_p + "/..;/", urllib.parse.urljoin(base_url, f"/{clean_p}/..;/"), {}),
                ("Path: /" + clean_p + ".json", urllib.parse.urljoin(base_url, f"/{clean_p}.json"), {}),
            ]
            if supports_x_orig:
                probes.insert(0, ("Header: X-Original-URL", base_url, {"X-Original-URL": path}))
                probes.insert(1, ("Header: X-Rewrite-URL", base_url, {"X-Rewrite-URL": path}))
            for label, p_url, hdrs in probes:
                rp = session.get(p_url, headers=hdrs, timeout=3.5, verify=False, allow_redirects=False)
                rp_txt = rp.text or ""
                rp_len = len(rp_txt)
                if rp.status_code == 200 and rp_len > 64:
                    ct_rp = str(rp.headers.get("Content-Type") or "").lower()
                    if p_url.endswith(".json") and "text/html" in ct_rp:
                        continue
                    rp_hash = hashlib.sha256(rp_txt.encode("utf-8", errors="ignore")).hexdigest()
                    rp_shash = fast_structural_hash(rp_txt[:16384])
                    if rp_hash in (home_hash, notfound_hash, base_block_hash):
                        continue
                    if notfound_status == 200 and (abs(rp_len - notfound_len) <= nf_tol or (notfound_shash and rp_shash == notfound_shash)):
                        continue
                    if home_status == 200 and (abs(rp_len - home_len) <= home_tol or (home_shash and rp_shash == home_shash)):
                        continue
                    if abs(rp_len - base_block_len) > max(64, int(base_block_len * 0.12)):
                        with acl_lock:
                            confirmed += 1
                        db.upsert_finding(
                            project_id, "DEADHAND-Protocol",
                            f"[CONFIRMED] Reverse-Proxy vs Origin Path-Normalization Discrepancy ({path})",
                            "Proxy Routing & Normalization Parity (CWE-436)", "High", 8.2,
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-436", "A01:2021 - Broken Access Control",
                            full_u,
                            f"Baseline: HTTP {r_base.status_code} ({base_block_len}B) -> Probe [{label}] returned HTTP 200 ({len(rp.text)}B)",
                            "Reverse-proxy va backend server o'rtasida URL normalizatsiyasi yoki X-Original-URL/X-Forwarded-For sarlavhalarini qayta ishlashda nomuvofiqlik aniqlandi.",
                            "ACL tekshiruvini faqat reverse-proxy darajasida emas, backend router darajasida ham majburiy bajaring va X-Original-URL sarlavhalarini bloklang.",
                        )
                        log_fn(f"  [ACL-CONFIRMED] {full_u} ({r_base.status_code}) -> HTTP 200 via {label}!")
                        break
        except Exception:
            pass

    ex_acl = concurrent.futures.ThreadPoolExecutor(max_workers=5)
    futs_acl = [ex_acl.submit(_audit_one_acl_path, cp) for cp in candidate_paths[:8]]
    concurrent.futures.wait(futs_acl, timeout=9.5)
    ex_acl.shutdown(wait=False, cancel_futures=True)
    return confirmed


# 4. ARJUN-STYLE CHUNKED + BINARY-SEARCH HIDDEN QUERY PARAMETER MINER

COMMON_HIDDEN_PARAMS = [
    "id", "user_id", "account_id", "page", "q", "search", "query", "keyword",
    "redirect", "redirect_uri", "return_to", "next", "url", "callback", "jsonp",
    "debug", "test", "admin", "role", "format", "type", "view", "template",
    "file", "path", "doc", "lang", "locale", "version", "v", "limit", "offset",
    "sort", "order", "filter", "category", "status", "token", "key", "api_key",
]


def mine_hidden_query_parameters(db, session, project_id: int, base_url: str, log_fn) -> int:
    """
    Discovers unlinked GET parameters using chunked canary requests and binary-search isolation
    (measuring dynamic baseline variance to avoid false positives).
    """
    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url)
    if go_hd is not None:
        return int(go_hd.get("hidden_params_count") or 0)
    bundle = db.get_project_bundle(project_id)
    candidates = [base_url]
    for u in bundle.get("endpoints", []):
        raw_u = u.get("url", "")
        if raw_u.startswith(base_url) and "?" not in raw_u and not any(raw_u.endswith(ext) for ext in (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2")):
            if raw_u not in candidates:
                candidates.append(raw_u)

    discovered_total = 0
    param_hits: list[tuple[str, list[str]]] = []

    from core.native_bridge import fast_cpp_chronos_jitter_zscore, fast_dual_baseline_threshold

    def _extract_title_norm(html_s: str) -> str:
        m_t = re.search(r"<title[^>]*>(.*?)</title>", (html_s or "")[:40000], re.I | re.S)
        return m_t.group(1).strip().lower() if m_t else ""

    def _response_differs(
        r_test,
        base_status: int,
        base_len: int,
        max_jitter: int,
        base_title: str,
        base_samples: list[int],
        canaries: dict[str, str],
        reflects_query_url: bool,
    ) -> bool:
        if r_test.status_code in (403, 429, 500, 502, 503, 504):
            return False
        if not reflects_query_url and any(cv in r_test.text for cv in canaries.values()):
            return True
        # Dual-Baseline Jitter Calibration max(500, base_jitter * 4, int(base_len * 0.12))
        thresh = max(500, max_jitter * 4, int(base_len * 0.12), fast_dual_baseline_threshold(base_len, max_jitter))
        len_diff = abs(len(r_test.text) - base_len)
        if r_test.status_code != base_status:
            t_cur = _extract_title_norm(r_test.text)
            return bool(t_cur != base_title or len_diff > thresh)
        return bool(len_diff > thresh)

    import time as _time_hp
    hp_t0 = _time_hp.monotonic()
    for target_u in candidates[:3]:
        if (_time_hp.monotonic() - hp_t0) > 12.0:
            break
        try:
            r1 = session.get(target_u, timeout=3.8, verify=False, allow_redirects=False)
            if r1.status_code != 200:
                continue
            try:
                r2 = session.get(target_u, timeout=3.8, verify=False, allow_redirects=False, _bypass_cache=True)
            except TypeError:
                r2 = session.get(target_u, timeout=3.8, verify=False, allow_redirects=False)
            r_cal = session.get(f"{target_u}?deadhand_cal_991=spcal991v", timeout=3.8, verify=False, allow_redirects=False)
            base_status = r1.status_code
            base_len = len(r1.text)
            base_title = _extract_title_norm(r1.text)
            base_samples = [int(len(r1.text)), int(len(r2.text)), int(len(r_cal.text))]
            reflects_query_url = "spcal991v" in r_cal.text
            jitter = max(abs(len(r1.text) - len(r2.text)), abs(len(r1.text) - len(r_cal.text)))

            found_for_url = []
            for idx in range(0, len(COMMON_HIDDEN_PARAMS), 20):
                if (_time_hp.monotonic() - hp_t0) > 12.0:
                    break
                chunk = COMMON_HIDDEN_PARAMS[idx : idx + 20]
                canaries = {p: f"sp7{i}x" for i, p in enumerate(chunk)}
                q_str = urllib.parse.urlencode(canaries)
                r_chunk = session.get(f"{target_u}?{q_str}", timeout=3.8, verify=False, allow_redirects=False)
                if not _response_differs(r_chunk, base_status, base_len, jitter, base_title, base_samples, canaries, reflects_query_url):
                    continue

                # Binary search to isolate the exact reactive parameter(s)
                queue = [chunk]
                while queue:
                    sub = queue.pop(0)
                    if not sub or len(found_for_url) > 5:
                        continue
                    if len(sub) == 1:
                        p_one = sub[0]
                        c_one = {p_one: "sp99z"}
                        r_one = session.get(f"{target_u}?{urllib.parse.urlencode(c_one)}", timeout=5, verify=False, allow_redirects=False)
                        if _response_differs(r_one, base_status, base_len, jitter, base_title, base_samples, c_one, reflects_query_url):
                            found_for_url.append(p_one)
                        continue
                    mid = len(sub) // 2
                    for half in (sub[:mid], sub[mid:]):
                        c_half = {p: f"sp8{i}y" for i, p in enumerate(half)}
                        r_half = session.get(f"{target_u}?{urllib.parse.urlencode(c_half)}", timeout=5, verify=False, allow_redirects=False)
                        if _response_differs(r_half, base_status, base_len, jitter, base_title, base_samples, c_half, reflects_query_url):
                            queue.append(half)

            if 0 < len(found_for_url) <= 5:
                discovered_total += len(found_for_url)
                db.upsert_endpoint(project_id, target_u, method="GET", params=found_for_url, category="high_value_endpoint", risk_tags=["hidden_params"], source="deadhand_param_miner")
                param_hits.append((target_u, list(found_for_url)))
                log_fn(f"  [PARAM-MINER] {target_u} -> Yashirin parametrlar topildi: {', '.join(found_for_url)}")
        except Exception:
            pass

    if param_hits:
        u0, p0 = param_hits[0]
        if len(param_hits) == 1:
            p_title = f"Hidden Query Parameters Discovered ({urllib.parse.urlparse(u0).path or '/'})"
            p_ev = f"Reactive Hidden Parameters: {', '.join(p0)}"
        else:
            all_p = sorted({p for _, plist in param_hits for p in plist})
            routes_s = ", ".join((urllib.parse.urlparse(u).path or "/")[:45] for u, _ in param_hits[:5])
            p_title = f"Hidden Query Parameters Discovered ({len(param_hits)} Routes on {urllib.parse.urlparse(u0).hostname or u0})"
            p_ev = f"Reactive Parameters: {', '.join(all_p)} | Sample Routes: {routes_s}"
        db.upsert_finding(
            project_id, "DEADHAND-Web (Param-Miner)", p_title,
            "Hidden Attack Surface", "Low", 3.7,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200", "A04:2021 - Insecure Design",
            u0, p_ev,
            "Arjun-uslubidagi differensial va kanareyka tahlili orqali sahifada ko'rinmaydigan, ammo backend qabul qiladigan GET parametrlar aniqlandi.",
            "Ishlatilmaydigan debug/redirect/query parametrlarini o'chiring va barcha kiruvchi parametrlarni qat'iy validatsiya qiling.",
        )
    return discovered_total


# 5. WEBSOCKET (WS/WSS & SOCKET.IO) HANDSHAKE & CSWSH AUDITOR

def audit_websocket_endpoints_and_cswsh(db, session, project_id: int, base_url: str, log_fn) -> int:
    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url)
    if go_hd is not None:
        return int(go_hd.get("ws_cswsh_count") or 0)
    bundle = db.get_project_bundle(project_id)
    base_host = (urllib.parse.urlparse(base_url).hostname or "").lower()
    ws_targets = [
        urllib.parse.urljoin(base_url, "/socket.io/?EIO=4&transport=polling"),
        urllib.parse.urljoin(base_url, "/ws"),
        urllib.parse.urljoin(base_url, "/cable"),
    ]
    for u in bundle.get("endpoints", []):
        raw_u = u.get("url", "")
        if raw_u.startswith(("ws://", "wss://")):
            if base_host and (urllib.parse.urlparse(raw_u).hostname or "").lower() != base_host:
                continue
            http_equiv = "https://" + raw_u[6:] if raw_u.startswith("wss://") else "http://" + raw_u[5:]
            if http_equiv not in ws_targets:
                ws_targets.insert(0, http_equiv)

    from core.native_bridge import fast_rust_is_exempt_cookie

    ws_headers = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(b"deadhandws-key16").decode(),
        "Origin": "https://evil.deadhand-audit.org",
    }
    non_exempt_cookies: list[str] = []
    try:
        for ck in (getattr(session, "cookies", None) or []):
            cn = str(getattr(ck, "name", "") or "").strip()
            if cn and not fast_rust_is_exempt_cookie(cn):
                non_exempt_cookies.append(cn)
    except Exception:
        pass
    for hk, hv in (getattr(session, "headers", None) or {}).items():
        if str(hk).lower() == "cookie" and hv:
            for pair in str(hv).split(";"):
                cn = pair.split("=", 1)[0].strip()
                if cn and not fast_rust_is_exempt_cookie(cn):
                    non_exempt_cookies.append(cn)
    has_session_cookies = bool(non_exempt_cookies)
    unauth_ws_sess = _get_unauth_session(session) if has_session_cookies else None

    def _probe_ws_target(wt: str) -> int:
        try:
            r = session.get(wt, headers=ws_headers, timeout=(2.5, 3.0), verify=False, allow_redirects=False)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
            sc_raw = str(r.headers.get("Set-Cookie") or r.headers.get("set-cookie") or "")
            sc_name = sc_raw.split("=", 1)[0].strip() if "=" in sc_raw else ""
            has_set_cookie = bool(sc_name and not fast_rust_is_exempt_cookie(sc_name))
            is_sio = r.status_code == 200 and ('"sid"' in r.text[:200] or "0{" in r.text[:50])
            is_ws101 = False
            if r.status_code == 101 and (has_session_cookies or has_set_cookie):
                if has_set_cookie:
                    is_ws101 = True
                elif unauth_ws_sess is not None:
                    try:
                        r_un = unauth_ws_sess.get(wt, headers=ws_headers, timeout=(2.0, 2.5), verify=False, allow_redirects=False)
                        is_ws101 = int(r_un.status_code) != 101
                    except Exception:
                        is_ws101 = False
            if is_ws101 or (is_sio and acao == "https://evil.deadhand-audit.org" and acac and (has_session_cookies or has_set_cookie)):
                db.upsert_finding(
                    project_id, "DEADHAND-Web (WebSocket-CSWSH)",
                    f"[CONFIRMED] Cross-Origin WebSocket / Socket.IO Handshake Allowed ({urllib.parse.urlparse(wt).path})",
                    "Cross-Site WebSocket Hijacking (CSWSH)", "High", 7.4,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N", "CWE-1385", "A01:2021 - Broken Access Control",
                    wt, f"Status: HTTP {r.status_code} | Origin: https://evil.deadhand-audit.org | ACAO: {acao or 'Accepted'}",
                    "Autentifikatsiyali WebSocket yoki Socket.IO endpointi tashqi Origin sarlavhasini tekshirmasdan ulanishga ruxsat bermoqda (CSWSH xavfi).",
                    "WebSocket handshake vaqtida Origin sarlavhasini oq ro'yxat (allowlist) asosida tekshiring va CSRF/JWT token talab qiling.",
                )
                log_fn(f"  [WEBSOCKET-CSWSH] {wt} -> Cross-Origin handshake ruxsat etilgan (HTTP {r.status_code})!")
                return 1
        except Exception:
            pass
        return 0

    found = 0
    try:
        cand_ws = ws_targets[:6]
        ex_ws = concurrent.futures.ThreadPoolExecutor(max_workers=min(4, max(1, len(cand_ws))))
        futs_ws = [ex_ws.submit(_probe_ws_target, wt) for wt in cand_ws]
        done_ws, _ = concurrent.futures.wait(futs_ws, timeout=4.5)
        ex_ws.shutdown(wait=False, cancel_futures=True)
        for fw in done_ws:
            try:
                found += int(fw.result() or 0)
            except Exception:
                pass
    finally:
        if unauth_ws_sess is not None:
            try:
                unauth_ws_sess.close()
            except Exception:
                pass
    return found



# 6. MULTI-CLOUD (FIREBASE, MINIO, S3) & CONTAINER REGISTRY ENUMERATOR

def enumerate_multicloud_and_containers(db, session, project_id: int, apex_domain: str, base_url: str, log_fn) -> int:
    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url, apex_domain=apex_domain)
    if go_hd is not None:
        return int(go_hd.get("multicloud_hits") or 0)
    brand = apex_domain.split(".")[0].lower()
    hits = 0

    with _get_unauth_session(session) as ext_sess:
        for fb_name in (brand, f"{brand}-prod", f"{brand}-app"):
            fb_url = f"https://{fb_name}.firebaseio.com/.json"
            try:
                rf = ext_sess.get(fb_url, timeout=4.5, verify=False, allow_redirects=False)
                if rf.status_code == 200 and rf.text.strip() not in ("null", "") and "Permission denied" not in rf.text:
                    hits += 1
                    db.upsert_finding(
                        project_id, "DEADHAND-Web (Cloud-Enum)",
                        f"[CONFIRMED] Publicly Readable Firebase Database ({fb_name}.firebaseio.com)",
                        "Cloud Storage Misconfiguration", "Critical", 9.1,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-284", "A05:2021 - Security Misconfiguration",
                        fb_url, f"Response Sample: {rf.text[:160]}",
                        "Firebase Realtime Database (/.json) autentifikatsiyasiz ochiq qoldirilgan.",
                        "Firebase Security Rules ichida '.read': 'auth != null' qoidasini o'rnating.",
                    )
                    log_fn(f"  [FIREBASE-OPEN] {fb_url} ochiq ekanligi aniqlandi!")
            except Exception:
                pass

    infra_probes = [
        ("/v2/_catalog", '"repositories"', "Exposed Docker Registry API (/v2/_catalog)", "Critical", 9.1),
        ("/actuator/env", '"propertySources"', "Exposed Spring Boot Actuator Env (/actuator/env)", "Critical", 9.1),
        ("/actuator/heapdump", "", "Exposed Spring Boot Heapdump (/actuator/heapdump)", "Critical", 9.8),
        ("/metrics", "process_cpu_seconds_total", "Exposed Prometheus Metrics (/metrics)", "Medium", 5.3),
        ("/minio/login", "<title>MinIO Console", "Exposed MinIO Object Storage Console (/minio/login)", "Low", 3.7),
    ]
    for path, marker, title, sev, cvss in infra_probes:
        u = urllib.parse.urljoin(base_url, path)
        try:
            if path == "/actuator/heapdump":
                rh = session.head(u, timeout=4, verify=False, allow_redirects=False)
                if rh.status_code == 200 and "octet-stream" in rh.headers.get("Content-Type", "").lower() and int(rh.headers.get("Content-Length", "0") or 0) > 100000:
                    hits += 1
                    db.upsert_finding(
                        project_id, "DEADHAND-Web (Infra-Auditor)", f"[CONFIRMED] {title}",
                        "Infrastructure Exposure", sev, cvss, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-200", "A05:2021 - Security Misconfiguration", u,
                        f"Content-Type: {rh.headers.get('Content-Type')} | Size: {rh.headers.get('Content-Length')} bytes",
                        "Spring Boot JVM xotira dampi (heapdump) ochiq qolgan.", "Actuator endpointlarini ichki tarmoqqa cheklang.",
                    )
                continue
            r = session.get(u, timeout=4.5, verify=False, allow_redirects=False)
            ctype_i = r.headers.get("Content-Type", "").lower()
            if path != "/minio/login" and "text/html" in ctype_i:
                continue
            body_txt = r.text or ""
            if path == "/minio/login":
                if r.status_code != 200:
                    continue
                low_mb = body_txt.lower()
                matched_minio = next(
                    (mk for mk in ("<title>MinIO Console", "MINIO_SERVER_URL", "minio-ui") if mk.lower() in low_mb),
                    "",
                )
                if not matched_minio:
                    continue
                from core.native_bridge import fast_structural_hash
                rb1 = session.get(urllib.parse.urljoin(base_url, "/deadhand-cal-minio-8821"), timeout=4.0, verify=False, allow_redirects=False)
                rb2 = session.get(urllib.parse.urljoin(base_url, "/deadhand-cal-minio-9932"), timeout=4.0, verify=False, allow_redirects=False)
                if rb1.status_code == 200:
                    b1_t = rb1.text or ""
                    b_jit = abs(len(b1_t) - len(rb2.text or ""))
                    tol = max(500, b_jit * 4, int(len(b1_t) * 0.12))
                    m_tb = re.search(r"<title[^>]*>(.*?)</title>", b1_t[:8192], re.I | re.S)
                    m_tr = re.search(r"<title[^>]*>(.*?)</title>", body_txt[:8192], re.I | re.S)
                    t_b = m_tb.group(1).strip().lower() if m_tb else ""
                    t_r = m_tr.group(1).strip().lower() if m_tr else ""
                    if (
                        abs(len(body_txt) - len(b1_t)) <= tol
                        or (t_b and t_b == t_r)
                        or fast_structural_hash(body_txt[:16384]) == fast_structural_hash(b1_t[:16384])
                    ):
                        continue
                marker = matched_minio
            if r.status_code == 200 and marker and marker.lower() in body_txt.lower():
                hits += 1
                db.upsert_finding(
                    project_id, "DEADHAND-Web (Infra-Auditor)", f"[CONFIRMED] {title}",
                    "Infrastructure Exposure", sev, cvss, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", u,
                    f"Matched signature '{marker}' in {u} ({len(r.text)}B)",
                    "Bulutli konteyner yoki monitoring interfeysi tashqi internet uchun ochiq qoldirilgan.",
                    "Ushbu endpointni reverse-proxy orqali bloklang yoki mTLS/Basic-Auth bilan himoyalang.",
                )
                log_fn(f"  [INFRA-EXPOSED] {title}: {u}")
        except Exception:
            pass

    try:
        from core.native_bridge import fast_go_audit_cloud_posture
        r_root_c = session.get(base_url, timeout=4.0, verify=False, allow_redirects=False)
        if "<ListBucketResult" in r_root_c.text or "<EnumerationResults" in r_root_c.text:
            cp_list = fast_go_audit_cloud_posture([{"asset": base_url, "kind": "bucket_xml", "content": r_root_c.text}])
            for cp_res in cp_list:
                hits += 1
                db.upsert_finding(
                    project_id, "DEADHAND-Web (Cloud-Enum)",
                    f"[CONFIRMED] {cp_res.get('title') or 'Public Cloud Object Storage Listing'}",
                    "Cloud Storage Misconfiguration", str(cp_res.get("severity") or "High"), float(cp_res.get("cvss") or 8.2),
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", str(cp_res.get("cwe") or "CWE-285"),
                    "A05:2021 - Security Misconfiguration", base_url,
                    str(cp_res.get("evidence") or r_root_c.text[:160]),
                    "Bulutli obyekt ombori (S3/GCS/Azure Blob) autentifikatsiyasiz fayllar ro'yxatini qaytarmoqda.",
                    "Public bucket listing va Anonymous ACL huquqlarini o'chiring.",
                )
    except Exception:
        pass
    return hits


# 7. GRAPHQL FIELD-SUGGESTION ("DID YOU MEAN...") SCHEMA RECONSTRUCTOR

def introspect_graphql_field_suggestions(db, session, project_id: int, base_url: str, log_fn) -> list[str]:
    """
    When GraphQL Introspection is disabled, probes short field prefixes ({usr}, {adm}, {cfg}, {pay}, {tok})
    to extract hidden schema field names from Apollo/GraphQL-js "Did you mean ...?" error messages.
    """
    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url)
    if isinstance(go_hd, dict):
        return sorted({str(x) for x in (go_hd.get("graphql_suggestions") or []) if x})
    gql_paths = ("/graphql", "/api/graphql", "/v1/graphql", "/query")
    suggestion_re = re.compile(r'Did you mean\s+([^?]+)\?', re.IGNORECASE)
    quoted_re = re.compile(r'\\?"([a-zA-Z0-9_]+)\\?"')
    discovered_fields: set[str] = set()
    existing_gql_findings = db.get_project_bundle(project_id).get("findings", [])

    for gp in gql_paths:
        gurl = urllib.parse.urljoin(base_url, gp)
        try:
            r_chk = session.post(gurl, json={"query": "{__typename}"}, timeout=4.5, verify=False)
            if r_chk.status_code not in (200, 400) or ("data" not in r_chk.text and "errors" not in r_chk.text):
                continue

            # 7a. Full GraphQL Introspection & Privileged Mutation Exposure Check
            r_intro = session.post(
                gurl,
                json={"query": "{__schema{queryType{name}mutationType{fields{name}}}}"},
                timeout=4.5,
                verify=False,
            )
            if r_intro.status_code == 200 and '"__schema"' in r_intro.text and '"queryType"' in r_intro.text:
                priv_muts: list[str] = []
                all_muts: list[str] = []
                try:
                    m_fields = (((r_intro.json().get("data") or {}).get("__schema") or {}).get("mutationType") or {}).get("fields") or []
                    all_muts = [str(f.get("name") or "") for f in m_fields if isinstance(f, dict) and f.get("name")]
                    priv_kw = ("admin", "role", "delete", "grant", "perm", "password", "secret", "token", "ban", "config", "export")
                    priv_muts = [m for m in all_muts if any(pk in m.lower() for pk in priv_kw)]
                except Exception:
                    pass
                sev_i = "High" if priv_muts else "Medium"
                cvss_i = 7.5 if priv_muts else 5.3
                mut_ev = f" | Privileged Mutations ({len(priv_muts)}): {', '.join(priv_muts[:8])}" if priv_muts else f" | Mutations: {len(all_muts)}"
                gurl_norm = gurl.split("?", 1)[0].rstrip("/").lower()
                matched_gql_ids = [
                    int(ef["id"])
                    for ef in existing_gql_findings
                    if "graphql introspection enabled" in str(ef.get("title") or "").lower()
                    and str(ef.get("asset") or "").split("?", 1)[0].rstrip("/").lower() == gurl_norm
                    and ef.get("id")
                ]
                if matched_gql_ids and priv_muts and hasattr(db, "delete_finding_by_id"):
                    for old_gid in matched_gql_ids:
                        db.delete_finding_by_id(old_gid)
                    matched_gql_ids = []
                if not matched_gql_ids:
                    db.upsert_finding(
                        project_id, "DEADHAND-Web (GraphQL-Introspect)",
                        f"[CONFIRMED] GraphQL Introspection Enabled{' with Privileged Mutations' if priv_muts else ''} ({gp})",
                        "API Schema Disclosure", sev_i, cvss_i,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-200", "A05:2021 - Security Misconfiguration",
                        gurl, f"GraphQL __schema introspection succeeded on {gurl}{mut_ev}",
                        "Production muhitida GraphQL `__schema` introspeksiyasi ochiq qoldirilgan — barcha ichki query va mutation sxemalari ko'rinmoqda.",
                        "Production serverda GraphQL Introspection opsiyasini o'chirib qo'ying va har bir mutation uchun avtorizatsiya tekshiruvini majburiy qiling.",
                        confidence="Confirmed-PoC (QoD: 95%)",
                    )

            # 7b. Interactive GraphQL IDE (GraphiQL / Playground / Apollo Sandbox) Check
            r_ide = session.get(gurl, headers={"Accept": "text/html"}, timeout=4.0, verify=False, allow_redirects=False)
            if r_ide.status_code == 200 and any(ide_k in r_ide.text[:16384] for ide_k in ("GraphiQL", "GraphQL Playground", "Apollo Sandbox")):
                db.upsert_finding(
                    project_id, "DEADHAND-Web (GraphQL-IDE)",
                    f"[CONFIRMED] Exposed Interactive GraphQL IDE in Production ({gp})",
                    "Debug / Development Interface Exposure", "Low", 3.7,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-489", "A05:2021 - Security Misconfiguration",
                    gurl, f"GET {gurl} (Accept: text/html) rendered interactive GraphQL IDE console",
                    "Production serverda dasturchilar uchun mo'ljallangan interaktiv GraphQL IDE konsoli ochiq qoldirilgan.",
                    "GraphiQL / Apollo Sandbox / Playground interfeysini faqat `NODE_ENV=development` muhitida yoqing.",
                    confidence="Confirmed-PoC (QoD: 95%)",
                )

            for probe_query in ("{ usr adm cfg tok pay ord acc prof sec int }", "mutation { log reg upd del pay rst tok adm }"):
                r_sug = session.post(gurl, json={"query": probe_query}, timeout=5, verify=False)
                if "Did you mean" in r_sug.text:
                    for m in suggestion_re.findall(r_sug.text):
                        for fld in quoted_re.findall(m):
                            discovered_fields.add(fld)

            # Check GraphQL Array Batching vulnerability ([{query}, {query}])
            r_batch = session.post(gurl, json=[{"query": "{__typename}"}, {"query": "{__typename}"}], timeout=4.5, verify=False)
            if r_batch.status_code == 200 and r_batch.text.lstrip().startswith("[") and r_batch.text.count("__typename") >= 2:
                db.upsert_finding(
                    project_id, "DEADHAND-Web (GraphQL-Batching)",
                    f"[CONFIRMED] GraphQL Query Array Batching Enabled ({gp})",
                    "API Rate-Limit Bypass / DoS", "Medium", 5.3,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L", "CWE-770", "A04:2021 - Insecure Design",
                    gurl, "Sent JSON array of 2 queries -> Server executed both in a single HTTP request.",
                    "GraphQL serveri bitta HTTP so'rov ichida massiv ko'rinishidagi ko'plab so'rovlarni (Batching) cheklovsiz bajarmoqda (2FA/OTP brute-force xavfi).",
                    "GraphQL serverda query batching limitini o'rnating yoki array batching'ni o'chiring.",
                )
                log_fn(f"  [GRAPHQL-BATCHING] {gurl} -> Array Batching yoqilgan!")

            if discovered_fields:
                fld_list = sorted(discovered_fields)
                db.upsert_finding(
                    project_id, "DEADHAND-Web (GraphQL-Suggest)",
                    f"[CONFIRMED] GraphQL Schema Leaked via Field Suggestions ({gp})",
                    "API Schema Disclosure", "Medium", 5.3,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-209", "A05:2021 - Security Misconfiguration",
                    gurl, f"Reconstructed GraphQL Fields ({len(fld_list)}): {', '.join(fld_list[:18])}",
                    "GraphQL serverida Introspection o'chirilgan bo'lsa ham, 'Did you mean...?' xatolik xabarlari orqali yashirin sxema maydonlari fosh bo'lmoqda.",
                    "Apollo/GraphQL serverda field suggestion xususiyatini production muhitida o'chirib qo'ying.",
                )
                log_fn(f"  [GRAPHQL-SUGGEST] {gurl} -> {len(fld_list)} ta yashirin GraphQL field tiklandi: {', '.join(fld_list[:8])}")
                break
        except Exception:
            pass
    return sorted(discovered_fields)


# 8. DEPENDENCY CONFUSION & UNCLAIMED SCOPED NPM PACKAGE HUNTER

def hunt_dependency_confusion_risks(db, session, project_id: int, js_urls: list[str], base_url: str, log_fn) -> int:
    """
    Extracts scoped (@org/pkg) NPM package names from package.json and JS bundles/sourcemaps,
    and checks registry.npmjs.org for unclaimed (HTTP 404) organization scopes/packages.
    """
    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url, js_urls=js_urls)
    if go_hd is not None:
        return int(go_hd.get("dep_confusion_count") or 0)
    scoped_pkgs: set[str] = set()
    pkg_re = re.compile(r"node_modules/(@[a-z0-9\-_]+/[a-z0-9\-_\.]+)")
    PUBLIC_SAFE_SCOPES = {
        "@babel", "@vue", "@angular", "@react", "@emotion", "@mui", "@fortawesome",
        "@sentry", "@stripe", "@floating-ui", "@popperjs", "@radix-ui", "@tanstack",
        "@reduxjs", "@apollo", "@graphql", "@testing-library", "@types", "@vercel",
        "@next", "@nuxt", "@vite", "@rollup", "@tailwindcss", "@headlessui", "@heroicons",
    }

    for manifest_p in ("/package.json", "/static/package.json", "/assets/package.json"):
        try:
            rm = session.get(urllib.parse.urljoin(base_url, manifest_p), timeout=4.5, verify=False)
            if rm.status_code == 200 and '"dependencies"' in rm.text:
                data = rm.json()
                for sec in ("dependencies", "devDependencies"):
                    for k in (data.get(sec) or {}).keys():
                        if k.startswith("@"):
                            scoped_pkgs.add(k)
        except Exception:
            pass

    for ju in js_urls[:15]:
        try:
            j_txt = fetch_cached_text(session, project_id, ju, timeout=5.0, max_chars=300000)
            if j_txt:
                for p in pkg_re.findall(j_txt):
                    scope_prefix = p.split("/")[0]
                    if scope_prefix not in PUBLIC_SAFE_SCOPES:
                        scoped_pkgs.add(p)
        except Exception:
            pass

    unclaimed = 0
    with _get_unauth_session(session) as ext_sess:
        for pkg in sorted(scoped_pkgs)[:12]:
            scope_prefix = pkg.split("/")[0]
            if scope_prefix in PUBLIC_SAFE_SCOPES:
                continue
            try:
                r_org = ext_sess.get(f"https://www.npmjs.com/org/{scope_prefix.lstrip('@')}", timeout=4.5, allow_redirects=False)
                if r_org.status_code == 200:
                    continue
                r_npm = ext_sess.get(f"https://registry.npmjs.org/{pkg}", timeout=5, allow_redirects=False)
                if r_npm.status_code == 404:
                    unclaimed += 1
                    db.upsert_finding(
                        project_id, "DEADHAND-Web (Dep-Confusion)",
                        f"[CONFIRMED] Unclaimed Private NPM Package ({pkg}) — Dependency Confusion",
                        "Supply-Chain / Dependency Confusion", "Critical", 9.8,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-427", "A08:2021 - Software and Data Integrity Failures",
                        base_url, f"Package '{pkg}' referenced in client bundle returned HTTP 404 on https://registry.npmjs.org/{pkg}",
                        "Loyiha ichida ishlatilgan xususiy (private) NPM paketi ommaviy NPM reestrida band qilinmagan (Dependency Confusion xavfi).",
                        "Ichki paket scope nomini (@org) npmjs.com da rasman band qiling va .npmrc faylida scoped registryni qat'iy belgilang.",
                    )
                    log_fn(f"  [DEPENDENCY-CONFUSION] Ommaviy reestrda bo'sh qolgan paket topildi: {pkg}!")
            except Exception:
                pass
    return unclaimed


# 9. JWT (eyJ...) PASSIVE HARVESTER, CLAIMS DECODER & WEAK-HMAC AUDITOR

DEFAULT_JWT_SECRETS = (
    "secret", "123456", "password", "jwt_secret", "changeme", "admin", "default",
    "supersecret", "mysecret", "key", "private", "dev", "development", "production",
    "laravel", "django-insecure", "uzbekistan", "tashkent", "12345678", "qwerty",
    "your-256-bit-secret", "your-secret-key", "jwt-secret", "jwt-secret-key", "secretkey",
    "secret123", "admin123", "password123", "changeit", "letmein", "welcome", "test",
    "testing", "staging", "local", "localhost", "root", "toor", "master", "guest",
    "token_secret", "auth_secret", "app_secret", "api_secret", "client_secret",
    "session_secret", "cookie_secret", "nextauth_secret", "nextauth", "supabase",
    "super-secret-jwt-token-with-at-least-32-characters-long", "hasura", "strapi",
    "nestjs", "NotSoSecret", "secretKey", "jwtSecret", "mySecretKey", "flask-secret",
    "rails_secret", "spring-boot-secret", "keycloak", "oauth_secret", "sso_secret",
    "hmac_secret", "signing_key", "private_key", "000000", "111111", "123456789",
    "1234567890", "abcdef", "qwerty123", "zaq12wsx", "passw0rd", "P@ssw0rd",
    "internal", "backend", "microservice", "gateway", "service_secret", "jwt123",
    "bearer_secret", "refresh_secret", "access_secret", "webapp", "portal_secret",
)


def _b64url_decode(segment: str) -> bytes:
    rem = len(segment) % 4
    if rem:
        segment += "=" * (4 - rem)
    return base64.urlsafe_b64decode(segment.encode("ascii"))


def harvest_and_audit_jwt_tokens(db, session, project_id: int, apex_domain: str, base_url: str, js_urls: list[str], log_fn) -> int:
    """
    Passively harvests JWT tokens from Set-Cookie headers, HTML, and JS bundles;
    decodes header/payload claims and audits for alg:none, missing exp, or default HMAC secrets.
    """
    jwt_re = re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)\b")
    found_tokens: set[str] = set()

    try:
        r = session.get(base_url, timeout=6, verify=False)
        for hdr_v in r.headers.values():
            for m in jwt_re.findall(hdr_v):
                found_tokens.add(m)
        for m in jwt_re.findall(r.text[:250000]):
            found_tokens.add(m)
    except Exception:
        pass

    for ju in js_urls[:10]:
        try:
            j_txt = fetch_cached_text(session, project_id, ju, timeout=5.0, max_chars=250000)
            if j_txt:
                for m in jwt_re.findall(j_txt):
                    found_tokens.add(m)
        except Exception:
            pass

    brand = apex_domain.split(".")[0].lower()
    candidate_secrets = list(DEFAULT_JWT_SECRETS) + [
        apex_domain, brand, f"{brand}123", f"{brand}_secret", f"{brand}_jwt",
        f"{brand}2024", f"{brand}2025", f"{brand}2026", "jwt", "token", "auth",
        "access_token", "refresh_token", "spring", "nodejs", "express", "fastapi",
    ]

    audited = 0
    for tok in list(found_tokens)[:8]:
        parts = tok.split(".")
        if len(parts) != 3:
            continue
        try:
            hdr = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="ignore"))
            payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="ignore"))
            if not isinstance(hdr, dict) or not isinstance(payload, dict):
                continue
            alg = str(hdr.get("alg", "none"))
            sig_bytes = _b64url_decode(parts[2]) if parts[2] else b""
            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

            matched_secret = ""
            if alg.upper() in ("HS256", "HS384", "HS512") and sig_bytes:
                from core.native_bridge import fast_jwt_hmac_audit
                matched_secret = fast_jwt_hmac_audit(signing_input, sig_bytes, alg, candidate_secrets) or ""

            audited += 1
            claims_keys = ", ".join(list(payload.keys())[:10])
            has_exp = "exp" in payload
            jwk_inject_hdrs = [h for h in ("jwk", "jku", "x5u") if h in hdr]
            sens_claim_keys = [
                str(k) for k in payload.keys()
                if any(sk in str(k).lower() for sk in ("password", "passwd", "secret", "private_key", "api_key", "ssn", "pin_code", "cvv"))
            ]

            if matched_secret or alg.lower() == "none":
                db.upsert_finding(
                    project_id, "DEADHAND-Web (JWT-Auditor)",
                    f"[CONFIRMED] Critical JWT Cryptographic Weakness (alg={alg}" + (f", key='{matched_secret}')" if matched_secret else ")"),
                    "Cryptographic Failures", "Critical", 9.8,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-347", "A02:2021 - Cryptographic Failures",
                    base_url, f"Header: {json.dumps(hdr)} | Claims: [{claims_keys}] | Verified Secret: {matched_secret or 'alg:none'}",
                    "Topilgan JWT token kuchsiz standart kalit (default HMAC secret) yoki 'alg:none' bilan imzolangan — har qanday foydalanuvchi nomidan token yasash (Account Takeover) mumkin.",
                    "JWT imzolash uchun kamida 256-bitli kriptografik tasodifiy kalit yoki RS256/EdDSA asimmetrik kalitlardan foydalaning.",
                    confidence="Confirmed-PoC (QoD: 99%)",
                )
                log_fn(f"  [JWT-WEAK-SECRET] {base_url} -> JWT kaliti aniqlandi: '{matched_secret or 'alg:none'}'!")
            elif jwk_inject_hdrs or sens_claim_keys:
                sev_j = "High"
                cvss_j = 8.1 if jwk_inject_hdrs else 7.5
                cwe_j = "CWE-347" if jwk_inject_hdrs else "CWE-312"
                db.upsert_finding(
                    project_id, "DEADHAND-Web (JWT-Auditor)",
                    f"JWT Header Key-Injection / Sensitive Claim Risk ({','.join(jwk_inject_hdrs or sens_claim_keys)})",
                    "Cryptographic / Token Posture", sev_j, cvss_j,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cwe_j, "A02:2021 - Cryptographic Failures",
                    base_url, f"Header: {json.dumps(hdr)} | Sensitive Claims: {sens_claim_keys} | Dynamic Key Headers: {jwk_inject_hdrs}",
                    "JWT token sarlavhasida tashqi/ichki kalit ko'rsatkichi (`jwk`/`jku`/`x5u`) yoki shifrlanmagan Base64 payload ichida sezgir maydonlar aniqlandi.",
                    "JWT tekshiruvida sarlavhadagi `jwk`/`jku`/`x5u` ni rad etib serverdagi statik JWKS dan foydalaning va sezgir maydonlarni JWS ichida saqlamang.",
                    confidence="Protocol-Verified (QoD: 90%)",
                )
            else:
                risky_hdrs = [h for h in ("kid",) if h in hdr]
                if not has_exp or risky_hdrs:
                    db.upsert_finding(
                        project_id, "DEADHAND-Web (JWT-Auditor)",
                        f"Discovered JWT Token Structure (alg={alg}, exp={'Yes' if has_exp else 'MISSING'})" + (f" [Headers: {','.join(risky_hdrs)}]" if risky_hdrs else ""),
                        "Authentication Intelligence", "Medium", 5.3,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-613", "A07:2021 - Identification and Authentication Failures",
                        base_url, f"Header: {json.dumps(hdr)} | Payload Keys: [{claims_keys}]",
                        "Sayt/JS ichida JWT token topildi va dekod qilindi." + (" Tokenda 'exp' (muddati tugash) maydoni yo'q!" if not has_exp else "") + (f" Dinamik kalit sarlavhalari mavjud: {risky_hdrs}" if risky_hdrs else ""),
                        "JWT tokenlarda qisqa yashash muddati ('exp') belgilang va jku/x5u/kid sarlavhalarini qat'iy oq ro'yxatdan o'tkazing.",
                    )
                else:
                    db.log_task(
                        project_id,
                        "DEADHAND-Intel",
                        "jwt_structure",
                        "COMPLETED",
                        base_url,
                        f"JWT Structure (alg={alg}, exp=Yes, keys=[{claims_keys}])",
                    )
        except Exception:
            pass
    return audited


# 10. SECOND-ORDER <SCRIPT SRC> NXDOMAIN TAKEOVER & BROKEN LINK HIJACKING

def _persist_missing_sri_scripts(db, project_id: int, base_url: str, missing_sri_urls: list[str]) -> int:
    if not missing_sri_urls:
        return 0
    sri_sig = ",".join(sorted(urllib.parse.urlparse(u).hostname or u for u in missing_sri_urls[:6]))
    with _DEDUP_LOCK:
        seen_sri = _SEEN_SRI_BY_PROJ.setdefault(project_id, set())
        is_new_sri = sri_sig not in seen_sri
        if is_new_sri:
            seen_sri.add(sri_sig)
    if not is_new_sri:
        return 0
    db.upsert_finding(
        project_id, "DEADHAND-Web",
        f"External Third-Party Scripts Without Subresource Integrity ({len(missing_sri_urls)} scripts)",
        "Software and Data Integrity Failures", "Low", 3.7,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "CWE-353", "A08:2021 - Software and Data Integrity Failures",
        base_url, f"Missing integrity='sha384-...' on: {', '.join(missing_sri_urls[:4])}",
        "Sahifada tashqi domenlardan yuklanayotgan JavaScript kutubxonalarida Subresource Integrity (SRI) kriptografik xeshi ko'rsatilmagan.",
        "Tashqi `<script>` teglariga `integrity=\"sha384-...\" crossorigin=\"anonymous\"` atributlarini qo'shing.",
        confidence="High (QoD: 90%)",
    )
    return 1


def hunt_broken_external_links_and_script_hijack(db, session, project_id: int, base_url: str, log_fn) -> int:
    """
    Audits external <script src="https://..."> domains for NXDOMAIN
    and external GitHub / Telegram links for unregistered handles.
    """
    go_hd = _ensure_go_web_suite_host_data(db, session, project_id, base_url)
    if go_hd is not None:
        sri_added = _persist_missing_sri_scripts(
            db, project_id, base_url, [str(u) for u in (go_hd.get("missing_sri_scripts") or []) if u],
        )
        return int(go_hd.get("broken_links_count") or 0) + sri_added
    ext_script_hosts: dict[str, str] = {}
    gh_links: set[str] = set()
    tg_handles: set[str] = set()
    missing_sri_urls: list[str] = []
    dynamic_analytics_hosts = (
        "googletagmanager.com", "google-analytics.com", "mc.yandex.ru", "yandex.ru",
        "yastatic.net", "google.com", "gstatic.com", "connect.facebook.net",
        "doubleclick.net", "cloudflareinsights.com", "hotjar.com",
    )

    try:
        r = session.get(base_url, timeout=6, verify=False)
        if r.status_code != 200:
            return 0
        surf_ext = fast_rust_extract_html_surface(r.text[:80000])
        base_host = (urllib.parse.urlparse(base_url).hostname or "").lower()

        for sc in surf_ext.get("scripts") or []:
            if not isinstance(sc, dict) or not str(sc.get("src") or "").strip():
                continue
            full_s = urllib.parse.urljoin(base_url, str(sc["src"]).strip())
            shost = (urllib.parse.urlparse(full_s).hostname or "").lower()
            if shost and shost != base_host and "." in shost:
                ext_script_hosts[shost] = full_s
                if not str(sc.get("integrity") or "").strip() and not any(shost == dh or shost.endswith("." + dh) for dh in dynamic_analytics_hosts):
                    if full_s not in missing_sri_urls:
                        missing_sri_urls.append(full_s)

        if missing_sri_urls:
            sri_sig = ",".join(sorted(urllib.parse.urlparse(u).hostname or u for u in missing_sri_urls[:6]))
            with _DEDUP_LOCK:
                seen_sri = _SEEN_SRI_BY_PROJ.setdefault(project_id, set())
                is_new_sri = sri_sig not in seen_sri
                if is_new_sri:
                    seen_sri.add(sri_sig)
            if is_new_sri:
                db.upsert_finding(
                    project_id, "DEADHAND-Web",
                    f"External Third-Party Scripts Without Subresource Integrity ({len(missing_sri_urls)} scripts)",
                    "Software and Data Integrity Failures", "Low", 3.7,
                    "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "CWE-353", "A08:2021 - Software and Data Integrity Failures",
                    base_url, f"Missing integrity='sha384-...' on: {', '.join(missing_sri_urls[:4])}",
                    "Sahifada tashqi domenlardan yuklanayotgan JavaScript kutubxonalarida Subresource Integrity (SRI) kriptografik xeshi ko'rsatilmagan.",
                    "Tashqi `<script>` teglariga `integrity=\"sha384-...\" crossorigin=\"anonymous\"` atributlarini qo'shing.",
                    confidence="High (QoD: 90%)",
                )

        for a in surf_ext.get("anchors") or []:
            if not isinstance(a, dict) or str(a.get("tag") or "") != "a":
                continue
            href = str(a.get("href") or "").strip()
            m_gh = re.match(r"https?://(?:www\.)?github\.com/([a-zA-Z0-9\-_]+)(?:/([a-zA-Z0-9\-_\.]+))?", href)
            if m_gh and m_gh.group(1).lower() not in ("features", "pricing", "login", "join", "about", "security", "orgs"):
                gh_links.add(f"https://github.com/{m_gh.group(1)}")
            m_tg = re.match(r"https?://(?:t\.me|telegram\.me)/([a-zA-Z0-9_]{5,32})", href)
            if m_tg and m_tg.group(1).lower() not in ("share", "joinchat", "addstickers", "iv", "proxy"):
                tg_handles.add(m_tg.group(1))
    except Exception:
        return 0

    issues = 0
    px_dict = getattr(session, "proxies", None)
    has_px_ext = bool(px_dict)
    if not has_px_ext and ext_script_hosts:
        cand_sh = list(ext_script_hosts.items())[:15]
        dns_rep = fast_go_query_dns_batch(
            [{"target": sh, "qtype": "A"} for sh, _ in cand_sh],
            timeout_ms=2200,
        )
        nx_hosts = {
            str(it.get("target") or "").lower()
            for it in (dns_rep.get("results") or [])
            if isinstance(it, dict) and bool(it.get("nxdomain"))
        }
        for shost, s_url in cand_sh:
            if shost.lower() in nx_hosts:
                issues += 1
                db.upsert_finding(
                    project_id, "DEADHAND-Web (Script-Hijack)",
                    f"[CONFIRMED] Second-Order Script Domain Takeover — NXDOMAIN ({shost})",
                    "Second-Order Domain Takeover / Stored XSS", "Critical", 9.6,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", "CWE-829",
                    "A08:2021 - Software and Data Integrity Failures",
                    base_url, f"External script <script src='{s_url}'> points to unregistered/expired domain '{shost}' (DNS NXDOMAIN)",
                    "Sahifaga ulangan tashqi JavaScript faylining domeni muddati tugagan (NXDOMAIN) — ushbu domenni sotib olib, butun saytda Stored XSS bajarish mumkin.",
                    "Eskirgan tashqi <script> teglarini darhol olib tashlang va Subresource Integrity (SRI) xeshlaridan foydalaning.",
                )
                log_fn(f"  [SECOND-ORDER-TAKEOVER] <script src='{s_url}'> domeni NXDOMAIN qaytaruvda ({shost})!")

    with _get_unauth_session(session) as ext_sess:
        # 2. Check GitHub org/user links for 404
        for gh_u in list(gh_links)[:6]:
            try:
                rg = ext_sess.get(gh_u, timeout=4.5, allow_redirects=False)
                if rg.status_code == 404:
                    issues += 1
                    db.upsert_finding(
                        project_id, "DEADHAND-Web (Broken-Link)",
                        f"[CONFIRMED] Unclaimed GitHub Organization/Account Link ({gh_u})",
                        "Broken Link Hijacking", "High", 7.1,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N", "CWE-350", "A05:2021 - Security Misconfiguration",
                        base_url, f"Link on page points to HTTP 404 GitHub profile: {gh_u}",
                        "Rasmiy saytda ko'rsatilgan GitHub havolasi bo'sh (404) — uni begona shaxs ro'yxatdan o'tkazib, kompaniya nomidan zararli kod tarqatishi mumkin.",
                        "Saytdagi eskirgan GitHub havolasini yangilang yoki tegishli username'ni band qiling.",
                    )
                    log_fn(f"  [BROKEN-GITHUB-LINK] {gh_u} bo'sh (HTTP 404)!")
            except Exception:
                pass

        # 3. Check Telegram t.me/<handle> links for unclaimed usernames
        for tg_h in list(tg_handles)[:6]:
            try:
                rt = ext_sess.get(f"https://t.me/{tg_h}", timeout=4.5, allow_redirects=False)
                if rt.status_code == 200 and "tgme_page_extra" not in rt.text and "tgme_page_title" not in rt.text:
                    issues += 1
                    db.upsert_finding(
                        project_id, "DEADHAND-Web (Broken-Link)",
                        f"[CONFIRMED] Unclaimed Telegram Handle Linked on Site (@{tg_h})",
                        "Broken Link / Social Hijacking", "Medium", 6.5,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N", "CWE-350", "A05:2021 - Security Misconfiguration",
                        base_url, f"Telegram link https://t.me/{tg_h} has no active profile/channel (unclaimed username)",
                        "Saytda ko'rsatilgan rasmiy Telegram havolasi (@username) bo'sh qolgan — uni begona shaxs band qilib fishing uchun ishlatishi mumkin.",
                        "Saytdagi Telegram havolasini yangilang yoki @username ni darhol band qiling.",
                    )
                    log_fn(f"  [UNCLAIMED-TELEGRAM] https://t.me/{tg_h} bo'sh qolgan!")
            except Exception:
                pass

    return issues


def run_active_web_suite(agent, project_id: int, apex_domain: str, base_url: str, js_urls: list[str], log_fn) -> None:
    """
    Executes active web surface, API schema, SourceMap, and client-side security modules on a live target.
    """
    from core.plugin_runner import ScanPhase, run_plugin_safely

    log_fn(f"  [Active-Web-Suite] {base_url} ustida 10 ta veb va API tahlil moduli ishga tushirildi...")
    db = agent.db
    session = agent.session

    suite_lock = getattr(agent, "_apex_suite_lock", None) or _DEDUP_LOCK
    with suite_lock:
        ran_apex = getattr(agent, "_ran_apex_suites", None)
        if ran_apex is None:
            agent._ran_apex_suites = {}
            ran_apex = agent._ran_apex_suites
        proj_done = ran_apex.setdefault(project_id, set())
        run_mc = "multicloud_enum" not in proj_done
        if run_mc:
            proj_done.add("multicloud_enum")

    rust_map_urls = sorted((getattr(agent, "_rust_sourcemaps_by_proj", None) or {}).get(project_id, set()))
    run_plugin_safely(db, project_id, "aw_favicon_mmh3", fingerprint_favicon_hash_and_tech, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "aw_sourcemaps", unpack_js_sourcemaps, db, session, project_id, js_urls, base_url, log_fn, rust_map_urls, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "aw_proxy_acl", audit_reverse_proxy_acl_misconfigs, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "aw_hidden_params", mine_hidden_query_parameters, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "aw_websocket_cswsh", audit_websocket_endpoints_and_cswsh, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    if run_mc:
        run_plugin_safely(db, project_id, "aw_multicloud", enumerate_multicloud_and_containers, db, session, project_id, apex_domain, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "aw_graphql_suggest", introspect_graphql_field_suggestions, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "aw_dep_confusion", hunt_dependency_confusion_risks, db, session, project_id, js_urls, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "aw_jwt_audit", harvest_and_audit_jwt_tokens, db, session, project_id, apex_domain, base_url, js_urls, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "aw_broken_links", hunt_broken_external_links_and_script_hijack, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    db.log_task(project_id, "DEADHAND-Web", "active_web_suite", "COMPLETED", f"active_web_suite {base_url}", f"Executed 10 web/API modules on {base_url} ({len(js_urls)} JS bundles)")




