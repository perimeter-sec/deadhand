import concurrent.futures
import csv
import datetime
import json
import re
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path
import requests


# --- , ISP, SUBNET (/24) & GEOLOCATION MAPPER ---
def enrich_asn_and_isp_intel(db, project_id: int, log_fn, session: requests.Session | None = None):
    from agents import recon_stage12_native

    _ = session
    recon_stage12_native.enrich_asn_and_isp_intel_offline(db, project_id, log_fn)


def _get_session_proxy_url(obj) -> str:
    sess = getattr(obj, "session", obj)
    px = getattr(sess, "proxies", None) if sess is not None else None
    if isinstance(px, dict):
        return str(px.get("https") or px.get("http") or "").strip()
    return ""


def _verify_proxy_fail_closed(proxy_url: str) -> bool:
    raw = (proxy_url or "").strip()
    if not raw:
        return True
    if not raw.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
        return False
    p = urllib.parse.urlparse(raw)
    host = (p.hostname or "").strip()
    port = int(p.port or (443 if (p.scheme or "").lower() == "https" else (1080 if (p.scheme or "").lower().startswith("socks") else 80)))
    if not host or not (1 <= port <= 65535):
        return False
    try:
        conn = socket.create_connection((host, port), timeout=1.5)
        conn.close()
        return True
    except OSError:
        return False


def _offline_aggregate_cidrs(ips: list[str]) -> list[str]:
    import ipaddress
    nets = []
    for raw_ip in ips:
        s = str(raw_ip or "").strip()
        if not s:
            continue
        try:
            if "/" in s:
                net_obj = ipaddress.ip_network(s, strict=False)
                if isinstance(net_obj, ipaddress.IPv4Network):
                    nets.append(net_obj)
            else:
                ip_obj = ipaddress.ip_address(s)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    nets.append(ipaddress.ip_network(f"{ip_obj}/24", strict=False))
        except ValueError:
            continue
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def _select_readonly_nse_scripts(open_ports: set[int]) -> str:
    scripts: list[str] = ["banner"]
    if open_ports & {80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9443, 10000}:
        scripts.extend(["http-title", "http-headers", "http-methods"])
    if open_ports & {443, 465, 636, 993, 995, 8443, 9443}:
        scripts.append("ssl-cert")
    if 21 in open_ports:
        scripts.append("ftp-anon")
    if 22 in open_ports:
        scripts.extend(["ssh2-enum-algos", "ssh-hostkey"])
    if open_ports & {139, 445}:
        scripts.extend(["smb-os-discovery", "smb-protocols", "smb2-security-mode"])
    if 53 in open_ports:
        scripts.append("dns-nsid")
    if 6379 in open_ports:
        scripts.append("redis-info")
    if 27017 in open_ports:
        scripts.append("mongodb-info")
    return ",".join(dict.fromkeys(scripts))


# --- /TLS DEEP CERTIFICATE & EXPIRY AUDITOR ---
def audit_ssl_certificates_deep(db, project_id: int, log_fn, session: requests.Session | None = None):
    import threading
    from core.scope_guard import ScopeGuard

    bundle = db.get_project_bundle(project_id)
    https_urls = [s["url"] for s in bundle.get("http_services", []) if s["url"].startswith("https://")]
    if not https_urls:
        return

    proxy_u = _get_session_proxy_url(session)
    log_fn(f"[SPECTRE SSL/TLS Auditor] {len(https_urls[:20])} ta HTTPS servisda sertifikat muddati va imzosi tekshirilmoqda...")
    tls_lock = threading.Lock()
    mismatch_items: list[tuple[str, str, str]] = []
    expired_items: list[tuple[str, str, str]] = []
    expiring_soon_items: list[tuple[str, str, str]] = []
    weak_tls_items: list[tuple[str, str, str]] = []

    def inspect_cert(url: str):
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        port = parsed.port or 443
        if not host:
            return
        if proxy_u:
            try:
                from core.native_bridge import fast_go_recon_dns
                go_tls = fast_go_recon_dns(
                    {
                        "apex_domain": "",
                        "known_ips": [f"{ScopeGuard.format_url_host(host)}:{port}"],
                        "sni_host": host,
                        "proxy_url": proxy_u,
                        "enable_tls_inspect": True,
                        "timeout_ms": 2800,
                    },
                    timeout_s=6.5,
                )
                for nd_t in (go_tls or {}).get("resolved_domains") or []:
                    tc = nd_t.get("tls_cert") or {}
                    na_iso = str(tc.get("not_after") or "").strip()
                    if na_iso:
                        exp_dt = datetime.datetime.fromisoformat(na_iso.replace("Z", "+00:00"))
                        days_left = int((exp_dt.timestamp() - time.time()) // 86400)
                        if days_left < 0:
                            with tls_lock:
                                expired_items.append((f"{host}:{port}", url, f"Expired on {na_iso} ({abs(days_left)}d ago)"))
                        elif days_left <= 14:
                            with tls_lock:
                                expiring_soon_items.append((f"{host}:{port}", url, f"Expires in {days_left}d ({na_iso})"))
            except Exception:
                pass
            return
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=4.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    tls_ver = ssock.version() or ""
                    cipher_info = ssock.cipher() or ("", "", 256)
                    c_name, _, c_bits = cipher_info[0], cipher_info[1], int(cipher_info[2] or 256)
                    not_after_str = cert.get("notAfter", "")
                    if not_after_str:
                        exp_epoch = ssl.cert_time_to_seconds(not_after_str)
                        days_left = int((exp_epoch - time.time()) // 86400)
                        if days_left < 0:
                            with tls_lock:
                                expired_items.append((f"{host}:{port}", url, f"Expired on {not_after_str} ({abs(days_left)}d ago)"))
                        elif days_left <= 14:
                            with tls_lock:
                                expiring_soon_items.append((f"{host}:{port}", url, f"Expires in {days_left}d ({not_after_str})"))
                    if tls_ver in ("TLSv1", "TLSv1.1", "SSLv3") or c_bits < 128 or any(wc in c_name.upper() for wc in ("RC4", "3DES", "DES-", "NULL", "EXPORT", "MD5")):
                        with tls_lock:
                            weak_tls_items.append((f"{host}:{port}", url, f"{tls_ver} / {c_name} ({c_bits}-bit)"))
        except ssl.SSLCertVerificationError as ssl_err:
            err_msg = str(ssl_err)
            with tls_lock:
                mismatch_items.append((f"{host}:{port}", url, err_msg[:140]))
            log_fn(f"  [TLS-ALERT] {url} -> {err_msg[:90]}")
        except Exception:
            pass

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futs = [ex.submit(inspect_cert, u) for u in https_urls[:20]]
    concurrent.futures.wait(futs, timeout=8.0)
    ex.shutdown(wait=False, cancel_futures=True)

    if expired_items:
        lbl = expired_items[0][0] if len(expired_items) == 1 else f"{len(expired_items)} HTTPS Hosts"
        ev = " | ".join(f"{hp}: {msg}" for hp, _, msg in expired_items[:8])
        db.upsert_finding(
            project_id, "SPECTRE-TLS-Audit", f"Expired SSL/TLS Certificate ({lbl})",
            "Cryptographic Failure (TLS)", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-298", "A02:2021 - Cryptographic Failures", expired_items[0][1],
            ev, "Serverning SSL/TLS sertifikati muddati tugagan.",
            "Let's Encrypt yoki CA orqali SSL sertifikatni yangilang.",
        )
    if weak_tls_items:
        lbl = weak_tls_items[0][0] if len(weak_tls_items) == 1 else f"{len(weak_tls_items)} HTTPS Hosts"
        ev = " | ".join(f"{hp} ({msg})" for hp, _, msg in weak_tls_items[:8])
        db.upsert_finding(
            project_id, "SPECTRE-TLS-Audit", f"Deprecated TLS Protocol Enabled ({lbl})",
            "Cryptographic Failure (TLS)", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-326", "A02:2021 - Cryptographic Failures", weak_tls_items[0][1],
            ev, "Eskirgan TLS protokoli yoqilgan.",
            "Faqat TLSv1.2 va TLSv1.3 protokollariga ruxsat bering.",
        )
    if expiring_soon_items:
        lbl = expiring_soon_items[0][0] if len(expiring_soon_items) == 1 else f"{len(expiring_soon_items)} HTTPS Hosts"
        ev = " | ".join(f"{hp}: {msg}" for hp, _, msg in expiring_soon_items[:8])
        db.upsert_finding(
            project_id, "SPECTRE-TLS-Audit", f"SSL/TLS Certificate Expiring Within 14 Days ({lbl})",
            "Certificate Lifecycle Warning", "Low", 3.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            "CWE-298", "A02:2021 - Cryptographic Failures", expiring_soon_items[0][1],
            ev, "SSL/TLS sertifikatining amal qilish muddati 14 kundan kam qolgan.",
            "ACME / Certbot avto-yangilanish xizmatini tekshiring va sertifikatni oldindan yangilang.",
        )
    if mismatch_items:
        lbl = mismatch_items[0][0] if len(mismatch_items) == 1 else f"{len(mismatch_items)} Subdomains"
        hosts_sample = ", ".join(hp for hp, _, _ in mismatch_items[:8])
        db.upsert_finding(
            project_id, "SPECTRE-TLS-Audit", f"Untrusted / Self-Signed / Mismatched SSL Certificate ({lbl})",
            "Cryptographic / Certificate Misconfiguration", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-295", "A02:2021 - Cryptographic Failures", mismatch_items[0][1],
            f"Affected Hosts ({len(mismatch_items)}): {hosts_sample} | Sample Error: {mismatch_items[0][2]}",
            "Serverda o'z-o'ziga imzolangan (Self-Signed), muddati o'tgan yoki boshqa domenga tegishli SSL sertifikat o'rnatilgan.",
            "Rasmiy CA tomonidan imzolangan va barcha subdomenlarni (SAN) qamrab oluvchi sertifikat o'rnating.",
        )


# Multi-format artifact exporter (Burp Scope, Live URLs, CSV, Full JSON)
def export_project_artifacts(db, project_id: int, reports_dir: str | Path | None = None) -> dict:
    from core.models import resolve_writable_runtime_dir
    default_out = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent) / "reports"
    out_dir = Path(reports_dir) if reports_dir else default_out
    out_dir.mkdir(parents=True, exist_ok=True)
    b = db.get_project_bundle(project_id)
    domains = b.get("domains", [])
    http_svcs = b.get("http_services", [])
    findings = b.get("findings", [])

    subs_path = out_dir / f"project_{project_id}_subdomains.txt"
    subs_path.write_text("\n".join(sorted({d["domain"] for d in domains})), encoding="utf-8")

    urls_path = out_dir / f"project_{project_id}_live_urls.txt"
    urls_path.write_text("\n".join(sorted({s["url"] for s in http_svcs})), encoding="utf-8")

    burp_inc = [{"enabled": True, "file": "^/.*", "host": "^" + re.escape(str(d["domain"])) + "$", "protocol": "any"} for d in domains]
    burp_scope = {"target": {"scope": {"advanced_mode": True, "exclude": [], "include": burp_inc}}}
    burp_path = out_dir / f"project_{project_id}_burp_scope.json"
    burp_path.write_text(json.dumps(burp_scope, indent=2), encoding="utf-8")

    def _csv_cell(val: object) -> object:
        if isinstance(val, (int, float)):
            return val
        s = str(val if val is not None else "")
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    csv_path = out_dir / f"project_{project_id}_findings.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f_csv:
        writer = csv.writer(f_csv)
        writer.writerow(["ID", "Severity", "CVSS", "Confidence_QoD", "Title", "Category", "CWE", "OWASP", "Asset", "Evidence", "Remediation", "Triage"])
        for f in findings:
            writer.writerow([
                f["id"],
                _csv_cell(f["severity"]),
                f["cvss_score"],
                _csv_cell(f.get("confidence", "")),
                _csv_cell(f["title"]),
                _csv_cell(f["category"]),
                _csv_cell(f["cwe"]),
                _csv_cell(f["owasp"]),
                _csv_cell(f["asset"]),
                _csv_cell(f["evidence"]),
                _csv_cell(f["remediation"]),
                _csv_cell(f["triage_status"]),
            ])

    json_path = out_dir / f"project_{project_id}_full_export.json"
    json_path.write_text(json.dumps(b, indent=2, ensure_ascii=False), encoding="utf-8")

    from core.compliance_exporter import export_compliance_suite
    comp_paths = export_compliance_suite(b, out_dir, project_id)

    return {
        "subdomains_txt": str(subs_path),
        "live_urls_txt": str(urls_path),
        "burp_scope_json": str(burp_path),
        "findings_csv": str(csv_path),
        "full_json": str(json_path),
        "sarif_json": comp_paths["sarif_json"],
        "cyclonedx_sbom_json": comp_paths["cyclonedx_sbom_json"],
        "junit_xml": comp_paths["junit_xml"],
        "compliance_matrix_json": comp_paths["compliance_matrix_json"],
    }


# --- -APP HTTP REQUEST/RESPONSE INSPECTOR (FULL INTERACTIVE REPEATER) ---
def send_repeater_request(
    method: str,
    url: str,
    auth_header: str = "",
    proxy_url: str = "",
    custom_headers_raw: str = "",
    req_body: str = "",
    scope=None,
    verify_tls: bool = True,
    vhost_ip_map: dict[str, str] | None = None,
) -> str:
    import ipaddress
    import threading
    from agents.recon_agent import (
        _ACTIVE_VHOST_SCOPE,
        _SCOPED_VHOST_MAPS,
        _VHOST_MAP_LOCK,
        _lookup_scoped_vhost_ip,
        set_virtual_host_scope,
    )
    from core.http_engine import RateLimitedHttpEngine, is_unsafe_redirect_target
    from core.nvt_declarative_engine import _is_safe_readonly_step_py
    from core.scope_guard import ScopeGuard

    m_up = (method or "GET").strip().upper()
    if m_up not in ("GET", "HEAD", "OPTIONS", "POST") or (
        m_up == "POST" and req_body and not _is_safe_readonly_step_py("POST", "/", req_body)
    ):
        return f"[READ-ONLY-GUARD] Mutating HTTP verb or payload ({m_up}) blocked by SPECTRE defensive read-only policy."

    clean_url = (url or "").strip()
    host = ScopeGuard.extract_host(clean_url)
    if not host or not clean_url.lower().startswith(("http://", "https://")):
        return "[HTTP REPEATER BLOCKED] Noto'g'ri yoki xavfsizlik talablariga zid URL manzili."
    if scope is not None and scope.in_scope and not scope.is_in_scope(clean_url)[0]:
        return f"[HTTP REPEATER SCOPE BLOCK] '{host}' joriy loyiha In-Scope ro'yxatiga kirmaydi."

    px_u = (proxy_url or "").strip()
    if px_u:
        px_p = urllib.parse.urlparse(px_u)
        if (px_p.scheme or "").lower() not in ("http", "https", "socks5", "socks5h") or not (px_p.hostname or "").strip():
            return f"[PROXY-FAIL-CLOSED] Noto'g'ri proksi manzili: {px_u}"
        if not _verify_proxy_fail_closed(px_u):
            return f"[PROXY-FAIL-CLOSED] Proksi ulanib bo'lmadi: {px_u}"

    eff_scope = scope if scope is not None else ScopeGuard("", "")
    host_l = host.lower().strip("[]")
    mapped_ip = ""
    if vhost_ip_map:
        mapped_ip = str(vhost_ip_map.get(host_l) or vhost_ip_map.get(host) or "").strip().strip("[]")
    if not mapped_ip:
        mapped_ip = _lookup_scoped_vhost_ip(host_l)
    is_ip_lit = True
    try:
        ipaddress.ip_address(host_l)
    except ValueError:
        is_ip_lit = False

    pinned_ip = ""
    if not px_u and not is_ip_lit and mapped_ip:
        try:
            eff_scope._resolved_ip_cache[host_l] = [ipaddress.ip_address(mapped_ip)]
            pinned_ip = mapped_ip
        except ValueError:
            return f"[HTTP REPEATER BLOCKED] Noto'g'ri vhost IP xaritasi: {mapped_ip}"

    if is_unsafe_redirect_target(clean_url, eff_scope, proxy_active=bool(px_u)):
        return f"[HTTP REPEATER BLOCKED] Ichki/loopback/metadata manziliga ({host}) ruxsatsiz ulanish bloklandi."

    if not px_u and not is_ip_lit and not pinned_ip:
        res_ips = eff_scope._resolved_ip_cache.get(host_l) or eff_scope._resolve_host_ips(host_l)
        if not res_ips:
            return f"[HTTP REPEATER ERROR] DNS aniqlanmadi: {host}"
        pinned_ip = str(res_ips[0])

    headers = {"User-Agent": "SPECTRE-Studio-Repeater/10.1", "Accept": "*/*"}
    if auth_header.strip():
        if ":" in auth_header:
            k, v = auth_header.split(":", 1)
            headers[k.strip()] = v.strip()
        elif auth_header.strip().lower().startswith(("bearer ", "basic ")):
            headers["Authorization"] = auth_header.strip()
        else:
            headers["Cookie"] = auth_header.strip()

    for line in (custom_headers_raw or "").splitlines():
        if ":" in line:
            hk, hv = line.split(":", 1)
            headers[hk.strip()] = hv.strip()

    body_data = req_body.encode("utf-8") if req_body and m_up == "POST" else None
    if body_data and "Content-Type" not in headers and req_body.lstrip().startswith(("{", "[")):
        headers["Content-Type"] = "application/json"

    sess = requests.Session()
    if px_u:
        sess.proxies.update({"http": px_u, "https": px_u})
    eng = RateLimitedHttpEngine(
        session=sess,
        scope=(scope if (scope is not None and scope.in_scope) else None),
        max_response_bytes=262144,
    )
    rep_scope_id = f"repeater_{threading.get_ident()}_{time.monotonic_ns()}"
    tok = None
    try:
        if pinned_ip:
            with _VHOST_MAP_LOCK:
                _SCOPED_VHOST_MAPS[rep_scope_id] = {host_l: pinned_ip}
            tok = set_virtual_host_scope(rep_scope_id)
        t0 = datetime.datetime.now()
        r = eng.request(
            m_up,
            clean_url,
            headers=headers,
            data=body_data,
            timeout=(4.0, 8.0),
            verify=verify_tls,
            allow_redirects=False,
            max_bytes=262144,
        )
        body_bytes = bytes(r.content or b"")[:262144]
        elapsed_ms = int((datetime.datetime.now() - t0).total_seconds() * 1000)
        hdr_lines = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
        body_text = body_bytes.decode("utf-8", errors="ignore")
        try:
            body_text = json.dumps(json.loads(body_text), indent=2, ensure_ascii=False)
        except Exception:
            pass
        return (
            f"--- SPECTRE INTERACTIVE REPEATER ({elapsed_ms} ms) ---\n"
            f"> REQUEST: {m_up} {clean_url}\n"
            f"< STATUS : HTTP/1.1 {r.status_code} {r.reason}\n"
            f"{hdr_lines}\n\n"
            f"--- RESPONSE BODY ({len(body_bytes)} bytes) ---\n"
            f"{body_text[:5000]}"
        )
    except Exception as e:
        return f"[HTTP REPEATER ERROR] So'rov yuborishda xatolik: {e}"
    finally:
        if tok is not None:
            _ACTIVE_VHOST_SCOPE.reset(tok)
        if pinned_ip:
            with _VHOST_MAP_LOCK:
                _SCOPED_VHOST_MAPS.pop(rep_scope_id, None)
        sess.close()


def _parse_role_auth_header(raw_auth: str) -> dict[str, str]:
    s = (raw_auth or "").strip()
    if not s:
        return {}
    if ":" in s:
        k, v = s.split(":", 1)
        return {k.strip(): v.strip()} if k.strip() else {}
    if s.lower().startswith(("bearer ", "basic ")):
        return {"Authorization": s}
    return {"Cookie": s}


def _reverify_local_file_finding(f_obj: dict, proj: dict) -> tuple[bool, str, str]:
    from core import cicd_workflow_auditor as _cicd, iac_auditor as _iac, sast_ast_engine as _sast, sca_engine as _sca
    from core.http_engine import get_project_js_cache_dir
    from core.models import walk_safe_repo_files
    from core.native_bridge import (
        fast_go_catalog_artifacts_sca,
        fast_rust_analyze_cross_file_sast,
        fast_rust_sast_polyglot,
    )

    cwe = str(f_obj.get("cwe") or "").strip().upper()
    cur_st = str(f_obj.get("triage_status") or "Verified")
    agent_s = str(f_obj.get("agent") or "")
    title = str(f_obj.get("title") or "")
    evid = str(f_obj.get("evidence") or "")
    pid = int(f_obj.get("project_id") or proj.get("id") or 0)
    f_cves = {
        m.upper()
        for m in re.findall(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[A-Za-z0-9\-]{10,})\b", f"{title} {evid}", re.I)
    }

    full_asset = str(f_obj.get("asset") or "").strip()
    if "js bundles" in full_asset.lower() and pid > 0:
        js_cache = get_project_js_cache_dir(pid)
        sm_dir = js_cache.parent.parent / "sourcemaps" / f"project_{pid}"
        if not js_cache.is_dir() and not sm_dir.is_dir():
            return False, cur_st, "Project JS bundle cache not accessible — status unchanged"
        js_deps: list[tuple[str, str, str]] = []
        if js_cache.is_dir() and not js_cache.is_symlink():
            for jf in sorted(list(js_cache.glob("*.js")) + list(js_cache.glob("*.cache")))[:35]:
                if not jf.is_symlink():
                    js_deps.extend(_sca.extract_js_bundle_libraries(jf.read_text(encoding="utf-8", errors="ignore")[:4194304]))
        if sm_dir.is_dir() and not sm_dir.is_symlink():
            js_deps.extend(_sca.extract_sourcemap_tree_dependencies(sm_dir))
        advs_js = _sca.match_dependencies_advisories(list(dict.fromkeys(js_deps)), allow_online_osv=False)
        adv_cves_js = {str(cv).upper() for ad in advs_js if isinstance(ad, dict) for cv in (ad.get("cves") or [])}
        if advs_js and (not f_cves or (f_cves & adv_cves_js)):
            return True, "Verified", "Local JS bundle SCA verifier: vulnerable library still present"
        return True, "Remediated", "Local JS bundle SCA verifier: vulnerable library resolved"

    clean_asset = re.sub(r"\s*\(\+\d+[^)]*\)\s*$", "", full_asset).strip()
    fp_str = clean_asset.rsplit(":", 1)[0] if (":" in clean_asset and clean_asset.rsplit(":", 1)[1].isdigit()) else clean_asset
    p_loc = Path(fp_str)
    if not p_loc.exists() and proj.get("source_code_path"):
        root_s = str(proj.get("source_code_path") or "").splitlines()[0].strip()
        if root_s:
            try:
                p_loc = Path(root_s).resolve() / fp_str
            except OSError:
                p_loc = Path(root_s) / fp_str
    if not p_loc.exists() or p_loc.is_symlink():
        return False, cur_st, f"Local file not accessible ({fp_str}) — status unchanged"

    if p_loc.is_dir():
        art_rep_d = fast_go_catalog_artifacts_sca([str(p_loc)], include_node_modules=True, include_site_packages=True)
        dir_deps = [
            (str(d["ecosystem"]), str(d["package"]), str(d["version"]))
            for d in (art_rep_d.get("dependencies") or [])
            if isinstance(d, dict) and d.get("ecosystem") and d.get("package") and d.get("version")
        ]
        dir_deps.extend(_sca.extract_sourcemap_tree_dependencies(p_loc))
        advs_d = _sca.match_dependencies_advisories(list(dict.fromkeys(dir_deps)), allow_online_osv=False)
        adv_cves_d = {str(cv).upper() for ad in advs_d if isinstance(ad, dict) for cv in (ad.get("cves") or [])}
        if advs_d and (not f_cves or (f_cves & adv_cves_d)):
            return True, "Verified", f"Local directory SCA verifier: {cwe or 'CWE-1395'} still present in {p_loc.name}"
        return True, "Remediated", f"Local directory SCA verifier: {cwe or 'CWE-1395'} resolved in {p_loc.name}"

    fname, ext = p_loc.name, p_loc.suffix.lower()
    found_cwes: set[str] = set()
    is_bin_ext = ext in (".jar", ".war", ".ear", ".whl", ".apk", ".exe", ".dll", ".so", ".dylib")
    deps: list[tuple[str, str, str]] = []
    if is_bin_ext or agent_s == "SPECTRE-SCA":
        art_rep_f = fast_go_catalog_artifacts_sca([str(p_loc)], include_node_modules=True, include_site_packages=True)
        deps.extend(
            (str(d["ecosystem"]), str(d["package"]), str(d["version"]))
            for d in (art_rep_f.get("dependencies") or [])
            if isinstance(d, dict) and d.get("ecosystem") and d.get("package") and d.get("version")
        )
    src_txt = "" if is_bin_ext else p_loc.read_text(encoding="utf-8", errors="ignore")
    if src_txt:
        for r_sc in _sca.audit_supply_chain_manifest_risks(fname, src_txt):
            found_cwes.add(str(r_sc[3] if isinstance(r_sc, tuple) else r_sc.get("cwe", "")).upper())
        deps.extend(_sca.parse_manifest_dependencies(fname, src_txt))
    if deps:
        advs = _sca.match_dependencies_advisories(list(dict.fromkeys(deps)), allow_online_osv=False)
        if advs:
            adv_cves = {str(cv).upper() for ad in advs if isinstance(ad, dict) for cv in (ad.get("cves") or [])}
            if not f_cves or (f_cves & adv_cves):
                found_cwes.add("CWE-1395")
                found_cwes.add("CWE-1104")
    if is_bin_ext:
        if (cwe and cwe in found_cwes) or (not cwe and found_cwes):
            return True, "Verified", f"Local artifact SCA verifier: {cwe or 'CWE-1395'} still present in {fname}"
        return True, "Remediated", f"Local artifact SCA verifier: {cwe or 'CWE-1395'} resolved in {fname}"

    if "->" in evid and proj.get("source_code_path"):
        root_xf_s = str(proj.get("source_code_path") or "").splitlines()[0].strip()
        if root_xf_s:
            try:
                xf_root = Path(root_xf_s).resolve()
            except OSError:
                xf_root = Path(root_xf_s)
            if xf_root.is_dir():
                xf_exts = {".py", ".js", ".jsx", ".ts", ".tsx", ".vue", ".go", ".java", ".php", ".cs"}
                xf_cands = walk_safe_repo_files(
                    xf_root,
                    max_files=600,
                    match_fn=lambda pf: pf.suffix.lower() in xf_exts and not pf.name.endswith((".spec.js", ".test.js", ".spec.ts", ".test.ts")),
                )
                xf_batch: list[dict[str, str]] = []
                for xfp in xf_cands[:600]:
                    try:
                        rel_x = str(xfp.relative_to(xf_root)).replace("\\", "/").lstrip("./").lstrip("/")
                        xf_batch.append({"path": rel_x, "content": xfp.read_text(encoding="utf-8", errors="ignore")})
                    except Exception:
                        pass
                p_loc_res = p_loc.resolve()
                for xh in fast_rust_analyze_cross_file_sast(xf_batch):
                    s_rel = str(xh.get("sink_file") or "").replace("\\", "/").lstrip("./").lstrip("/")
                    if s_rel and (xf_root / s_rel).resolve() == p_loc_res:
                        found_cwes.add(str(xh.get("cwe") or "").upper())
    fl_low = fname.lower()
    if fl_low.startswith("dockerfile") or ext == ".dockerfile":
        found_cwes.update(str(x[3]).upper() for x in _iac.audit_dockerfile_text(src_txt))
    elif ext in (".tf", ".hcl"):
        found_cwes.update(str(x[3]).upper() for x in _iac.audit_terraform_hcl(src_txt))
    elif ext in (".yml", ".yaml", ".json", ".toml", ".npmrc", ".pypirc"):
        for fn_i in (_iac.audit_k8s_yaml, _iac.audit_compose_yaml, _cicd.audit_github_workflow_yaml):
            found_cwes.update(str(x[3]).upper() for x in fn_i(src_txt))
        found_cwes.update(str(x[3]).upper() for x in _iac.audit_helm_or_ansible_yaml(fname, src_txt))
        found_cwes.update(str(x[3]).upper() for x in _cicd.audit_cicd_and_app_configs(fname, src_txt))
    elif ext == ".conf":
        found_cwes.update(str(x[3]).upper() for x in _iac.audit_nginx_conf_text(src_txt))
    if ext == ".py":
        ast_flows, safe_lns = _sast.analyze_python_ast_taint(src_txt)
    elif ext in (".js", ".jsx", ".ts", ".tsx"):
        ast_flows, safe_lns = _sast.analyze_js_ts_taint_flow(src_txt)
    elif ext in (".go", ".java"):
        ast_flows, safe_lns = _sast.analyze_go_java_taint_flow(src_txt, ext)
    elif ext in (".php", ".cs"):
        ast_flows, safe_lns = _sast.analyze_php_csharp_taint_flow(src_txt, ext)
    else:
        ast_flows, safe_lns = ([], set())
    for h in ast_flows:
        if isinstance(h, dict):
            found_cwes.add(str(h.get("cwe") or "").upper())
    base_sinks = fast_rust_sast_polyglot("BASELINE_SINKS", fname, src_txt)
    for bh in (base_sinks if isinstance(base_sinks, list) else []):
        if isinstance(bh, dict):
            b_ln = int(bh.get("lineno") or 0)
            b_tit = str(bh.get("title") or "")
            if b_ln in safe_lns and ("SQL Injection" in b_tit or "DOM-Based XSS" in b_tit):
                continue
            found_cwes.add(str(bh.get("cwe") or "").upper())
    for fn_s in (
        lambda: _sast.analyze_fail_open_defaults(src_txt, ext),
        lambda: _sast.analyze_sharp_edges_and_timing(fname, src_txt),
        lambda: _sast.analyze_unauthenticated_entry_points(fname, src_txt),
        lambda: _sast.analyze_toctou_race_patterns(fname, src_txt),
    ):
        for h in fn_s():
            if isinstance(h, dict):
                found_cwes.add(str(h.get("cwe") or "").upper())
    if cwe and cwe in found_cwes:
        return True, "Verified", f"Local static verifier: {cwe} still present in {fname}"
    return True, "Remediated", f"Local static verifier: {cwe or 'issue'} resolved in {fname}"


def _build_reverify_vhost_map(bundle: dict | None) -> dict[str, str]:
    vh_map: dict[str, str] = {}
    try:
        from agents.recon_agent import _ACTIVE_VHOST_SCOPE, _SCOPED_VHOST_MAPS, _VIRTUAL_HOST_IP_MAP, _VHOST_MAP_LOCK
        with _VHOST_MAP_LOCK:
            for hk, hv in _VIRTUAL_HOST_IP_MAP.items():
                if hk and hv:
                    vh_map[str(hk).lower()] = str(hv)
            s_map = _SCOPED_VHOST_MAPS.get(_ACTIVE_VHOST_SCOPE.get()) or {}
            for hk, hv in s_map.items():
                if hk and hv:
                    vh_map[str(hk).lower()] = str(hv)
    except Exception:
        pass
    for d in (bundle or {}).get("domains", []):
        dn = str(d.get("domain") or "").strip().lower()
        dip = str(d.get("ip") or "").split(",")[0].strip()
        if dn and dip and not d.get("cdn_waf"):
            vh_map.setdefault(dn, dip)
    return vh_map


def _probe_single_http_live(
    target_url: str,
    in_hosts: list[str],
    out_hosts: list[str],
    px_u: str,
    auth_map: dict[str, str],
    vhost_map: dict[str, str] | None = None,
) -> tuple[int, dict, dict]:
    from core.native_bridge import fast_go_probe_http_batch

    pu = urllib.parse.urlparse(target_url)
    sch = (pu.scheme or "http").lower()
    host_only = (pu.hostname or "").lower()
    eff_port = int(pu.port or (443 if sch == "https" else 80))
    rep = fast_go_probe_http_batch(
        {
            "hosts": [{
                "domain": host_only,
                "is_hv": True,
                "candidates": [{"scheme": sch, "url": target_url, "port": eff_port, "known_live": True}],
            }],
            "primary_host": host_only,
            "in_scope_hosts": in_hosts,
            "out_of_scope": out_hosts,
            "vhost_ip_map": dict(vhost_map or {}),
            "proxy_url": px_u,
            "custom_headers": auth_map,
            "concurrency": 2,
            "timeout_ms": 3500,
        },
        timeout_s=10.0,
    )
    svcs = rep.get("services") or []
    svc0 = svcs[0] if svcs and isinstance(svcs[0], dict) else {}
    h_st = rep.get("host_statuses") or {}
    ext_r = rep.get("external_redirects") or []
    live_sc = int(svc0.get("status_code") or 0)
    if live_sc <= 0 and isinstance(h_st, dict) and h_st:
        live_sc = max(int(v or 0) for v in h_st.values())
    if live_sc <= 0 and ext_r and isinstance(ext_r[0], dict):
        live_sc = int(ext_r[0].get("status_code") or 302)
    return live_sc, svc0, rep


def _classify_web_posture_checks(cwe: str, title_l: str, cat_l: str, agent_s: str, target_url: str) -> list[str]:
    if cwe == "CWE-942" or "cors" in title_l or "cors" in cat_l:
        return ["cors"]
    if agent_s == "SPECTRE-AI-Security" or any(
        k in title_l for k in ("mcp", "ollama", "litellm", "mlflow", "ray ", "gradio", "qdrant", "chromadb", "weaviate", "triton", "vllm", "langserve", "comfyui")
    ):
        return ["ai_llm"]
    if "oidc" in title_l or ".well-known" in target_url.lower():
        return ["well_known"]
    if "oauth" in title_l and "redirect" in title_l:
        return ["oauth_redirects"]
    if "http method" in title_l or "put/delete" in title_l or "trace " in title_l:
        return ["http_methods"]
    if cwe == "CWE-548" or any(
        k in title_l for k in ("directory listing", "keepass", "exposed backup / sensitive artifact")
    ):
        return ["discovered_exposures"]
    if cwe == "CWE-525" or any(
        k in f"{title_l} {cat_l}" for k in ("cache key", "cache configuration", "graphql", "openapi", "subresource integrity", "server-timing", "websocket")
    ):
        return ["web_suite"]
    if "cms" in cat_l or any(
        k in title_l for k in ("wordpress", "drupal", "joomla", "actuator", "laravel", ".git", ".env", "phpinfo", "jenkins", "grafana", "prometheus", "keycloak", "harbor", "sonarqube")
    ):
        return ["cms"]
    return []


def _reverify_http_authz_or_bola(
    f_obj: dict,
    method: str,
    target_url: str,
    origin_url: str,
    in_hosts: list[str],
    out_hosts: list[str],
    auth_a: str,
    auth_b: str,
    px_u: str,
    vhost_map: dict[str, str] | None = None,
) -> tuple[bool, str, str, bool, dict | None]:
    from core.native_bridge import fast_go_run_stateful_authz, fast_go_verify_bola_live

    cwe = str(f_obj.get("cwe") or "").strip().upper()
    cur_st = str(f_obj.get("triage_status") or "Verified")
    m_up = str(method or "GET").strip().upper()
    if m_up not in ("GET", "HEAD", "OPTIONS", "POST"):
        return False, cur_st, f"[READ-ONLY-GUARD] Mutating HTTP verb {m_up} blocked by defensive policy — status unchanged", False, None
    title_l = str(f_obj.get("title") or "").lower()
    evid_l = str(f_obj.get("evidence") or "").lower()
    bola_rep = fast_go_verify_bola_live(
        m_up, target_url, auth_a=auth_a, auth_b=auth_b, proxy_url=px_u, timeout_ms=4500
    ) or {}
    st_a = int(bola_rep.get("role_a_status") or 0)
    st_b = int(bola_rep.get("role_b_status") or 0)
    st_an = int(bola_rep.get("anon_status") or 0)
    if st_a <= 0 and st_b <= 0 and st_an <= 0:
        return False, cur_st, "Target/Proxy Unreachable — status unchanged", True, None
    diff_obj = {
        "finding_id": int(f_obj.get("id") or 0),
        "method": str(bola_rep.get("method") or m_up),
        "url": str(bola_rep.get("url") or target_url),
        "role_a_status": st_a,
        "role_a_body": str(bola_rep.get("role_a_body") or ""),
        "role_b_status": st_b,
        "role_b_body": str(bola_rep.get("role_b_body") or ""),
        "anon_status": st_an,
        "anon_body": str(bola_rep.get("anon_body") or ""),
        "base_jitter": int(bola_rep.get("base_jitter") or 0),
        "findings": list(bola_rep.get("findings") or []),
    }
    repro_hits = list(bola_rep.get("findings") or [])
    is_rpc = any(k in f"{title_l} {evid_l} {target_url.lower()}" for k in ("next-action", "server action", "/trpc/", "trpc", "grpc-web", "cross-tenant"))
    if is_rpc:
        r_tags: list[str] = []
        m_na = re.search(r"next-action:\s*([A-Za-z0-9_\-]{16,64})", str(f_obj.get("evidence") or ""), re.I)
        if m_na:
            r_tags.extend(["NEXT_SERVER_ACTION", f"next-action:{m_na.group(1)}"])
        if "/trpc/" in target_url.lower() or "trpc" in title_l:
            r_tags.append("TRPC_PROCEDURE")
        if "grpc-web" in title_l:
            r_tags.append("GRPC_WEB_ENDPOINT")
        az_rep = fast_go_run_stateful_authz({
            "vhost_ip_map": dict(vhost_map or {}),
            "proxy_url": px_u,
            "in_scope_hosts": in_hosts,
            "out_of_scope": out_hosts,
            "admin_auth": {},
            "role_a_auth": _parse_role_auth_header(auth_a),
            "role_b_auth": _parse_role_auth_header(auth_b),
            "http_services": [origin_url],
            "max_endpoints": 4,
            "endpoints": [{"url": target_url, "method": m_up, "category": "API", "params": ["id"], "body_fields": [], "custom_headers": [], "risk_tags": r_tags}],
        }, timeout_s=15.0)
        for h_az in (az_rep.get("findings") or []):
            if not cwe or str(h_az.get("cwe") or "").upper() == cwe:
                repro_hits.append(h_az)
    if repro_hits:
        return True, "Verified", f"AuthZ/BOLA verifier: {cwe or 'issue'} still reproducible (Role-A={st_a}, Role-B={st_b}, Guest={st_an})", False, diff_obj
    needs_b = cwe == "CWE-639" or any(k in f"{title_l} {evid_l}" for k in ("role-b", "userb", "cross-role", "horizontal_bola"))
    if (cwe in ("CWE-639", "CWE-285", "CWE-863") or "bola" in title_l or "bfla" in title_l) and (not auth_a.strip() or (needs_b and not auth_b.strip())):
        return False, cur_st, "Configure Role-A and Role-B credentials in Auth/Proxy to confirm BOLA remediation — status unchanged", False, diff_obj
    if cwe in ("CWE-862", "CWE-306") and not auth_a.strip() and not is_rpc and st_an == 200 and len(diff_obj["anon_body"].strip()) > 2:
        return True, "Verified", f"Unauthenticated access still returned HTTP 200 ({len(diff_obj['anon_body'])} B)", False, diff_obj
    return True, "Remediated", f"AuthZ/BOLA isolation enforced (Role-A={st_a}, Role-B={st_b}, Guest={st_an})", False, diff_obj


def _reverify_http_posture_or_dast(
    f_obj: dict,
    method: str,
    target_url: str,
    origin_url: str,
    in_hosts: list[str],
    out_hosts: list[str],
    auth_a_map: dict[str, str],
    px_u: str,
    vhost_map: dict[str, str] | None = None,
) -> tuple[bool, str, str, bool, dict | None]:
    from core.native_bridge import fast_go_run_active_dast, fast_go_run_web_posture_batch, fast_rust_audit_http_posture

    cwe = str(f_obj.get("cwe") or "").strip().upper()
    cur_st = str(f_obj.get("triage_status") or "Verified")
    title = str(f_obj.get("title") or "")
    title_l = title.lower()
    cat_l = str(f_obj.get("category") or "").lower()
    agent_s = str(f_obj.get("agent") or "")
    evid = str(f_obj.get("evidence") or "")

    live_sc, svc0, probe_rep = _probe_single_http_live(target_url, in_hosts, out_hosts, px_u, auth_a_map, vhost_map=vhost_map)
    if live_sc <= 0:
        return False, cur_st, "Target/Proxy Unreachable — status unchanged", True, None
    hdrs_live = "\n".join(f"{k}: {v}" for k, v in sorted((svc0.get("headers") or {}).items()))
    diff_hdr = {
        "finding_id": int(f_obj.get("id") or 0),
        "method": method,
        "url": target_url,
        "role_a_status": 200,
        "role_a_body": re.sub(r"\s*\|\s*\[RE-VERIFY [^\]]*\].*$", "", evid).strip(),
        "role_b_status": live_sc,
        "role_b_body": f"HTTP {live_sc}\n{hdrs_live}".strip(),
        "anon_status": live_sc,
        "anon_body": str(svc0.get("body") or "")[:4096],
        "left_label": "Prior Recorded Evidence",
        "right_label": f"Live Re-Probe (HTTP {live_sc})",
    }
    checks = _classify_web_posture_checks(cwe, title_l, cat_l, agent_s, target_url)
    if checks:
        probe_u = target_url if checks == ["cors"] else origin_url
        wp_rep = fast_go_run_web_posture_batch({
            "targets": [{"url": probe_u, "skip_apex_dns": True, "endpoints": [target_url]}],
            "checks": checks,
            "in_scope_hosts": in_hosts,
            "out_of_scope": out_hosts,
            "vhost_ip_map": dict(vhost_map or {}),
            "auth_headers": auth_a_map,
            "proxy_url": px_u,
            "timeout_ms": 3000,
        }, timeout_s=14.0)
        still_hit = any(not cwe or str(x.get("cwe") or "").upper() == cwe for x in (wp_rep.get("findings") or []))
        st_out = "Verified" if still_hit else "Remediated"
        msg = f"Web posture ({','.join(checks)}, HTTP {live_sc}): {cwe or 'issue'} {'still reproducible' if still_hit else 'resolved'}"
        return True, st_out, msg, False, diff_hdr

    if cwe in ("CWE-79", "CWE-89", "CWE-1336", "CWE-601", "CWE-93", "CWE-444", "CWE-22", "CWE-78", "CWE-918") or any(
        k in title_l for k in ("xss", "sql injection", "ssti", "open redirect", "crlf", "desync", "smuggling")
    ):
        pu = urllib.parse.urlparse(target_url)
        p_keys = list(urllib.parse.parse_qs(pu.query, keep_blank_values=True).keys())
        for mp in re.findall(r"'([A-Za-z0-9_\-\[\]]{1,40})'", f"{title} {evid}"):
            if mp not in p_keys:
                p_keys.append(mp)
        is_frm = cwe == "CWE-444" or "framing" in cat_l or "desync" in title_l
        ep_in = [] if is_frm else [{
            "url": target_url,
            "method": method,
            "category": "API" if "/api/" in target_url.lower() else "WEB",
            "params": (p_keys or ["id"])[:6],
            "body_fields": (p_keys or ["id"])[:6] if method == "POST" else [],
            "custom_headers": [],
            "risk_tags": [],
        }]
        rep_d = fast_go_run_active_dast({
            "vhost_ip_map": dict(vhost_map or {}),
            "proxy_url": px_u,
            "in_scope_hosts": in_hosts,
            "out_of_scope": out_hosts,
            "auth_headers": auth_a_map,
            "endpoints": ep_in,
            "http_services": [origin_url] if is_frm else [],
        }, timeout_s=16.0)
        still_d = any(not cwe or str(x.get("cwe") or "").upper() == cwe for x in (rep_d.get("findings") or []))
        st_out = "Verified" if still_d else "Remediated"
        return True, st_out, f"Active DAST (HTTP {live_sc}): {cwe or 'issue'} {'still reproducible' if still_d else 'resolved'}", False, diff_hdr

    svc_row = {
        "url": str(svc0.get("url") or target_url),
        "status_code": live_sc,
        "title": str(svc0.get("title") or ""),
        "server": str(svc0.get("server") or ""),
        "headers_json": json.dumps(svc0.get("headers") or {}),
        "security_headers_json": json.dumps(svc0.get("security_headers") or {}),
        "cookies_json": json.dumps(svc0.get("cookies") or []),
        "tls_json": json.dumps(svc0.get("tls_info") or {}),
    }
    mode_p = "TLS" if ("tls" in cat_l or "ssl" in cat_l or cwe in ("CWE-295", "CWE-326", "CWE-327")) else "HTTP"
    post_res = fast_rust_audit_http_posture([svc_row], mode=mode_p)
    still_p = any(not cwe or str(x.get("cwe") or "").upper() == cwe for x in (post_res.get("findings") or []))
    if "private ip" in title_l and (probe_rep.get("private_ip_leaks") or []):
        still_p = True
    if not still_p and cwe in ("CWE-200", "CWE-538", "CWE-548", "CWE-284") and live_sc == 200 and not svc0.get("is_stub_or_redirect"):
        still_p = True
    st_out = "Verified" if still_p else "Remediated"
    return True, st_out, f"HTTP posture verifier (HTTP {live_sc}): {cwe or 'issue'} {'still reproducible' if still_p else 'resolved'}", False, diff_hdr


def _match_declarative_nvt_for_reverify(f_obj: dict) -> dict | None:
    from core.nvt_declarative_engine import load_nvt_catalog

    rules = load_nvt_catalog()
    if not rules:
        return None
    by_id = {str(r.get("id") or ""): r for r in rules if r.get("id")}
    blob = f"{f_obj.get('rule_id', '')} {f_obj.get('evidence', '')} {f_obj.get('root_cause', '')} {f_obj.get('title', '')}"
    for cand_id in re.findall(r"\b((?:YAML-NVT|NVT-KEV|NVT|CUSTOM)-[A-Za-z0-9_\-]+)\b", blob):
        hit = by_id.get(cand_id)
        if hit and not hit.get("passive_only"):
            return hit
    t_low = str(f_obj.get("title") or "").lower()
    if t_low:
        for rl in rules:
            rt = str(rl.get("title") or "").strip().lower()
            if len(rt) >= 16 and rt in t_low and not rl.get("passive_only"):
                return rl
    return None


def reverify_single_finding(
    db,
    finding_id: int,
    auth_a: str = "",
    auth_b: str = "",
    proxy_url: str = "",
) -> dict:
    from agents.recon_stage36_native import serialize_scope_lists
    from core.http_engine import RateLimitedHttpEngine, is_unsafe_redirect_target
    from core.native_bridge import fast_go_probe_sockets, fast_go_probe_udp_sockets, fast_go_run_nvt_batch
    from core.nvt_declarative_engine import build_host_kb_facts
    from core.scope_guard import ScopeGuard

    fid = int(finding_id or 0)
    f_obj = db.get_finding_by_id(fid) if hasattr(db, "get_finding_by_id") else None
    if not f_obj:
        return {"ok": False, "finding_id": fid, "triage_status": "", "changed": False, "summary": "Finding not found", "unreachable": False, "diff": None}
    pid = int(f_obj.get("project_id") or 0)
    cur_st = str(f_obj.get("triage_status") or "Verified")
    px_u = str(proxy_url or "").strip()
    if px_u:
        px_p_rv = urllib.parse.urlparse(px_u)
        if (px_p_rv.scheme or "").lower() not in ("http", "https", "socks5", "socks5h") or not (px_p_rv.hostname or "").strip():
            return {
                "ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False,
                "summary": f"[PROXY-FAIL-CLOSED] Unsupported proxy scheme: {px_u}", "unreachable": True, "diff": None,
            }
    proj = db.get_project(pid) or {}
    sc_g = ScopeGuard(str(proj.get("in_scope") or ""), str(proj.get("out_of_scope") or ""))
    in_hosts, out_hosts = serialize_scope_lists(sc_g)

    cwe = str(f_obj.get("cwe") or "").strip().upper()
    title = str(f_obj.get("title") or "")
    title_l = title.lower()
    cat_l = str(f_obj.get("category") or "").lower()
    agent_s = str(f_obj.get("agent") or "")
    evid = str(f_obj.get("evidence") or "")
    asset = str(f_obj.get("asset") or "").strip()

    if asset.lower().startswith("ssh://"):
        return {
            "ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False,
            "summary": f"Credentialed SSH/LSC finding ({asset}) requires --ssh-audit session to re-verify — status unchanged",
            "unreachable": False, "diff": None,
        }

    is_net_url = asset.lower().startswith(("http://", "https://", "ws://", "wss://"))
    is_local_cls = not is_net_url and (
        agent_s in ("SPECTRE-SAST", "SPECTRE-IaC", "SPECTRE-CICD", "SPECTRE-SCA")
        or any(k in cat_l for k in ("sast", "iac", "ci/cd", "workflow", "dockerfile", "terraform", "kubernetes"))
    )
    if is_local_cls:
        ok_loc, new_st, note = _reverify_local_file_finding(f_obj, proj)
        if not ok_loc:
            return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": note, "unreachable": True, "diff": None}
        db.record_finding_reverification(fid, new_st, note)
        return {"ok": True, "finding_id": fid, "triage_status": new_st, "changed": new_st != cur_st, "summary": note, "unreachable": False, "diff": None}

    if px_u and not _verify_proxy_fail_closed(px_u):
        return {
            "ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False,
            "summary": f"[PROXY-FAIL-CLOSED] Target/Proxy Unreachable ({px_u}) — status unchanged", "unreachable": True, "diff": None,
        }

    if agent_s == "SPECTRE-Socket-NVT" or (
        not is_net_url and re.match(r"^[A-Za-z0-9.\-\[\]:]+:\d+(?:/(?:tcp|udp))?(?:\s|$)", asset)
    ):
        raw_hp = asset.split()[0]
        is_udp = False
        h_part = ""
        port_n = 0
        check_url = ""
        if raw_hp.lower().startswith(("http://", "https://", "ws://", "wss://")):
            pu_s = urllib.parse.urlparse(raw_hp)
            h_part = (pu_s.hostname or "").strip()
            sch_s = (pu_s.scheme or "http").lower()
            is_tls_sch = sch_s in ("https", "wss")
            try:
                port_n = int(pu_s.port or (443 if is_tls_sch else 80))
            except ValueError:
                port_n = 0
            check_url = ("https://" if is_tls_sch else "http://") + raw_hp.split("://", 1)[1]
        else:
            is_udp = raw_hp.lower().endswith("/udp")
            if is_udp and px_u:
                return {
                    "ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False,
                    "summary": "[OPSEC-Proxy] UDP re-verification requires direct transport — status unchanged",
                    "unreachable": False, "diff": None,
                }
            hp_clean = re.sub(r"/(?:tcp|udp)$", "", raw_hp, flags=re.I)
            if ":" in hp_clean:
                rh_s, rp_s = hp_clean.rsplit(":", 1)
                if rp_s.isdigit():
                    h_part = rh_s.strip("[]")
                    port_n = int(rp_s)
                    h_url = f"[{h_part}]" if ":" in h_part else h_part
                    check_url = f"http://{h_url}:{port_n}/"
        if h_part and 1 <= port_n <= 65535:
            scope_target = check_url if is_net_url else h_part
            if sc_g.in_scope and not sc_g.is_in_scope(scope_target)[0]:
                return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SCOPE-BLOCKED] {h_part} out of scope", "unreachable": False, "diff": None}
            if is_unsafe_redirect_target(check_url, sc_g, proxy_active=bool(px_u)):
                return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SSRF-BLOCKED] {h_part}:{port_n} blocked", "unreachable": False, "diff": None}
            bnd_s = db.get_project_bundle(pid) if hasattr(db, "get_project_bundle") else {}
            vh_s = _build_reverify_vhost_map(bnd_s)
            conn_h = (vh_s.get(h_part.lower()) if not px_u else None) or h_part
            s_res = (
                fast_go_probe_udp_sockets(conn_h, h_part, [(port_n, port_n)], timeout_ms=2000, proxy_url=px_u)
                if is_udp
                else fast_go_probe_sockets(conn_h, h_part, [(port_n, port_n)], timeout_ms=2600, proxy_url=px_u, out_of_scope=out_hosts)
            )
            if s_res is None:
                return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": "Target/Proxy Unreachable — status unchanged", "unreachable": True, "diff": None}
            still_s = any(
                bool(x.get("has_finding")) and (not cwe or str(x.get("cwe") or "").upper() == cwe)
                for x in s_res
            )
            new_st = "Verified" if still_s else "Remediated"
            note = f"Socket NVT ({h_part}:{port_n}): {cwe or 'service exposure'} {'still reproducible' if still_s else 'resolved'}"
            db.record_finding_reverification(fid, new_st, note)
            return {"ok": True, "finding_id": fid, "triage_status": new_st, "changed": new_st != cur_st, "summary": note, "unreachable": False, "diff": None}

    m_u = re.search(r"https?://[^\s)|\"'>]+", asset) or re.search(r"https?://[^\s)|\"'>]+", evid)
    target_url = m_u.group(0) if m_u else (f"https://{asset.split()[0]}" if "." in asset else "")
    if target_url.lower().startswith(("ws://", "wss://")):
        target_url = ("https://" if target_url.lower().startswith("wss://") else "http://") + target_url.split("://", 1)[1]
    if not target_url:
        return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": "Unsupported asset format for live re-verification", "unreachable": False, "diff": None}
    if sc_g.in_scope and not sc_g.is_in_scope(target_url)[0]:
        return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SCOPE-BLOCKED] {target_url} out of scope", "unreachable": False, "diff": None}
    if is_unsafe_redirect_target(target_url, sc_g, proxy_active=bool(px_u)):
        return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SSRF-BLOCKED] {target_url} blocked", "unreachable": False, "diff": None}

    bundle = db.get_project_bundle(pid) if hasattr(db, "get_project_bundle") else {}
    vhost_map = _build_reverify_vhost_map(bundle)
    auth_a_map = _parse_role_auth_header(auth_a)
    m_verb = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b", f"{title} {evid}")
    method = m_verb.group(1).upper() if m_verb else "GET"
    pu = urllib.parse.urlparse(target_url)
    origin_url = f"{pu.scheme}://{pu.netloc}"
    wp_checks = _classify_web_posture_checks(cwe, title_l, cat_l, agent_s, target_url)
    if wp_checks == ["http_methods"]:
        method = "OPTIONS"
    elif method not in ("GET", "HEAD", "OPTIONS", "POST"):
        return {
            "ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False,
            "summary": f"[READ-ONLY-GUARD] Mutating HTTP verb {method} blocked by defensive policy — status unchanged",
            "unreachable": False, "diff": None,
        }

    if agent_s == "SPECTRE-SCA" and is_net_url:
        from agents.recon_agent import register_virtual_host_ip
        from core import sca_engine as _sca_w
        for hk, hv in vhost_map.items():
            register_virtual_host_ip(hk, hv)
        sess_w = requests.Session()
        if px_u:
            sess_w.proxies.update({"http": px_u, "https": px_u})
        eng_w = RateLimitedHttpEngine(session=sess_w, scope=sc_g)
        eng_w.extra_auth_headers = dict(auth_a_map)
        try:
            r_w = eng_w.request("GET", target_url, timeout=(2.5, 3.5), allow_redirects=False, max_bytes=262144)
        except Exception:
            return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": "Target/Proxy Unreachable — status unchanged", "unreachable": True, "diff": None}
        if r_w is None or int(getattr(r_w, "status_code", 0) or 0) <= 0:
            return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": "Target/Proxy Unreachable — status unchanged", "unreachable": True, "diff": None}
        still_w = False
        if r_w.status_code == 200 and r_w.text:
            mname_w = (pu.path.rsplit("/", 1)[-1] or "package.json")
            w_deps = _sca_w.parse_manifest_dependencies(mname_w, r_w.text) + _sca_w.extract_js_bundle_libraries(r_w.text)
            w_advs = _sca_w.match_dependencies_advisories(list(dict.fromkeys(w_deps)), allow_online_osv=False)
            f_cves_w = {m.upper() for m in re.findall(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[A-Za-z0-9\-]{10,})\b", f"{title} {evid}", re.I)}
            adv_cves_w = {str(cv).upper() for ad in w_advs if isinstance(ad, dict) for cv in (ad.get("cves") or [])}
            still_w = bool(w_advs and (not f_cves_w or (f_cves_w & adv_cves_w)))
        new_st = "Verified" if still_w else "Remediated"
        note = f"Web SCA verifier (HTTP {r_w.status_code}): {'vulnerable dependency still exposed' if still_w else 'exposure resolved'}"
        db.record_finding_reverification(fid, new_st, note)
        return {"ok": True, "finding_id": fid, "triage_status": new_st, "changed": new_st != cur_st, "summary": note, "unreachable": False, "diff": None}

    matched_nvt = _match_declarative_nvt_for_reverify(f_obj)
    if matched_nvt is not None:
        live_sc_n, svc_n, _ = _probe_single_http_live(origin_url, in_hosts, out_hosts, px_u, auth_a_map, vhost_map=vhost_map)
        if live_sc_n <= 0:
            return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": "Target/Proxy Unreachable — status unchanged", "unreachable": True, "diff": None}
        svc_match = next((s for s in (bundle.get("http_services") or []) if str(s.get("url") or "").rstrip("/") == origin_url), None) or {
            "url": origin_url, "status_code": live_sc_n, "server": svc_n.get("server", ""), "title": svc_n.get("title", ""), "tech_stack": svc_n.get("tech_stack", []),
        }
        raw_kb = build_host_kb_facts(svc_match)
        kb_str_map = {str(k): str(v) for k, v in raw_kb.items() if isinstance(v, str) and v}
        rule_probe = {**matched_nvt, "mandatory_keys": [], "required_ports": []}
        nvt_rep = fast_go_run_nvt_batch(
            [{"url": origin_url, "kb": kb_str_map}], [rule_probe],
            proxy_url=px_u, extra_headers=auth_a_map, vhost_ip_map=vhost_map, out_of_scope=out_hosts,
        )
        if nvt_rep is None:
            return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": "Target/Proxy Unreachable — status unchanged", "unreachable": True, "diff": None}
        rid_m = str(matched_nvt.get("id") or "")
        nvt_hits = [gf for gf in (nvt_rep.get("findings") or []) if not rid_m or str(gf.get("plugin_id") or "") == rid_m]
        new_st = "Verified" if nvt_hits else "Remediated"
        note = f"Declarative NVT {rid_m} (HTTP {live_sc_n}): {'still reproducible' if nvt_hits else 'resolved'}"
        diff_nvt = {
            "finding_id": fid, "method": str(matched_nvt.get("method") or "GET"), "url": target_url,
            "role_a_status": 200, "role_a_body": re.sub(r"\s*\|\s*\[RE-VERIFY [^\]]*\].*$", "", evid).strip(),
            "role_b_status": live_sc_n, "role_b_body": str(nvt_hits[0].get("evidence") if nvt_hits else f"NVT {rid_m}: 0 matches (HTTP {live_sc_n})"),
            "anon_status": live_sc_n, "anon_body": "", "left_label": "Prior Recorded Evidence", "right_label": f"NVT {rid_m} Re-Probe",
        }
        db.record_finding_reverification(fid, new_st, note)
        return {"ok": True, "finding_id": fid, "triage_status": new_st, "changed": new_st != cur_st, "summary": note, "unreachable": False, "diff": diff_nvt}

    is_authz_cls = not wp_checks and (
        cwe in ("CWE-639", "CWE-285", "CWE-862", "CWE-863")
        or (cwe == "CWE-306" and agent_s in ("SPECTRE-Schema", "SPECTRE-Web"))
        or bool(re.search(r"\b(?:bola|idor|bfla)\b", f"{title_l} {cat_l}"))
        or any(k in f"{title_l} {evid.lower()}" for k in ("server action", "trpc", "grpc-web", "cross-tenant", "horizontal_bola"))
    )
    if is_authz_cls:
        ok_p, new_st, note, unr, diff_obj = _reverify_http_authz_or_bola(
            f_obj, method, target_url, origin_url, in_hosts, out_hosts, auth_a, auth_b, px_u, vhost_map=vhost_map
        )
    else:
        ok_p, new_st, note, unr, diff_obj = _reverify_http_posture_or_dast(
            f_obj, method, target_url, origin_url, in_hosts, out_hosts, auth_a_map, px_u, vhost_map=vhost_map
        )
    if not ok_p:
        return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": note, "unreachable": unr, "diff": diff_obj}
    db.record_finding_reverification(fid, new_st, note)
    return {"ok": True, "finding_id": fid, "triage_status": new_st, "changed": new_st != cur_st, "summary": note, "unreachable": False, "diff": diff_obj}


def generate_ai_tactical_analysis(db, project_id: int, selected_domain: str = "") -> str:
    b = db.get_project_bundle(project_id)
    domains = b.get("domains", [])
    if not selected_domain and domains:
        selected_domain = domains[0]["domain"]
    dom_obj = next((d for d in domains if d["domain"] == selected_domain), {})
    ip = dom_obj.get("ip", "")
    recs = json.loads(dom_obj.get("records_json") or "{}")
    asn_info = recs.get("asn_intel", {})
    host_ports = [p for p in b.get("ports", []) if p["host"] == selected_domain or (ip and p.get("ip") == ip)]
    host_finds = [f for f in b.get("findings", []) if selected_domain in f["asset"] or (ip and ip in f["asset"])]

    pnums = sorted({int(p["port"]) for p in host_ports})
    host_https = [str(s.get("url") or "") for s in b.get("http_services", []) if selected_domain in str(s.get("url") or "") or (ip and ip in str(s.get("url") or ""))]
    direct_ips = []
    for d in domains:
        d_ip = d.get("ip", "")
        d_rec = json.loads(d.get("records_json") or "{}").get("asn_intel", {})
        if d_ip and not str(d.get("cdn_waf") or "").strip() and "cloudflare" not in str(d_rec.get("isp", "")).lower():
            direct_ips.append(f"{d['domain']} ({d_ip} - {d_rec.get('isp', '')})")

    summary_lines = [
        f"--- SPECTRE TACTICAL SURFACE BRIEF: {selected_domain} ---",
        f"- Host: {selected_domain} | IP: {ip or 'N/A'} | ASN/ISP: {asn_info.get('asn', '')} {asn_info.get('isp', '')} ({asn_info.get('subnet', '')})",
        f"- Noyob Ochiq Portlar: {pnums} | Aniqlangan Zaifliklar: {len(host_finds)} ta",
    ]
    if direct_ips:
        summary_lines.append(f"- WAF/CDN Ortidan Tashqaridagi Direct Serverlar: {', '.join(direct_ips[:6])}")
    summary_lines.extend(["", "--- XAVFSIZLIK BAHOSI VA USTUVOR VEKTORLAR ---"])

    if 445 in pnums or 137 in pnums:
        summary_lines.append("1. [CRITICAL RISK - SMB/NetBIOS Exposed] Tashqi internetda 445/137 portlar ochiq. SMB signing, Null-Session va eskirgan Samba/Windows CVE'larini darhol tekshiring.")
    if 21 in pnums:
        summary_lines.append("2. [HIGH RISK - FTP Service] 21-port ochiq. Anonymous FTP login hamda ProFTPD/vsftpd versiya zaifliklarini (masalan, mod_copy) tekshiring.")
    if any(p in pnums for p in (8080, 8086, 8087, 8443, 9080, 10000)):
        summary_lines.append("3. [HIGH VALUE - Management Panels] Nostandart portlarda (8080/8443/8086/9080) boshqaruv panellari (Plesk, Tomcat, Wowza) aniqlandi — Default Credentials va CVE'larni tekshiring.")
    for f in host_finds[:6]:
        summary_lines.append(f"- [{f['severity']} | CVSS {f['cvss_score']}] {f['title']} -> {f['remediation']}")

    from core.remediation_cookbook import build_offline_host_playbook
    summary_lines.append("")
    summary_lines.append(build_offline_host_playbook(selected_domain, ip, pnums, host_https, host_finds))

    # Optional local Ollama summary if running on 127.0.0.1:11434
    try:
        r_tags = requests.get("http://127.0.0.1:11434/api/tags", timeout=1.5)
        if r_tags.status_code == 200 and r_tags.json().get("models"):
            model_name = r_tags.json()["models"][0]["name"]
            prompt = f"O'zbek tilida qisqa pentest tahlili yoz: Host={selected_domain}, IP={ip}, Ports={list(pnums)}, Findings={[f['title'] for f in host_finds[:5]]}"
            r_gen = requests.post("http://127.0.0.1:11434/api/generate", json={"model": model_name, "prompt": prompt, "stream": False}, timeout=12)
            if r_gen.status_code == 200:
                summary_lines.append(f"\n--- LOCAL OLLAMA ({model_name}) SUMMARY ---\n" + r_gen.json().get("response", ""))
    except Exception:
        pass

    return "\n".join(summary_lines)


# --- PARALLEL CLI EXECUTION & STRUCTURED PARSERS ---
def run_deep_subdomain_tools(agent, project_id: int, apex_domain: str, scope, active_ids: set, log_fn):
    import os
    import re
    import shlex
    import tempfile

    safe_apex = shlex.quote(apex_domain)
    proxy_u = _get_session_proxy_url(agent)
    if proxy_u and not _verify_proxy_fail_closed(proxy_u):
        log_fn(f"  [PROXY-FAIL-CLOSED] {apex_domain}: sozlangan proksi ({proxy_u}) mavjud emas — CLI subdomen kashfiyot to'xtatildi.")
        return
    tmp_dir_obj = tempfile.TemporaryDirectory(prefix=f"spectre_sub_{project_id}_")
    tmp_root = tmp_dir_obj.name
    log_fn("[SPECTRE Parallel Subdomain Engine] 6 ta subdomen vositasi (Subfinder, Sublist3r, Amass, Assetfinder, Cero, Findomain) parallel ishga tushirilmoqda...")

    def _task_subfinder():
        if "subfinder" in active_ids and agent._find_binary("subfinder"):
            out_file = os.path.join(tmp_root, "subfinder.txt")
            px_arg = f" -proxy {shlex.quote(proxy_u)}" if proxy_u else ""
            out = agent._run_cli(f"subfinder -d {safe_apex} -all -es commoncrawl,waybackarchive,riddler -timeout 5 -silent{px_arg} -o {shlex.quote(out_file)}", log_fn, timeout=25, project_id=project_id)
            lines = Path(out_file).read_text(encoding="utf-8", errors="ignore").splitlines() if os.path.exists(out_file) else out.splitlines()
            cnt = 0
            for line in lines:
                h = line.strip().lower().rstrip(".")
                if h and scope.is_in_scope(h)[0]:
                    agent.db.upsert_domain(project_id, h, source="subfinder_deep")
                    cnt += 1
            log_fn(f"  [+] Subfinder Deep yakunlandi: {cnt} ta subdomen bazaga qo'shildi.")

    def _task_sublist3r():
        if proxy_u:
            return
        if "sublist3r" in active_ids and agent._find_binary("sublist3r"):
            local_subl = Path.home() / ".local" / "bin" / "sublist3r"
            subl_bin = shlex.quote(str(local_subl) if local_subl.exists() else "sublist3r")
            out_file = os.path.join(tmp_root, "sublist3r.txt")
            agent._run_cli(f"{subl_bin} -d {safe_apex} -n -e crtsh,threatcrowd,netcraft -o {shlex.quote(out_file)}", log_fn, timeout=30, project_id=project_id)
            cnt = 0
            if os.path.exists(out_file):
                try:
                    for line in Path(out_file).read_text(encoding="utf-8", errors="ignore").splitlines():
                        h = line.strip().lower().rstrip(".")
                        if h and (h == apex_domain or h.endswith("." + apex_domain)) and scope.is_in_scope(h)[0]:
                            agent.db.upsert_domain(project_id, h, source="sublist3r")
                            cnt += 1
                except Exception:
                    pass
            log_fn(f"  [+] Sublist3r yakunlandi: {cnt} ta subdomen topildi.")

    def _task_amass():
        if proxy_u:
            return
        if "amass" in active_ids and agent._find_binary("amass"):
            out = agent._run_cli(f"amass enum -passive -d {safe_apex} -timeout 1", log_fn, timeout=22, project_id=project_id)
            cnt = 0
            for m in re.findall(r"(?:[a-zA-Z0-9\-]+\.)+" + re.escape(apex_domain), out):
                h = m.lower().strip(".")
                if scope.is_in_scope(h)[0]:
                    agent.db.upsert_domain(project_id, h, source="amass_passive")
                    cnt += 1
            log_fn(f"  [+] OWASP Amass yakunlandi: {cnt} ta subdomen ajratib olindi.")

    def _task_assetfinder():
        if proxy_u:
            return
        if "assetfinder" in active_ids and agent._find_binary("assetfinder"):
            out = agent._run_cli(f"assetfinder --subs-only {safe_apex}", log_fn, timeout=28, project_id=project_id)
            cnt = 0
            for line in out.splitlines():
                h = line.strip().lower().rstrip(".")
                if h and h.endswith(apex_domain) and scope.is_in_scope(h)[0]:
                    agent.db.upsert_domain(project_id, h, source="assetfinder")
                    cnt += 1
            log_fn(f"  [+] Assetfinder yakunlandi: {cnt} ta subdomen topildi.")

    def _task_cero():
        if proxy_u:
            return
        if "cero" in active_ids and agent._find_binary("cero"):
            out = agent._run_cli(f"cero -d {safe_apex}", log_fn, timeout=18, project_id=project_id)
            cnt = 0
            for line in out.splitlines():
                h = line.strip().lower().lstrip("*.").rstrip(".")
                if h and h.endswith(apex_domain) and scope.is_in_scope(h)[0]:
                    agent.db.upsert_domain(project_id, h, source="cero_tls")
                    cnt += 1
            log_fn(f"  [+] Cero TLS SAN yakunlandi: {cnt} ta subdomen topildi.")

    def _task_findomain():
        if proxy_u:
            return
        if "findomain" in active_ids and agent._find_binary("findomain"):
            out = agent._run_cli(f"findomain -t {safe_apex} -q", log_fn, timeout=22, project_id=project_id)
            cnt = 0
            for line in out.splitlines():
                h = line.strip().lower().rstrip(".")
                if h and h.endswith(apex_domain) and scope.is_in_scope(h)[0]:
                    agent.db.upsert_domain(project_id, h, source="findomain")
                    cnt += 1
            log_fn(f"  [+] Findomain Rust yakunlandi: {cnt} ta subdomen topildi.")

    def _task_chaos():
        if proxy_u:
            return
        if "chaos" in active_ids and agent._find_binary("chaos") and os.environ.get("PDCP_API_KEY"):
            out = agent._run_cli(f"chaos -d {safe_apex} -silent", log_fn, timeout=20, project_id=project_id)
            cnt = 0
            for line in out.splitlines():
                h = line.strip().lower().rstrip(".")
                if h and h.endswith(apex_domain) and scope.is_in_scope(h)[0]:
                    agent.db.upsert_domain(project_id, h, source="chaos_dataset")
                    cnt += 1
            log_fn(f"  [+] Chaos Dataset yakunlandi: {cnt} ta subdomen topildi.")

    def _task_fierce():
        if proxy_u:
            return
        if "fierce" in active_ids and agent._find_binary("fierce"):
            f_subs = "www api dev stage test admin portal mail my auth sso id vpn git lms chat erp crm zabbix doc pay cabinet"
            out = agent._run_cli(f"fierce --domain {safe_apex} --dns-servers 8.8.8.8 1.1.1.1 --subdomains {f_subs}", log_fn, timeout=22, project_id=project_id)
            cnt = 0
            for m in re.finditer(r"Found:\s+([a-zA-Z0-9.\-_]+)\.\s+\((\d+\.\d+\.\d+\.\d+)\)", out):
                h, f_ip = m.group(1).lower().strip("."), m.group(2)
                if scope.is_in_scope(h)[0]:
                    agent.db.upsert_domain(project_id, h, ip=f_ip, source="fierce_dns")
                    cnt += 1
            log_fn(f"  [+] Fierce DNS Scanner yakunlandi: {cnt} ta host/IP topildi.")

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futs = [ex.submit(fn) for fn in (_task_subfinder, _task_sublist3r, _task_amass, _task_assetfinder, _task_cero, _task_findomain, _task_chaos, _task_fierce)]
    concurrent.futures.wait(futs, timeout=28)
    ex.shutdown(wait=False, cancel_futures=True)

    if proxy_u:
        log_fn("  [OPSEC-Proxy] Raw DNS/WHOIS CLI resolvers skipped under --proxy.")
        total_s1 = len(agent.db.get_project_bundle(project_id).get("domains", []))
        agent.db.log_task(project_id, "SPECTRE-Recon", "stage1_subdomain_suite", "COMPLETED", f"stage1_suite {apex_domain}", f"Total in-scope subdomains after Stage 1: {total_s1}")
        return

    with tempfile.TemporaryDirectory(prefix=f"spectre_dns_{project_id}_") as dns_tmp:
        res_file = os.path.join(dns_tmp, "resolvers.txt")
        Path(res_file).write_text("8.8.8.8\n1.1.1.1\n9.9.9.9\n8.8.4.4\n1.0.0.1\n208.67.222.222\n", encoding="utf-8")

        wildcard_ips_s1 = set()
        try:
            import dns.resolver as _dres
            _r = _dres.Resolver(configure=False)
            _r.nameservers = ["8.8.8.8", "1.1.1.1"]
            _r.lifetime = 2.0
            for _rd in _r.resolve(f"spectre-wildcard-check-99182.{apex_domain}", "A"):
                wildcard_ips_s1.add(str(_rd).rstrip("."))
        except Exception:
            pass

        seed_doms = [d["domain"] for d in agent.db.get_project_bundle(project_id).get("domains", []) if not d["domain"].startswith(("www.ns", "ns1.", "ns2."))][:35]
        if seed_doms and any(k in active_ids for k in ("dnsgen", "gotator", "puredns", "shuffledns")):
            seed_file = os.path.join(dns_tmp, "seeds.txt")
            perm_file = os.path.join(dns_tmp, "perms.txt")
            Path(seed_file).write_text("\n".join(seed_doms) + "\n", encoding="utf-8")
            perm_lines = []
            if "dnsgen" in active_ids and agent._find_binary("dnsgen"):
                dg_out = agent._run_cli(f"dnsgen {shlex.quote(seed_file)}", log_fn, timeout=15, project_id=project_id)
                dg_all = dg_out.splitlines()
                step_dg = max(1, len(dg_all) // 350)
                perm_lines.extend(dg_all[::step_dg][:350])
            if "gotator" in active_ids and agent._find_binary("gotator"):
                gt_out = agent._run_cli(f"gotator -sub {shlex.quote(seed_file)} -depth 1 -numbers 3 -mindup -adv=false -silent", log_fn, timeout=15, project_id=project_id)
                gt_all = gt_out.splitlines()
                step_gt = max(1, len(gt_all) // 350)
                perm_lines.extend(gt_all[::step_gt][:350])
            if perm_lines:
                valid_perms = sorted({p.strip().lower().rstrip(".") for p in perm_lines if p.strip().lower().rstrip(".").endswith("." + apex_domain)})[:600]
                Path(perm_file).write_text("\n".join(valid_perms) + "\n", encoding="utf-8")
                resolved_by_pd = False
                if "puredns" in active_ids and agent._find_binary("puredns"):
                    pd_out = agent._run_cli(f"puredns resolve {shlex.quote(perm_file)} -r {shlex.quote(res_file)} -q", log_fn, timeout=25, project_id=project_id)
                    for ph in pd_out.splitlines():
                        ph = ph.strip().lower().rstrip(".")
                        if ph and scope.is_in_scope(ph)[0]:
                            agent.db.upsert_domain(project_id, ph, source="puredns_perm")
                            resolved_by_pd = True
                if not resolved_by_pd and "shuffledns" in active_ids and agent._find_binary("shuffledns"):
                    sd_out = agent._run_cli(f"shuffledns -d {safe_apex} -list {shlex.quote(perm_file)} -r {shlex.quote(res_file)} -mode resolve -silent", log_fn, timeout=25, project_id=project_id)
                    for sh in sd_out.splitlines():
                        sh = sh.strip().lower().rstrip(".")
                        if sh and scope.is_in_scope(sh)[0]:
                            agent.db.upsert_domain(project_id, sh, source="shuffledns_perm")

        if "dnsx" in active_ids and agent._find_binary("dnsx"):
            doms_now = [d["domain"] for d in agent.db.get_project_bundle(project_id).get("domains", [])]
            if doms_now:
                dom_file = os.path.join(dns_tmp, "dnsx_in.txt")
                Path(dom_file).write_text("\n".join(doms_now[:500]) + "\n", encoding="utf-8")
                log_fn(f"[Tool 2.2 -> ProjectDiscovery DNSX] {len(doms_now[:500])} ta subdomen A/CNAME yozuvlari tezkor tekshirilmoqda...")
                dx_out = agent._run_cli(f"dnsx -l {shlex.quote(dom_file)} -r {shlex.quote(res_file)} -a -cname -resp -silent", log_fn, timeout=30, project_id=project_id)
                for line in dx_out.splitlines():
                    clean_l = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
                    parts = clean_l.split()
                    if len(parts) >= 3:
                        h = parts[0].strip().lower()
                        val = parts[-1].strip("[]").rstrip(".")
                        if "[A]" in clean_l and re.match(r"^\d+\.\d+\.\d+\.\d+$", val) and scope.is_in_scope(h)[0]:
                            if h != apex_domain and val in wildcard_ips_s1:
                                continue
                            cdn_tag = "Cloudflare" if val.startswith(("104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "172.64.", "172.67.", "188.114.")) else ""
                            agent.db.upsert_domain(project_id, h, ip=val, cdn_waf=cdn_tag, source="dnsx_verified")
                        elif "[CNAME]" in clean_l and "." in val and scope.is_in_scope(h)[0]:
                            cdn_tag = "Cloudflare" if "cloudflare" in val.lower() else ""
                            agent.db.upsert_domain(project_id, h, cname=val, cdn_waf=cdn_tag, source="dnsx_verified")

    if "dig" in active_ids and agent._find_binary("dig"):
        log_fn(f"[Tool 2.3 -> Dig Deep DNS & AXFR] {apex_domain} NS serverlarida Zone Transfer (AXFR) zaifligi tekshirilmoqda...")
        ns_out = agent._run_cli(f"dig +short NS {safe_apex}", log_fn, timeout=8, project_id=project_id)
        for ns_line in ns_out.splitlines()[:4]:
            ns_host = ns_line.strip().rstrip(".").lower()
            if ns_host and "." in ns_host and (ns_host.endswith("." + apex_domain) or scope.is_in_scope(ns_host)[0]):
                axfr_out = agent._run_cli(f"dig @{shlex.quote(ns_host)} {safe_apex} AXFR +time=3 +tries=1", log_fn, timeout=8, project_id=project_id)
                if "XFR size" in axfr_out or ("\tIN\tA\t" in axfr_out and "Transfer failed" not in axfr_out):
                    agent.db.upsert_finding(
                        project_id, "SPECTRE-Recon", f"DNS Zone Transfer (AXFR) Enabled on {ns_host}",
                        "DNS Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-200", "A05:2021 - Security Misconfiguration", f"{apex_domain} (@{ns_host})",
                        axfr_out[:800],
                        f"DNS server ({ns_host}) AXFR so'roviga butun domen zonasini ochiq qaytardi!",
                        "DNS serverda allow-transfer (AXFR) ruxsatini faqat ishonchli ikkilamchi NS IP manzillar bilan cheklang.",
                    )
                    log_fn(f"  [CRITICAL-DNS-AXFR] {ns_host} butun DNS zonasini oshkor qildi!")

    # 2.4 Whois Deep Parser
    if "whois" in active_ids and agent._find_binary("whois"):
        w_out = agent._run_cli(f"whois {safe_apex}", log_fn, timeout=6, project_id=project_id)
        if w_out:
            info_bits = []
            for line in w_out.splitlines():
                l_str = line.strip()
                if any(l_str.lower().startswith(k) for k in ("registrar:", "creation date:", "expiry date:", "registry expiry date:", "name server:", "org:", "admin email:")):
                    if l_str not in info_bits:
                        info_bits.append(l_str)
            summary = " | ".join(info_bits[:8]) if info_bits else w_out[:220].replace("\n", " ")
            log_fn(f"  [WHOIS-Intel] {summary[:180]}")
            agent.db.log_task(project_id, "SPECTRE-Recon", "whois", "COMPLETED", f"whois {apex_domain}", summary[:400])
    total_s1 = len(agent.db.get_project_bundle(project_id).get("domains", []))
    agent.db.log_task(project_id, "SPECTRE-Recon", "stage1_subdomain_suite", "COMPLETED", f"stage1_suite {apex_domain}", f"Total in-scope subdomains after Stage 1: {total_s1}")


def run_deep_network_and_ad_tools(agent, project_id: int, primary_host: str, active_ids: set, log_fn, target_host_only: str = ""):
    import re
    import shlex
    import xml.etree.ElementTree as ET

    bundle = agent.db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    if target_host_only:
        th_low = target_host_only.strip().lower()
        domains = [d for d in domains if str(d.get("domain") or "").strip().lower() == th_low]
    cf_prefixes = ("104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "172.64.", "172.67.", "188.114.")
    cdn_tokens = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva", "sucuri", "ddos-guard")

    def _rank_h(h_name: str) -> int:
        if h_name == primary_host:
            return 3
        if h_name.startswith(("ns1.", "ns2.", "ns.", "www.ns")):
            return 0
        if any(k in h_name.split(".")[0] for k in ("api", "admin", "my", "id", "auth", "sso", "portal")):
            return 2
        return 1

    ip_to_hosts: dict[str, list[str]] = {}
    for d in domains:
        ip = (d.get("ip") or "").strip()
        cdn = str(d.get("cdn_waf", "")).lower()
        if ip and not ip.startswith(cf_prefixes) and not any(c in cdn for c in cdn_tokens):
            ip_to_hosts.setdefault(ip, []).append(d["domain"])

    ip_to_primary_host: dict[str, str] = {}
    for ip, h_list in ip_to_hosts.items():
        ip_to_primary_host[ip] = sorted(h_list, key=lambda x: (-_rank_h(x), len(x)))[0]

    non_cdn_ips = sorted(ip_to_primary_host.keys(), key=lambda ip_k: (0 if ip_to_primary_host[ip_k] == primary_host else 1, ip_k))

    # 3.0 Native C++17 Linux epoll Multi-Host/CIDR Top-150 TCP + UDP + Go 50-Port/AD Sweep
    from agents import recon_stage12_native
    from core.models import get_scan_profile
    from core.scope_guard import ScopeGuard
    proj_row_s2 = agent.db.get_project(project_id) or {}
    prof_s2 = get_scan_profile(str(proj_row_s2.get("scan_profile") or ""))
    port_ip_cap = int(prof_s2.get("port_scan_ips_limit", 6))
    origin_ip_cap = int(prof_s2.get("max_origin_ips", 12))
    active_scope = getattr(agent, "_active_scope", None) or ScopeGuard(primary_host, "")
    cidr_hosts = None if target_host_only else getattr(agent, "_active_cidr_ips", None)
    proj_target_raw = target_host_only or str(proj_row_s2.get("primary_target") or primary_host)
    recon_stage12_native.run_native_cpp_and_go_stage2_ports(
        agent, project_id, proj_target_raw, active_scope, log_fn, cidr_ips=cidr_hosts, target_host=target_host_only,
    )
    if _get_session_proxy_url(agent):
        log_fn("  [OPSEC-Proxy] Raw socket CLI scanners (naabu/nmap/netexec/kerbrute) skipped under --proxy.")
        if "mapcidr" in active_ids:
            px_ips = sorted({str(d.get("ip") or "").strip() for d in domains if d.get("ip")})
            off_cidrs = _offline_aggregate_cidrs(px_ips)
            if off_cidrs:
                agent.db.log_task(
                    project_id, "SPECTRE-Intel", "mapcidr", "COMPLETED",
                    "offline:cidr_aggregate", f"Offline Aggregated Subnets ({len(off_cidrs)}): {', '.join(off_cidrs[:10])}",
                )
        return
    if cidr_hosts and not non_cdn_ips:
        domains = agent.db.get_project_bundle(project_id).get("domains", [])
        for d in domains:
            ip = (d.get("ip") or "").strip()
            if ip and not ip.startswith(cf_prefixes):
                ip_to_hosts.setdefault(ip, []).append(d["domain"])
                ip_to_primary_host.setdefault(ip, d["domain"])
        non_cdn_ips = sorted(ip_to_primary_host.keys())
    if origin_ip_cap > 0:
        non_cdn_ips = non_cdn_ips[:origin_ip_cap]

    # 3.1 Naabu Fast Top-1000 Port Scanner FIRST (Unique Non-CDN Origin IPs -> Feeds Nmap Deep NSE!)
    explicit_port_s2 = ScopeGuard.extract_port(proj_target_raw)
    all_loopback_s2 = bool(non_cdn_ips) and all(
        ip_x in ("127.0.0.1", "::1", "localhost") or str(ip_x).startswith("127.")
        for ip_x in non_cdn_ips
    )
    pin_loopback_port_s2 = bool(all_loopback_s2 and explicit_port_s2 and int(explicit_port_s2) > 0)
    alg_false_ports = {2000, 5060}
    if port_ip_cap > 0 and not pin_loopback_port_s2 and "naabu" in active_ids and agent._find_binary("naabu") and non_cdn_ips:
        nb_targets = non_cdn_ips[:port_ip_cap]
        nb_joined = ",".join(nb_targets)
        log_fn(f"[Tool 3.1 -> Naabu] {nb_joined} ({len(nb_targets)} ta noyob Origin IP) da Top-1000 portlar tezkor tekshirilmoqda...")
        nb_out = agent._run_cli(f"naabu -host {shlex.quote(nb_joined)} -top-ports 1000 -rate 250 -c 25 -silent", log_fn, timeout=45, project_id=project_id)
        nb_hits = 0
        for line in nb_out.splitlines():
            if ":" in line:
                h_part, p_part = line.strip().rsplit(":", 1)
                if p_part.isdigit():
                    p_num = int(p_part)
                    if p_num in alg_false_ports:
                        continue
                    ip_val = h_part if re.match(r"^\d+\.\d+\.\d+\.\d+$", h_part) else ""
                    canon_h = ip_to_primary_host.get(ip_val, h_part)
                    svc_lbl = agent.STANDARD_PORT_SERVICES.get(p_num, "tcp-open")
                    agent.db.upsert_port(project_id, canon_h, p_num, "tcp", ip=ip_val, service=svc_lbl, source="naabu")
                    nb_hits += 1
        agent.db.log_task(project_id, "SPECTRE-Recon", "naabu", "COMPLETED", f"naabu -host {nb_joined[:80]}", f"Discovered {nb_hits} open ports across {len(nb_targets)} IPs")

    # 3.2 Nmap Deep NSE Recon Scanner SECOND (Parallel Confirmed-Open Port Chaining on Unique Non-CDN IPs)
    if port_ip_cap > 0 and "nmap" in active_ids and agent._find_binary("nmap") and non_cdn_ips:
        nmap_ips = non_cdn_ips[:min(port_ip_cap, origin_ip_cap)]
        known_ports_rows = agent.db.get_project_bundle(project_id).get("ports", [])
        has_prior_sweep = any(str(pr.get("source") or "") in ("cpp_epoll_v10", "naabu", "go_socket_v10") for pr in known_ports_rows)
        prof_id_s2 = str(prof_s2.get("id") or "").strip().lower()
        nmap_port_cap = 60 if prof_id_s2 == "enterprise_deep" else (45 if prof_id_s2 in ("internal_lan", "deep_web_dast") else 30)
        nmap_ver_flag = "--version-intensity 7" if prof_id_s2 in ("enterprise_deep", "internal_lan") else "--version-light"
        nmap_host_to = "45s" if prof_id_s2 == "enterprise_deep" else "28s"
        nmap_cli_to = 55 if prof_id_s2 == "enterprise_deep" else 36

        def _nmap_one_ip(n_ip: str) -> int:
            if project_id in agent.abort_flags:
                return 0
            canon_host = ip_to_primary_host.get(n_ip, n_ip)
            safe_t = shlex.quote(n_ip)
            if pin_loopback_port_s2:
                target_ports = {int(explicit_port_s2)}
            else:
                known_open = set()
                for pr in known_ports_rows:
                    if str(pr.get("source") or "").lower() == "shodan_internetdb":
                        continue
                    if pr.get("ip") == n_ip or pr.get("host") in (n_ip, canon_host):
                        p_int = int(pr.get("port", 0))
                        if 1 <= p_int <= 65535 and p_int not in alg_false_ports and str(pr.get("protocol") or "tcp").lower() == "tcp":
                            known_open.add(p_int)
                if known_open:
                    target_ports = known_open
                elif has_prior_sweep:
                    return 0
                else:
                    target_ports = {21, 22, 80, 443, 445, 3306, 5432, 6379, 8080, 8443}
            port_spec = ",".join(str(p) for p in sorted(target_ports)[:nmap_port_cap])
            nse_scripts = _select_readonly_nse_scripts(target_ports)
            log_fn(f"[Tool 3.2 -> Nmap Deep NSE] {canon_host} ({n_ip} | Portlar: {len(target_ports)} ta) da servis versiyalari va NSE skriptlari ishga tushirilmoqda...")
            xml_out = agent._run_cli(
                f"nmap -Pn -sV {nmap_ver_flag} -T4 --max-retries 1 --host-timeout {nmap_host_to} --script-timeout 8s -p {port_spec} --script={nse_scripts} -oX - {safe_t}",
                log_fn,
                timeout=nmap_cli_to,
                project_id=project_id,
            )
            parsed_cnt = 0
            if "<nmaprun" in xml_out:
                try:
                    s = xml_out.find("<nmaprun")
                    e = xml_out.rfind("</nmaprun>")
                    root = ET.fromstring(xml_out[s : e + 10])
                    for h in root.findall("host"):
                        addr_el = h.find("address")
                        ip_addr = addr_el.get("addr", "") if addr_el is not None else n_ip
                        for p in h.findall(".//port"):
                            state_el = p.find("state")
                            if state_el is not None and state_el.get("state") == "open":
                                port_id = int(p.get("portid", 0))
                                proto = p.get("protocol", "tcp")
                                svc_el = p.find("service")
                                svc_name = svc_el.get("name", "") if svc_el is not None else ""
                                product = svc_el.get("product", "") if svc_el is not None else ""
                                ver = svc_el.get("version", "") if svc_el is not None else ""
                                extra = svc_el.get("extrainfo", "") if svc_el is not None else ""

                                nse_notes = []
                                for scr in p.findall("script"):
                                    sid = scr.get("id", "")
                                    sout = (scr.get("output", "") or "").strip().replace("\n", " ")
                                    if sout:
                                        nse_notes.append(f"[{sid}: {sout[:75]}]")
                                    if sid == "ftp-anon" and "Anonymous FTP login allowed" in sout:
                                        agent.db.upsert_finding(
                                            project_id, "SPECTRE-Socket-NVT", f"Anonymous FTP Login Enabled on {canon_host}:{port_id} ({n_ip})",
                                            "Authentication Bypass", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                            "CWE-287", "A07:2021 - Identification and Authentication Failures", f"{canon_host}:{port_id}",
                                            sout[:500], "FTP serverda anonim (parolsiz) kirish ruxsat etilgan.", "FTP konfiguratsiyasida anonymous_enable=NO qiling.",
                                        )
                                full_ver = f"{product} {ver} {extra} {' '.join(nse_notes[:2])}".strip()
                                agent.db.upsert_port(project_id, canon_host, port_id, proto, ip=ip_addr, service=svc_name, version=full_ver[:220], source="nmap_deep_nse")
                                parsed_cnt += 1
                                log_fn(f"  [Nmap-Deep] {canon_host} ({n_ip}):{port_id}/{proto} -> {svc_name} | {full_ver[:120]}")
                except Exception as ex:
                    log_fn(f"  [!] Nmap Deep XML parse ogohlantirish: {ex}")
            return parsed_cnt

        ex_nm = concurrent.futures.ThreadPoolExecutor(max_workers=min(4, max(1, len(nmap_ips))))
        futs_nm = [ex_nm.submit(_nmap_one_ip, ip_i) for ip_i in nmap_ips]
        done_nm, _ = concurrent.futures.wait(futs_nm, timeout=(110 if prof_id_s2 == "enterprise_deep" else 75))
        nm_total_ports = sum((ft.result() or 0) for ft in done_nm if not ft.exception())
        ex_nm.shutdown(wait=False, cancel_futures=True)
        agent.db.log_task(project_id, "SPECTRE-Recon", "nmap", "COMPLETED", f"nmap -sV ({len(nmap_ips)} IPs)", f"Fingerprinted {nm_total_ports} open ports across {len(nmap_ips)} IPs")

    # 13.1 NetExec (nxc) SMB (445) & SSH (22) Deep Service / AD Domain Inspector
    nxc_bin = agent._find_binary("nxc") or agent._find_binary("netexec")
    allowed_ips = set(non_cdn_ips)
    if "netexec" in active_ids and nxc_bin:
        ports_now = agent.db.get_project_bundle(project_id).get("ports", [])
        smb_ips = sorted({
            p.get("ip") or p.get("host") for p in ports_now
            if int(p.get("port", 0)) == 445 and (p.get("ip") or p.get("host"))
            and (not target_host_only or (p.get("ip") in allowed_ips or str(p.get("host") or "").lower() == target_host_only.lower()))
        })
        for sip in smb_ips[:3]:
            canon_h = ip_to_primary_host.get(sip, sip)
            log_fn(f"[Tool 13.1 -> NetExec (nxc) SMB] {sip}:445 da OS versiyasi, Domain nomi va SMB Signing tekshirilmoqda...")
            nxc_out = agent._run_cli([nxc_bin, "smb", "--", sip], log_fn, timeout=20, project_id=project_id)
            if nxc_out.strip():
                clean_line = nxc_out.strip().splitlines()[-1]
                log_fn(f"  [NetExec-SMB] {clean_line}")
                agent.db.upsert_port(project_id, canon_h, 445, "tcp", ip=sip, service="microsoft-ds", version=clean_line[:200], source="netexec_smb")
                if "signing:false" in clean_line.lower():
                    agent.db.upsert_finding(
                        project_id, "SPECTRE-Socket-NVT", f"[CONFIRMED] SMB Signing Not Required / Legacy SMBv1 ({canon_h}:445)",
                        "Network Protocol Misconfiguration", "Medium", 6.5, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        "CWE-300", "A05:2021 - Security Misconfiguration", f"{canon_h}:445",
                        f"IP: {sip} | {clean_line}", "SMB serverda raqamli imzo (SMB Signing) majburiy emas — bu NTLM Relay hujumlariga yo'l ochadi.",
                        "GPO yoki smb.conf orqali SMB Signing'ni majburiy (server signing = mandatory) qiling.",
                        confidence="Confirmed-PoC (QoD: 95%)",
                    )
        ssh_ips = sorted({
            p.get("ip") or p.get("host") for p in ports_now
            if int(p.get("port", 0)) == 22 and (p.get("ip") or p.get("host"))
            and (not target_host_only or (p.get("ip") in allowed_ips or str(p.get("host") or "").lower() == target_host_only.lower()))
        })
        for ship in ssh_ips[:2]:
            canon_h = ip_to_primary_host.get(ship, ship)
            nxc_ssh = agent._run_cli([nxc_bin, "ssh", "--", ship], log_fn, timeout=12, project_id=project_id)
            if nxc_ssh.strip():
                ssh_line = nxc_ssh.strip().splitlines()[-1]
                m_ssh_ver = re.search(r"\[\*\]\s*(.+)$", ssh_line)
                clean_ssh_ver = m_ssh_ver.group(1).strip() if m_ssh_ver else ssh_line.strip()
                agent.db.upsert_port(project_id, canon_h, 22, "tcp", ip=ship, service="ssh", version=clean_ssh_ver[:180], source="netexec_ssh")

    # 3.3 MapCIDR Subnet Aggregator (real stdin subprocess when !has_proxy, pure offline fallback)
    if "mapcidr" in active_ids:
        import os as _os_mc
        all_ips = sorted({str(d.get("ip") or "").strip() for d in domains if d.get("ip")})
        mc_bin = agent._find_binary("mapcidr")
        if all_ips and mc_bin:
            cidr_stdin = "\n".join(f"{ip}/24" if "/" not in ip else ip for ip in all_ips if ip.count(".") == 3 or "/" in ip) + "\n"
            env_mc = _os_mc.environ.copy()
            extra_p = getattr(agent, "EXTRA_PATHS", ()) or ()
            if extra_p:
                env_mc["PATH"] = ":".join(extra_p) + ":" + env_mc.get("PATH", "")
            log_fn(f"[CMD] $ {shlex.quote(mc_bin)} -silent -aggregate")
            cidrs: list[str] = []
            mc_proc = None
            try:
                import signal as _sig_mc
                mc_proc = subprocess.Popen(
                    [mc_bin, "-silent", "-aggregate"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    env=env_mc,
                    start_new_session=True,
                )
                mc_lock = getattr(agent, "_proc_lock", None)
                mc_map = getattr(agent, "active_procs", None)
                if project_id and mc_lock is not None and isinstance(mc_map, dict):
                    with mc_lock:
                        mc_map.setdefault(project_id, []).append(mc_proc)
                mc_out, _ = mc_proc.communicate(input=cidr_stdin, timeout=10)
                cidrs = sorted({ln.strip() for ln in (mc_out or "").splitlines() if "/" in ln.strip()})
            except Exception:
                cidrs = []
            finally:
                if mc_proc is not None:
                    mc_lock = getattr(agent, "_proc_lock", None)
                    mc_map = getattr(agent, "active_procs", None)
                    if project_id and mc_lock is not None and isinstance(mc_map, dict):
                        with mc_lock:
                            plist = mc_map.get(project_id)
                            if plist and mc_proc in plist:
                                plist.remove(mc_proc)
                    if mc_proc.poll() is None:
                        try:
                            _os_mc.killpg(_os_mc.getpgid(mc_proc.pid), _sig_mc.SIGKILL)
                        except Exception:
                            try:
                                mc_proc.kill()
                            except Exception:
                                pass
                        try:
                            mc_proc.wait(timeout=1.5)
                        except Exception:
                            pass
            if not cidrs:
                cidrs = _offline_aggregate_cidrs(all_ips)
            if cidrs:
                agent.db.log_task(
                    project_id, "SPECTRE-Intel", "mapcidr", "COMPLETED",
                    "mapcidr -silent -aggregate", f"Aggregated Subnets ({len(cidrs)}): {', '.join(cidrs[:10])}",
                )
        elif all_ips:
            cidrs = _offline_aggregate_cidrs(all_ips)
            if cidrs:
                agent.db.log_task(
                    project_id, "SPECTRE-Intel", "mapcidr", "COMPLETED",
                    "offline:cidr_aggregate", f"Offline Aggregated Subnets ({len(cidrs)}): {', '.join(cidrs[:10])}",
                )

    # 13.2 Kerbrute Active Directory Port 88 Inspector
    krb_bin = agent._find_binary("kerbrute")
    if "kerbrute" in active_ids and krb_bin:
        ports_now = agent.db.get_project_bundle(project_id).get("ports", [])
        krb_ips = sorted({p.get("ip") or p.get("host") for p in ports_now if int(p.get("port", 0)) == 88 and (p.get("ip") or p.get("host"))})
        for kip in krb_ips[:2]:
            krb_dom = str(ip_to_primary_host.get(kip, "") or "")
            if krb_dom and "." in krb_dom and not krb_dom.replace(".", "").isdigit():
                kb_out = (agent._run_cli([krb_bin, "userenum", "--dc", kip, "-d", krb_dom, "/dev/null"], log_fn, timeout=8, project_id=project_id) or "").strip()
                low_kb = kb_out.lower()
                if kb_out and "done!" in low_kb and "error" not in low_kb and "couldn't" not in low_kb:
                    agent.db.log_task(project_id, "SPECTRE-Recon", "kerbrute", "COMPLETED", f"kerbrute userenum --dc {kip} -d {krb_dom}", kb_out[:200])


def _calibrate_origin_soft200(agent, base_url: str, proxy_u: str) -> tuple[str, int, int]:
    from core.native_bridge import fast_dual_baseline_threshold

    clean_base = base_url.rstrip("/")
    req_fn = getattr(agent, "_raw_session_get", None) or agent.session.get
    cal_hdrs = {"Accept-Encoding": "identity"}
    try:
        r1 = req_fn(f"{clean_base}/spectre-cal-alpha-918", headers=cal_hdrs, timeout=3.5, verify=False, allow_redirects=False)
        r2 = req_fn(f"{clean_base}/spectre-cal-bravo-742", headers=cal_hdrs, timeout=3.5, verify=False, allow_redirects=False)
    except requests.exceptions.RequestException:
        return ("proxy_failed", 0, 0) if proxy_u else ("strict", 0, 0)
    if int(r1.status_code) == 200 and int(r2.status_code) == 200:
        b1, b2 = r1.content or b"", r2.content or b""
        l1, l2 = len(b1), len(b2)
        base_len = (l1 + l2) // 2
        base_jit = abs(l1 - l2)
        tol = max(500, base_jit * 4, int(base_len * 0.12), fast_dual_baseline_threshold(base_len, base_jit))
        w1 = len(b1.decode("utf-8", errors="ignore").split())
        w2 = len(b2.decode("utf-8", errors="ignore").split())
        meta_map = getattr(agent, "_soft200_meta", None)
        if not isinstance(meta_map, dict):
            meta_map = {}
            try:
                agent._soft200_meta = meta_map
            except Exception:
                pass
        meta_map[clean_base] = {
            "words": (w1 + w2) // 2,
            "ct": str(r1.headers.get("Content-Type") or "").lower(),
        }
        return ("soft200", base_len, tol)
    return ("strict", 0, 0)


_NON_HTML_SENSITIVE_SUFFIXES = (
    "/.htaccess", "/.htpasswd", "/.env", "/.env.local", "/.env.production", "/.env.staging",
    "/.env.backup", "/.git/head", "/.git/config", "/web.config", "/web.config.bak",
    "/composer.json", "/composer.lock", "/package.json", "/package.json.bak", "/package-lock.json",
    "/pnpm-lock.yaml", "/yarn.lock", "/poetry.lock", "/cargo.lock", "/go.mod", "/pom.xml",
    "/docker-compose.yml", "/docker-compose.prod.yml", "/application.yml", "/application-prod.yml",
    "/appsettings.json", "/appsettings.production.json", "/swagger.json", "/openapi.json",
    "/openapi.yaml", "/v3/api-docs", "/metrics", "/actuator/env", "/actuator/prometheus",
    "/actuator/configprops", "/actuator/mappings", "/actuator/threaddump",
)


def _is_bogus_html_or_spa_hit(
    hit_url: str,
    status_code: int,
    content_type: str = "",
    words: int = -1,
    cal_state: tuple[str, int, int] = ("strict", 0, 0),
    base_words: int = 0,
    tech_exts: str = "",
) -> bool:
    if int(status_code) != 200:
        return False
    p_low = urllib.parse.urlsplit(str(hit_url or "").strip()).path.lower()
    ct_low = str(content_type or "").lower()
    is_soft = cal_state[0] == "soft200"
    if is_soft and words >= 0 and base_words > 0 and abs(int(words) - int(base_words)) <= max(25, int(base_words * 0.15)):
        return True
    is_non_html_artifact = p_low.endswith(_NON_HTML_SENSITIVE_SUFFIXES) or p_low.endswith(
        (".bak", ".sql", ".zip", ".tar.gz", ".kdbx", ".yml", ".yaml", ".json", ".lock", ".toml")
    )
    if is_non_html_artifact and ("text/html" in ct_low or (is_soft and p_low.endswith(("/.htaccess", "/.htpasswd")))):
        return True
    if is_soft and p_low.endswith("/index.php") and ".php" not in str(tech_exts or "").lower():
        return True
    return False


def _is_soft200_hit(cal_state: tuple[str, int, int], status_code: int, body_len: int) -> bool:
    mode_c, base_l, tol_c = cal_state
    return mode_c == "soft200" and int(status_code) == 200 and int(body_len) >= 0 and abs(int(body_len) - base_l) <= tol_c


def _build_contextual_discovery_wordlist(tmp_web: str, url_sig_w: str, custom_wordlist: str) -> str:
    import os
    from core.threat_intel_pack import INTEL_WORDLISTS_DIR

    words_ord: list[str] = []
    seen_w: set[str] = set()

    def _push_lines(lines_it, cap_n: int):
        added = 0
        for raw_w in lines_it:
            w = str(raw_w or "").strip().lstrip("/")
            if not w or w.startswith("#") or " " in w or w in seen_w:
                continue
            seen_w.add(w)
            words_ord.append(w)
            added += 1
            if added >= cap_n:
                break

    _push_lines(
        (
            "api", "api-docs", "swagger.json", "openapi.json", "openapi.yaml", "docs", "redoc",
            "v1", "v2", "v3", "graphql", "rest", "ftp", "encryptionkeys", "support/logs",
            "metrics", "actuator", "actuator/env", "actuator/health", "actuator/prometheus",
            "health", "status", "version", "admin", "portal", "internal", "config",
            ".env", ".git/HEAD", "package.json", "package.json.bak", "composer.json",
            "server-status", "debug/vars",
        ),
        40,
    )
    if custom_wordlist and os.path.isfile(custom_wordlist):
        try:
            _push_lines(Path(custom_wordlist).read_text(encoding="utf-8", errors="ignore").splitlines(), 350)
        except Exception:
            pass
    _wl_candidates = (
        INTEL_WORDLISTS_DIR / "web_paths_seclists.txt",
        Path.home() / "SecLists/Discovery/Web-Content/common.txt",
        Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
        Path("/usr/share/wordlists/dirb/common.txt"),
    )
    for cand_pf in _wl_candidates:
        if cand_pf.is_file():
            try:
                _push_lines(cand_pf.read_text(encoding="utf-8", errors="ignore").splitlines(), 1550)
            except Exception:
                pass
            break
    out_wl = os.path.join(tmp_web, f"wordlist_{url_sig_w}.txt")
    Path(out_wl).write_text("\n".join(words_ord) + "\n", encoding="utf-8")
    return out_wl


def _build_compact_config_wordlist(tmp_web: str, url_sig_w: str) -> str:
    import os

    cfg_paths = (
        ".env.local", ".env.production", ".env.staging", ".env.backup", ".git/HEAD", ".git/config",
        "docker-compose.yml", "docker-compose.prod.yml", "application.yml", "application-prod.yml",
        "appsettings.json", "appsettings.Production.json", "web.config.bak", "config.php.bak",
        "wp-config.php.bak", "composer.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
        "poetry.lock", "Cargo.lock", "go.mod", "pom.xml", "swagger/v1/swagger.json", "v3/api-docs",
        "api-docs", "openapi.yaml", "actuator/env", "actuator/configprops", "actuator/mappings",
        "actuator/prometheus", "actuator/threaddump", "server-status", "nginx_status", "phpinfo.php",
        "info.php", "backup.zip", "backup.sql", "db.sql", "dump.sql", ".well-known/openid-configuration",
        ".well-known/jwks.json", ".well-known/security.txt", "graphql/schema.json", "admin/config",
        "internal/health", "debug/vars", "debug/pprof/", "metrics", "version", "api/version",
    )
    out_cfg = os.path.join(tmp_web, f"cfg_wordlist_{url_sig_w}.txt")
    Path(out_cfg).write_text("\n".join(cfg_paths) + "\n", encoding="utf-8")
    return out_cfg


def _derive_url_tech_extensions(agent, project_id: int, target_url: str, dom: str, is_ent_deep: bool) -> str:
    svcs = agent.db.get_project_bundle(project_id).get("http_services", [])
    clean_u = target_url.rstrip("/").lower()
    blob_parts: list[str] = []
    for row in svcs:
        ru = str(row.get("url") or "").rstrip("/").lower()
        if ru == clean_u or (dom and f"://{dom.lower()}" in ru):
            blob_parts.append(f"{row.get('tech_stack', '')} {row.get('server', '')}".lower())
    blob = " ".join(blob_parts)
    exts: list[str] = []
    if any(k in blob for k in ("php", "wordpress", "laravel", "drupal", "joomla", "symfony", "yii")):
        exts.extend([".php", ".json", ".bak"])
    if any(k in blob for k in ("spring", "tomcat", "java", "jetty", "jboss", "wildfly")):
        exts.extend([".json", ".jsp", ".yaml"])
    if any(k in blob for k in ("iis", "asp.net", "microsoft-httpapi")):
        exts.extend([".aspx", ".ashx", ".config", ".json"])
    if is_ent_deep and not exts:
        exts.extend([".json", ".yaml", ".bak"])
    dedup = list(dict.fromkeys(exts))[:2]
    return ",".join(dedup)


def _resolve_cli_vhost_transport(dom: str, target_url: str, proxy_u: str, agent=None, project_id: int = 0) -> tuple[bool, str, str]:
    import ipaddress as _ipa_vh
    import socket as _sock_vh
    from core.scope_guard import ScopeGuard
    from agents.recon_agent import _SCOPED_VHOST_MAPS, _VHOST_MAP_LOCK, _lookup_scoped_vhost_ip

    h_clean = (dom or "").strip().lower().strip("[]")
    if not h_clean or proxy_u:
        return False, "", target_url
    try:
        _ipa_vh.ip_address(h_clean)
        return False, "", target_url
    except ValueError:
        pass
    vh_ip = _lookup_scoped_vhost_ip(h_clean)
    if not vh_ip and project_id > 0:
        with _VHOST_MAP_LOCK:
            pm = _SCOPED_VHOST_MAPS.get(int(project_id))
            if isinstance(pm, dict):
                vh_ip = str(pm.get(h_clean) or "").strip()
    if not vh_ip and agent is not None:
        vh_ip = str((getattr(agent, "_host_to_ip", None) or {}).get(h_clean) or "").split(",")[0].strip()
    if not vh_ip and agent is not None and project_id > 0 and hasattr(getattr(agent, "db", None), "get_project_bundle"):
        try:
            for d_r in (agent.db.get_project_bundle(project_id).get("domains") or []):
                if str(d_r.get("domain") or "").strip().lower() == h_clean and d_r.get("ip"):
                    vh_ip = str(d_r["ip"]).split(",")[0].strip()
                    break
        except Exception:
            pass
    try:
        if _sock_vh.getaddrinfo(h_clean, None):
            return False, vh_ip, target_url
    except Exception:
        pass
    if not vh_ip:
        if h_clean.endswith((".local", ".test", ".invalid")):
            return False, "", target_url
        return True, "", ""
    pu = urllib.parse.urlparse(target_url)
    ip_host = ScopeGuard.format_url_host(vh_ip)
    netloc_ip = f"{ip_host}:{pu.port}" if pu.port else ip_host
    ip_url = urllib.parse.urlunparse((pu.scheme or "https", netloc_ip, pu.path or "", "", "", ""))
    return True, vh_ip, ip_url


def run_deep_web_and_fuzz_tools(
    agent,
    project_id: int,
    url: str,
    dom: str,
    primary_host: str,
    is_high_val: bool,
    scope,
    active_ids: set,
    js_list: list,
    log_fn,
    phase: str = "all",
    allow_archive: bool | None = None,
    custom_wordlist: str = "",
    representative_urls: set[str] | None = None,
    prof_spec: dict | None = None,
):
    import os
    import re
    import shlex
    import threading

    safe_url = shlex.quote(url)
    safe_dom = shlex.quote(dom)
    proxy_u = _get_session_proxy_url(agent)
    if proxy_u and not _verify_proxy_fail_closed(proxy_u):
        log_fn(f"  [PROXY-FAIL-CLOSED] {url}: sozlangan proksi ({proxy_u}) mavjud emas — CLI veb kashfiyot to'xtatildi.")
        return
    import hashlib as _hl_ww
    from core.models import resolve_writable_runtime_dir
    js_lock = threading.Lock()
    rt_cli = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
    tmp_web = str(rt_cli / "workspaces" / "tmp" / f"web_{project_id}_{os.getpid()}")
    os.makedirs(tmp_web, mode=0o700, exist_ok=True)
    url_sig_w = _hl_ww.sha256(url.encode("utf-8", errors="ignore")).hexdigest()[:12]
    run_arch = (dom == primary_host) if allow_archive is None else bool(allow_archive)
    prof_d = prof_spec or {}
    prof_id_w = str(prof_d.get("id") or "").strip().lower()
    is_ent_deep = prof_id_w == "enterprise_deep"
    is_deep_prof = prof_id_w in ("enterprise_deep", "deep_web_dast")
    is_rep_cluster = (dom == primary_host) or bool(representative_urls and url.rstrip("/") in representative_urls)
    is_unresolvable_vhost, vh_ip_w, vh_ip_url = _resolve_cli_vhost_transport(dom, url, proxy_u, agent=agent, project_id=project_id)
    is_loopback_w = dom.lower() in ("127.0.0.1", "localhost", "::1") or dom.startswith("127.")

    def _task_whatweb():
        if is_unresolvable_vhost or (proxy_u and proxy_u.lower().startswith("socks")):
            return
        if "whatweb" in active_ids and agent._find_binary("whatweb") and is_high_val:
            ww_json_file = os.path.join(tmp_web, f"whatweb_{url_sig_w}.json")
            log_fn(f"[Tool 4.2 -> WhatWeb Deep -a 3] {url} texnologik steki va plaginlari JSON formatda chuqur tahlil qilinmoqda...")
            ww_cmd = ["whatweb", "--color=never", "-a", "3", f"--log-json={ww_json_file}"]
            if proxy_u:
                from core.scope_guard import ScopeGuard
                p_ww = urllib.parse.urlparse(proxy_u)
                ww_p = p_ww.port or (443 if (p_ww.scheme or "").lower() == "https" else 80)
                if not p_ww.hostname or not ww_p:
                    return
                ww_host = ScopeGuard.format_url_host(p_ww.hostname)
                ww_cmd.extend(["--proxy", f"{ww_host}:{ww_p}"])
                if p_ww.username:
                    ww_u = urllib.parse.unquote(p_ww.username)
                    ww_pw = urllib.parse.unquote(p_ww.password or "")
                    ww_cmd.extend(["--proxy-user", f"{ww_u}:{ww_pw}"])
            ww_cmd.extend(["--", url])
            ww_out = agent._run_cli(ww_cmd, log_fn, timeout=25, project_id=project_id)
            ww_techs = []
            if os.path.exists(ww_json_file):
                try:
                    raw_txt = open(ww_json_file, "r", errors="ignore").read().strip()
                    for line in raw_txt.splitlines():
                        line = line.strip().rstrip(",")
                        if not line.startswith("{"):
                            continue
                        obj = json.loads(line)
                        plugins = obj.get("plugins", {})
                        for p_name, p_val in plugins.items():
                            if p_name in ("Title", "IP", "Country", "HTTPServer", "RedirectLocation", "UncommonHeaders", "Script", "HTML5"):
                                continue
                            vers = p_val.get("version", []) if isinstance(p_val, dict) else []
                            lbl = f"{p_name} {'/'.join(str(v) for v in vers[:2])}".strip()
                            if lbl and lbl not in ww_techs:
                                ww_techs.append(lbl)
                except Exception:
                    pass
            if ww_techs:
                log_fn(f"  [WhatWeb-Deep] {url} -> {', '.join(ww_techs[:10])}")
                agent.db.merge_http_tech_stack(project_id, url, ww_techs)
            ww_low = (ww_out or "").lower()
            if ww_techs or not any(err_k in ww_low for err_k in ("error opening:", "no address for", "execution expired")):
                agent.db.log_task(project_id, "SPECTRE-Recon", "whatweb", "COMPLETED", f"whatweb -a 3 {url}", (", ".join(ww_techs) or ww_out)[:300])

    def _task_katana():
        if is_unresolvable_vhost:
            return
        if "katana" in active_ids and agent._find_binary("katana") and is_high_val:
            kt_d = 3 if is_deep_prof else 2
            kt_ct = "28s" if is_deep_prof else "14s"
            kt_to = 36 if is_deep_prof else 22
            kt_cap = 500 if is_ent_deep else (320 if is_deep_prof else 180)
            js_cap = 80 if is_deep_prof else 40
            log_fn(f"[Tool 5.1 -> Katana Deep -d {kt_d} -jc -fs rdn] {url} chuqur crawl qilinmoqda...")
            px_k = f" -proxy {shlex.quote(proxy_u)}" if proxy_u else ""
            kt_out = agent._run_cli(
                f"katana -u {safe_url} -d {kt_d} -jc -kf robotstxt -fs rdn -fx -timeout 5 -ct {kt_ct} -silent -ef woff,woff2,ttf,css,png,jpg,jpeg,gif,svg,ico -c 15{px_k}",
                log_fn,
                timeout=kt_to,
                project_id=project_id,
            )
            kt_cnt = 0
            for k_url in kt_out.splitlines()[:kt_cap]:
                u = agent._record_discovered_url(project_id, k_url, url, scope, "katana_deep")
                if u:
                    kt_cnt += 1
                    if u.endswith(".js"):
                        with js_lock:
                            if len(js_list) < js_cap and u not in js_list:
                                js_list.append(u)
            agent.db.log_task(project_id, "SPECTRE-Recon", "katana", "COMPLETED", f"katana -u {url} -d {kt_d}", f"Discovered {kt_cnt} URLs/JS assets")
            log_fn(f"  [+] Katana Deep yakunlandi: {kt_cnt} ta URL/form/JS topildi.")

    def _task_httpx():
        if is_unresolvable_vhost and not vh_ip_url:
            return
        if "httpx" in active_ids and agent._find_binary("httpx") and is_high_val:
            hx_bin = agent._find_binary("httpx")
            hx_u = vh_ip_url if is_unresolvable_vhost else url
            hx_cmd = [hx_bin, "-u", hx_u, "-silent", "-title", "-tech-detect", "-status-code", "-server", "-json"]
            if is_unresolvable_vhost:
                hx_cmd.extend(["-H", f"Host: {dom}"])
            if proxy_u:
                hx_cmd.extend(["-http-proxy", proxy_u])
            hx_out = agent._run_cli(hx_cmd, log_fn, timeout=18, project_id=project_id)
            hx_merged = 0
            for line in hx_out.splitlines():
                if line.strip().startswith("{"):
                    try:
                        hx_obj = json.loads(line.strip())
                        hx_techs = hx_obj.get("tech", [])
                        if hx_techs:
                            hx_merged += len(hx_techs)
                            log_fn(f"  [HTTPX-Tech] {url} -> {', '.join(hx_techs[:8])}")
                            agent.db.merge_http_tech_stack(project_id, url, hx_techs)
                    except Exception:
                        pass
            agent.db.log_task(project_id, "SPECTRE-Recon", "httpx", "COMPLETED", f"httpx -u {url}", f"Fingerprinted {hx_merged} tech signals")

    def _task_hakrawler():
        if proxy_u or is_unresolvable_vhost:
            return
        if "hakrawler" in active_ids and agent._find_binary("hakrawler") and is_high_val:
            log_fn(f"[Tool 5.6 -> Hakrawler] {url} qo'shimcha endpoint va JS linklari yig'ilmoqda...")
            hk_out = agent._run_cli(f"echo {safe_url} | hakrawler -d 2 -subs -u", log_fn, timeout=20, project_id=project_id)
            for hk_url in hk_out.splitlines()[:100]:
                hk_s = hk_url.strip()
                if not hk_s.startswith(("http://", "https://")) or " " in hk_s:
                    continue
                u = agent._record_discovered_url(project_id, hk_s, url, scope, "hakrawler")
                if u and u.endswith(".js"):
                    with js_lock:
                        if len(js_list) < 40 and u not in js_list:
                            js_list.append(u)

    def _task_subjs():
        if proxy_u or is_unresolvable_vhost:
            return
        if "subjs" in active_ids and agent._find_binary("subjs") and is_high_val:
            sj_out = agent._run_cli(f"echo {safe_url} | subjs", log_fn, timeout=14, project_id=project_id)
            for sj_u in sj_out.splitlines()[:50]:
                if sj_u.strip().startswith("http"):
                    u = agent._record_discovered_url(project_id, sj_u.strip(), url, scope, "subjs")
                    if u and u.endswith(".js"):
                        with js_lock:
                            if len(js_list) < 40 and u not in js_list:
                                js_list.append(u)

    def _task_wafw00f():
        if is_unresolvable_vhost or (proxy_u and proxy_u.lower().startswith("socks")):
            return
        if "wafw00f" in active_ids and agent._find_binary("wafw00f") and (dom == primary_host or (is_ent_deep and is_rep_cluster and is_high_val)):
            log_fn(f"[Tool 4.3 -> Wafw00f Deep -a] {url} da barcha WAF qatlamlari tekshirilmoqda...")
            px_wf = f" -p {shlex.quote(proxy_u)}" if proxy_u else ""
            wf_out = agent._run_cli(f"wafw00f --no-colors -a{px_wf} {safe_url}", log_fn, timeout=22, project_id=project_id)
            clean_wf = re.sub(r"\x1b\[[0-9;]*m", "", wf_out)
            m_waf = re.search(r"is behind\s+([^\r\n(]+)", clean_wf)
            waf_summary = "No WAF detected"
            if m_waf:
                waf_name = m_waf.group(1).strip()
                waf_summary = f"Detected WAF: {waf_name}"
                log_fn(f"  [Wafw00f] Aniqlangan WAF: {waf_name}")
                with agent.db._lock, agent.db._get_conn() as conn:
                    cur_w = conn.execute("SELECT waf FROM http_services WHERE project_id=? AND url=?", (project_id, url)).fetchone()
                    prev_w = str(cur_w[0] or "").strip() if cur_w else ""
                    merged_w = prev_w if (prev_w and waf_name.lower() in prev_w.lower()) else (f"{prev_w} / {waf_name}" if prev_w else waf_name)
                    conn.execute("UPDATE http_services SET waf=? WHERE project_id=? AND url=?", (merged_w[:80], project_id, url))
            agent.db.log_task(project_id, "SPECTRE-Recon", "wafw00f", "COMPLETED", f"wafw00f -a {url}", waf_summary)

    def _task_history():
        if not run_arch or is_loopback_w:
            return
        from core.scope_guard import ScopeGuard
        arch_dom = ScopeGuard.extract_apex_domain(dom) or dom
        safe_arch_dom = shlex.quote(arch_dom)
        seen_arch = getattr(agent, "_seen_cli_archive_keys", None)
        if seen_arch is None:
            agent._seen_cli_archive_keys = set()
            seen_arch = agent._seen_cli_archive_keys
        arch_key = (int(project_id), arch_dom.lower())
        with getattr(agent, "_cache_lock", threading.Lock()):
            if arch_key in seen_arch:
                return
            seen_arch.add(arch_key)
        hist_cap = 650 if is_ent_deep else (400 if is_deep_prof else 250)
        hist_to = 26 if is_ent_deep else 16
        js_arch_cap = 80 if is_deep_prof else 40
        for hist_bin in ("waybackurls", "gau"):
            if hist_bin not in active_ids or not agent._find_binary(hist_bin):
                continue
            if hist_bin == "waybackurls":
                if proxy_u:
                    continue
                cmd: str | list[str] = f"echo {safe_arch_dom} | waybackurls"
            else:
                gau_bin = agent._find_binary("gau")
                cmd = [gau_bin, arch_dom, "--subs", "--providers", "otx,urlscan", "--timeout", "5"]
                if proxy_u:
                    cmd.extend(["--proxy", proxy_u])
            log_fn(f"[Tool 5 -> {hist_bin.upper()}] {arch_dom} tarixiy arxiv URL'lari yig'ilmoqda...")
            h_out = agent._run_cli(cmd, log_fn, timeout=hist_to, project_id=project_id)
            h_cnt = 0
            for h_url in h_out.splitlines()[:hist_cap]:
                u = agent._record_discovered_url(project_id, h_url, url, scope, hist_bin)
                if u:
                    h_cnt += 1
                    if u.endswith(".js"):
                        with js_lock:
                            if len(js_list) < js_arch_cap and u not in js_list:
                                js_list.append(u)
            agent.db.log_task(project_id, "SPECTRE-Recon", hist_bin, "COMPLETED", f"{hist_bin} {arch_dom}", f"Collected {h_cnt} archived URLs")
            log_fn(f"  [+] {hist_bin.upper()} yakunlandi: {h_cnt} ta tarixiy URL bazaga qo'shildi.")
        if "waymore" in active_ids and agent._find_binary("waymore") and not (proxy_u and proxy_u.lower().startswith("socks")):
            wm_bin = agent._find_binary("waymore")
            wm_out_file = os.path.join(tmp_web, f"waymore_{url_sig_w}.txt")
            wm_lim = "300" if is_ent_deep else "100"
            wm_cap = 350 if is_ent_deep else 120
            wm_cmd = [wm_bin, "-i", arch_dom, "-mode", "U", "-l", wm_lim, "-oU", wm_out_file]
            if proxy_u:
                wm_cmd.extend(["-p", proxy_u])
            agent._run_cli(wm_cmd, log_fn, timeout=(30 if is_ent_deep else 20), project_id=project_id)
            wm_cnt = 0
            if os.path.exists(wm_out_file):
                try:
                    for w_u in Path(wm_out_file).read_text(encoding="utf-8", errors="ignore").splitlines()[:wm_cap]:
                        u = agent._record_discovered_url(project_id, w_u.strip(), url, scope, "waymore")
                        if u:
                            wm_cnt += 1
                            if u.endswith(".js"):
                                with js_lock:
                                    if len(js_list) < js_arch_cap and u not in js_list:
                                        js_list.append(u)
                except Exception:
                    pass
            agent.db.log_task(project_id, "SPECTRE-Recon", "waymore", "COMPLETED", f"waymore -i {arch_dom}", f"Collected {wm_cnt} archived URLs")

    def _task_primary_crawlers():
        if is_unresolvable_vhost or not (dom == primary_host or (is_ent_deep and is_rep_cluster and is_high_val)):
            return
        if dom == primary_host and not proxy_u and not is_loopback_w and "httprobe" in active_ids and agent._find_binary("httprobe"):
            hp_out = agent._run_cli(f"echo {safe_dom} | httprobe -c 10 -t 3000", log_fn, timeout=10, project_id=project_id)
            for hp_u in hp_out.splitlines():
                if hp_u.strip().startswith("http"):
                    agent._record_discovered_url(project_id, hp_u.strip(), url, scope, "httprobe")
        if "gospider" in active_ids and agent._find_binary("gospider"):
            gs_d = 3 if is_ent_deep else 2
            gs_cap = 260 if is_ent_deep else 120
            log_fn(f"[Tool 5.5 -> GoSpider] {url} chuqur link va JS qidiruvi...")
            px_gs = f" -p {shlex.quote(proxy_u)}" if proxy_u else ""
            gs_out = agent._run_cli(f"gospider -s {safe_url} -d {gs_d} -c 10 -t 5 --js -q{px_gs}", log_fn, timeout=(28 if is_ent_deep else 20), project_id=project_id)
            gs_cnt = 0
            for gs_line in gs_out.splitlines()[:gs_cap]:
                for m_u in re.findall(r"https?://[^\s\"'<>]+", gs_line):
                    u = agent._record_discovered_url(project_id, m_u, url, scope, "gospider")
                    if u:
                        gs_cnt += 1
                        if u.endswith(".js"):
                            with js_lock:
                                if len(js_list) < (80 if is_deep_prof else 40) and u not in js_list:
                                    js_list.append(u)
            agent.db.log_task(project_id, "SPECTRE-Recon", "gospider", "COMPLETED", f"gospider -s {url}", f"Discovered {gs_cnt} links/JS assets")

    if phase in ("all", "crawl_only"):
        tasks_to_run = []
        if is_high_val:
            tasks_to_run.extend([_task_whatweb, _task_katana, _task_httpx, _task_hakrawler, _task_subjs])
        if run_arch:
            tasks_to_run.append(_task_history)
        if is_high_val and (dom == primary_host or (is_ent_deep and is_rep_cluster)):
            tasks_to_run.extend([_task_wafw00f, _task_primary_crawlers])
        if tasks_to_run:
            ex_w = concurrent.futures.ThreadPoolExecutor(max_workers=6)
            futs_w = [ex_w.submit(fn) for fn in tasks_to_run]
            concurrent.futures.wait(futs_w, timeout=(46 if is_deep_prof else 34))
            ex_w.shutdown(wait=False, cancel_futures=True)
        if phase == "crawl_only":
            return

    if dom.lower() in getattr(agent, "_dead_hosts", set()):
        return
    if representative_urls and url.rstrip("/") not in representative_urls and dom != primary_host:
        return

    cal_state = _calibrate_origin_soft200(agent, url, proxy_u)
    if cal_state[0] == "proxy_failed":
        log_fn(f"  [PROXY-FAIL-CLOSED] {url}: Dual-Baseline kalibratsiya proksi orqali o'tmadi — kashfiyot to'xtatildi.")
        return
    active_wl_file = _build_contextual_discovery_wordlist(tmp_web, url_sig_w, custom_wordlist)
    is_fuzz_target = (
        is_ent_deep
        or bool(representative_urls and url.rstrip("/") in representative_urls)
        or (dom == primary_host)
        or any(k in dom.split(".")[0].lower() for k in ("api", "admin", "my", "id", "auth", "sso", "portal"))
    )
    ff_bin_top = agent._find_binary("ffuf")
    ff_ready = ("ffuf" in active_ids) and bool(ff_bin_top) and os.path.exists(active_wl_file)
    tech_exts = _derive_url_tech_extensions(agent, project_id, url, dom, is_ent_deep)
    soft_meta = ((getattr(agent, "_soft200_meta", None) or {}).get(url.rstrip("/")) or {})
    base_words_cal = int(soft_meta.get("words") or 0)

    def _discover_ffuf_paths():
        if is_unresolvable_vhost and not vh_ip_url:
            return
        if ff_ready and is_fuzz_target:
            ffuf_json = os.path.join(tmp_web, f"ffuf_{url_sig_w}.json")
            ff_maxtime = "36" if is_ent_deep else ("28" if is_deep_prof else "22")
            ff_to = 44 if is_ent_deep else (34 if is_deep_prof else 28)
            ff_cap = 180 if is_ent_deep else 80
            ff_rate = "320" if is_loopback_w else "180"
            ff_base_u = vh_ip_url.rstrip("/") if is_unresolvable_vhost else url.rstrip("/")
            ff_cmd = [
                ff_bin_top, "-u", f"{ff_base_u}/FUZZ", "-w", active_wl_file,
                "-mc", "200,204,301,302,307,401,403,405", "-ac", "-t", "20", "-rate", ff_rate, "-maxtime", ff_maxtime,
                "-of", "json", "-o", ffuf_json, "-s",
            ]
            if is_unresolvable_vhost:
                ff_cmd.extend(["-H", f"Host: {dom}"])
                if ff_base_u.lower().startswith("https://"):
                    ff_cmd.extend(["-sni", dom])
            if tech_exts:
                ff_cmd.extend(["-e", tech_exts])
            if is_ent_deep:
                ff_cmd.extend(["-recursion", "-recursion-depth", "1"])
            if proxy_u:
                ff_cmd.extend(["-x", proxy_u])
            log_fn(f"[Tool 6.1 -> FFUF Auto-Calibrated (-ac)] {url.rstrip('/')}/FUZZ da kontekstual katalog kashfiyoti...")
            agent._run_cli(ff_cmd, log_fn, timeout=ff_to, project_id=project_id)
            ff_hits = 0
            if os.path.exists(ffuf_json):
                try:
                    f_data = json.loads(Path(ffuf_json).read_text(encoding="utf-8", errors="ignore") or "{}")
                    for res in (f_data.get("results") or [])[:ff_cap]:
                        f_url = str(res.get("url") or "")
                        if is_unresolvable_vhost and f_url.startswith(ff_base_u):
                            f_url = url.rstrip("/") + f_url[len(ff_base_u):]
                        f_stat = int(res.get("status") or 0)
                        f_len = int(res.get("length") if res.get("length") is not None else -1)
                        f_words = int(res.get("words") if res.get("words") is not None else -1)
                        f_ct = str(res.get("content-type") or res.get("content_type") or "")
                        if (
                            f_url
                            and not _is_soft200_hit(cal_state, f_stat, f_len)
                            and not _is_bogus_html_or_spa_hit(f_url, f_stat, f_ct, f_words, cal_state, base_words_cal, tech_exts)
                        ):
                            if agent._record_discovered_url(project_id, f_url, url, scope, f"ffuf_ac_{f_stat}", status_code=f_stat):
                                ff_hits += 1
                            log_fn(f"  [FFUF-Hit] HTTP {f_stat} ({f_len}B) -> {f_url}")
                except Exception as ex:
                    log_fn(f"  [!] FFUF JSON parse ogohlantirish: {ex}")
            agent.db.log_task(project_id, "SPECTRE-Recon", "ffuf", "COMPLETED", f"ffuf -u {url.rstrip('/')}/FUZZ", f"Discovered {ff_hits} calibrated paths")

    def _discover_dirsearch_paths():
        if is_unresolvable_vhost and not vh_ip_url:
            return
        ds_bin = agent._find_binary("dirsearch")
        if "dirsearch" not in active_ids or not ds_bin or not is_fuzz_target:
            return
        if ff_ready and not is_ent_deep:
            return
        ds_wl = _build_compact_config_wordlist(tmp_web, url_sig_w) if ff_ready else active_wl_file
        ds_threads = "8" if ff_ready else "16"
        ds_json = os.path.join(tmp_web, f"dirsearch_{url_sig_w}.json")
        ds_base_u = vh_ip_url.rstrip("/") if is_unresolvable_vhost else url.rstrip("/")
        ds_cmd = [
            ds_bin, "-u", ds_base_u, "-w", ds_wl, "-m", "GET",
            "-q", "-t", ds_threads, "--timeout=4", "--max-time=22", "--format=json", "-o", ds_json,
        ]
        if is_unresolvable_vhost:
            ds_cmd.extend(["-H", f"Host: {dom}"])
        if proxy_u:
            ds_cmd.extend(["--proxy", proxy_u])
        log_fn(f"[Tool 6.2 -> Dirsearch Discovery] {url.rstrip('/')} yo'llari tekshirilmoqda...")
        ds_out = agent._run_cli(ds_cmd, log_fn, timeout=25, project_id=project_id)
        ds_hits = 0
        if os.path.exists(ds_json):
            try:
                ds_obj = json.loads(Path(ds_json).read_text(encoding="utf-8", errors="ignore") or "{}")
                rows_ds = ds_obj.get("results") if isinstance(ds_obj, dict) else (ds_obj if isinstance(ds_obj, list) else [])
                for item in (rows_ds or [])[:80]:
                    if not isinstance(item, dict):
                        continue
                    h_u = str(item.get("url") or item.get("path") or "").strip()
                    if is_unresolvable_vhost and h_u.startswith(ds_base_u):
                        h_u = url.rstrip("/") + h_u[len(ds_base_u):]
                    h_st = int(item.get("status") or 0)
                    h_ln = int(item.get("content-length") if item.get("content-length") is not None else item.get("contentLength", -1))
                    h_ct = str(item.get("content-type") or item.get("contentType") or "")
                    if (
                        h_u
                        and h_st not in (0, 404, 400, 429, 502, 503)
                        and not _is_soft200_hit(cal_state, h_st, h_ln)
                        and not _is_bogus_html_or_spa_hit(h_u, h_st, h_ct, -1, cal_state, base_words_cal, tech_exts)
                    ):
                        if agent._record_discovered_url(project_id, h_u, url, scope, f"dirsearch_{h_st}", status_code=h_st):
                            ds_hits += 1
            except Exception:
                pass
        if ds_hits == 0 and ds_out:
            for ln in ds_out.splitlines()[:80]:
                m_ds = re.search(r"\b(\d{3})\b\s+(?:(\d+)B\s+)?(https?://\S+|/\S+)", ln)
                if m_ds:
                    st_v = int(m_ds.group(1))
                    ln_v = int(m_ds.group(2)) if m_ds.group(2) else -1
                    u_v = m_ds.group(3).strip()
                    if (
                        st_v not in (404, 400, 429, 502, 503)
                        and not _is_soft200_hit(cal_state, st_v, ln_v)
                        and not _is_bogus_html_or_spa_hit(u_v, st_v, "", -1, cal_state, base_words_cal, tech_exts)
                    ):
                        if agent._record_discovered_url(project_id, u_v, url, scope, f"dirsearch_{st_v}", status_code=st_v):
                            ds_hits += 1
        agent.db.log_task(project_id, "SPECTRE-Recon", "dirsearch", "COMPLETED", f"dirsearch -u {url}", f"Discovered {ds_hits} calibrated paths")

    def _discover_gobuster_paths():
        gb_bin = agent._find_binary("gobuster")
        if is_unresolvable_vhost or ff_ready or "gobuster" not in active_ids or not gb_bin or not is_fuzz_target:
            return
        gb_cmd = [
            gb_bin, "dir", "-u", url.rstrip("/"), "-w", active_wl_file,
            "-q", "--no-error", "-k", "-t", "16", "--timeout", "4s", "-b", "404,400,429,502,503",
        ]
        if proxy_u:
            gb_cmd.extend(["--proxy", proxy_u])
        log_fn(f"[Tool 6.3 -> Gobuster Dir Discovery] {url.rstrip('/')} kataloglari tekshirilmoqda...")
        gb_out = agent._run_cli(gb_cmd, log_fn, timeout=24, project_id=project_id)
        gb_hits = 0
        for ln in (gb_out or "").splitlines()[:100]:
            m_gb = re.search(r"^(\S+)\s+.*?\(Status:\s*(\d{3})\)(?:.*?\[Size:\s*(\d+)\])?", ln.strip())
            if m_gb:
                raw_p, st_s, sz_s = m_gb.group(1), m_gb.group(2), m_gb.group(3)
                st_i = int(st_s)
                sz_i = int(sz_s) if sz_s else -1
                if not _is_soft200_hit(cal_state, st_i, sz_i):
                    hit_u = raw_p if raw_p.startswith(("http://", "https://")) else f"{url.rstrip('/')}/{raw_p.lstrip('/')}"
                    if not _is_bogus_html_or_spa_hit(hit_u, st_i, "", -1, cal_state, base_words_cal, tech_exts):
                        if agent._record_discovered_url(project_id, hit_u, url, scope, f"gobuster_{st_i}", status_code=st_i):
                            gb_hits += 1
        agent.db.log_task(project_id, "SPECTRE-Recon", "gobuster", "COMPLETED", f"gobuster dir -u {url}", f"Discovered {gb_hits} calibrated paths")

    def _discover_wfuzz_paths():
        wf_bin = agent._find_binary("wfuzz")
        if is_unresolvable_vhost or ff_ready or "wfuzz" not in active_ids or not wf_bin or not is_fuzz_target:
            return
        wf_json = os.path.join(tmp_web, f"wfuzz_{url_sig_w}.json")
        wf_cmd = [
            wf_bin, "-z", f"file,{active_wl_file}", "--hc", "404,400,429,502,503",
            "-t", "12", "--req-delay", "4", "--conn-delay", "4", "-f", f"{wf_json},json", "-s",
        ]
        if proxy_u:
            if proxy_u.lower().startswith("socks5h://"):
                return
            from core.scope_guard import ScopeGuard
            p_wf = urllib.parse.urlparse(proxy_u)
            if p_wf.username:
                return
            wf_port = p_wf.port or (1080 if (p_wf.scheme or "").lower().startswith("socks") else (443 if (p_wf.scheme or "").lower() == "https" else 80))
            if not p_wf.hostname or not wf_port:
                return
            wf_pt = "SOCKS5" if (p_wf.scheme or "").lower().startswith("socks") else "HTTP"
            wf_host = ScopeGuard.format_url_host(p_wf.hostname)
            wf_cmd.extend(["-p", f"{wf_host}:{wf_port}:{wf_pt}"])
        wf_cmd.append(f"{url.rstrip('/')}/FUZZ")
        log_fn(f"[Tool 6.4 -> Wfuzz Discovery] {url.rstrip('/')}/FUZZ yo'llari tekshirilmoqda...")
        wf_out = agent._run_cli(wf_cmd, log_fn, timeout=24, project_id=project_id)
        wf_hits = 0
        rows_wf: list = []
        if os.path.exists(wf_json):
            try:
                rows_wf = json.loads(Path(wf_json).read_text(encoding="utf-8", errors="ignore") or "[]")
            except Exception:
                rows_wf = []
        elif (wf_out or "").lstrip().startswith("["):
            try:
                rows_wf = json.loads(wf_out)
            except Exception:
                rows_wf = []
        for item in (rows_wf if isinstance(rows_wf, list) else [])[:80]:
            if not isinstance(item, dict):
                continue
            c_st = int(item.get("code") or 0)
            c_ch = int(item.get("chars") if item.get("chars") is not None else -1)
            pay = str(item.get("payload") or "").strip().lstrip("/")
            raw_u = str(item.get("url") or "").strip() or (f"{url.rstrip('/')}/{pay}" if pay else "")
            if (
                raw_u
                and c_st not in (0, 404, 400, 429, 502, 503)
                and not _is_soft200_hit(cal_state, c_st, c_ch)
                and not _is_bogus_html_or_spa_hit(raw_u, c_st, "", int(item.get("words") or -1), cal_state, base_words_cal, tech_exts)
            ):
                if agent._record_discovered_url(project_id, raw_u, url, scope, f"wfuzz_{c_st}", status_code=c_st):
                    wf_hits += 1
        agent.db.log_task(project_id, "SPECTRE-Recon", "wfuzz", "COMPLETED", f"wfuzz {url}/FUZZ", f"Discovered {wf_hits} calibrated paths")

    def _discover_arjun_params():
        if is_unresolvable_vhost or (proxy_u and proxy_u.lower().startswith("socks")):
            return
        arj_bin = agent._find_binary("arjun")
        arj_cap = int(prof_d.get("arjun_max_endpoints", 3))
        if "arjun" not in active_ids or not arj_bin or arj_cap <= 0 or not is_fuzz_target:
            return
        cands_arj = [url]
        ep_rows_arj = [
            ep_r for ep_r in agent.db.get_project_bundle(project_id).get("endpoints", [])
            if ep_r.get("category") in ("api_endpoint", "high_value_endpoint")
            and dom in str(ep_r.get("url") or "").lower()
        ]
        ep_rows_arj.sort(key=lambda r: (0 if (r.get("params_json") or "[]") == "[]" else 1, str(r.get("url") or "")))
        for ep_row in ep_rows_arj:
            eu = str(ep_row.get("url") or "").strip()
            try:
                cur_p_len = len(json.loads(ep_row.get("params_json") or "[]"))
            except Exception:
                cur_p_len = 0
            if eu and cur_p_len <= (6 if is_deep_prof else 0) and eu not in cands_arj:
                cands_arj.append(eu)
            if len(cands_arj) >= arj_cap:
                break
        custom_p_pf = rt_cli / "workspaces" / f"project_{project_id}_custom_params.txt"
        json_runs = 0
        for idx_a, a_target in enumerate(cands_arj[:arj_cap]):
            is_api_ep = any(tok in a_target.lower() for tok in ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/"))
            modes_arj: list[str] = ["GET"]
            if is_deep_prof and is_api_ep and json_runs < min(4, arj_cap):
                modes_arj.append("JSON")
                json_runs += 1
            for m_arj in modes_arj:
                arjun_json = os.path.join(tmp_web, f"arjun_{url_sig_w}_{idx_a}_{m_arj.lower()}.json")
                arj_cmd = [arj_bin, "-u", a_target, "-m", m_arj, "-oJ", arjun_json, "-q", "-t", "8"]
                if custom_p_pf.is_file() and custom_p_pf.stat().st_size > 0:
                    arj_cmd.extend(["-w", str(custom_p_pf)])
                if proxy_u:
                    arj_cmd.extend(["--proxy", proxy_u])
                log_fn(f"[Tool 5.8 -> Arjun Parameter Miner ({m_arj})] {a_target} da yashirin parametrlar qidirilmoqda...")
                agent._run_cli(arj_cmd, log_fn, timeout=24, project_id=project_id)
                if os.path.exists(arjun_json):
                    try:
                        a_data = json.loads(Path(arjun_json).read_text(encoding="utf-8", errors="ignore") or "{}")
                        for ep_u, ep_info in (a_data.items() if isinstance(a_data, dict) else ()):
                            params_found = ep_info.get("params", []) if isinstance(ep_info, dict) else []
                            if params_found:
                                log_fn(f"  [Arjun-Params:{m_arj}] {ep_u} -> {params_found}")
                                agent._record_discovered_url(project_id, ep_u, url, scope, f"arjun_{m_arj.lower()}", extra_params=params_found)
                    except Exception:
                        pass
        agent.db.log_task(project_id, "SPECTRE-Recon", "arjun", "COMPLETED", f"arjun -u {url}", f"Probed {len(cands_arj[:arj_cap])} endpoints (JSON runs={json_runs})")

    ex_fz = concurrent.futures.ThreadPoolExecutor(max_workers=(3 if ff_ready else 2))
    futs_fz = [
        ex_fz.submit(fn)
        for fn in (_discover_ffuf_paths, _discover_dirsearch_paths, _discover_gobuster_paths, _discover_wfuzz_paths, _discover_arjun_params)
    ]
    concurrent.futures.wait(futs_fz, timeout=(56 if is_ent_deep else (44 if is_deep_prof else 36)))
    ex_fz.shutdown(wait=False, cancel_futures=True)


def _collect_dynamic_s3_bucket_candidates(bundle: dict, apex_domain: str) -> list[str]:
    import re

    base_w = re.sub(r"[^a-z0-9-]", "", (apex_domain.split(".")[0] or "").lower()).strip("-")
    if not base_w:
        return []
    cands: list[str] = [
        base_w, f"{base_w}-media", f"{base_w}-static", f"{base_w}-backup",
        f"{base_w}-dev", f"{base_w}-prod", f"{base_w}-assets", f"{base_w}-uploads",
    ]
    interesting_lbls = {"api", "cdn", "media", "files", "storage", "assets", "portal", "docs", "stage", "staging", "app"}
    for d_row in bundle.get("domains", []):
        dn = str(d_row.get("domain") or "").strip().lower()
        lbl = re.sub(r"[^a-z0-9-]", "", (dn.split(".")[0] if dn else "")).strip("-")
        if lbl and lbl != base_w and (lbl in interesting_lbls or any(k in lbl for k in ("cdn", "media", "static", "file", "asset", "s3"))):
            cands.append(f"{base_w}-{lbl}")
            cands.append(f"{lbl}-{base_w}")
    s3_rx = re.compile(r"(?:https?://)?([a-z0-9][a-z0-9.-]{2,61})\.(?:s3[.-][a-z0-9.-]*amazonaws\.com|digitaloceanspaces\.com)", re.I)
    for ep_r in bundle.get("endpoints", []):
        for m_b in s3_rx.findall(str(ep_r.get("url") or "")):
            cands.append(m_b.lower())
    for js_r in bundle.get("js_assets", []):
        for m_b in s3_rx.findall(f"{js_r.get('js_url', '')} {js_r.get('url', '')} {js_r.get('endpoints_json', '')}"):
            cands.append(m_b.lower())
    out: list[str] = []
    seen_b: set[str] = set()
    for b_nm in cands:
        clean_b = b_nm.strip(".-").lower()
        if 3 <= len(clean_b) <= 63 and clean_b not in seen_b:
            seen_b.add(clean_b)
            out.append(clean_b)
        if len(out) >= 24:
            break
    return out


def run_deep_cloud_osint_and_vuln_tools(agent, project_id: int, apex_domain: str, primary_host: str, active_ids: set, log_fn):
    import os
    import re
    import shlex

    bundle = agent.db.get_project_bundle(project_id)
    proxy_u = _get_session_proxy_url(agent)
    proxy_ok = (not proxy_u) or _verify_proxy_fail_closed(proxy_u)
    if proxy_u and not proxy_ok:
        log_fn(f"  [PROXY-FAIL-CLOSED] {apex_domain}: sozlangan proksi ({proxy_u}) mavjud emas — tarmoq OSINT/Cloud CLI vositalari o'tkazib yuborildi.")
    from core.models import resolve_writable_runtime_dir

    # 9.1 S3Scanner Cloud Bucket Auditor
    if proxy_ok and "s3scanner" in active_ids and agent._find_binary("s3scanner") and not (proxy_u and proxy_u.lower().startswith("socks")):
        s3_out = ""
        s3_cands = _collect_dynamic_s3_bucket_candidates(bundle, apex_domain)
        if s3_cands:
            rt_s3 = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
            s3_tmp = str(rt_s3 / "workspaces" / "tmp" / f"s3_{project_id}_{os.getpid()}")
            os.makedirs(s3_tmp, mode=0o700, exist_ok=True)
            b_file = os.path.join(s3_tmp, "buckets.txt")
            Path(b_file).write_text("\n".join(s3_cands) + "\n", encoding="utf-8")
            s3_out = agent._run_cli(f"s3scanner -bucket-file {shlex.quote(b_file)}", log_fn, timeout=28, project_id=project_id)
            agent.db.log_task(project_id, "SPECTRE-Recon", "s3scanner", "COMPLETED", f"s3scanner ({len(s3_cands)} buckets)", f"Checked {len(s3_cands)} dynamic bucket candidates")
        for line in s3_out.splitlines():
            low_s3 = line.lower()
            if "exists" in low_s3 and "not_exist" not in low_s3:
                if "authusers: []" in low_s3 and "allusers: []" in low_s3:
                    continue
                if not any(perm in line.upper() for perm in ("READ", "WRITE", "FULL_CONTROL")):
                    continue
                m_s3 = re.search(r'exists\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^"]+)', line, re.IGNORECASE)
                b_label = f"{m_s3.group(1).strip()} ({m_s3.group(2).strip()})" if m_s3 else line.strip()[:50]
                b_ev = m_s3.group(0).strip() if m_s3 else line.strip()[:200]
                agent.db.upsert_finding(
                    project_id, "SPECTRE-Recon", f"Public Cloud Bucket Identified: {b_label}",
                    "Cloud Storage Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-284", "A05:2021 - Security Misconfiguration", apex_domain, b_ev,
                    "S3Scanner orqali tashqi foydalanuvchilarga READ/WRITE ACL ochiq qoldirilgan bulutli bucket tasdiqlandi.",
                    "Bucket ACL ruxsatlarini yoping (`Block Public Access = ON`).",
                )

    # 10.1 & 10.2 TruffleHog & Gitleaks on Workspace / Source Code, Unpacked SourceMaps & Downloaded JS Cache
    from core.http_engine import get_project_js_cache_dir
    from core.native_bridge import is_vendor_js_or_map_py
    proj = agent.db.get_project(project_id) or {}
    scan_dirs = []
    if proj.get("source_code_path", "").strip() and os.path.isdir(proj.get("source_code_path", "").strip()):
        scan_dirs.append(proj.get("source_code_path", "").strip())
    rt_sec = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
    smap_sec_d = rt_sec / "workspaces" / "sourcemaps" / f"project_{project_id}"
    if smap_sec_d.is_dir() and any(smap_sec_d.rglob("*")):
        scan_dirs.append(str(smap_sec_d))
    js_cache_d = str(get_project_js_cache_dir(project_id))
    if os.path.isdir(js_cache_d) and os.listdir(js_cache_d):
        scan_dirs.append(js_cache_d)

    seen_secret_vals: set[str] = set()
    for ex_f in bundle.get("findings", []):
        if "secret" in str(ex_f.get("category", "")).lower() or "api key" in str(ex_f.get("title", "")).lower():
            for tok in re.findall(r"[A-Za-z0-9_\-]{20,}", str(ex_f.get("evidence", ""))):
                seen_secret_vals.add(tok[:48])

    import hashlib as _hl_sec
    cache_url_map: dict[str, str] = {}
    for jr in bundle.get("js_assets", []):
        ju = str(jr.get("js_url") or "").strip()
        if ju:
            h20 = _hl_sec.sha256(ju.encode("utf-8", errors="ignore")).hexdigest()[:20]
            cache_url_map[f"u_{h20}.js"] = ju
            cache_url_map[f"u_{h20}.cache"] = ju
            cache_url_map[h20[:10]] = ju
    for ep_r in bundle.get("endpoints", []):
        eu = str(ep_r.get("url") or "").strip()
        if eu:
            eh20 = _hl_sec.sha256(eu.encode("utf-8", errors="ignore")).hexdigest()[:20]
            cache_url_map.setdefault(f"u_{eh20}.js", eu)
            cache_url_map.setdefault(f"u_{eh20}.cache", eu)

    def _resolve_secret_asset_path(raw_f: str, fallback_dir: str) -> str:
        bfn = os.path.basename(raw_f) if raw_f else ""
        if bfn:
            mapped = cache_url_map.get(bfn) or (cache_url_map.get(bfn[:10]) if re.match(r"^[0-9a-f]{10}_", bfn) else "")
            if mapped:
                return mapped
        if "spectre_js_cache" in (raw_f or "") or "spectre_js_cache" in (fallback_dir or "") or (
            bfn and (bfn.endswith(".cache") or re.match(r"^u_[0-9a-f]{16,}\.", bfn) or re.match(r"^[0-9a-f]{10}_", bfn))
        ):
            return f"https://{primary_host}"
        return raw_f or fallback_dir

    from core.native_bridge import fast_is_authentic_secret
    th_grouped: dict[tuple[str, bool], list[tuple[str, str]]] = {}
    gl_grouped: dict[str, list[tuple[str, str]]] = {}
    noisy_unverified_js_dets = {
        "box", "generic", "uri", "url", "slackwebhook",
        "gcp", "firebase", "googlegeminiapikey", "googlegemini",
    }
    aiza_key_re = re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")

    def _redact_secret_preview(val: str) -> str:
        v = (val or "").strip()
        if len(v) > 12:
            return f"{v[:6]}***{v[-4:]}"
        if len(v) > 4:
            return f"{v[:3]}***"
        return "***"

    for scan_dir in scan_dirs:
        if getattr(agent, "_is_aborted", lambda _: False)(project_id):
            break
        safe_dir = shlex.quote(scan_dir)
        is_js_cache_scan = "spectre_js_cache" in scan_dir or "sourcemaps" in scan_dir
        if "trufflehog" in active_ids and agent._find_binary("trufflehog"):
            th_out = agent._run_cli(f"trufflehog filesystem {safe_dir} --no-verification --no-update --json", log_fn, timeout=25, project_id=project_id)
            for tl in th_out.splitlines():
                if tl.strip().startswith("{"):
                    try:
                        tobj = json.loads(tl)
                        det = str(tobj.get("DetectorName") or "").strip()
                        raw_s = str(tobj.get("Raw", "")).strip()[:80]
                        is_verified_th = bool(tobj.get("Verified"))
                        if not det or not raw_s or raw_s[:48] in seen_secret_vals:
                            continue
                        th_fs = (((tobj.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
                        th_file = str(th_fs.get("file") or "") if isinstance(th_fs, dict) else ""
                        if th_file and is_vendor_js_or_map_py(th_file):
                            continue
                        det_low = det.lower()
                        if not is_verified_th:
                            if det_low in ("googlegeminiapikey", "googlegemini"):
                                continue
                            if (
                                is_js_cache_scan
                                or th_file.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".html", ".map", ".cache"))
                            ) and det_low in noisy_unverified_js_dets:
                                continue
                            if not fast_is_authentic_secret(raw_s):
                                continue
                        seen_secret_vals.add(raw_s[:48])
                        raw_red = _redact_secret_preview(raw_s)
                        th_asset = _resolve_secret_asset_path(th_file, scan_dir)
                        th_grouped.setdefault((det, is_verified_th), []).append((th_asset, raw_red))
                    except Exception:
                        pass
        if "gitleaks" in active_ids and agent._find_binary("gitleaks") and not getattr(agent, "_is_aborted", lambda _: False)(project_id):
            gl_bin = agent._find_binary("gitleaks")
            gl_rows: list[dict] = []
            gl_proc = None
            import signal as _sig_gl
            try:
                gl_proc = subprocess.Popen(
                    [gl_bin, "detect", "--no-git", "--no-banner", "-f", "json", "-r", "-", "-s", scan_dir],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                )
                gl_lock = getattr(agent, "_proc_lock", None)
                gl_map = getattr(agent, "active_procs", None)
                if project_id and gl_lock is not None and isinstance(gl_map, dict):
                    with gl_lock:
                        gl_map.setdefault(project_id, []).append(gl_proc)
                gl_out_s, _ = gl_proc.communicate(timeout=25)
                raw_gl_out = (gl_out_s or "").strip()
                if raw_gl_out.startswith("["):
                    gl_rows = json.loads(raw_gl_out) or []
            except Exception:
                gl_rows = []
            finally:
                if gl_proc is not None:
                    gl_lock = getattr(agent, "_proc_lock", None)
                    gl_map = getattr(agent, "active_procs", None)
                    if project_id and gl_lock is not None and isinstance(gl_map, dict):
                        with gl_lock:
                            plist = gl_map.get(project_id)
                            if plist and gl_proc in plist:
                                plist.remove(gl_proc)
                    if gl_proc.poll() is None:
                        try:
                            os.killpg(os.getpgid(gl_proc.pid), _sig_gl.SIGKILL)
                        except Exception:
                            try:
                                gl_proc.kill()
                            except Exception:
                                pass
                        try:
                            gl_proc.wait(timeout=1.5)
                        except Exception:
                            pass
                    for gl_st in (gl_proc.stdout, gl_proc.stderr):
                        if gl_st is not None:
                            try:
                                gl_st.close()
                            except Exception:
                                pass
            if gl_rows:
                try:
                    pub_captcha_re = re.compile(r"^6L[A-Za-z0-9_-]{38}$|^0x4AAAA[A-Za-z0-9_-]{16,}$")
                    for gitem in gl_rows:
                        rule_id = str(gitem.get("RuleID") or "Hardcoded-Secret")
                        raw_file = str(gitem.get("File") or scan_dir)
                        if raw_file and is_vendor_js_or_map_py(raw_file):
                            continue
                        base_fn = os.path.basename(raw_file) or scan_dir
                        match_s = str(gitem.get("Match") or "")
                        match_low = match_s.lower()
                        sec_val = str(gitem.get("Secret") or match_s).strip()
                        if base_fn.startswith("u_") and base_fn.endswith(".cache") and os.path.isfile(raw_file):
                            try:
                                raw_doc = Path(raw_file).read_text(encoding="utf-8", errors="ignore")
                            except Exception:
                                raw_doc = ""
                            low_doc = raw_doc[:2048].lstrip().lower()
                            if low_doc.startswith(("<!doctype html", "<html")) or "data-cf-beacon" in raw_doc or "cloudflareinsights.com" in raw_doc:
                                continue
                        if any(
                            fp_tok in match_low
                            for fp_tok in ("data-cf-beacon", "cloudflareinsights", "sentry_key", "gtag", "sitekey", "site_key", "recaptcha", "hcaptcha", "turnstile", "publickey", "public_key")
                        ) or pub_captcha_re.match(sec_val):
                            continue
                        if not fast_is_authentic_secret(sec_val):
                            continue
                        if sec_val and sec_val[:48] in seen_secret_vals:
                            continue
                        if sec_val:
                            seen_secret_vals.add(sec_val[:48])
                        mapped_u = cache_url_map.get(base_fn) or (cache_url_map.get(base_fn[:10]) if re.match(r"^[0-9a-f]{10}_", base_fn) else "")
                        is_tmp_cache_fn = bool(base_fn.endswith(".cache") or re.match(r"^u_[0-9a-f]{16,}\.", base_fn) or re.match(r"^[0-9a-f]{10}_", base_fn))
                        f_path = mapped_u or (f"https://{primary_host}" if is_tmp_cache_fn else base_fn)
                        m_aiza = aiza_key_re.search(sec_val) or aiza_key_re.search(match_s)
                        if m_aiza:
                            ak = m_aiza.group(1)
                            agent.db.upsert_finding(
                                project_id, "SPECTRE-Web",
                                f"Client-Side Google Browser API Key Restriction Advisory ({ak[:12]}...)",
                                "Cloud / API Key Restriction Posture", "Low", 3.7,
                                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                                "CWE-284", "A05:2021 - Security Misconfiguration", f_path,
                                f"Client-Side Google Browser API Key: {ak[:20]}...{ak[-4:]} (Rule: {rule_id})",
                                "Frontend/JS kodida Google Browser API kaliti ochiq joylashtirilgan; HTTP Referrer va xizmat cheklovlarini tekshirish talab etiladi.",
                                "Google Cloud Console -> Credentials bo'limida HTTP Referrer va API xizmat cheklovlarini o'rnating.",
                                confidence="Header-Config (QoD: 80%)",
                            )
                            continue
                        red_sec = _redact_secret_preview(sec_val)
                        safe_match = match_s.replace(sec_val, red_sec) if (sec_val and sec_val in match_s) else red_sec
                        gl_grouped.setdefault(rule_id, []).append((f_path, safe_match[:90]))
                except Exception:
                    pass

    for (det, is_verified_th), th_items in th_grouped.items():
        th_asset0, th_sample0 = th_items[0]
        cnt_lbl = f" ({len(th_items)} Matches)" if len(th_items) > 1 else ""
        th_title = f"[CONFIRMED] TruffleHog Verified Secret: {det}{cnt_lbl}" if is_verified_th else f"TruffleHog Candidate Secret Pattern: {det}{cnt_lbl}"
        th_sev = "Critical" if is_verified_th else "Medium"
        th_cvss = 9.1 if is_verified_th else 5.8
        th_conf = "Confirmed-PoC (QoD: 99%)" if is_verified_th else "Manual-Review (QoD: 65%)"
        th_ev = f"Detector: {det} | Verified: {is_verified_th} | Sample: {th_sample0}..."
        if len(th_items) > 1:
            th_ev += f" | Locations ({len(th_items)}): {', '.join(x[0] for x in th_items[:4])}"
        agent.db.upsert_finding(
            project_id, "SPECTRE-SAST", th_title,
            "Cryptographic / Secret Exposure", th_sev, th_cvss, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CWE-798", "A07:2021 - Identification and Authentication Failures", th_asset0, th_ev,
            "TruffleHog tomonidan kodda maxfiy kalit namunasi aniqlandi.",
            "Kalitni darhol revoke qiling va Secret Manager ga o'tkazing.", confidence=th_conf,
        )

    for rule_id, gl_items in gl_grouped.items():
        gl_asset0, gl_match0 = gl_items[0]
        gl_title = f"[CONFIRMED] Gitleaks Secret Leak ({rule_id})" if len(gl_items) == 1 else f"[CONFIRMED] Gitleaks Secret Leak ({rule_id}, {len(gl_items)} Matches)"
        gl_ev = f"Rule: {rule_id} | Match: {gl_match0}" if len(gl_items) == 1 else f"Rule: {rule_id} ({len(gl_items)} matches) | " + " || ".join(f"{u_i} -> {m_i[:60]}" for u_i, m_i in gl_items[:4])
        agent.db.upsert_finding(
            project_id, "SPECTRE-SAST", gl_title,
            "Cryptographic / Secret Exposure", "High", 8.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            "CWE-798", "A07:2021 - Identification and Authentication Failures", gl_asset0, gl_ev,
            "Gitleaks tomonidan manba kodida hardcoded kalit aniqlandi.", "Kalitni koddan o'chiring va yangilang.", confidence="Confirmed-PoC (QoD: 95%)",
        )

    # 12.1 Holehe Corporate Email OSINT Account Checker
    if proxy_ok and "holehe" in active_ids and agent._find_binary("holehe") and not (proxy_u and proxy_u.lower().startswith("socks")):
        for f in bundle.get("findings", []):
            if "Email" in f.get("title", ""):
                emails = re.findall(r"[a-zA-Z0-9._%+-]+@" + re.escape(apex_domain), f.get("evidence", ""))
                for em in emails[:2]:
                    if em.startswith("-"):
                        continue
                    hh_out = agent._run_cli(f"holehe --only-used --no-color -- {shlex.quote(em)}", log_fn, timeout=20, project_id=project_id)
                    used_svcs = [l.strip() for l in hh_out.splitlines() if "[+]" in l]
                    if used_svcs:
                        agent.db.log_task(project_id, "SPECTRE-Recon", "holehe", "COMPLETED", f"holehe {em}", ", ".join(used_svcs[:10]))










