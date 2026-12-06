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
) -> str:
    from core.http_engine import is_unsafe_redirect_target
    from core.scope_guard import ScopeGuard

    clean_url = (url or "").strip()
    host = ScopeGuard.extract_host(clean_url)
    if not host or not clean_url.lower().startswith(("http://", "https://")):
        return "[HTTP REPEATER BLOCKED] Noto'g'ri yoki xavfsizlik talablariga zid URL manzili."
    if scope is not None and scope.in_scope and not scope.is_in_scope(clean_url)[0]:
        return f"[HTTP REPEATER SCOPE BLOCK] '{host}' joriy loyiha In-Scope ro'yxatiga kirmaydi."
    if is_unsafe_redirect_target(clean_url, scope, proxy_active=bool((proxy_url or "").strip())):
        return f"[HTTP REPEATER BLOCKED] Ichki/loopback/metadata manziliga ({host}) ruxsatsiz ulanish bloklandi."

    headers = {"User-Agent": "SPECTRE-Studio-Repeater/9.5", "Accept": "*/*"}
    if auth_header.strip():
        if ":" in auth_header:
            k, v = auth_header.split(":", 1)
            headers[k.strip()] = v.strip()
        else:
            headers["Cookie"] = auth_header.strip()

    for line in (custom_headers_raw or "").splitlines():
        if ":" in line:
            hk, hv = line.split(":", 1)
            headers[hk.strip()] = hv.strip()

    body_data = req_body.encode("utf-8") if req_body and method.upper() in ("POST", "PUT", "PATCH", "DELETE") else None
    if body_data and "Content-Type" not in headers and req_body.lstrip().startswith(("{", "[")):
        headers["Content-Type"] = "application/json"

    proxies = {"http": proxy_url.strip(), "https": proxy_url.strip()} if proxy_url.strip() else None
    try:
        t0 = datetime.datetime.now()
        r = requests.request(
            method.upper(),
            clean_url,
            headers=headers,
            data=body_data,
            proxies=proxies,
            timeout=10,
            verify=verify_tls,
            allow_redirects=False,
            stream=True,
        )
        buf_rep = bytearray()
        try:
            for chunk in r.iter_content(chunk_size=16384):
                if not chunk:
                    break
                buf_rep.extend(chunk)
                if len(buf_rep) >= 262144:
                    break
        finally:
            r.close()
        body_bytes = bytes(buf_rep[:262144])
        elapsed_ms = int((datetime.datetime.now() - t0).total_seconds() * 1000)
        hdr_lines = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
        body_text = body_bytes.decode("utf-8", errors="ignore")
        try:
            body_text = json.dumps(json.loads(body_text), indent=2, ensure_ascii=False)
        except Exception:
            pass
        return (
            f"--- SPECTRE INTERACTIVE REPEATER ({elapsed_ms} ms) ---\n"
            f"> REQUEST: {method.upper()} {clean_url}\n"
            f"< STATUS : HTTP/1.1 {r.status_code} {r.reason}\n"
            f"{hdr_lines}\n\n"
            f"--- RESPONSE BODY ({len(body_bytes)} bytes) ---\n"
            f"{body_text[:5000]}"
        )
    except Exception as e:
        return f"[HTTP REPEATER ERROR] So'rov yuborishda xatolik: {e}"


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
    from core.scope_guard import ScopeGuard
    active_scope = getattr(agent, "_active_scope", None) or ScopeGuard(primary_host, "")
    cidr_hosts = None if target_host_only else getattr(agent, "_active_cidr_ips", None)
    proj_target_raw = target_host_only or str((bundle.get("project") or {}).get("primary_target") or primary_host)
    recon_stage12_native.run_native_cpp_and_go_stage2_ports(
        agent, project_id, proj_target_raw, active_scope, log_fn, cidr_ips=cidr_hosts, target_host=target_host_only,
    )
    if _get_session_proxy_url(agent):
        log_fn("  [OPSEC-Proxy] Raw socket CLI scanners (naabu/nmap/netexec/kerbrute) skipped under --proxy.")
        return
    if cidr_hosts and not non_cdn_ips:
        domains = agent.db.get_project_bundle(project_id).get("domains", [])
        for d in domains:
            ip = (d.get("ip") or "").strip()
            if ip and not ip.startswith(cf_prefixes):
                ip_to_hosts.setdefault(ip, []).append(d["domain"])
                ip_to_primary_host.setdefault(ip, d["domain"])
        non_cdn_ips = sorted(ip_to_primary_host.keys())

    # 3.1 Naabu Fast Top-1000 Port Scanner FIRST (Unique Non-CDN Origin IPs -> Feeds Nmap Deep NSE!)
    alg_false_ports = {2000, 5060}
    if "naabu" in active_ids and agent._find_binary("naabu") and non_cdn_ips:
        nb_targets = non_cdn_ips[:5]
        nb_joined = ",".join(nb_targets)
        log_fn(f"[Tool 3.1 -> Naabu] {nb_joined} ({len(nb_targets)} ta noyob Origin IP) da Top-1000 portlar tezkor tekshirilmoqda...")
        nb_out = agent._run_cli(f"naabu -host {shlex.quote(nb_joined)} -top-ports 1000 -rate 250 -c 25 -silent", log_fn, timeout=45, project_id=project_id)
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

    # 3.2 Nmap Deep NSE Recon Scanner SECOND (Smart Port Chaining on Unique Non-CDN IPs)
    if "nmap" in active_ids and agent._find_binary("nmap") and non_cdn_ips:
        nmap_ips = non_cdn_ips[:3]
        known_ports_rows = agent.db.get_project_bundle(project_id).get("ports", [])

        for n_ip in nmap_ips:
            if project_id in agent.abort_flags:
                break
            canon_host = ip_to_primary_host.get(n_ip, n_ip)
            safe_t = shlex.quote(n_ip)
            known_open = set()
            for pr in known_ports_rows:
                if pr.get("ip") == n_ip or pr.get("host") in (n_ip, canon_host):
                    p_int = int(pr.get("port", 0))
                    if 1 <= p_int <= 65535 and p_int not in alg_false_ports:
                        known_open.add(p_int)
            target_ports = (known_open | {80, 443}) if known_open else {21, 22, 80, 443, 445, 3306, 5432, 6379, 8080, 8443}
            port_spec = ",".join(str(p) for p in sorted(target_ports)[:30])
            log_fn(f"[Tool 3.2 -> Nmap Deep NSE] {canon_host} ({n_ip} | Portlar: {len(target_ports)} ta) da servis versiyalari va NSE skriptlari ishga tushirilmoqda...")
            xml_out = agent._run_cli(
                f"nmap -Pn -sV --version-light -T4 --max-retries 1 --host-timeout 30s --script-timeout 8s -p {port_spec} --script=banner,http-title,http-headers,http-methods,ssl-cert,ftp-anon,smb-os-discovery,smb-protocols -oX - {safe_t}",
                log_fn,
                timeout=38,
                project_id=project_id,
            )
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
                                log_fn(f"  [Nmap-Deep] {canon_host} ({n_ip}):{port_id}/{proto} -> {svc_name} | {full_ver[:120]}")
                except Exception as ex:
                    log_fn(f"  [!] Nmap Deep XML parse ogohlantirish: {ex}")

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

    # 3.3 MapCIDR Subnet Aggregator
    if "mapcidr" in active_ids and agent._find_binary("mapcidr"):
        all_ips = sorted({d.get("ip") for d in domains if d.get("ip")})
        if all_ips:
            cidrs = sorted({".".join(ip.split(".")[:3]) + ".0/24" for ip in all_ips if ip.count(".") == 3})
            if cidrs:
                agent.db.log_task(project_id, "SPECTRE-Recon", "mapcidr", "COMPLETED", "mapcidr -sbc", f"Aggregated /24 Subnets ({len(cidrs)}): {', '.join(cidrs[:8])}")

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


def run_deep_web_and_fuzz_tools(agent, project_id: int, url: str, dom: str, primary_host: str, is_high_val: bool, scope, active_ids: set, js_list: list, log_fn, phase: str = "all"):
    import os
    import re
    import shlex
    import tempfile
    import threading

    safe_url = shlex.quote(url)
    safe_dom = shlex.quote(dom)
    proxy_u = _get_session_proxy_url(agent)
    import hashlib as _hl_ww
    from core.models import resolve_writable_runtime_dir
    js_lock = threading.Lock()
    rt_cli = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
    tmp_web = str(rt_cli / "workspaces" / "tmp" / f"web_{project_id}_{os.getpid()}")
    os.makedirs(tmp_web, mode=0o700, exist_ok=True)
    url_sig_w = _hl_ww.sha256(url.encode("utf-8", errors="ignore")).hexdigest()[:12]

    def _task_whatweb():
        if proxy_u and proxy_u.lower().startswith("socks"):
            return
        if "whatweb" in active_ids and agent._find_binary("whatweb") and is_high_val:
            ww_json_file = os.path.join(tmp_web, f"whatweb_{url_sig_w}.json")
            log_fn(f"[Tool 4.2 -> WhatWeb Deep -a 3] {url} texnologik steki va plaginlari JSON formatda chuqur tahlil qilinmoqda...")
            ww_cmd = ["whatweb", "--color=never", "-a", "3", f"--log-json={ww_json_file}"]
            if proxy_u:
                p_ww = urllib.parse.urlparse(proxy_u)
                ww_p = p_ww.port or (443 if (p_ww.scheme or "").lower() == "https" else 80)
                if p_ww.hostname and ww_p:
                    ww_cmd.extend(["--proxy", f"{p_ww.hostname}:{ww_p}"])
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
            agent.db.log_task(project_id, "SPECTRE-Recon", "whatweb", "COMPLETED", f"whatweb -a 3 {url}", (", ".join(ww_techs) or ww_out)[:300])

    def _task_katana():
        if "katana" in active_ids and agent._find_binary("katana") and is_high_val:
            log_fn(f"[Tool 5.1 -> Katana Deep -d 2 -jc -fs rdn] {url} chuqur crawl qilinmoqda...")
            px_k = f" -proxy {shlex.quote(proxy_u)}" if proxy_u else ""
            kt_out = agent._run_cli(
                f"katana -u {safe_url} -d 2 -jc -kf robotstxt -fs rdn -fx -timeout 5 -ct 14s -silent -ef woff,woff2,ttf,css,png,jpg,jpeg,gif,svg,ico -c 15{px_k}",
                log_fn,
                timeout=22,
                project_id=project_id,
            )
            kt_cnt = 0
            for k_url in kt_out.splitlines()[:180]:
                u = agent._record_discovered_url(project_id, k_url, url, scope, "katana_deep")
                if u:
                    kt_cnt += 1
                    if u.endswith(".js"):
                        with js_lock:
                            if len(js_list) < 40 and u not in js_list:
                                js_list.append(u)
            log_fn(f"  [+] Katana Deep yakunlandi: {kt_cnt} ta URL/form/JS topildi.")

    def _task_httpx():
        if "httpx" in active_ids and agent._find_binary("httpx") and is_high_val:
            hx_bin = agent._find_binary("httpx")
            hx_cmd = [hx_bin, "-u", url, "-silent", "-title", "-tech-detect", "-status-code", "-server", "-json"]
            if proxy_u:
                hx_cmd.extend(["-http-proxy", proxy_u])
            hx_out = agent._run_cli(hx_cmd, log_fn, timeout=18, project_id=project_id)
            for line in hx_out.splitlines():
                if line.strip().startswith("{"):
                    try:
                        hx_obj = json.loads(line.strip())
                        hx_techs = hx_obj.get("tech", [])
                        if hx_techs:
                            log_fn(f"  [HTTPX-Tech] {url} -> {', '.join(hx_techs[:8])}")
                            agent.db.merge_http_tech_stack(project_id, url, hx_techs)
                    except Exception:
                        pass

    def _task_hakrawler():
        if proxy_u:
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
        if proxy_u and proxy_u.lower().startswith("socks"):
            return
        if "wafw00f" in active_ids and agent._find_binary("wafw00f") and dom == primary_host:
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
        if dom == primary_host:
            for hist_bin in ("waybackurls", "gau"):
                if hist_bin in active_ids and agent._find_binary(hist_bin):
                    cmd = f"echo {safe_dom} | waybackurls" if hist_bin == "waybackurls" else f"gau {safe_dom} --subs --providers otx,urlscan --timeout 5"
                    log_fn(f"[Tool 5 -> {hist_bin.upper()}] {dom} tarixiy arxiv URL'lari yig'ilmoqda...")
                    h_out = agent._run_cli(cmd, log_fn, timeout=16, project_id=project_id)
                    h_cnt = 0
                    for h_url in h_out.splitlines()[:250]:
                        u = agent._record_discovered_url(project_id, h_url, url, scope, hist_bin)
                        if u:
                            h_cnt += 1
                            if u.endswith(".js"):
                                with js_lock:
                                    if len(js_list) < 40 and u not in js_list:
                                        js_list.append(u)
                    log_fn(f"  [+] {hist_bin.upper()} yakunlandi: {h_cnt} ta tarixiy URL bazaga qo'shildi.")

    def _task_primary_crawlers():
        if dom != primary_host:
            return
        if not proxy_u and "httprobe" in active_ids and agent._find_binary("httprobe"):
            hp_out = agent._run_cli(f"echo {safe_dom} | httprobe -c 10 -t 3000", log_fn, timeout=10, project_id=project_id)
            for hp_u in hp_out.splitlines():
                if hp_u.strip().startswith("http"):
                    agent._record_discovered_url(project_id, hp_u.strip(), url, scope, "httprobe")
        if "gospider" in active_ids and agent._find_binary("gospider"):
            log_fn(f"[Tool 5.5 -> GoSpider] {url} chuqur link va JS qidiruvi...")
            px_gs = f" -p {shlex.quote(proxy_u)}" if proxy_u else ""
            gs_out = agent._run_cli(f"gospider -s {safe_url} -d 2 -c 10 -t 5 --js -q{px_gs}", log_fn, timeout=20, project_id=project_id)
            for gs_line in gs_out.splitlines()[:120]:
                for m_u in re.findall(r"https?://[^\s\"'<>]+", gs_line):
                    u = agent._record_discovered_url(project_id, m_u, url, scope, "gospider")
                    if u and u.endswith(".js"):
                        with js_lock:
                            if len(js_list) < 40 and u not in js_list:
                                js_list.append(u)
        if "waymore" in active_ids and agent._find_binary("waymore"):
            wm_out_file = os.path.join(tmp_web, f"waymore_{url_sig_w}.txt")
            agent._run_cli(f"waymore -i {safe_dom} -mode U -l 100 -oU {shlex.quote(wm_out_file)}", log_fn, timeout=20, project_id=project_id)
            if os.path.exists(wm_out_file):
                try:
                    for w_u in open(wm_out_file, "r", errors="ignore").read().splitlines()[:120]:
                        u = agent._record_discovered_url(project_id, w_u.strip(), url, scope, "waymore")
                        if u and u.endswith(".js"):
                            with js_lock:
                                if len(js_list) < 40 and u not in js_list:
                                    js_list.append(u)
                except Exception:
                    pass

    if phase in ("all", "crawl_only"):
        if is_high_val:
            tasks_to_run = [_task_whatweb, _task_katana, _task_httpx, _task_hakrawler, _task_subjs]
            if dom == primary_host:
                tasks_to_run.extend([_task_wafw00f, _task_history, _task_primary_crawlers])
            ex_w = concurrent.futures.ThreadPoolExecutor(max_workers=6)
            futs_w = [ex_w.submit(fn) for fn in tasks_to_run]
            concurrent.futures.wait(futs_w, timeout=34)
            ex_w.shutdown(wait=False, cancel_futures=True)
        if phase == "crawl_only":
            return

    if dom.lower() in getattr(agent, "_dead_hosts", set()):
        return

    from core.threat_intel_pack import INTEL_WORDLISTS_DIR
    _wl_candidates = (
        INTEL_WORDLISTS_DIR / "web_paths_seclists.txt",
        Path.home() / "SecLists/Discovery/Web-Content/common.txt",
        Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
        Path("/usr/share/wordlists/dirb/common.txt"),
    )
    seclists_common = str(next((p for p in _wl_candidates if p.exists()), _wl_candidates[0]))
    is_fuzz_target = (dom == primary_host) or any(k in dom.split(".")[0].lower() for k in ("api", "admin", "my", "id", "auth", "sso", "portal"))

    def _task_ffuf():
        if "ffuf" in active_ids and agent._find_binary("ffuf") and os.path.exists(seclists_common) and is_fuzz_target:
            ffuf_json = os.path.join(tmp_web, f"ffuf_{threading.get_ident()}.json")
            ffuf_base = shlex.quote(url.rstrip("/"))
            px_ff = f" -x {shlex.quote(proxy_u)}" if proxy_u else ""
            log_fn(f"[Tool 6.1 -> FFUF Auto-Calibrated (-ac) SecLists] {url.rstrip('/')}/FUZZ da yashirin katalog va fayllar qidirilmoqda...")
            agent._run_cli(
                f"ffuf -u {ffuf_base}/FUZZ -w {shlex.quote(seclists_common)} -mc 200,204,301,302,307,401,403,405 -ac -t 20 -rate 120 -maxtime 20{px_ff} -of json -o {shlex.quote(ffuf_json)} -s",
                log_fn,
                timeout=25,
                project_id=project_id,
            )
            if os.path.exists(ffuf_json):
                try:
                    with open(ffuf_json, "r", encoding="utf-8", errors="ignore") as fh_f:
                        f_data = json.load(fh_f)
                    for res in f_data.get("results", [])[:60]:
                        f_url = res.get("url", "")
                        f_stat = int(res.get("status", 0))
                        f_len = int(res.get("length", 0))
                        if f_url:
                            agent._record_discovered_url(project_id, f_url, url, scope, f"ffuf_ac_{f_stat}")
                            log_fn(f"  [FFUF-Hit] HTTP {f_stat} ({f_len}B) -> {f_url}")
                except Exception as ex:
                    log_fn(f"  [!] FFUF JSON parse ogohlantirish: {ex}")

    def _task_arjun_parallel():
        if proxy_u and proxy_u.lower().startswith("socks"):
            return
        if "arjun" in active_ids and agent._find_binary("arjun") and dom == primary_host:
            arjun_json = os.path.join(tmp_web, f"arjun_{threading.get_ident()}.json")
            px_arj = f" --proxy {shlex.quote(proxy_u)}" if proxy_u else ""
            log_fn(f"[Tool 5.8 -> Arjun Parameter Miner] {url} da yashirin GET parametrlar qidirilmoqda...")
            agent._run_cli(f"arjun -u {safe_url} -oJ {shlex.quote(arjun_json)} -q -t 8{px_arj}", log_fn, timeout=25, project_id=project_id)
            if os.path.exists(arjun_json):
                try:
                    with open(arjun_json, "r", encoding="utf-8", errors="ignore") as fh_a:
                        a_data = json.load(fh_a)
                    for ep_u, ep_info in a_data.items():
                        params_found = ep_info.get("params", []) if isinstance(ep_info, dict) else []
                        if params_found:
                            log_fn(f"  [Arjun-Params] {ep_u} -> {params_found}")
                            agent._record_discovered_url(project_id, ep_u, url, scope, "arjun_miner", extra_params=params_found)
                except Exception:
                    pass

    ex_fz = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    futs_fz = [ex_fz.submit(_task_ffuf), ex_fz.submit(_task_arjun_parallel)]
    concurrent.futures.wait(futs_fz, timeout=28)
    ex_fz.shutdown(wait=False, cancel_futures=True)


def run_deep_cloud_osint_and_vuln_tools(agent, project_id: int, apex_domain: str, primary_host: str, active_ids: set, log_fn):
    import os
    import re
    import shlex

    bundle = agent.db.get_project_bundle(project_id)
    proxy_u = _get_session_proxy_url(agent)
    from core.models import resolve_writable_runtime_dir

    # 9.1 S3Scanner Cloud Bucket Auditor
    if "s3scanner" in active_ids and agent._find_binary("s3scanner") and not (proxy_u and proxy_u.lower().startswith("socks")):
        base_w = apex_domain.split(".")[0]
        rt_s3 = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
        s3_tmp = str(rt_s3 / "workspaces" / "tmp" / f"s3_{project_id}_{os.getpid()}")
        os.makedirs(s3_tmp, mode=0o700, exist_ok=True)
        b_file = os.path.join(s3_tmp, "buckets.txt")
        Path(b_file).write_text("\n".join([base_w, f"{base_w}-media", f"{base_w}-static", f"{base_w}-backup", f"{base_w}-dev"]) + "\n", encoding="utf-8")
        s3_out = agent._run_cli(f"s3scanner -bucket-file {shlex.quote(b_file)}", log_fn, timeout=20, project_id=project_id)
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

    # 10.1 & 10.2 TruffleHog & Gitleaks on Workspace / Source Code & Downloaded JS Cache
    from core.http_engine import get_project_js_cache_dir
    proj = bundle.get("project", {}) or {}
    scan_dirs = []
    if proj.get("source_code_path", "").strip() and os.path.isdir(proj.get("source_code_path", "").strip()):
        scan_dirs.append(proj.get("source_code_path", "").strip())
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
        safe_dir = shlex.quote(scan_dir)
        is_js_cache_scan = "spectre_js_cache" in scan_dir or "sourcemaps" in scan_dir
        if "trufflehog" in active_ids and agent._find_binary("trufflehog"):
            th_out = agent._run_cli(f"trufflehog filesystem {safe_dir} --no-update --json", log_fn, timeout=25, project_id=project_id)
            for tl in th_out.splitlines()[:30]:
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
        if "gitleaks" in active_ids and agent._find_binary("gitleaks"):
            gl_bin = agent._find_binary("gitleaks")
            gl_rows: list[dict] = []
            gl_proc = None
            try:
                import signal as _sig_gl
                gl_proc = subprocess.Popen(
                    [gl_bin, "detect", "--no-git", "--no-banner", "-f", "json", "-r", "-", "-s", scan_dir],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                )
                gl_out_s, _ = gl_proc.communicate(timeout=25)
                raw_gl_out = (gl_out_s or "").strip()
                if raw_gl_out.startswith("["):
                    gl_rows = json.loads(raw_gl_out) or []
            except subprocess.TimeoutExpired:
                if gl_proc is not None:
                    try:
                        os.killpg(os.getpgid(gl_proc.pid), _sig_gl.SIGKILL)
                    except Exception:
                        pass
                    try:
                        gl_proc.kill()
                        gl_proc.wait(timeout=1.5)
                    except Exception:
                        pass
                gl_rows = []
            except Exception:
                if gl_proc is not None:
                    try:
                        os.killpg(os.getpgid(gl_proc.pid), _sig_gl.SIGKILL)
                    except Exception:
                        pass
                gl_rows = []
            if gl_rows:
                try:
                    pub_captcha_re = re.compile(r"^6L[A-Za-z0-9_-]{38}$|^0x4AAAA[A-Za-z0-9_-]{16,}$")
                    for gitem in gl_rows[:20]:
                        rule_id = str(gitem.get("RuleID") or "Hardcoded-Secret")
                        raw_file = str(gitem.get("File") or scan_dir)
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
    if "holehe" in active_ids and agent._find_binary("holehe") and not (proxy_u and proxy_u.lower().startswith("socks")):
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










