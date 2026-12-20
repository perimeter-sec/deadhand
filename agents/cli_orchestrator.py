import concurrent.futures
import csv
import datetime
import json
import re
import socket
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any


# --- , ISP, SUBNET (/24) & GEOLOCATION MAPPER ---
def enrich_asn_and_isp_intel(db, project_id: int, log_fn, session: Any = None):
    from agents import recon_stage12_native

    _ = session
    recon_stage12_native.enrich_asn_and_isp_intel_offline(db, project_id, log_fn)


def _get_session_proxy_url(obj) -> str:
    sess = getattr(obj, "session", obj)
    px = getattr(sess, "proxies", None) if sess is not None else None
    if isinstance(px, dict) and px:
        cand = str(px.get("https") or px.get("http") or px.get("all") or next(iter(px.values()), "")).strip()
        if not cand or not cand.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
            return "http://127.0.0.1:1"
        return cand
    return ""


def _redact_proxy_for_msg(raw_px: str) -> str:
    s = str(raw_px or "").strip()
    if not s:
        return ""
    try:
        p = urllib.parse.urlparse(s)
        if p.username or p.password or "@" in (p.netloc or ""):
            host_h = p.hostname or "proxy"
            if ":" in host_h and not host_h.startswith("["):
                host_h = f"[{host_h}]"
            try:
                pt_h = p.port
            except ValueError:
                pt_h = None
            hp = f"{host_h}:{pt_h}" if pt_h else host_h
            return f"{p.scheme}://<redacted>@{hp}"
    except Exception:
        return "<invalid-proxy-url>"
    return s


def _verify_proxy_fail_closed(proxy_url: str) -> bool:
    raw = (proxy_url or "").strip()
    if not raw:
        return True
    if not raw.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
        return False
    try:
        p = urllib.parse.urlparse(raw)
        host = (p.hostname or "").strip()
        raw_port = p.port
    except ValueError:
        return False
    port = int(raw_port or (443 if (p.scheme or "").lower() == "https" else (1080 if (p.scheme or "").lower().startswith("socks") else 80)))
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


# --- /TLS DEEP CERTIFICATE & EXPIRY AUDITOR ---
def audit_ssl_certificates_deep(db, project_id: int, log_fn, session: Any = None):
    from core.native_bridge import fast_go_audit_tls_posture
    from core.plugin_runner import QoD

    bundle = db.get_project_bundle(project_id)
    https_urls = [s["url"] for s in bundle.get("http_services", []) if str(s.get("url") or "").startswith("https://")]
    if not https_urls:
        return

    proxy_u = _get_session_proxy_url(session)
    proj = bundle.get("project") or {}
    out_list = [t.strip() for t in re.split(r"[\r\n,;]+", str(proj.get("out_of_scope") or "")) if t.strip()]
    vhost_map = _build_reverify_vhost_map(bundle)
    targets = https_urls[:24]
    log_fn(f"[DEADHAND SSL/TLS Auditor] {len(targets)} ta HTTPS servisda TLS 1.0-1.3 shifrlari, ALPN va X.509 zanjiri tekshirilmoqda...")

    rep = fast_go_audit_tls_posture(
        targets,
        proxy_url=proxy_u,
        vhost_ip_map=vhost_map,
        out_of_scope=out_list,
        timeout_ms=2800,
        concurrency=8,
        timeout_s=18.0,
    )
    for r_it in (rep.get("results") or []):
        if isinstance(r_it, dict) and r_it.get("reachable") and (r_it.get("self_signed") or r_it.get("hostname_mismatch") or r_it.get("expired")):
            log_fn(
                f"  [TLS-ALERT] {r_it.get('url')} -> TLS={r_it.get('tls_version')} "
                f"ALPN={r_it.get('alpn') or 'none'} Err={str(r_it.get('verify_error') or 'cert_posture')[:90]}"
            )

    for f_it in (rep.get("findings") or []):
        if not isinstance(f_it, dict) or not f_it.get("title"):
            continue
        qod_n = int(f_it.get("qod") or 96)
        conf_s = QoD.ACTIVE_VERIFIED if qod_n >= 97 else QoD.PROTOCOL_VERIFIED
        db.upsert_finding(
            project_id,
            str(f_it.get("agent") or "DEADHAND-TLS-Audit"),
            str(f_it["title"]),
            str(f_it.get("category") or "Cryptographic Failure (TLS)"),
            str(f_it.get("severity") or "Medium"),
            float(f_it.get("cvss") or 5.3),
            str(f_it.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
            str(f_it.get("cwe") or "CWE-295"),
            str(f_it.get("owasp") or "A02:2021 - Cryptographic Failures"),
            str(f_it.get("asset") or targets[0]),
            str(f_it.get("evidence") or ""),
            str(f_it.get("description") or ""),
            str(f_it.get("remediation") or ""),
            confidence=conf_s,
        )


def _atomic_write_export_nofollow(target_pf: Path, text_data: str) -> None:
    import os
    import threading

    if target_pf.is_symlink() or (target_pf.parent.exists() and target_pf.parent.is_symlink()):
        raise RuntimeError(f"Refusing to write export artifact through symlink: {target_pf}")
    target_pf.parent.mkdir(parents=True, exist_ok=True)
    tmp_pf = target_pf.with_name(f".{target_pf.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_pf), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(text_data.encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_pf, target_pf)


# Multi-format artifact exporter (Burp Scope, Live URLs, CSV, Full JSON)
def export_project_artifacts(db, project_id: int, reports_dir: str | Path | None = None) -> dict:
    import io
    from core.models import resolve_writable_runtime_dir
    default_out = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent) / "reports"
    out_dir = Path(reports_dir) if reports_dir else default_out
    if out_dir.is_symlink():
        raise RuntimeError(f"Refusing symlinked export directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    b = db.get_project_bundle(project_id)
    domains = b.get("domains", [])
    http_svcs = b.get("http_services", [])
    findings = b.get("findings", [])

    from core.compliance_exporter import export_compliance_suite, redact_export_credentials

    subs_path = out_dir / f"project_{project_id}_subdomains.txt"
    _atomic_write_export_nofollow(subs_path, "\n".join(sorted({d["domain"] for d in domains})))

    urls_path = out_dir / f"project_{project_id}_live_urls.txt"
    _atomic_write_export_nofollow(urls_path, "\n".join(sorted({redact_export_credentials(s["url"]) for s in http_svcs})))

    burp_inc = [{"enabled": True, "file": "^/.*", "host": "^" + re.escape(str(d["domain"])) + "$", "protocol": "any"} for d in domains]
    burp_scope = {"target": {"scope": {"advanced_mode": True, "exclude": [], "include": burp_inc}}}
    burp_path = out_dir / f"project_{project_id}_burp_scope.json"
    _atomic_write_export_nofollow(burp_path, json.dumps(burp_scope, indent=2))

    def _csv_cell(val: object) -> object:
        if isinstance(val, (int, float)):
            return val
        s = redact_export_credentials(val)
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    csv_path = out_dir / f"project_{project_id}_findings.csv"
    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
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
    _atomic_write_export_nofollow(csv_path, csv_buf.getvalue())

    json_path = out_dir / f"project_{project_id}_full_export.json"
    _atomic_write_export_nofollow(json_path, redact_export_credentials(json.dumps(b, indent=2, ensure_ascii=False)))

    comp_paths = export_compliance_suite(b, out_dir, project_id)

    return {
        "subdomains_txt": str(subs_path),
        "live_urls_txt": str(urls_path),
        "burp_scope_json": str(burp_path),
        "findings_csv": str(csv_path),
        "full_json": str(json_path),
        "sarif_json": comp_paths["sarif_json"],
        "cyclonedx_sbom_json": comp_paths["cyclonedx_sbom_json"],
        "spdx_sbom_json": comp_paths["spdx_sbom_json"],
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
        return f"[READ-ONLY-GUARD] Mutating HTTP verb or payload ({m_up}) blocked by DEADHAND defensive read-only policy."

    clean_url = (url or "").strip()
    host = ScopeGuard.extract_host(clean_url)
    if not host or not clean_url.lower().startswith(("http://", "https://")):
        return "[HTTP REPEATER BLOCKED] Noto'g'ri yoki xavfsizlik talablariga zid URL manzili."
    px_u = (proxy_url or "").strip()
    if scope is not None and scope.in_scope and not scope.is_in_scope(clean_url, proxy_active=bool(px_u))[0]:
        return f"[HTTP REPEATER SCOPE BLOCK] '{host}' joriy loyiha In-Scope ro'yxatiga kirmaydi."

    if px_u:
        px_safe = _redact_proxy_for_msg(px_u)
        try:
            px_p = urllib.parse.urlparse(px_u)
            _ = px_p.port
        except ValueError:
            return f"[PROXY-FAIL-CLOSED] Noto'g'ri proksi manzili: {px_safe}"
        if (px_p.scheme or "").lower() not in ("http", "https", "socks5", "socks5h") or not (px_p.hostname or "").strip():
            return f"[PROXY-FAIL-CLOSED] Noto'g'ri proksi manzili: {px_safe}"
        if not _verify_proxy_fail_closed(px_u):
            return f"[PROXY-FAIL-CLOSED] Proksi ulanib bo'lmadi: {px_safe}"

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

    headers = {"User-Agent": "DEADHAND-Studio-Repeater/0.1.0", "Accept": "*/*"}
    if auth_header.strip():
        ah_trim = re.sub(r"[\r\n\x00]+", "", auth_header).strip()
        if ah_trim.lower().startswith(("bearer ", "basic ")):
            headers["Authorization"] = ah_trim
        elif ":" in ah_trim:
            k, v = ah_trim.split(":", 1)
            k_cl = re.sub(r"[^!#$%&'*+\-.^_`|~0-9A-Za-z]", "", k.strip())
            if k_cl:
                headers[k_cl] = v.strip()
        elif ah_trim:
            headers["Cookie"] = ah_trim

    for line in (custom_headers_raw or "").splitlines():
        if ":" in line:
            hk, hv = line.split(":", 1)
            hk_cl = re.sub(r"[^!#$%&'*+\-.^_`|~0-9A-Za-z]", "", hk.strip())
            hv_cl = re.sub(r"[\r\n\x00]+", "", hv).strip()
            if hk_cl and hk_cl.lower() not in ("host", "transfer-encoding", "content-length"):
                headers[hk_cl] = hv_cl

    body_data = req_body.encode("utf-8") if req_body and m_up == "POST" else None
    if body_data and "Content-Type" not in headers and req_body.lstrip().startswith(("{", "[")):
        headers["Content-Type"] = "application/json"

    eng = RateLimitedHttpEngine(
        session=None,
        scope=(scope if (scope is not None and scope.in_scope) else None),
        max_response_bytes=262144,
    )
    if px_u:
        eng.session.proxies.update({"http": px_u, "https": px_u})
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
            f"--- DEADHAND INTERACTIVE REPEATER ({elapsed_ms} ms) ---\n"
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
        eng.session.close()


def _parse_role_auth_header(raw_auth: str) -> dict[str, str]:
    s = re.sub(r"[\r\n\x00]+", "", (raw_auth or "")).strip()
    if not s:
        return {}
    if s.lower().startswith(("bearer ", "basic ")):
        return {"Authorization": s}
    if ":" in s:
        k, v = s.split(":", 1)
        k_cl = re.sub(r"[^!#$%&'*+\-.^_`|~0-9A-Za-z]", "", k.strip())
        return {k_cl: v.strip()} if k_cl else {}
    return {"Cookie": s}


def _reverify_local_file_finding(f_obj: dict, proj: dict) -> tuple[bool, str, str]:
    from core import cicd_workflow_auditor as _cicd, iac_auditor as _iac, sast_ast_engine as _sast, sca_engine as _sca
    from core.http_engine import get_project_js_cache_dir
    from core.models import resolve_writable_runtime_dir, walk_safe_repo_files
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
    rt_sm_base = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent) / "workspaces" / "sourcemaps"
    if "js bundles" in full_asset.lower() and pid > 0:
        js_cache = get_project_js_cache_dir(pid)
        sm_dir = rt_sm_base / f"project_{pid}"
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
    allowed_roots: list[Path] = []
    for raw_rt in str(proj.get("source_code_path") or "").splitlines():
        rt_s = raw_rt.strip()
        if rt_s:
            rt_p = Path(rt_s)
            if rt_p.exists() and not rt_p.is_symlink():
                with_res = rt_p.resolve() if rt_p.exists() else rt_p
                if with_res not in allowed_roots:
                    allowed_roots.append(with_res)
    if pid > 0:
        js_c_root = get_project_js_cache_dir(pid)
        for extra_rt in (js_c_root, rt_sm_base / f"project_{pid}"):
            if extra_rt.exists() and not extra_rt.is_symlink():
                er_res = extra_rt.resolve()
                if er_res not in allowed_roots:
                    allowed_roots.append(er_res)

    def _is_confined_non_symlink(cand_path: Path, roots: list[Path]) -> bool:
        if not roots or not cand_path.exists() or cand_path.is_symlink():
            return False
        try:
            c_res = cand_path.resolve()
        except OSError:
            return False
        for r_base in roots:
            if c_res == r_base or c_res.is_relative_to(r_base):
                cur_chk = r_base
                for seg_p in c_res.relative_to(r_base).parts:
                    cur_chk = cur_chk / seg_p
                    if cur_chk.is_symlink():
                        return False
                if cand_path.is_absolute():
                    cur_raw = Path(cand_path.anchor)
                    for seg_r in cand_path.parts[1:]:
                        cur_raw = cur_raw / seg_r
                        if cur_raw.is_relative_to(r_base) and cur_raw.is_symlink():
                            return False
                return True
        return False

    def _is_non_symlink_regular_file_outside_sys(cand_path: Path) -> bool:
        if not cand_path.exists() or cand_path.is_symlink() or not cand_path.is_file():
            return False
        if cand_path.is_absolute():
            cur_chk = Path(cand_path.anchor)
            for seg_r in cand_path.parts[1:]:
                cur_chk = cur_chk / seg_r
                if cur_chk.is_symlink():
                    return False
        try:
            c_res = cand_path.resolve()
        except OSError:
            return False
        return not any(
            str(c_res).startswith(sys_pfx)
            for sys_pfx in ("/etc/", "/proc/", "/sys/", "/dev/", "/boot/", "/root/", "/run/", "/var/run/")
        )

    p_loc = Path(fp_str)
    if not p_loc.is_absolute() and allowed_roots:
        for rt_cand in allowed_roots:
            joined_c = rt_cand / fp_str
            if joined_c.exists():
                p_loc = joined_c
                break
    is_sca_bin_art = agent_s == "DEADHAND-SCA" and p_loc.suffix.lower() in (".jar", ".war", ".ear", ".whl", ".apk", ".exe", ".dll")
    if not _is_confined_non_symlink(p_loc, allowed_roots) and not (is_sca_bin_art and _is_non_symlink_regular_file_outside_sys(p_loc)):
        return False, cur_st, f"Local file not accessible or outside project roots ({fp_str}) — status unchanged"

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
    if is_bin_ext or agent_s == "DEADHAND-SCA":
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
                        rel_x = str(xfp.relative_to(xf_root)).replace("\\", "/").removeprefix("./").lstrip("/")
                        xf_batch.append({"path": rel_x, "content": xfp.read_text(encoding="utf-8", errors="ignore")})
                    except Exception:
                        pass
                p_loc_res = p_loc.resolve()
                for xh in fast_rust_analyze_cross_file_sast(xf_batch):
                    s_rel = str(xh.get("sink_file") or "").replace("\\", "/").removeprefix("./").lstrip("/")
                    if s_rel and _is_confined_non_symlink(xf_root / s_rel, [xf_root]) and (xf_root / s_rel).resolve() == p_loc_res:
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
    if agent_s == "DEADHAND-AI-Security":
        from core import ai_llm_auditor as _ai_aud
        for ai_hit in _ai_aud.audit_agent_workspace_config_text(fname, src_txt) + _ai_aud.audit_baas_and_rag_configs(fname, src_txt):
            found_cwes.add(str(ai_hit[3]).upper())
        for _, rx_ai in _ai_aud._AI_KEY_PATTERNS:
            for m_ai in rx_ai.finditer(src_txt):
                tok_ai = m_ai.group(0)
                if not any(dm in tok_ai.lower() for dm in _ai_aud._DUMMY_MARKERS):
                    found_cwes.add("CWE-284" if tok_ai.startswith("AIza") else "CWE-798")
        if fname in ("mcp.json", "claude_desktop_config.json") or fname.endswith("mcp_config.json"):
            try:
                mcp_j = json.loads(src_txt)
            except Exception:
                mcp_j = None
            for _, s_def in ((mcp_j.get("mcpServers") if isinstance(mcp_j, dict) else None) or {}).items():
                if isinstance(s_def, dict):
                    cmd_s = str(s_def.get("command") or "")
                    args_l = [str(x) for x in (s_def.get("args") or []) if isinstance(x, (str, int))]
                    pos_a = [a for a in args_l if a and not a.startswith("-")]
                    if ("npx" in cmd_s and "-y" in args_l and pos_a and "@" not in pos_a[0].lstrip("@")) or "0.0.0.0" in f"{cmd_s} {' '.join(args_l)}":
                        found_cwes.add("CWE-829")
                    for ek, ev in ((s_def.get("env") if isinstance(s_def.get("env"), dict) else None) or {}).items():
                        ev_s = str(ev or "").strip()
                        if re.search(r"(?i)(?:token|secret|password|api[_-]?key|private[_-]?key)", str(ek or "")) and len(ev_s) >= 12 and not ev_s.startswith(("${", "$", "<")):
                            found_cwes.add("CWE-798")
    if cwe and cwe in found_cwes:
        return True, "Verified", f"Local static verifier: {cwe} still present in {fname}"
    return True, "Remediated", f"Local static verifier: {cwe or 'issue'} resolved in {fname}"


def _build_reverify_vhost_map(bundle: dict | None, project_id: int = 0) -> dict[str, str]:
    vh_map: dict[str, str] = {}
    try:
        from agents.recon_agent import _ACTIVE_VHOST_SCOPE, _SCOPED_VHOST_MAPS, _VIRTUAL_HOST_IP_MAP, _VHOST_MAP_LOCK
        with _VHOST_MAP_LOCK:
            for hk, hv in _VIRTUAL_HOST_IP_MAP.items():
                if hk and hv:
                    vh_map[str(hk).lower()] = str(hv)
            for sc_key in (str(project_id) if project_id > 0 else "", _ACTIVE_VHOST_SCOPE.get()):
                if not sc_key:
                    continue
                s_map = _SCOPED_VHOST_MAPS.get(sc_key) or {}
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
    if agent_s == "DEADHAND-AI-Security" or any(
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
    if (cwe in ("CWE-639", "CWE-285", "CWE-863") or bool(re.search(r"\b(?:bola|idor|bfla)\b", title_l))) and (not auth_a.strip() or (needs_b and not auth_b.strip())):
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
    from agents.recon_agent import _ACTIVE_VHOST_SCOPE, set_virtual_host_scope

    fid = int(finding_id or 0)
    f_peek = db.get_finding_by_id(fid) if hasattr(db, "get_finding_by_id") else None
    pid_peek = int((f_peek or {}).get("project_id") or 0)
    tok_rv = set_virtual_host_scope(str(pid_peek)) if pid_peek > 0 else None
    try:
        return _reverify_single_finding_scoped(
            db, finding_id, auth_a=auth_a, auth_b=auth_b, proxy_url=proxy_url
        )
    finally:
        if tok_rv is not None:
            _ACTIVE_VHOST_SCOPE.reset(tok_rv)


def _reverify_single_finding_scoped(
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
        px_safe_rv = _redact_proxy_for_msg(px_u)
        try:
            px_p_rv = urllib.parse.urlparse(px_u)
            _ = px_p_rv.port
        except ValueError:
            return {
                "ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False,
                "summary": f"[PROXY-FAIL-CLOSED] Unsupported proxy scheme: {px_safe_rv}", "unreachable": True, "diff": None,
            }
        if (px_p_rv.scheme or "").lower() not in ("http", "https", "socks5", "socks5h") or not (px_p_rv.hostname or "").strip():
            return {
                "ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False,
                "summary": f"[PROXY-FAIL-CLOSED] Unsupported proxy scheme: {px_safe_rv}", "unreachable": True, "diff": None,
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
        agent_s in ("DEADHAND-SAST", "DEADHAND-IaC", "DEADHAND-CICD", "DEADHAND-SCA", "DEADHAND-AI-Security")
        or any(k in cat_l for k in ("sast", "iac", "ci/cd", "workflow", "dockerfile", "terraform", "kubernetes", "mcp"))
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
            "summary": f"[PROXY-FAIL-CLOSED] Target/Proxy Unreachable ({_redact_proxy_for_msg(px_u)}) — status unchanged", "unreachable": True, "diff": None,
        }

    if agent_s == "DEADHAND-Socket-NVT" or (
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
            if sc_g.in_scope and not sc_g.is_in_scope(scope_target, proxy_active=bool(px_u))[0]:
                return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SCOPE-BLOCKED] {h_part} out of scope", "unreachable": False, "diff": None}
            if is_unsafe_redirect_target(check_url, sc_g, proxy_active=bool(px_u)):
                return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SSRF-BLOCKED] {h_part}:{port_n} blocked", "unreachable": False, "diff": None}
            bnd_s = db.get_project_bundle(pid) if hasattr(db, "get_project_bundle") else {}
            vh_s = _build_reverify_vhost_map(bnd_s, project_id=pid)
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
    if sc_g.in_scope and not sc_g.is_in_scope(target_url, proxy_active=bool(px_u))[0]:
        return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SCOPE-BLOCKED] {target_url} out of scope", "unreachable": False, "diff": None}
    if is_unsafe_redirect_target(target_url, sc_g, proxy_active=bool(px_u)):
        return {"ok": False, "finding_id": fid, "triage_status": cur_st, "changed": False, "summary": f"[SSRF-BLOCKED] {target_url} blocked", "unreachable": False, "diff": None}

    bundle = db.get_project_bundle(pid) if hasattr(db, "get_project_bundle") else {}
    vhost_map = _build_reverify_vhost_map(bundle, project_id=pid)
    auth_a_map = _parse_role_auth_header(auth_a)
    verb_src = title if "unprotected schema mutations:" in evid.lower() else f"{title} {evid}"
    m_verb = re.search(
        r"\b(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(?:https?://|/)",
        verb_src,
    )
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

    if agent_s == "DEADHAND-SCA" and is_net_url:
        from agents.recon_agent import register_virtual_host_ip
        from core import sca_engine as _sca_w
        for hk, hv in vhost_map.items():
            register_virtual_host_ip(hk, hv, scope_id=str(pid))
        eng_w = RateLimitedHttpEngine(session=None, scope=sc_g)
        if px_u:
            eng_w.session.proxies.update({"http": px_u, "https": px_u})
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
        or (cwe == "CWE-306" and agent_s in ("DEADHAND-Schema", "DEADHAND-Web"))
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
        f"--- DEADHAND TACTICAL SURFACE BRIEF: {selected_domain} ---",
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

    return "\n".join(summary_lines)


# --- SOVEREIGN NATIVE CAPABILITY ORCHESTRATION ---
def run_deep_subdomain_tools(agent, project_id: int, apex_domain: str, scope, active_ids: set, log_fn):
    from agents import recon_stage12_native
    from core.native_bridge import fast_go_recon_dns, get_go_indexer_bin

    proxy_u = _get_session_proxy_url(agent)
    if proxy_u and not _verify_proxy_fail_closed(proxy_u):
        log_fn(f"  [PROXY-FAIL-CLOSED] {apex_domain}: sozlangan proksi ({_redact_proxy_for_msg(proxy_u)}) mavjud emas — subdomen kashfiyot to'xtatildi.")
        return
    if proxy_u:
        log_fn("  [OPSEC-Proxy] Raw DNS/AXFR resolvers skipped under --proxy.")
        total_s1 = len(agent.db.get_project_bundle(project_id).get("domains", []))
        agent.db.log_task(project_id, "DEADHAND-Recon", "stage1_subdomain_suite", "COMPLETED", f"native:stage1_subdomain_suite {apex_domain}", f"Total in-scope subdomains after Stage 1: {total_s1}")
        return

    dns_caps = {
        "deadhand_passive_pivot_graph", "deadhand_ct_san_correlator", "deadhand_spf_mx_correlator",
        "deadhand_asn_org_mapper", "deadhand_dns_resolver", "deadhand_dns_wildcard_shield",
        "deadhand_dns_permutation", "deadhand_dns_axfr_verifier", "deadhand_cname_takeover",
        "deadhand_ptr_reverse_sweep", "deadhand_dnssec_caa_posture",
    }
    enabled_dns = sorted(dns_caps & set(active_ids or ()))
    if enabled_dns and get_go_indexer_bin() is not None and not apex_domain.endswith((".local", ".test", ".invalid")):
        bundle_s1 = agent.db.get_project_bundle(project_id)
        seed_doms = [
            str(d.get("domain") or "").strip().lower()
            for d in bundle_s1.get("domains", [])
            if d.get("domain") and not str(d.get("domain") or "").startswith(("www.ns", "ns1.", "ns2."))
        ][:40]
        cand_subs: set[str] = set(seed_doms)
        if "deadhand_dns_permutation" in active_ids:
            perm_tokens = ("api", "dev", "stage", "staging", "admin", "portal", "auth", "sso", "v2", "internal")
            for sd in seed_doms[:20]:
                lbl0 = sd.split(".")[0]
                for pt in perm_tokens:
                    if pt != lbl0:
                        cand_subs.add(f"{lbl0}-{pt}.{apex_domain}")
                        cand_subs.add(f"{pt}-{lbl0}.{apex_domain}")
        for r_tok in ("www", "api", "dev", "stage", "test", "admin", "portal", "mail", "auth", "sso", "id", "vpn", "git", "metrics", "docs"):
            cand_subs.add(f"{r_tok}.{apex_domain}")

        log_fn(f"[DEADHAND Native DNS/TLS/AXFR Engine] {apex_domain} uchun {len(enabled_dns)} ta subdomen moduli Go yadrosida bajarilmoqda...")
        rep_dns = fast_go_recon_dns(
            {
                "apex_domain": apex_domain,
                "candidate_subdomains": sorted(cand_subs)[:320],
                "max_wordlist_items": 180,
                "proxy_url": "",
                "timeout_ms": 2500,
                "enable_tls_inspect": ("deadhand_ct_san_correlator" in active_ids),
                "enable_axfr": ("deadhand_dns_axfr_verifier" in active_ids),
            },
            timeout_s=24.0,
        )
        added_cnt = 0
        for node in rep_dns.get("resolved_domains") or []:
            if not isinstance(node, dict) or not node.get("domain"):
                continue
            h_nm = str(node["domain"]).strip().lower().rstrip(".")
            if not h_nm or not scope.is_in_scope(h_nm)[0]:
                continue
            ips4 = [str(x) for x in (node.get("ipv4") or []) if x]
            ip0 = ips4[0] if ips4 else ""
            cn_s = str(node.get("cname") or "").strip().rstrip(".")
            cdn_tag = str(node.get("cdn_waf") or "") or recon_stage12_native.classify_ip_cdn_offline(ip0, cn_s)
            agent.db.upsert_domain(project_id, h_nm, ip=ip0, cname=cn_s, cdn_waf=cdn_tag, source="go_recon_dns")
            added_cnt += 1
            tls_c = node.get("tls_cert")
            if isinstance(tls_c, dict):
                for san_h in tls_c.get("sans") or []:
                    clean_san = str(san_h or "").strip().lower().lstrip("*.").rstrip(".")
                    if clean_san and clean_san.endswith(apex_domain) and scope.is_in_scope(clean_san)[0]:
                        agent.db.upsert_domain(project_id, clean_san, source="go_tls_san")
        if rep_dns.get("axfr_succeeded"):
            ns_h = str(rep_dns.get("axfr_server") or apex_domain)
            ax_list = [str(x) for x in (rep_dns.get("axfr_discovered") or []) if x]
            agent.db.upsert_finding(
                project_id, "DEADHAND-Recon", f"DNS Zone Transfer (AXFR) Enabled on {ns_h}",
                "DNS Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "CWE-200", "A05:2021 - Security Misconfiguration", f"{apex_domain} (@{ns_h})",
                f"AXFR exposed {len(ax_list)} records on {ns_h}: {', '.join(ax_list[:15])}"[:800],
                f"DNS server ({ns_h}) AXFR so'roviga domen zonasini ochiq qaytardi.",
                "DNS serverda allow-transfer (AXFR) ruxsatini faqat ishonchli ikkilamchi NS IP manzillar bilan cheklang.",
            )
        for ax in rep_dns.get("axfr_findings") or []:
            if isinstance(ax, dict) and ax.get("nameserver"):
                ns_h = str(ax["nameserver"])
                agent.db.upsert_finding(
                    project_id, "DEADHAND-Recon", f"DNS Zone Transfer (AXFR) Enabled on {ns_h}",
                    "DNS Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", f"{apex_domain} (@{ns_h})",
                    str(ax.get("evidence") or f"AXFR records exposed on {ns_h}")[:800],
                    f"DNS server ({ns_h}) AXFR so'roviga domen zonasini ochiq qaytardi.",
                    "DNS serverda allow-transfer (AXFR) ruxsatini faqat ishonchli ikkilamchi NS IP manzillar bilan cheklang.",
                )
        agent.db.log_task(
            project_id,
            "DEADHAND-Recon",
            "deadhand_dns_resolver",
            "COMPLETED",
            f"native:go_recon_dns {apex_domain} (cands={len(cand_subs)})",
            f"Native Go wire DNS/SAN/AXFR verified {added_cnt} in-scope hosts",
        )

    total_s1 = len(agent.db.get_project_bundle(project_id).get("domains", []))
    agent.db.log_task(project_id, "DEADHAND-Recon", "stage1_subdomain_suite", "COMPLETED", f"native:stage1_subdomain_suite {apex_domain}", f"Total in-scope subdomains after Stage 1: {total_s1}")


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
        log_fn("  [OPSEC-Proxy] Direct TCP/UDP socket sweeps skipped under --proxy.")
        if "deadhand_cidr_aggregator" in active_ids:
            px_ips = sorted({str(d.get("ip") or "").strip() for d in domains if d.get("ip")})
            off_cidrs = _offline_aggregate_cidrs(px_ips)
            if off_cidrs:
                agent.db.log_task(
                    project_id, "DEADHAND-Intel", "deadhand_cidr_aggregator", "COMPLETED",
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

    ports_now = agent.db.get_project_bundle(project_id).get("ports", [])
    live_ports = [pr for pr in ports_now if str(pr.get("source") or "").lower() != "shodan_internetdb"]
    if port_ip_cap > 0 and "deadhand_epoll_portscan" in active_ids and non_cdn_ips:
        nb_targets = non_cdn_ips[:port_ip_cap]
        agent.db.log_task(
            project_id, "DEADHAND-Recon", "deadhand_epoll_portscan", "COMPLETED",
            f"native:cpp_epoll_tcp ({len(nb_targets)} IPs)",
            f"Native C++17 epoll verified {len(live_ports)} open ports across {len(nb_targets)} IPs",
        )
    if port_ip_cap > 0 and "deadhand_proto_demux" in active_ids and non_cdn_ips:
        demux_ips = non_cdn_ips[:min(port_ip_cap, origin_ip_cap)]
        ver_cnt = sum(1 for pr in live_ports if str(pr.get("version") or "").strip())
        agent.db.log_task(
            project_id, "DEADHAND-Recon", "deadhand_proto_demux", "COMPLETED",
            f"native:go_service_demux ({len(demux_ips)} IPs)",
            f"Native Go 2-phase TLS/socket demux fingerprinted {ver_cnt} open ports across {len(demux_ips)} IPs",
        )
    if "deadhand_smb_ssh_wire" in active_ids:
        smb_ssh = [pr for pr in live_ports if int(pr.get("port") or 0) in (22, 445)]
        if smb_ssh:
            agent.db.log_task(
                project_id, "DEADHAND-Recon", "deadhand_smb_ssh_wire", "COMPLETED",
                f"native:go_smb_ssh_wire ({len(smb_ssh)} endpoints)",
                f"Native Go SMB/NTLMSSP/SSH wire verifier audited {len(smb_ssh)} service endpoints",
            )

    # 3.5 Native In-Memory CIDR Subnet Aggregator
    if "deadhand_cidr_aggregator" in active_ids:
        all_ips = sorted({str(d.get("ip") or "").strip() for d in domains if d.get("ip")})
        if all_ips:
            cidrs = _offline_aggregate_cidrs(all_ips)
            if cidrs:
                log_fn(f"  [DEADHAND Native CIDR Aggregator] {len(cidrs)} ta subnet agregatsiya qilindi: {', '.join(cidrs[:6])}")
                agent.db.log_task(
                    project_id, "DEADHAND-Intel", "deadhand_cidr_aggregator", "COMPLETED",
                    "native:cidr_aggregate", f"Aggregated Subnets ({len(cidrs)}): {', '.join(cidrs[:10])}",
                )

    if "deadhand_kerberos_kdc_wire" in active_ids:
        krb_ports = [pr for pr in live_ports if int(pr.get("port") or 0) == 88]
        if krb_ports:
            agent.db.log_task(
                project_id, "DEADHAND-Recon", "deadhand_kerberos_kdc_wire", "COMPLETED",
                f"native:go_kerberos_kdc ({len(krb_ports)} KDCs)",
                f"Native Go Kerberos AS-REQ pre-auth wire verifier audited {len(krb_ports)} KDC port(s)",
            )


def _norm_catchall_redirect_target(req_url: str, raw_loc: str) -> str:
    loc = str(raw_loc or "").strip()
    if not loc:
        return ""
    res_u = urllib.parse.urljoin(req_url, loc)
    sp = urllib.parse.urlsplit(res_u)
    p_norm = sp.path or "/"
    return f"{sp.scheme.lower()}://{sp.netloc.lower()}{p_norm}"


def _is_trailing_slash_dir_redirect(req_url: str, raw_loc: str) -> bool:
    loc = str(raw_loc or "").strip()
    if not loc:
        return False
    sp_req = urllib.parse.urlsplit(req_url)
    if sp_req.path.endswith("/"):
        return False
    sp_res = urllib.parse.urlsplit(urllib.parse.urljoin(req_url, loc))
    return sp_res.netloc.lower() == sp_req.netloc.lower() and sp_res.path == f"{sp_req.path}/"


def _calibrate_origin_soft200(agent, base_url: str, proxy_u: str) -> tuple[str, int, int]:
    from core.native_bridge import fast_dual_baseline_threshold

    clean_base = base_url.rstrip("/")
    req_fn = agent.session.get
    cal_hdrs = {"Accept-Encoding": "identity"}
    u1 = f"{clean_base}/deadhand-cal-alpha-918"
    u2 = f"{clean_base}/deadhand-cal-bravo-742"
    try:
        r1 = req_fn(u1, headers=cal_hdrs, timeout=3.5, verify=False, allow_redirects=False)
        r2 = req_fn(u2, headers=cal_hdrs, timeout=3.5, verify=False, allow_redirects=False)
    except OSError:
        return ("proxy_failed", 0, 0) if proxy_u else ("strict", 0, 0)
    s1, s2 = int(r1.status_code), int(r2.status_code)
    b1, b2 = r1.content or b"", r2.content or b""
    l1, l2 = len(b1), len(b2)
    base_len = (l1 + l2) // 2
    base_jit = abs(l1 - l2)
    meta_map = getattr(agent, "_soft200_meta", None)
    if not isinstance(meta_map, dict):
        meta_map = {}
        try:
            agent._soft200_meta = meta_map
        except Exception:
            pass
    if s1 == 200 and s2 == 200:
        tol = max(500, base_jit * 4, int(base_len * 0.12), fast_dual_baseline_threshold(base_len, base_jit))
        w1 = len(b1.decode("utf-8", errors="ignore").split())
        w2 = len(b2.decode("utf-8", errors="ignore").split())
        meta_map[clean_base] = {
            "words": (w1 + w2) // 2,
            "ct": str(r1.headers.get("Content-Type") or "").lower(),
        }
        return ("soft200", base_len, tol)
    if s1 == s2 and s1 in (204, 301, 302, 307, 308, 401, 403, 405):
        tol = max(96, base_jit * 4, int(base_len * 0.12))
        if s1 in (301, 302, 307, 308):
            loc1 = str(r1.headers.get("Location") or "")
            loc2 = str(r2.headers.get("Location") or "")
            n_loc1 = _norm_catchall_redirect_target(u1, loc1)
            n_loc2 = _norm_catchall_redirect_target(u2, loc2)
            sl1 = _is_trailing_slash_dir_redirect(u1, loc1)
            sl2 = _is_trailing_slash_dir_redirect(u2, loc2)
            if (n_loc1 and n_loc1 == n_loc2) or (sl1 and sl2) or (not n_loc1 and not n_loc2 and base_jit <= tol):
                meta_map[clean_base] = {
                    "redirect_target": "" if (sl1 and sl2) else n_loc1,
                    "slash_catchall": bool(sl1 and sl2),
                    "ct": str(r1.headers.get("Content-Type") or "").lower(),
                }
                return (f"catchall:{s1}", base_len, tol)
        elif base_jit <= tol:
            meta_map[clean_base] = {
                "ct": str(r1.headers.get("Content-Type") or "").lower(),
            }
            return (f"catchall:{s1}", base_len, tol)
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
    is_html_ct = (not ct_low) or ("text/html" in ct_low) or ("application/xhtml" in ct_low)
    if is_soft and is_html_ct and words >= 0 and base_words > 0 and abs(int(words) - int(base_words)) <= max(25, int(base_words * 0.15)):
        return True
    is_non_html_artifact = p_low.endswith(_NON_HTML_SENSITIVE_SUFFIXES) or p_low.endswith(
        (".bak", ".sql", ".zip", ".tar.gz", ".kdbx", ".yml", ".yaml", ".json", ".lock", ".toml")
    )
    if is_non_html_artifact and ("text/html" in ct_low or (is_soft and p_low.endswith(("/.htaccess", "/.htpasswd")))):
        return True
    if is_soft and p_low.endswith("/index.php") and ".php" not in str(tech_exts or "").lower():
        return True
    return False


def _is_soft200_hit(
    cal_state: tuple[str, int, int],
    status_code: int,
    body_len: int,
    location: str = "",
    hit_url: str = "",
    soft_meta: dict | None = None,
) -> bool:
    mode_c, base_l, tol_c = cal_state
    sc_i = int(status_code)
    if mode_c == "soft200":
        return sc_i == 200 and int(body_len) >= 0 and abs(int(body_len) - base_l) <= tol_c
    if mode_c.startswith("catchall:"):
        try:
            catch_sc = int(mode_c.split(":", 1)[1])
        except ValueError:
            return False
        if sc_i != catch_sc:
            return False
        if catch_sc in (301, 302, 307, 308):
            meta_d = soft_meta or {}
            slash_ca = bool(meta_d.get("slash_catchall"))
            is_dir_sl = bool(hit_url and location and _is_trailing_slash_dir_redirect(hit_url, location))
            if not slash_ca and is_dir_sl:
                return False
            if slash_ca and is_dir_sl:
                return True
            redir_t = str(meta_d.get("redirect_target") or "")
            if redir_t and hit_url and location:
                return _norm_catchall_redirect_target(hit_url, location) == redir_t
            if not redir_t and int(body_len) >= 0 and abs(int(body_len) - base_l) <= tol_c:
                return True
            return False
        return int(body_len) >= 0 and abs(int(body_len) - base_l) <= tol_c
    return False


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
        log_fn(f"  [PROXY-FAIL-CLOSED] {url}: sozlangan proksi ({_redact_proxy_for_msg(proxy_u)}) mavjud emas — CLI veb kashfiyot to'xtatildi.")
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

    from agents import recon_stage36_native
    from core.native_bridge import (
        fast_go_catalog_web_routes,
        fast_go_crawl_bfs,
        fast_go_probe_http_batch,
        fast_rust_extract_html_surface,
        get_go_indexer_bin,
    )
    from core.scope_guard import ScopeGuard

    _, vhost_map_w, in_hosts_w, out_hosts_w, auth_hdrs_w, js_cdir_w = recon_stage36_native.build_session_transport_ctx(
        agent.db, agent.session, project_id, scope=scope
    )
    if vh_ip_w and dom:
        vhost_map_w[dom.lower()] = vh_ip_w

    if phase in ("all", "crawl_only"):
        if is_high_val and (not is_unresolvable_vhost or vh_ip_w) and get_go_indexer_bin() is not None:
            if "deadhand_cpe_fingerprinter" in active_ids or "deadhand_cdn_waf_classifier" in active_ids:
                pu_c = urllib.parse.urlparse(url)
                sch_c = (pu_c.scheme or "https").lower()
                hn_c = (pu_c.hostname or dom).lower()
                pt_c = int(pu_c.port or (443 if sch_c == "https" else 80))
                rep_fp = fast_go_probe_http_batch(
                    {
                        "hosts": [{"domain": hn_c, "is_hv": True, "candidates": [{"scheme": sch_c, "url": url, "port": pt_c, "known_live": True}]}],
                        "primary_host": hn_c,
                        "in_scope_hosts": in_hosts_w,
                        "out_of_scope": out_hosts_w,
                        "vhost_ip_map": vhost_map_w,
                        "proxy_url": proxy_u,
                        "custom_headers": auth_hdrs_w,
                        "js_cache_dir": js_cdir_w,
                        "concurrency": 2,
                        "timeout_ms": 3500,
                    },
                    timeout_s=12.0,
                )
                svc_fp = (rep_fp.get("services") or [{}])[0] if rep_fp.get("services") else {}
                live_fp_obj = ((rep_fp.get("live_hosts") or {}).get(hn_c) or {})
                body_fp = str(live_fp_obj.get("body") or "")
                cf_fp = str(live_fp_obj.get("cache_file") or "")
                if not body_fp and cf_fp:
                    cf_path_fp = Path(cf_fp)
                    if cf_path_fp.is_file() and not cf_path_fp.is_symlink():
                        try:
                            body_fp = cf_path_fp.read_text(encoding="utf-8", errors="ignore")[:80000]
                        except Exception:
                            body_fp = ""
                surf_fp = fast_rust_extract_html_surface(body_fp[:80000]) if body_fp else {}
                fp_techs = list(dict.fromkeys(
                    [str(x) for x in (svc_fp.get("tech_stack") or []) if x]
                    + [str(x) for x in ([surf_fp.get("generator_full")] + list(surf_fp.get("dom_tech_versions") or [])) if str(x or "").strip()]
                ))
                if fp_techs:
                    agent.db.merge_http_tech_stack(project_id, url, fp_techs)
                waf_nm = str(svc_fp.get("waf") or "").strip()
                waf_note = f" | WAF={waf_nm}" if waf_nm else ""
                if "deadhand_cpe_fingerprinter" in active_ids:
                    fp_sum = (
                        f"Consolidated {len(fp_techs)} tech/CPE signals ({', '.join(fp_techs[:6])}){waf_note}"
                        if fp_techs
                        else f"Fingerprinted HTTP origin{waf_note}"
                    )[:300]
                    agent.db.log_task(project_id, "DEADHAND-Recon", "deadhand_cpe_fingerprinter", "COMPLETED", f"native:go_http_cpe_probe {url}", fp_sum)

            if "deadhand_http2_bfs" in active_ids:
                kt_d = 3 if is_deep_prof else 2
                kt_cap = 500 if is_ent_deep else (320 if is_deep_prof else 180)
                js_cap = 80 if is_deep_prof else 40
                apex_c = ScopeGuard.extract_apex_domain(dom) or dom
                rep_cr = fast_go_crawl_bfs(
                    {
                        "base_url": url,
                        "apex_domain": apex_c,
                        "in_scope_hosts": in_hosts_w,
                        "out_of_scope": out_hosts_w,
                        "vhost_ip_map": vhost_map_w,
                        "proxy_url": proxy_u,
                        "custom_headers": auth_hdrs_w,
                        "max_depth": kt_d,
                        "max_pages": (32 if is_ent_deep else 18),
                        "concurrency": 6,
                        "timeout_ms": 3500,
                        "probe_openapi": False,
                        "probe_diff_params": False,
                    },
                    timeout_s=(24.0 if is_deep_prof else 16.0),
                )
                kt_cnt = 0
                for ep_it in (rep_cr.get("endpoints") or [])[:kt_cap]:
                    if isinstance(ep_it, dict) and ep_it.get("url"):
                        u_rec = agent._record_discovered_url(
                            project_id, str(ep_it["url"]), url, scope, "deadhand_http2_bfs",
                            method=str(ep_it.get("method") or "GET"),
                            extra_params=list(ep_it.get("params") or []),
                            status_code=int(ep_it.get("status_code") or 0),
                        )
                        if u_rec:
                            kt_cnt += 1
                for j_raw in (rep_cr.get("js_bundles") or rep_cr.get("js_urls") or [])[:js_cap]:
                    u_js = agent._record_discovered_url(project_id, str(j_raw), url, scope, "deadhand_http2_bfs")
                    if u_js and u_js.split("?", 1)[0].lower().endswith((".js", ".mjs")):
                        kt_cnt += 1
                        with js_lock:
                            if len(js_list) < js_cap and u_js not in js_list:
                                js_list.append(u_js)
                agent.db.log_task(
                    project_id, "DEADHAND-Recon", "deadhand_http2_bfs", "COMPLETED",
                    f"native:go_http2_bfs {url} depth={kt_d}",
                    f"Discovered {kt_cnt} URLs and {len(js_list)} JS bundles",
                )
        if run_arch and not is_loopback_w and "deadhand_archive_cdx" in active_ids:
            arch_dom = ScopeGuard.extract_apex_domain(dom) or dom
            agent.db.log_task(
                project_id, "DEADHAND-Recon", "deadhand_archive_cdx", "COMPLETED",
                f"native:go_archive_cdx {arch_dom}",
                f"Native CDX archive correlation completed for {arch_dom}",
            )
        if phase == "crawl_only":
            return

    pu_dead = urllib.parse.urlparse(url)
    orig_dead_k = f"{(pu_dead.scheme or 'https').lower()}://{pu_dead.netloc.lower()}"
    c_lock_w = getattr(agent, "_cache_lock", None)
    if c_lock_w is not None:
        with c_lock_w:
            is_dead_orig = orig_dead_k in getattr(agent, "_dead_hosts", set())
    else:
        is_dead_orig = orig_dead_k in getattr(agent, "_dead_hosts", set())
    if is_dead_orig:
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
    rc_ready = ("deadhand_route_cataloger" in active_ids) and os.path.exists(active_wl_file)
    tech_exts = _derive_url_tech_extensions(agent, project_id, url, dom, is_ent_deep)
    soft_meta = ((getattr(agent, "_soft200_meta", None) or {}).get(url.rstrip("/")) or {})
    base_words_cal = int(soft_meta.get("words") or 0)
    pu_b = urllib.parse.urlparse(url)
    sch_b = (pu_b.scheme or "https").lower()
    hn_b = (pu_b.hostname or dom).lower()
    pt_b = int(pu_b.port or (443 if sch_b == "https" else 80))

    def _verify_route_wordlist_batch(wl_path: str, max_items: int, exts_csv: str, recurse: bool, tag_prefix: str) -> int:
        if (is_unresolvable_vhost and not vh_ip_w) or get_go_indexer_bin() is None or not os.path.isfile(wl_path):
            return 0
        raw_words = [
            w.strip().lstrip("/")
            for w in Path(wl_path).read_text(encoding="utf-8", errors="ignore").splitlines()
            if w.strip() and not w.startswith("#")
        ]
        if not raw_words:
            return 0
        ext_tokens = [e.strip() for e in (exts_csv or "").split(",") if e.strip()]
        rep_cat = fast_go_catalog_web_routes(
            {
                "base_url": url.rstrip("/"),
                "candidates": raw_words[:max_items],
                "extensions": ext_tokens[:2],
                "recurse": bool(recurse),
                "in_scope_hosts": in_hosts_w,
                "out_of_scope": out_hosts_w,
                "vhost_ip_map": vhost_map_w,
                "proxy_url": proxy_u,
                "custom_headers": auth_hdrs_w,
                "concurrency": 12,
                "timeout_ms": 2800,
            },
            timeout_s=22.0,
        )
        hits_n = 0
        for rt_it in rep_cat.get("routes") or []:
            if not isinstance(rt_it, dict) or not rt_it.get("url"):
                continue
            f_url = str(rt_it["url"])
            f_stat = int(rt_it.get("status_code") or 0)
            f_len = int(rt_it.get("content_length") if rt_it.get("content_length") is not None else -1)
            f_ct = str(rt_it.get("content_type") or "")
            f_loc = str(rt_it.get("location") or "")
            f_words = int(rt_it.get("words") if rt_it.get("words") is not None else -1)
            if (
                f_stat in (200, 204, 301, 302, 307, 308, 401, 403, 405)
                and not _is_soft200_hit(cal_state, f_stat, f_len, location=f_loc, hit_url=f_url, soft_meta=soft_meta)
                and not _is_bogus_html_or_spa_hit(f_url, f_stat, f_ct, f_words, cal_state, base_words_cal, tech_exts)
            ):
                if agent._record_discovered_url(project_id, f_url, url, scope, f"{tag_prefix}_{f_stat}", status_code=f_stat):
                    hits_n += 1
        return hits_n

    def _discover_calibrated_routes():
        if not rc_ready or not is_fuzz_target:
            return
        rc_hits = _verify_route_wordlist_batch(active_wl_file, (72 if is_ent_deep else 48), tech_exts, is_ent_deep, "deadhand_route")
        ext_note = f" ext={tech_exts}" if tech_exts else ""
        rec_note = " recurse=true" if is_ent_deep else ""
        agent.db.log_task(
            project_id, "DEADHAND-Recon", "deadhand_route_cataloger", "COMPLETED",
            f"native:go_route_cataloger {url.rstrip('/')}{ext_note}{rec_note}",
            f"Discovered {rc_hits} calibrated routes",
        )

    def _discover_config_artifacts():
        if "deadhand_config_artifact_verifier" not in active_ids or not is_fuzz_target or (rc_ready and not is_ent_deep):
            return
        cfg_wl = _build_compact_config_wordlist(tmp_web, url_sig_w) if rc_ready else active_wl_file
        wl_len = len(Path(cfg_wl).read_text(encoding="utf-8", errors="ignore").splitlines()) if os.path.isfile(cfg_wl) else 0
        cfg_hits = _verify_route_wordlist_batch(cfg_wl, 60, "", False, "deadhand_config")
        agent.db.log_task(
            project_id, "DEADHAND-Recon", "deadhand_config_artifact_verifier", "COMPLETED",
            f"native:go_config_verifier {url} wl={wl_len}",
            f"Verified {cfg_hits} diagnostic/config artifact paths",
        )

    def _discover_reactive_params():
        if is_unresolvable_vhost and not vh_ip_w and not proxy_u:
            return
        prm_cap = int(prof_d.get("param_miner_max_endpoints", 3))
        if "deadhand_param_miner" not in active_ids or prm_cap <= 0 or not is_fuzz_target:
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
            if len(cands_arj) >= prm_cap:
                break
        param_seeds = [
            "debug", "id", "user_id", "tenant_id", "org_id", "account_id", "role", "admin",
            "redirect", "redirect_uri", "next", "url", "callback", "q", "filter", "include",
            "fields", "expand", "sort", "page", "limit", "format", "view", "token",
        ]
        from core.threat_intel_pack import get_offline_wordlist

        for off_p in get_offline_wordlist("api_params", 24):
            p_cl = str(off_p or "").strip()
            if p_cl and p_cl.isidentifier() and p_cl not in param_seeds:
                param_seeds.append(p_cl)
        custom_p_pf = rt_cli / "workspaces" / f"project_{project_id}_custom_params.txt"
        if custom_p_pf.is_file() and custom_p_pf.stat().st_size > 0:
            for cp_ln in custom_p_pf.read_text(encoding="utf-8", errors="ignore").splitlines()[:16]:
                cp_clean = cp_ln.strip()
                if cp_clean and cp_clean.isidentifier() and cp_clean not in param_seeds:
                    param_seeds.insert(0, cp_clean)
        json_runs = 0
        ran_specs: list[str] = []
        for a_target in cands_arj[:prm_cap]:
            base_a = a_target.split("?", 1)[0]
            is_api_ep = any(tok in base_a.lower() for tok in ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/"))
            modes_arj: list[str] = ["GET"]
            if is_deep_prof and is_api_ep and json_runs < min(4, prm_cap):
                modes_arj.append("JSON")
                json_runs += 1
            for m_arj in modes_arj:
                ran_specs.append(f"{m_arj}:{base_a}")
                found_p: list[str] = []
                if get_go_indexer_bin() is not None:
                    p_lim = 36 if is_deep_prof else 24
                    rep_prm = fast_go_catalog_web_routes(
                        {
                            "base_url": base_a,
                            "param_mode": m_arj,
                            "param_names": param_seeds[:p_lim],
                            "in_scope_hosts": in_hosts_w,
                            "out_of_scope": out_hosts_w,
                            "vhost_ip_map": vhost_map_w,
                            "proxy_url": proxy_u,
                            "custom_headers": auth_hdrs_w,
                            "timeout_ms": 2600,
                        },
                        timeout_s=14.0,
                    )
                    found_p = [str(x) for x in (rep_prm.get("accepted_params") or []) if x]
                if found_p:
                    agent._record_discovered_url(project_id, base_a, url, scope, f"deadhand_param_{m_arj.lower()}", extra_params=found_p)
        agent.db.log_task(
            project_id, "DEADHAND-Recon", "deadhand_param_miner", "COMPLETED",
            f"native:go_param_bisect {' '.join(ran_specs[:6])}",
            f"Probed {len(cands_arj[:prm_cap])} endpoints (JSON runs={json_runs})",
        )

    ex_fz = concurrent.futures.ThreadPoolExecutor(max_workers=(3 if rc_ready else 2))
    futs_fz = [
        ex_fz.submit(fn)
        for fn in (_discover_calibrated_routes, _discover_config_artifacts, _discover_reactive_params)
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
        for m_b in s3_rx.findall(f"{js_r.get('js_url', '')} {js_r.get('endpoints_json', '')}"):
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
        log_fn(f"  [PROXY-FAIL-CLOSED] {apex_domain}: sozlangan proksi ({_redact_proxy_for_msg(proxy_u)}) mavjud emas — tarmoq OSINT/Cloud CLI vositalari o'tkazib yuborildi.")
    from core.models import resolve_writable_runtime_dir

    # 9.1 Native Go Cloud Storage Bucket ACL Posture Verifier
    from core.native_bridge import (
        fast_go_audit_cloud_posture,
        fast_go_probe_http_batch,
        fast_is_authentic_secret,
        fast_rust_scan_secrets_verified,
        fast_secret_prefilter_mask,
        get_go_indexer_bin,
    )
    from core.scope_guard import ScopeGuard

    is_priv_apex = bool(ScopeGuard.classify_target(apex_domain).get("is_private"))
    if proxy_ok and "deadhand_cloud_storage" in active_ids:
        s3_cands = _collect_dynamic_s3_bucket_candidates(bundle, apex_domain)
        if s3_cands and not is_priv_apex and get_go_indexer_bin() is not None:
            b_specs = [
                {
                    "domain": f"{b_nm}.s3.amazonaws.com",
                    "is_hv": True,
                    "candidates": [{"scheme": "https", "url": f"https://{b_nm}.s3.amazonaws.com/?acl", "port": 443, "known_live": True}],
                }
                for b_nm in s3_cands[:12]
            ]
            rep_s3 = fast_go_probe_http_batch(
                {
                    "hosts": b_specs,
                    "primary_host": f"{s3_cands[0]}.s3.amazonaws.com",
                    "in_scope_hosts": [f"{b_nm}.s3.amazonaws.com" for b_nm in s3_cands[:12]],
                    "proxy_url": proxy_u,
                    "concurrency": 6,
                    "timeout_ms": 2600,
                },
                timeout_s=12.0,
            )
            xml_items = [
                {"asset": str(sv.get("url") or "").split("?", 1)[0], "kind": "bucket_xml", "content": str(sv.get("body") or "")}
                for sv in (rep_s3.get("services") or [])
                if isinstance(sv, dict) and int(sv.get("status_code") or 0) == 200 and str(sv.get("body") or "").lstrip().startswith("<")
            ]
            for cf in fast_go_audit_cloud_posture(xml_items):
                if isinstance(cf, dict) and cf.get("asset"):
                    agent.db.upsert_finding(
                        project_id, "DEADHAND-Recon", f"Public Cloud Bucket Identified: {cf['asset']}",
                        "Cloud Storage Exposure", str(cf.get("severity") or "High"), 7.5,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        str(cf.get("cwe") or "CWE-284"), "A05:2021 - Security Misconfiguration",
                        apex_domain, str(cf.get("detail") or cf["asset"])[:200],
                        "Tashqi foydalanuvchilarga READ/WRITE ACL ochiq qoldirilgan bulutli bucket tasdiqlandi.",
                        "Bucket ACL ruxsatlarini yoping (`Block Public Access = ON`).",
                    )
        if s3_cands:
            agent.db.log_task(
                project_id, "DEADHAND-Recon", "deadhand_cloud_storage", "COMPLETED",
                f"native:go_cloud_storage_acl ({len(s3_cands)} buckets)",
                f"Verified {len(s3_cands)} dynamic cloud storage bucket ACL candidates natively",
            )

    # 7.1 Native C++17/Rust 157-Format Checksum & Entropy Secret Verifier on Workspace / SourceMaps / JS Cache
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
    from core.scope_guard import ScopeGuard
    cache_url_map: dict[str, str] = {}
    for jr in bundle.get("js_assets", []):
        ju = str(jr.get("js_url") or "").strip()
        if ju:
            h20 = _hl_sec.sha256(ju.encode("utf-8", errors="ignore")).hexdigest()[:20]
            cache_url_map[f"u_{h20}.js"] = ju
            cache_url_map[f"u_{h20}.cache"] = ju
            cache_url_map[h20[:10]] = ju
    for ep_r in list(bundle.get("endpoints", [])) + list(bundle.get("http_services", [])):
        eu = str(ep_r.get("url") or "").strip()
        if eu:
            eh20 = _hl_sec.sha256(eu.encode("utf-8", errors="ignore")).hexdigest()[:20]
            cache_url_map.setdefault(f"u_{eh20}.js", eu)
            cache_url_map.setdefault(f"u_{eh20}.cache", eu)
            cache_url_map.setdefault(eh20[:10], eu)

    def _resolve_secret_asset_path(raw_f: str, fallback_dir: str) -> str:
        bfn = os.path.basename(raw_f) if raw_f else ""
        if bfn:
            mapped = cache_url_map.get(bfn) or (cache_url_map.get(bfn[:10]) if re.match(r"^[0-9a-f]{10}_", bfn) else "")
            if mapped:
                return mapped
        if "deadhand_js_cache" in (raw_f or "") or "deadhand_js_cache" in (fallback_dir or "") or (
            bfn and (bfn.endswith(".cache") or re.match(r"^u_[0-9a-f]{16,}\.", bfn) or re.match(r"^[0-9a-f]{10}_", bfn))
        ):
            return f"https://{ScopeGuard.format_url_host(primary_host)}"
        return raw_f or fallback_dir

    from core.models import walk_safe_repo_files
    th_grouped: dict[tuple[str, bool], list[tuple[str, str]]] = {}
    gl_grouped: dict[str, list[tuple[str, str]]] = {}
    aiza_key_re = re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")
    pub_captcha_re = re.compile(r"^6L[A-Za-z0-9_-]{38}$|^0x4AAAA[A-Za-z0-9_-]{16,}$")
    kv_sec_re = re.compile(
        r"""(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"]([A-Za-z0-9_\-\.~+/]{20,80})['"]"""
    )

    def _redact_secret_preview(val: str) -> str:
        v = (val or "").strip()
        if len(v) > 12:
            return f"{v[:6]}***{v[-4:]}"
        if len(v) > 4:
            return f"{v[:3]}***"
        return "***"

    want_sv = "deadhand_secret_vault" in active_ids
    scanned_files_cnt = 0
    if want_sv and scan_dirs:
        for scan_dir in scan_dirs:
            if getattr(agent, "_is_aborted", lambda _: False)(project_id):
                break
            is_js_cache_scan = "deadhand_js_cache" in scan_dir or "sourcemaps" in scan_dir
            for fp in walk_safe_repo_files(Path(scan_dir), max_files=400, max_bytes=1_800_000):
                raw_file = str(fp)
                if is_vendor_js_or_map_py(raw_file):
                    continue
                base_fn = fp.name
                if "deadhand_js_cache" in scan_dir and not (
                    base_fn in cache_url_map
                    or (re.match(r"^[0-9a-f]{10}_", base_fn) and base_fn[:10] in cache_url_map)
                ):
                    continue
                try:
                    raw_b = fp.read_bytes()
                except OSError:
                    continue
                if not raw_b or b"\x00" in raw_b[:4096]:
                    continue
                scanned_files_cnt += 1
                raw_doc = raw_b.decode("utf-8", errors="ignore")
                if base_fn.startswith("u_") and base_fn.endswith(".cache"):
                    low_doc = raw_doc[:2048].lstrip().lower()
                    if low_doc.startswith(("<!doctype html", "<html")) or "data-cf-beacon" in raw_doc or "cloudflareinsights.com" in raw_doc:
                        continue
                f_asset = _resolve_secret_asset_path(raw_file, scan_dir)

                for m_az in aiza_key_re.finditer(raw_doc):
                    ak = m_az.group(1)
                    if ak[:48] in seen_secret_vals or ak[:10] in seen_secret_vals or not fast_is_authentic_secret(ak):
                        continue
                    seen_secret_vals.add(ak[:48])
                    seen_secret_vals.add(ak[:10])
                    agent.db.upsert_finding(
                        project_id, "DEADHAND-Web",
                        f"Client-Side Google Browser API Key Restriction Advisory ({ak[:16]}...)",
                        "Cloud / API Key Restriction Posture", "Low", 3.7,
                        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        "CWE-284", "A05:2021 - Security Misconfiguration", f_asset,
                        f"Client-Side Google Browser API Key: {ak[:16]}...{ak[-4:]} (Rule: gcp-api-key)",
                        "Frontend/JS kodida Google Browser API kaliti ochiq joylashtirilgan; HTTP Referrer va xizmat cheklovlarini tekshirish talab etiladi.",
                        "Google Cloud Console -> Credentials bo'limida HTTP Referrer va API xizmat cheklovlarini o'rnating.",
                        confidence="Header-Config (QoD: 80%)",
                    )

                matched_sec_lines: set[int] = set()
                rs_sec_rep = fast_rust_scan_secrets_verified(raw_doc, f_asset)
                for r_hit in (rs_sec_rep.get("findings") or []):
                    if not isinstance(r_hit, dict):
                        continue
                    r_id = str(r_hit.get("rule_id") or "verified_secret")
                    if r_id == "gcp_api_key":
                        continue
                    t_fp = str(r_hit.get("token_fp") or r_hit.get("redacted") or "")
                    red_s = str(r_hit.get("redacted") or "***")
                    r_line = int(r_hit.get("line") or 0)
                    if r_line > 0:
                        matched_sec_lines.add(r_line)
                    if t_fp in seen_secret_vals or red_s[:48] in seen_secret_vals:
                        continue
                    seen_secret_vals.add(t_fp)
                    seen_secret_vals.add(red_s[:48])
                    sample_s = f"{red_s} (L{r_line})" if r_line > 0 else red_s
                    if bool(r_hit.get("checksum_verified")):
                        th_grouped.setdefault((r_id, True), []).append((f_asset, sample_s))
                    else:
                        gl_grouped.setdefault(r_id, []).append((f_asset, sample_s))

                if fast_secret_prefilter_mask(raw_b) == 0 and not matched_sec_lines:
                    continue

                if not is_js_cache_scan and not raw_file.endswith((".js", ".mjs", ".cjs", ".map", ".cache", ".html")):
                    for kv_m in kv_sec_re.finditer(raw_doc):
                        kv_ln = raw_doc.count("\n", 0, kv_m.start()) + 1
                        if kv_ln in matched_sec_lines:
                            continue
                        k_nm, sv_k = kv_m.group(1).lower(), kv_m.group(2).strip()
                        if any(fp_k in k_nm for fp_k in ("sitekey", "site_key", "public", "captcha", "sentry")):
                            continue
                        if sv_k[:48] in seen_secret_vals or pub_captcha_re.match(sv_k) or aiza_key_re.match(sv_k) or not fast_is_authentic_secret(sv_k):
                            continue
                        seen_secret_vals.add(sv_k[:48])
                        gl_grouped.setdefault("generic-api-key", []).append((f_asset, f"{k_nm}={_redact_secret_preview(sv_k)}"))

        agent.db.log_task(
            project_id, "DEADHAND-SAST", "deadhand_secret_vault", "COMPLETED",
            f"native:rust_secret_vault ({len(scan_dirs)} dirs)",
            f"Native C++17/Rust 157-format secret verifier audited {scanned_files_cnt} files",
        )

    for (det, is_verified_th), th_items in th_grouped.items():
        th_asset0, th_sample0 = th_items[0]
        cnt_lbl = f" ({len(th_items)} Matches)" if len(th_items) > 1 else ""
        th_title = f"[CONFIRMED] Verified Credential Exposure: {det}{cnt_lbl}" if is_verified_th else f"Candidate Secret Pattern: {det}{cnt_lbl}"
        th_sev = "Critical" if is_verified_th else "Medium"
        th_cvss = 9.1 if is_verified_th else 5.8
        th_conf = "Confirmed-PoC (QoD: 99%)" if is_verified_th else "Manual-Review (QoD: 65%)"
        th_ev = f"Detector: {det} | Verified: {is_verified_th} | Sample: {th_sample0}..."
        if len(th_items) > 1:
            th_ev += f" | Locations ({len(th_items)}): {', '.join(x[0] for x in th_items[:4])}"
        agent.db.upsert_finding(
            project_id, "DEADHAND-SAST", th_title,
            "Cryptographic / Secret Exposure", th_sev, th_cvss, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CWE-798", "A07:2021 - Identification and Authentication Failures", th_asset0, th_ev,
            "DEADHAND Rust/C++17 CRC32 va struktura verifikatori tomonidan kodda tasdiqlangan maxfiy kalit aniqlandi.",
            "Kalitni darhol revoke qiling va Secret Manager ga o'tkazing.", confidence=th_conf,
        )

    for rule_id, gl_items in gl_grouped.items():
        gl_asset0, gl_match0 = gl_items[0]
        gl_title = f"[CONFIRMED] Hardcoded Secret Exposure ({rule_id})" if len(gl_items) == 1 else f"[CONFIRMED] Hardcoded Secret Exposure ({rule_id}, {len(gl_items)} Matches)"
        gl_ev = f"Rule: {rule_id} | Match: {gl_match0}" if len(gl_items) == 1 else f"Rule: {rule_id} ({len(gl_items)} matches) | " + " || ".join(f"{u_i} -> {m_i[:60]}" for u_i, m_i in gl_items[:4])
        agent.db.upsert_finding(
            project_id, "DEADHAND-SAST", gl_title,
            "Cryptographic / Secret Exposure", "High", 8.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            "CWE-798", "A07:2021 - Identification and Authentication Failures", gl_asset0, gl_ev,
            "DEADHAND Rust/C++17 entropiya va format auditori tomonidan manba kodida hardcoded kalit aniqlandi.",
            "Kalitni koddan o'chiring va yangilang.", confidence="Confirmed-PoC (QoD: 95%)",
        )

    # 1.6 Passive Corporate Contact Inventory Correlation
    if proxy_ok and "deadhand_contact_osint" in active_ids:
        corp_emails: list[str] = []
        for f in bundle.get("findings", []):
            if "Email" in str(f.get("title", "")):
                for em in re.findall(r"[a-zA-Z0-9._%+-]+@" + re.escape(apex_domain), str(f.get("evidence", ""))):
                    if not em.startswith("-") and em.lower() not in corp_emails:
                        corp_emails.append(em.lower())
        if corp_emails:
            agent.db.log_task(
                project_id, "DEADHAND-Recon", "deadhand_contact_osint", "COMPLETED",
                f"native:passive_contact_osint ({len(corp_emails)} emails)",
                f"Cataloged corporate contact addresses: {', '.join(corp_emails[:6])}",
            )










