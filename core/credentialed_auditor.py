"""DEADHAND Read-Only Credentialed SSH CIS & Package Posture Auditor."""
from __future__ import annotations

import contextlib
import ipaddress
import os
from pathlib import Path
import re
import sqlite3
import struct
import urllib.parse
from typing import Any

from core.advisory_kb import evaluate_distro_lsc_inventory, match_version_advisories
from core.plugin_runner import QoD

_SSH_USER_RE = re.compile(r"^[a-zA-Z0-9._][a-zA-Z0-9._\-]{0,63}$")
_SSH_HOST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,252}$")
_EXACT_LSC_PKG_MAP = {"openssh-server": "openssh", "apache2": "apache", "httpd": "apache"}


def _normalize_lsc_pkg_name(raw_pkg: str) -> str:
    base = (raw_pkg or "").strip().split(":", 1)[0].lower()
    if base in _EXACT_LSC_PKG_MAP:
        return _EXACT_LSC_PKG_MAP[base]
    return base.removesuffix("-server")


def _check_credentialed_scope(
    db: Any,
    project_id: int,
    raw_uri: str,
    proxy_url: str = "",
) -> tuple[bool, Any, str]:
    from core.scope_guard import ScopeGuard

    proj = (db.get_project(int(project_id)) if (db is not None and hasattr(db, "get_project") and int(project_id or 0) > 0) else None) or {}
    sg = ScopeGuard(proj.get("in_scope") or "", proj.get("out_of_scope") or "")
    rest = (raw_uri or "").strip()
    outer_scheme = ""
    if "://" in rest:
        outer_scheme, rest = rest.split("://", 1)
        outer_scheme = outer_scheme.strip().lower()
        if outer_scheme in ("oci-registry", "panos", "fortios", "iosxe", "junos", "netos"):
            rest_l = rest.lstrip("/")
            if rest_l.lower().startswith(("http://", "https://")):
                _, rest = rest_l.split("://", 1)
            else:
                rest = rest_l
    if "://" in rest:
        return False, sg, ""
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if outer_scheme == "oci-registry" and authority:
        has_slash = "/" in rest.split("?", 1)[0].split("#", 1)[0]
        if (not has_slash) or ("." not in authority and ":" not in authority and authority.lower() != "localhost"):
            authority = "registry-1.docker.io"
    if "@" in authority:
        authority = authority.rsplit("@", 1)[-1]
    auth_url_part = authority
    if auth_url_part and not auth_url_part.startswith("[") and auth_url_part.count(":") >= 2:
        auth_url_part = f"[{auth_url_part}]"
    tgt_host = ScopeGuard.extract_host(f"https://{auth_url_part}") if auth_url_part else ""
    if not tgt_host:
        return False, sg, ""
    px_active = bool((proxy_url or "").strip())
    if sg.out_of_scope and sg.is_out_of_scope(tgt_host, proxy_active=px_active)[0]:
        return False, sg, tgt_host
    if sg.in_scope and not sg.is_in_scope(tgt_host, proxy_active=px_active)[0]:
        return False, sg, tgt_host
    return True, sg, tgt_host


def _parse_ssh_target_strict(ssh_target: str) -> tuple[str, str, int] | None:
    raw = (ssh_target or "").strip()
    if not raw or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw):
        return None
    user = ""
    host_port = raw
    if "@" in raw:
        user, host_port = raw.rsplit("@", 1)
        if not user or user.startswith("-") or not _SSH_USER_RE.match(user):
            return None
    port_num = 22
    host_part = host_port
    if host_port.startswith("["):
        if "]" not in host_port:
            return None
        end_idx = host_port.index("]")
        host_part = host_port[1:end_idx]
        rem = host_port[end_idx + 1 :]
        if rem:
            if not rem.startswith(":") or not rem[1:].isdigit():
                return None
            port_num = int(rem[1:])
    elif host_port.count(":") == 1:
        h_cand, p_cand = host_port.rsplit(":", 1)
        if not p_cand.isdigit():
            return None
        host_part = h_cand
        port_num = int(p_cand)
    if not (1 <= port_num <= 65535) or not host_part or host_part.startswith("-"):
        return None
    try:
        ipaddress.ip_address(host_part)
    except ValueError:
        if not _SSH_HOST_RE.match(host_part):
            return None
    return user, host_part, port_num


def parse_sshd_posture(config_text: str) -> list[tuple[str, str, float, str, str]]:
    """Evaluates global `sshd_config` directives against CIS Linux SSH hardening rules."""
    issues: list[tuple[str, str, float, str, str]] = []
    directives: dict[str, str] = {}
    for raw_ln in (config_text or "").splitlines():
        ln = raw_ln.split("#", 1)[0].strip()
        if not ln:
            continue
        parts = ln.split(None, 1)
        if len(parts) == 2:
            key_l = parts[0].lower()
            if key_l == "match":
                break
            directives.setdefault(key_l, parts[1].strip().lower())

    if directives.get("permitemptypasswords") == "yes":
        issues.append((
            "[CONFIRMED] SSH PermitEmptyPasswords Enabled (CIS Benchmark)",
            "Critical", 9.8, "CWE-287",
            "sshd_config faylida `PermitEmptyPasswords no` o'rnating va sshd xizmatini qayta yuklang.",
        ))
    if directives.get("permitrootlogin") == "yes":
        issues.append((
            "[CONFIRMED] SSH Direct Root Password Login Enabled (PermitRootLogin yes)",
            "Medium", 6.5, "CWE-250",
            "sshd_config faylida `PermitRootLogin prohibit-password` yoki `no` o'rnating.",
        ))
    if directives.get("protocol") == "1" or "1" in directives.get("protocol", "").split(","):
        issues.append((
            "[CONFIRMED] Legacy SSH Protocol v1 Enabled in sshd_config",
            "High", 7.5, "CWE-327",
            "sshd_config faylida faqat `Protocol 2` qoldiring.",
        ))
    if directives.get("ignorerhosts") == "no":
        issues.append((
            "[CONFIRMED] SSH IgnoreRhosts Disabled (.rhosts Trust Enabled)",
            "High", 7.5, "CWE-287",
            "sshd_config faylida `IgnoreRhosts yes` o'rnating.",
        ))
    if directives.get("hostbasedauthentication") == "yes":
        issues.append((
            "[CONFIRMED] SSH HostbasedAuthentication Enabled (CIS Benchmark)",
            "High", 7.2, "CWE-287",
            "sshd_config faylida `HostbasedAuthentication no` o'rnating.",
        ))
    return issues


def _is_kernel_pkg_name(pkg_or_prod: str) -> bool:
    low = (pkg_or_prod or "").strip().lower()
    return low.startswith(("linux-image", "linux-headers", "linux-modules", "kernel", "linux_kernel"))


_RPM_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+\-]{0,127}$")
_RPM_VER_RE = re.compile(r"^[0-9A-Za-z][A-Za-z0-9._+\-~^]{0,63}$")


def _decode_rpm_v4_header_blob(blob: bytes | memoryview) -> str | None:
    raw = bytes(blob) if isinstance(blob, memoryview) else blob
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 24:
        return None
    off = 8 if raw[:4] == b"\x8e\xad\xe8\x01" else 0
    if len(raw) < off + 8:
        return None
    il, dl = struct.unpack_from(">II", raw, off)
    if not (1 <= il <= 4096 and 1 <= dl <= 16_777_216):
        return None
    idx_base = off + 8
    data_base = idx_base + il * 16
    if data_base + dl > len(raw):
        return None
    p_name = ""
    p_ver = ""
    p_rel = ""
    p_epoch = 0
    for i in range(il):
        tag, dtype, doff, cnt = struct.unpack_from(">IIII", raw, idx_base + i * 16)
        if doff >= dl or dtype < 1 or dtype > 9:
            continue
        if tag in (1000, 1001, 1002) and dtype == 6:
            end_nul = raw.find(b"\x00", data_base + doff, data_base + dl)
            if end_nul <= data_base + doff:
                continue
            val = raw[data_base + doff : end_nul].decode("utf-8", errors="ignore").strip()
            if tag == 1000:
                p_name = val
            elif tag == 1001:
                p_ver = val
            elif tag == 1002:
                p_rel = val
        elif tag == 1003 and dtype == 4 and cnt >= 1 and doff + 4 <= dl:
            (ep_val,) = struct.unpack_from(">I", raw, data_base + doff)
            if 0 < ep_val < 100:
                p_epoch = int(ep_val)
    if (
        not p_name
        or p_name == "gpg-pubkey"
        or not _RPM_NAME_RE.match(p_name)
        or not _RPM_VER_RE.match(p_ver)
        or not _RPM_VER_RE.match(p_rel)
    ):
        return None
    full_v = f"{p_epoch}:{p_ver}-{p_rel}" if p_epoch > 0 else f"{p_ver}-{p_rel}"
    return f"{p_name} {full_v}"


def _extract_rootfs_rpmdb_sqlite_pkgs(root_prefix: str, max_pkgs: int = 5000) -> list[str]:
    root_pf = Path(root_prefix)
    if not root_pf.is_dir() or root_pf.is_symlink():
        return []
    real_root = root_pf.resolve()
    for rel in ("usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"):
        cand = root_pf / rel
        if cand.is_symlink() or not cand.is_file():
            continue
        try:
            real_cand = cand.resolve()
            real_cand.relative_to(real_root)
            fsize = real_cand.stat().st_size
        except (OSError, ValueError):
            continue
        if not (0 < fsize <= 134_217_728):
            continue
        q_path = urllib.parse.quote(str(real_cand))
        out: list[str] = []
        seen: set[str] = set()
        for uri_s in (f"file:{q_path}?mode=ro", f"file:{q_path}?mode=ro&immutable=1"):
            conn = None
            try:
                conn = sqlite3.connect(uri_s, uri=True, timeout=3.0)
                for (blob_val,) in conn.execute(f"SELECT blob FROM Packages LIMIT {int(max_pkgs)}"):
                    if blob_val:
                        rec = _decode_rpm_v4_header_blob(blob_val)
                        if rec and rec not in seen:
                            seen.add(rec)
                            out.append(rec)
                break
            except sqlite3.Error:
                continue
            finally:
                if conn is not None:
                    with contextlib.suppress(Exception):
                        conn.close()
        if out:
            return out
    return []


def _store_cis_fs_findings(
    db: Any,
    project_id: int,
    host_label: str,
    asset_uri: str,
    shadow_world_read: bool,
    passwd_world_write: bool,
    docker_sock_open: bool,
    risky_suid_bins: list[str] | None,
) -> int:
    cnt = 0
    if shadow_world_read:
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] World-Readable /etc/shadow Password Hash File ({host_label})",
            "CIS File Permission Audit", "Critical", 9.3, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
            "CWE-732", "A05:2021 - Security Misconfiguration", asset_uri,
            "File mode on /etc/shadow grants o+r world read access",
            "`/etc/shadow` parol xeshlari fayli oddiy tizim foydalanuvchilari uchun o'qishga ochiq qoldirilgan.",
            "`chmod 0640 /etc/shadow && chown root:shadow /etc/shadow` buyrug'ini bajaring.",
            confidence=QoD.ACTIVE_VERIFIED,
        )
        cnt += 1
    if passwd_world_write:
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] World-Writable /etc/passwd System Account File ({host_label})",
            "CIS File Permission Audit", "Critical", 9.8, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            "CWE-732", "A05:2021 - Security Misconfiguration", asset_uri,
            "File mode on /etc/passwd grants o+w world write access",
            "`/etc/passwd` tizim hisoblari fayli barcha foydalanuvchilar tomonidan o'zgartirilishi mumkin.",
            "`chmod 0644 /etc/passwd && chown root:root /etc/passwd` buyrug'ini bajaring.",
            confidence=QoD.ACTIVE_VERIFIED,
        )
        cnt += 1
    if docker_sock_open:
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] World-Accessible /var/run/docker.sock Root Escalation Socket ({host_label})",
            "Container / Local Privilege Escalation", "Critical", 9.6, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            "CWE-250", "A05:2021 - Security Misconfiguration", asset_uri,
            "/var/run/docker.sock has world read/write permissions",
            "Docker UNIX soketiga barcha lokal foydalanuvchilar uchun ruxsat berilgan (root huquqini olish xavfi).",
            "`chmod 0660 /var/run/docker.sock && chown root:docker /var/run/docker.sock` o'rnating.",
            confidence=QoD.ACTIVE_VERIFIED,
        )
        cnt += 1
    if risky_suid_bins:
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] Non-Standard SUID Bit on Interpreter / Utility ({host_label})",
            "CIS SUID Privilege Escalation Audit", "High", 8.4, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            "CWE-250", "A05:2021 - Security Misconfiguration", asset_uri,
            f"SUID binaries: {', '.join(risky_suid_bins[:8])}",
            "Interpretator yoki tizim utilitasida SUID biti yoqilgan bo'lib, imtiyozlarni root darajasigacha oshirishga imkon beradi.",
            "`chmod u-s <binary>` orqali keraksiz SUID bitlarini olib tashlang.",
            confidence=QoD.ACTIVE_VERIFIED,
        )
        cnt += 1
    return cnt


def _store_installed_software_lsc_findings(
    db: Any,
    project_id: int,
    host_label: str,
    asset_uri: str,
    installed_apps: list[dict[str, Any]] | None,
    *,
    os_type: str = "windows",
    intel_db_path: Path | None = None,
) -> int:
    if not installed_apps:
        return 0
    from core.threat_intel_pack import query_offline_installed_software_advisories

    sw_rep = query_offline_installed_software_advisories(
        installed_apps, os_type=os_type, db_path=intel_db_path
    )
    cnt = 0
    for f_it in sw_rep.get("findings") or []:
        if not isinstance(f_it, dict) or not f_it.get("title"):
            continue
        cvss_f = float(f_it.get("cvss") or 7.8)
        qod_i = int(f_it.get("qod") or 97)
        vec = (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            if cvss_f >= 9.0
            else "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
        )
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            f"{f_it['title']} ({host_label}) [{f_it.get('cve', '')}]",
            "Authenticated 3rd-Party Software CPE Audit (LSC)",
            str(f_it.get("severity") or "High"),
            cvss_f,
            vec,
            str(f_it.get("cwe") or "CWE-1104"),
            "A06:2021 - Vulnerable and Outdated Components",
            asset_uri,
            str(f_it.get("evidence") or ""),
            "Autentifikatsiyalangan LSC reestr/bundle inventari orqali eskirgan 3rd-party dastur va CPE 2.3 SemVer zaifligi aniq tasdiqlandi.",
            str(f_it.get("remediation") or ""),
            confidence=f"Confirmed-LSC (QoD: {qod_i}%)",
        )
        cnt += 1
    return cnt


def run_local_or_rootfs_lsc_audit(
    db: Any,
    project_id: int,
    root_prefix: str = "/",
    host_label: str = "localhost",
    log_fn: Any = None,
) -> int:
    from core.native_bridge import fast_go_collect_local_lsc
    snap = fast_go_collect_local_lsc(root_prefix)
    if not snap or int(snap.get("abi") or 0) < 1000:
        return 0
    asset_uri = f"ssh://{host_label}:22"
    uname_s = str(snap.get("kernel_version") or "")[:80]
    os_rel = str(snap.get("os_release") or "")
    sshd_txt = str(snap.get("sshd_config") or "")
    pkgs_txt = str(snap.get("packages_text") or "")
    is_rootfs = os.path.abspath(root_prefix or "/") != "/"
    if is_rootfs or int(snap.get("package_count") or 0) == 0:
        rpm_extra = _extract_rootfs_rpmdb_sqlite_pkgs(root_prefix or "/")
        if rpm_extra:
            existing_lines = [ln.strip() for ln in pkgs_txt.splitlines() if ln.strip()]
            seen_p = set(existing_lines)
            for rx in rpm_extra:
                if rx not in seen_p:
                    seen_p.add(rx)
                    existing_lines.append(rx)
            pkgs_txt = "\n".join(existing_lines)
    livepatch_on = bool(snap.get("livepatch_active"))
    pretty_m = re.search(r'PRETTY_NAME="?([^"\n]+)"?', os_rel)
    os_name = pretty_m.group(1) if pretty_m else (uname_s or "Linux")
    db.log_task(project_id, "DEADHAND-Intel", "ssh_lsc_baseline", "COMPLETED", host_label, f"OS: {os_name} | Kernel: {uname_s}")
    written = _store_cis_fs_findings(
        db, project_id, host_label, asset_uri,
        bool(snap.get("shadow_world_read")),
        bool(snap.get("passwd_world_write")),
        bool(snap.get("docker_sock_open")),
        list(snap.get("risky_suid_bins") or []),
    )
    for title, sev, cvss, cwe, rem in parse_sshd_posture(sshd_txt):
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"{title} ({host_label})",
            "CIS Benchmark / Local Security Check", sev, cvss,
            "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", cwe,
            "A05:2021 - Security Misconfiguration", asset_uri,
            f"Native Go CIS sshd_config audit on {host_label} ({os_name})",
            "Lokal sshd_config tekshiruvi xavfsizlik me'yorlariga zid sozlamani aniqladi.",
            rem, confidence=QoD.ACTIVE_VERIFIED,
        )
        written += 1
    distro_hits, covered_prods = evaluate_distro_lsc_inventory(f"{os_name}\n{os_rel}", pkgs_txt, include_intel_db=True)
    for d_adv in distro_hits:
        if livepatch_on and (_is_kernel_pkg_name(str(d_adv.get("pkg") or "")) or _is_kernel_pkg_name(str(d_adv.get("product") or ""))):
            continue
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] {d_adv['title']} ({host_label}) [{d_adv['cve']}]",
            "Authenticated Package Audit (LSC)", d_adv["severity"], float(d_adv["cvss"]), d_adv["vector"],
            d_adv["cwe"], d_adv["owasp"], asset_uri,
            f"Distro LSC revision check: {d_adv['pkg']} {d_adv['installed_version']} < {d_adv['fixed']} | {d_adv.get('cpe23', '')}",
            "Distro paket reviziyasi xavfsizlik yangilanishidan eski ekanligi aniq tasdiqlandi.",
            d_adv["remediation"], confidence=str(d_adv.get("confidence") or QoD.PACKAGE_LSC),
        )
        written += 1
    norm_lines: list[str] = []
    for pln in pkgs_txt.splitlines():
        ps = pln.strip().split(None, 1)
        if len(ps) == 2:
            pkg_n = _normalize_lsc_pkg_name(ps[0])
            ver_no_epoch = ps[1].split(":", 1)[-1] if re.match(r"^\d+:", ps[1]) else ps[1]
            norm_lines.append(f"{pkg_n} {ver_no_epoch}")
    for adv in match_version_advisories(f"{os_name}\n" + "\n".join(norm_lines)):
        if adv.get("product") in covered_prods or adv.get("distro_backport_likely"):
            continue
        if livepatch_on and _is_kernel_pkg_name(str(adv.get("product") or "")):
            continue
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] {adv['title']} ({host_label}) [{adv['cve']}]",
            "Authenticated Package Audit (LSC)", adv["severity"], float(adv["cvss"]), adv["vector"],
            adv["cwe"], adv["owasp"], asset_uri,
            f"Authenticated package inventory: {adv['product']} {adv['detected_version']} | {adv.get('cpe23', '')}",
            "Lokal paket inventarizatsiyasi orqali eskirgan tizim paketi tasdiqlandi.",
            adv["remediation"], confidence=QoD.ACTIVE_VERIFIED,
        )
        written += 1
    if snap.get("installed_apps"):
        written += _store_installed_software_lsc_findings(
            db,
            project_id,
            host_label,
            asset_uri,
            list(snap.get("installed_apps") or []),
            os_type="macos" if "macos" in os_rel.lower() else "linux",
        )
    if is_rootfs:
        from core.sca_engine import run_sca_dependency_audit
        written += run_sca_dependency_audit(
            db,
            project_id,
            [root_prefix],
            log_fn,
            allow_online_osv=False,
            include_site_packages=True,
        )
    if log_fn:
        log_fn(f"  [CREDENTIALED-LSC] {host_label} ({os_name}) Pure-Go tekshirildi -> {written} ta CIS/paket topilmasi.")
    return written


def _persist_oci_inspect_report(
    db: Any,
    project_id: int,
    rep: dict[str, Any],
    asset_uri: str,
    label: str,
    task_tool: str,
    log_tag: str,
    log_fn: Any = None,
) -> int:
    from core.native_bridge import fast_rust_scan_secrets_verified
    from core.sca_engine import build_purl, match_dependencies_advisories

    os_rel = str(rep.get("os_release") or "")
    pkgs_txt = str(rep.get("packages_text") or "")
    pretty_m = re.search(r'PRETTY_NAME="?([^"\n]+)"?', os_rel)
    id_m = re.search(r'^ID="?([^"\n]+)"?', os_rel, flags=re.MULTILINE)
    os_name = pretty_m.group(1) if pretty_m else (id_m.group(1) if id_m else "Linux Container")

    sig_note = ""
    if rep.get("manifest_digest"):
        sig_note = f" | Sig: {'Yes' if rep.get('signature_present') else 'No'} | Provenance: {'Yes' if rep.get('provenance_present') else 'No'}"
    db.log_task(
        project_id,
        "DEADHAND-Intel",
        task_tool,
        "COMPLETED",
        label,
        f"OS: {os_name} | Layers: {int(rep.get('layer_count') or 0)} | Pkgs: {int(rep.get('package_count') or 0)}{sig_note}",
    )
    written = 0

    if bool(rep.get("has_image_config")) and bool(rep.get("runs_as_root")):
        img_u = str(rep.get("image_user") or "root (default)")
        db.upsert_finding(
            project_id,
            "DEADHAND-IaC",
            f"OCI Container Image Configured to Execute as Root ({label})",
            "Container Security / CIS Docker Benchmark",
            "Medium",
            5.8,
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
            "CWE-250",
            "A05:2021 - Security Misconfiguration",
            asset_uri,
            f"OCI Config.User={img_u!r} across {int(rep.get('layer_count') or 0)} image layers",
            "Konteyner tasviri maxsus cheklangan foydalanuvchi o'rniga root (UID 0) ostida ishga tushishga sozlangan.",
            "Dockerfile ichida maxsus tizim foydalanuvchisi yarating va 'USER 10001:10001' direktivasini belgilang.",
            confidence=QoD.HEADER_CONFIG,
        )
        written += 1

    env_lines = [str(x) for x in (rep.get("env_entries") or []) if str(x).strip()]
    if env_lines:
        sec_rep = fast_rust_scan_secrets_verified("\n".join(env_lines), f"{asset_uri}#Config.Env")
        sec_hits = list(sec_rep.get("findings") or []) if isinstance(sec_rep, dict) else []
        for sh in sec_hits[:6]:
            if not isinstance(sh, dict):
                continue
            s_kind = str(sh.get("title") or sh.get("rule_id") or "Hardcoded Credential")
            s_prev = str(sh.get("redacted") or "[REDACTED]")
            db.upsert_finding(
                project_id,
                "DEADHAND-IaC",
                f"[CONFIRMED] {s_kind} Embedded in OCI Image Config.Env ({label})",
                "Container Secret Exposure",
                "High",
                8.2,
                "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
                "CWE-798",
                "A07:2021 - Identification and Authentication Failures",
                asset_uri,
                f"OCI Config.Env verified secret ({s_kind}): {s_prev}",
                "Konteyner tasviri metadata qatlamida (Config.Env) ochiq maxfiy kalit saqlanib qolgan.",
                "Maxfiy kalitlarni ENV/ARG orqali tasvirga yozmang; runtime secret-mount yoki Vault ishlating.",
                confidence=QoD.ACTIVE_VERIFIED,
            )
            written += 1

    if pkgs_txt.strip():
        distro_hits, covered_prods = evaluate_distro_lsc_inventory(f"{os_name}\n{os_rel}", pkgs_txt, include_intel_db=True)
        for d_adv in distro_hits:
            db.upsert_finding(
                project_id,
                "DEADHAND-Socket-NVT",
                f"[CONFIRMED] {d_adv['title']} ({label}) [{d_adv['cve']}]",
                "Authenticated Package Audit (LSC)",
                d_adv["severity"],
                float(d_adv["cvss"]),
                d_adv["vector"],
                d_adv["cwe"],
                d_adv["owasp"],
                asset_uri,
                f"OCI layered Distro LSC: {d_adv['pkg']} {d_adv['installed_version']} < {d_adv['fixed']} | {d_adv.get('cpe23', '')}",
                "Konteyner qatlamlari birlashtirilgach eskirgan tizim paketi reviziyasi aniq tasdiqlandi.",
                d_adv["remediation"],
                confidence=str(d_adv.get("confidence") or QoD.PACKAGE_LSC),
            )
            written += 1
        norm_lines: list[str] = []
        for pln in pkgs_txt.splitlines():
            ps = pln.strip().split(None, 1)
            if len(ps) == 2:
                pkg_n = _normalize_lsc_pkg_name(ps[0])
                ver_no_epoch = ps[1].split(":", 1)[-1] if re.match(r"^\d+:", ps[1]) else ps[1]
                norm_lines.append(f"{pkg_n} {ver_no_epoch}")
        for adv in match_version_advisories(f"{os_name}\n" + "\n".join(norm_lines)):
            if adv.get("product") in covered_prods or adv.get("distro_backport_likely"):
                continue
            db.upsert_finding(
                project_id,
                "DEADHAND-Socket-NVT",
                f"[CONFIRMED] {adv['title']} ({label}) [{adv['cve']}]",
                "Authenticated Package Audit (LSC)",
                adv["severity"],
                float(adv["cvss"]),
                adv["vector"],
                adv["cwe"],
                adv["owasp"],
                asset_uri,
                f"OCI layered package inventory: {adv['product']} {adv['detected_version']} | {adv.get('cpe23', '')}",
                "Konteyner paket inventarizatsiyasi orqali eskirgan tizim paketi tasdiqlandi.",
                adv["remediation"],
                confidence=QoD.ACTIVE_VERIFIED,
            )
            written += 1

    dep_tuples: list[tuple[str, str, str]] = []
    for d in rep.get("dependencies") or []:
        if isinstance(d, dict) and d.get("ecosystem") and d.get("package") and d.get("version"):
            dep_tuples.append((str(d["ecosystem"]), str(d["package"]), str(d["version"])))
    if dep_tuples:
        for hit in match_dependencies_advisories(dep_tuples, allow_online_osv=False, use_intel_db=True):
            cves_s = ", ".join(hit.get("cves") or [])
            purl_s = build_purl(hit["eco"], hit["pkg"], hit["ver"])
            db.upsert_finding(
                project_id,
                "DEADHAND-SCA",
                f"[CONFIRMED] Vulnerable OCI Dependency {hit['pkg']}@{hit['ver']} ({cves_s})",
                "Software Composition Analysis (SCA)",
                str(hit.get("sev") or "High"),
                float(hit.get("cvss") or 7.5),
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                "CWE-1395",
                "A06:2021 - Vulnerable and Outdated Components",
                asset_uri,
                f"In-memory OCI SBOM: {purl_s} -> {cves_s}",
                "Konteyner ichidagi til paketi ma'lum zaif versiyaga tegishli ekanligi tasdiqlandi.",
                f"{hit['pkg']} paketini xavfsiz relizga yangilang va tasvirni qayta yig'ing.",
                confidence=QoD.PACKAGE_LSC,
            )
            written += 1

    if log_fn:
        log_fn(f"  [{log_tag}] {label} ({os_name}) extraction-free Go tekshirildi -> {written} ta topilma.")
    return written


def run_oci_archive_lsc_audit(
    db: Any,
    project_id: int,
    archive_path: str,
    host_label: str = "oci-image",
    log_fn: Any = None,
) -> int:
    from core.native_bridge import fast_go_inspect_oci_archive

    clean_ar = (archive_path or "").strip()
    if clean_ar.lower().startswith("oci://"):
        clean_ar = clean_ar[6:].strip()
    if not clean_ar or os.path.islink(clean_ar) or not os.path.isfile(clean_ar):
        return 0
    rep = fast_go_inspect_oci_archive(clean_ar)
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0
    base_name = os.path.basename(clean_ar) or host_label
    label = host_label if host_label and host_label != "oci-image" else base_name
    return _persist_oci_inspect_report(db, project_id, rep, f"oci://{clean_ar}", label, "oci_archive_lsc", "OCI-ARCHIVE-LSC", log_fn)


def run_oci_registry_lsc_audit(
    db: Any,
    project_id: int,
    image_ref: str,
    host_label: str = "oci-registry",
    log_fn: Any = None,
    proxy_url: str = "",
    bearer_token: str = "",
) -> int:
    from core.native_bridge import fast_go_inspect_oci_registry

    raw_ref = (image_ref or "").strip()
    if not raw_ref:
        return 0
    full_ref = raw_ref if raw_ref.lower().startswith("oci-registry://") else f"oci-registry://{raw_ref}"
    sc_ok, sg_oci, _ = _check_credentialed_scope(db, project_id, full_ref, proxy_url=proxy_url)
    if not sc_ok:
        return 0
    in_sc_o, out_sc_o = sg_oci.serialize_native_lists()
    rep = fast_go_inspect_oci_registry(
        full_ref,
        proxy_url=(proxy_url or "").strip(),
        bearer_token=(bearer_token or os.environ.get("DEADHAND_OCI_TOKEN", "")).strip(),
        in_scope_hosts=in_sc_o,
        out_of_scope=out_sc_o,
    )
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0
    short_lbl = full_ref[len("oci-registry://") :].removeprefix("https://").removeprefix("http://")
    label = host_label if host_label and host_label != "oci-registry" else (short_lbl or "oci-registry")
    return _persist_oci_inspect_report(db, project_id, rep, full_ref, label, "oci_registry_lsc", "OCI-REGISTRY-LSC", log_fn)


def run_ldap_directory_posture_audit(
    db: Any,
    project_id: int,
    ldap_target: str,
    log_fn: Any = None,
    proxy_url: str = "",
    bind_dn: str = "",
    bind_password: str = "",
    base_dn: str = "",
    auth_mode: str = "",
    realm: str = "",
    kdc_host_port: str = "",
    aes256_key_hex: str = "",
) -> int:
    from core.native_bridge import fast_go_audit_ldap_posture

    raw_tgt = (ldap_target or "").strip()
    if not raw_tgt:
        return 0
    sc_ok, sg_ldap, _ = _check_credentialed_scope(db, project_id, raw_tgt, proxy_url=proxy_url)
    if not sc_ok:
        return 0
    in_sc_l, out_sc_l = sg_ldap.serialize_native_lists()
    eff_dn = (bind_dn or os.environ.get("DEADHAND_LDAP_BIND_DN", "")).strip()
    eff_pw = bind_password if bind_password else os.environ.get("DEADHAND_LDAP_BIND_PASSWORD", "")
    eff_base = (base_dn or os.environ.get("DEADHAND_LDAP_BASE_DN", "")).strip()
    rep = fast_go_audit_ldap_posture(
        raw_tgt,
        bind_dn=eff_dn,
        bind_password=eff_pw,
        auth_mode=auth_mode or os.environ.get("DEADHAND_KRB5_AUTH_MODE", ""),
        realm=realm or os.environ.get("DEADHAND_KRB5_REALM", ""),
        kdc_host_port=kdc_host_port or os.environ.get("DEADHAND_KRB5_KDC", ""),
        aes256_key_hex=aes256_key_hex,
        base_dn=eff_base,
        proxy_url=(proxy_url or "").strip(),
        in_scope_hosts=in_sc_l,
        out_of_scope=out_sc_l,
    )
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0
    asset_uri = str(rep.get("asset_uri") or raw_tgt)
    host_lbl = str(rep.get("host") or asset_uri)
    base_s = str(rep.get("base_dn") or "N/A")
    cnt_e = int(rep.get("entries_inspected") or 0)
    written = 0
    for f_it in rep.get("findings") or []:
        if not isinstance(f_it, dict) or not f_it.get("title"):
            continue
        qod_i = int(f_it.get("qod") or 97)
        db.upsert_finding(
            project_id,
            str(f_it.get("agent") or "DEADHAND-Socket-NVT"),
            str(f_it["title"]),
            str(f_it.get("category") or "Directory Service Posture (LDAP)"),
            str(f_it.get("severity") or "Medium"),
            float(f_it.get("cvss") or 6.5),
            str(f_it.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"),
            str(f_it.get("cwe") or "CWE-287"),
            str(f_it.get("owasp") or "A07:2021 - Identification and Authentication Failures"),
            str(f_it.get("asset") or asset_uri),
            str(f_it.get("evidence") or ""),
            str(f_it.get("description") or ""),
            str(f_it.get("remediation") or ""),
            confidence=f"Confirmed-PoC (QoD: {qod_i}%)",
        )
        written += 1
    db.log_task(
        project_id,
        "DEADHAND-Socket-NVT",
        "ldap_posture_lsc",
        "COMPLETED",
        asset_uri,
        f"BaseDN={base_s} | Entries={cnt_e} | Findings={written}",
    )
    if log_fn:
        log_fn(f"  [LDAP-POSTURE] {host_lbl} ({base_s}, {cnt_e} obyekt) tekshirildi -> {written} ta topilma.")
    return written


def run_windows_posture_lsc_audit(
    db: Any,
    project_id: int,
    winrm_target: str,
    log_fn: Any = None,
    proxy_url: str = "",
    username: str = "",
    password: str = "",
    bearer_token: str = "",
    auth_mode: str = "",
    realm: str = "",
    kdc_host_port: str = "",
    aes256_key_hex: str = "",
) -> int:
    from core.native_bridge import fast_go_collect_windows_posture, fast_rust_evaluate_windows_lsc
    from core.threat_intel_pack import query_offline_windows_msrc_advisories

    raw_tgt = (winrm_target or "").strip()
    if not raw_tgt:
        return 0
    sc_ok, sg, tgt_host = _check_credentialed_scope(db, project_id, raw_tgt, proxy_url=proxy_url)
    if not sc_ok:
        return 0
    eff_user = username if username else os.environ.get("DEADHAND_WINRM_USER", "")
    eff_pw = password if password else os.environ.get("DEADHAND_WINRM_PASSWORD", "")
    eff_tok = (bearer_token or os.environ.get("DEADHAND_WINRM_TOKEN", "")).strip()
    in_sc_w, out_sc_w = sg.serialize_native_lists()
    rep = fast_go_collect_windows_posture(
        raw_tgt,
        username=eff_user,
        password=eff_pw,
        bearer_token=eff_tok,
        auth_mode=auth_mode or os.environ.get("DEADHAND_KRB5_AUTH_MODE", ""),
        realm=realm or os.environ.get("DEADHAND_KRB5_REALM", ""),
        kdc_host_port=kdc_host_port or os.environ.get("DEADHAND_KRB5_KDC", ""),
        aes256_key_hex=aes256_key_hex,
        proxy_url=(proxy_url or "").strip(),
        in_scope_hosts=in_sc_w,
        out_of_scope=out_sc_w,
    )
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0
    asset_uri = str(rep.get("asset_uri") or raw_tgt)
    host_lbl = str(rep.get("host") or tgt_host or "windows-host")
    bmaj = int(rep.get("build_major") or 0)
    ubr_i = int(rep.get("ubr") or 0)
    prod_s = str(rep.get("product_name") or "Microsoft Windows Server")
    eval_res = fast_rust_evaluate_windows_lsc({
        "host": host_lbl,
        "asset_uri": asset_uri,
        "product_name": prod_s,
        "build_major": bmaj,
        "ubr": ubr_i,
        "build_branch": str(rep.get("build_branch") or ""),
        "build_lab_ex": str(rep.get("build_lab_ex") or ""),
        "file_version": str(rep.get("file_version") or ""),
        "reboot_pending": bool(rep.get("reboot_pending")),
        "installed_kbs": list(rep.get("installed_kbs") or []),
        "registry": dict(rep.get("registry") or {}),
        "extra_advisories": query_offline_windows_msrc_advisories(bmaj, product_name=prod_s),
    })
    written = 0
    for m_it in eval_res.get("missing_patches") or []:
        if not isinstance(m_it, dict) or not m_it.get("title"):
            continue
        cvss_f = float(m_it.get("cvss") or 7.8)
        qod_i = int(m_it.get("qod") or 99)
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if cvss_f >= 9.0 else "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            str(m_it["title"]),
            "Authenticated Windows MSRC Patch Audit (LSC)",
            str(m_it.get("severity") or "High"),
            cvss_f,
            vec,
            str(m_it.get("cwe") or "CWE-1104"),
            "A06:2021 - Vulnerable and Outdated Components",
            str(m_it.get("asset") or asset_uri),
            str(m_it.get("evidence") or ""),
            "Windows Build.UBR va KB supersedence grafigi bo'yicha majburiy MSRC xavfsizlik yangilanishi o'rnatilmaganligi tasdiqlandi.",
            str(m_it.get("remediation") or ""),
            confidence=f"Confirmed-PoC (QoD: {qod_i}%)",
        )
        written += 1
    for c_it in eval_res.get("cis_findings") or []:
        if not isinstance(c_it, dict) or not c_it.get("title"):
            continue
        qod_i = int(c_it.get("qod") or 99)
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            str(c_it["title"]),
            "CIS Windows Benchmark / Local Security Check",
            str(c_it.get("severity") or "High"),
            float(c_it.get("cvss") or 7.5),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            str(c_it.get("cwe") or "CWE-287"),
            "A05:2021 - Security Misconfiguration",
            str(c_it.get("asset") or asset_uri),
            str(c_it.get("evidence") or ""),
            "Windows Registry konfiguratsiyasi CIS Benchmark qattiqlashtirish mezoniga javob bermasligi tasdiqlandi.",
            str(c_it.get("remediation") or ""),
            confidence=f"Confirmed-PoC (QoD: {qod_i}%)",
        )
        written += 1
    eff_ubr = int(eval_res.get("effective_ubr") or ubr_i)
    if rep.get("installed_apps"):
        written += _store_installed_software_lsc_findings(
            db, project_id, host_lbl, asset_uri, list(rep.get("installed_apps") or []), os_type="windows"
        )
    db.log_task(
        project_id,
        "DEADHAND-Socket-NVT",
        "windows_msrc_lsc",
        "COMPLETED",
        asset_uri,
        f"OS={prod_s} | Build={bmaj}.{eff_ubr} | Findings={written}",
    )
    if log_fn:
        log_fn(f"  [WINDOWS-MSRC-LSC] {host_lbl} ({prod_s} {bmaj}.{eff_ubr}) tekshirildi -> {written} ta topilma.")
    return written


def run_netos_config_lsc_audit(
    db: Any,
    project_id: int,
    netos_target: str,
    log_fn: Any = None,
    proxy_url: str = "",
    api_token: str = "",
    username: str = "",
    password: str = "",
) -> int:
    from core.native_bridge import fast_go_collect_netos_posture, fast_rust_audit_netos_config
    from core.threat_intel_pack import query_offline_netos_psirt_advisories

    raw_tgt = (netos_target or "").strip()
    if not raw_tgt:
        return 0
    vendor_hint = ""
    rest = raw_tgt
    for pfx in ("panos://", "fortios://", "iosxe://", "junos://", "netos://"):
        if raw_tgt.lower().startswith(pfx):
            cand = pfx[:-3]
            vendor_hint = "" if cand == "netos" else cand
            rest = raw_tgt[len(pfx) :].strip()
            break
    if not vendor_hint and not os.path.islink(raw_tgt) and os.path.isfile(raw_tgt):
        low_f = raw_tgt.lower()
        for ext, fam in ((".fortios", "fortios"), (".panos", "panos"), (".iosxe", "iosxe"), (".ios", "iosxe"), (".junos", "junos")):
            if low_f.endswith(ext):
                vendor_hint = fam
                break
    proj = (db.get_project(project_id) if hasattr(db, "get_project") else None) or {}
    local_cfg = (
        rest if (rest and not os.path.islink(rest) and os.path.isfile(rest))
        else (raw_tgt if (raw_tgt and not os.path.islink(raw_tgt) and os.path.isfile(raw_tgt)) else "")
    )
    if local_cfg:
        host_lbl = str(proj.get("primary_target") or os.path.basename(local_cfg) or "netos-snapshot").strip()
        rep = fast_go_collect_netos_posture(host_lbl, config_path=local_cfg, vendor_hint=vendor_hint)
        if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
            return 0
        asset_uri = raw_tgt if "://" in raw_tgt else f"{vendor_hint or 'netos'}://{local_cfg}"
    else:
        sc_ok, sg, tgt_host = _check_credentialed_scope(db, project_id, rest, proxy_url=proxy_url)
        if not sc_ok:
            return 0
        eff_tok = (api_token or os.environ.get("DEADHAND_NETOS_TOKEN", "")).strip()
        eff_user = username if username else os.environ.get("DEADHAND_NETOS_USER", "")
        eff_pw = password if password else os.environ.get("DEADHAND_NETOS_PASSWORD", "")
        in_sc_n, out_sc_n = sg.serialize_native_lists()
        rep = fast_go_collect_netos_posture(
            raw_tgt,
            vendor_hint=vendor_hint,
            username=eff_user,
            password=eff_pw,
            api_token=eff_tok,
            proxy_url=(proxy_url or "").strip(),
            in_scope_hosts=in_sc_n,
            out_of_scope=out_sc_n,
        )
        if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
            return 0
        asset_uri = str(rep.get("asset_uri") or raw_tgt)
        host_lbl = str(rep.get("host") or tgt_host or "netos-device")

    fam_eff = str(rep.get("vendor_family") or vendor_hint or "").strip().lower()
    eval_res = fast_rust_audit_netos_config({
        "host": host_lbl,
        "asset_uri": asset_uri,
        "vendor_hint": fam_eff,
        "version_banner": str(rep.get("version_banner") or ""),
        "config_text": str(rep.get("config_text") or ""),
        "extra_advisories": query_offline_netos_psirt_advisories(fam_eff),
    })
    written = 0
    for p_it in eval_res.get("psirt_findings") or []:
        if not isinstance(p_it, dict) or not p_it.get("title"):
            continue
        qod_i = int(p_it.get("qod") or 98)
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            str(p_it["title"]),
            "Authenticated Network OS PSIRT Audit (LSC)",
            str(p_it.get("severity") or "Critical"),
            float(p_it.get("cvss") or 9.0),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            str(p_it.get("cwe") or "CWE-306"),
            "A06:2021 - Vulnerable and Outdated Components",
            str(p_it.get("asset") or asset_uri),
            str(p_it.get("evidence") or ""),
            "Tarmoq operatsion tizimi train-scoped PSIRT SemVer tahlili orqali zaif relizda ekanligi tasdiqlandi.",
            str(p_it.get("remediation") or ""),
            confidence=f"Confirmed-PoC (QoD: {qod_i}%)",
        )
        written += 1
    for c_it in eval_res.get("cis_findings") or []:
        if not isinstance(c_it, dict) or not c_it.get("title"):
            continue
        qod_i = int(c_it.get("qod") or 98)
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            str(c_it["title"]),
            "CIS Network OS Hardening / Local Security Check",
            str(c_it.get("severity") or "High"),
            float(c_it.get("cvss") or 7.5),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            str(c_it.get("cwe") or "CWE-319"),
            "A05:2021 - Security Misconfiguration",
            str(c_it.get("asset") or asset_uri),
            str(c_it.get("evidence") or ""),
            "Tarmoq qurilmasi konfiguratsiya bloki CIS Benchmark qattiqlashtirish talabini buzishi tasdiqlandi.",
            str(c_it.get("remediation") or ""),
            confidence=f"Confirmed-PoC (QoD: {qod_i}%)",
        )
        written += 1
    det_fam = str(eval_res.get("os_family") or fam_eff or "netos")
    det_ver = str(eval_res.get("detected_version") or "N/A")
    db.log_task(
        project_id,
        "DEADHAND-Socket-NVT",
        "netos_cis_psirt_lsc",
        "COMPLETED",
        asset_uri,
        f"Family={det_fam} | Version={det_ver} | Findings={written}",
    )
    if log_fn:
        log_fn(f"  [NETOS-CIS-PSIRT] {host_lbl} ({det_fam} {det_ver}) tekshirildi -> {written} ta topilma.")
    return written


def _evaluate_fleet_inventory_record(
    db: Any,
    project_id: int,
    inv: dict[str, Any],
    *,
    intel_db_path: Path | None = None,
) -> int:
    from core.native_bridge import fast_rust_evaluate_windows_lsc
    from core.threat_intel_pack import query_offline_windows_msrc_advisories

    aid = str(inv.get("agent_id") or inv.get("hostname") or "fleet-node").strip()
    host_lbl = str(inv.get("hostname") or aid).strip()
    os_t = str(inv.get("os_type") or "linux").strip().lower()
    asset_uri = f"fleet-agent://{host_lbl}"
    written = 0

    if os_t == "windows":
        bmaj = int(inv.get("build_major") or 0)
        ubr_i = int(inv.get("ubr") or 0)
        prod_s = str(inv.get("product_name") or "Microsoft Windows Server")
        eval_w = fast_rust_evaluate_windows_lsc({
            "host": host_lbl,
            "asset_uri": asset_uri,
            "product_name": prod_s,
            "build_major": bmaj,
            "ubr": ubr_i,
            "build_branch": str(inv.get("build_branch") or ""),
            "build_lab_ex": str(inv.get("build_lab_ex") or ""),
            "reboot_pending": bool(inv.get("reboot_pending")),
            "installed_kbs": list(inv.get("installed_kbs") or []),
            "registry": dict(inv.get("registry") or {}),
            "extra_advisories": query_offline_windows_msrc_advisories(bmaj, db_path=intel_db_path, product_name=prod_s),
        })
        for m_it in eval_w.get("missing_patches") or []:
            if not isinstance(m_it, dict) or not m_it.get("title"):
                continue
            cvss_f = float(m_it.get("cvss") or 7.8)
            vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if cvss_f >= 9.0 else "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
            db.upsert_finding(
                project_id, "DEADHAND-Socket-NVT", str(m_it["title"]),
                "Authenticated Windows MSRC Patch Audit (LSC)",
                str(m_it.get("severity") or "High"), cvss_f, vec,
                str(m_it.get("cwe") or "CWE-1104"), "A06:2021 - Vulnerable and Outdated Components",
                asset_uri, str(m_it.get("evidence") or ""),
                "mTLS 1.3 Fleet Sensor inventari bo'yicha Windows MSRC yig'ma yangilanishi yetishmasligi tasdiqlandi.",
                str(m_it.get("remediation") or ""), confidence=f"Confirmed-PoC (QoD: {int(m_it.get('qod') or 99)}%)",
            )
            written += 1
        for c_it in eval_w.get("cis_findings") or []:
            if not isinstance(c_it, dict) or not c_it.get("title"):
                continue
            db.upsert_finding(
                project_id, "DEADHAND-Socket-NVT", str(c_it["title"]),
                "CIS Windows Benchmark / Local Security Check",
                str(c_it.get("severity") or "High"), float(c_it.get("cvss") or 7.5),
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                str(c_it.get("cwe") or "CWE-287"), "A05:2021 - Security Misconfiguration",
                asset_uri, str(c_it.get("evidence") or ""),
                "mTLS 1.3 Fleet Sensor Windows Registry tekshiruvi CIS mezoniga mos emasligini tasdiqladi.",
                str(c_it.get("remediation") or ""), confidence=f"Confirmed-PoC (QoD: {int(c_it.get('qod') or 99)}%)",
            )
            written += 1
        if inv.get("installed_apps"):
            written += _store_installed_software_lsc_findings(
                db,
                project_id,
                host_lbl,
                asset_uri,
                list(inv.get("installed_apps") or []),
                os_type="windows",
                intel_db_path=intel_db_path,
            )
        return written

    os_rel = str(inv.get("os_release") or "")
    pkgs_txt = str(inv.get("packages_text") or "")
    sshd_txt = str(inv.get("sshd_config") or "")
    written += _store_cis_fs_findings(
        db, project_id, host_lbl, asset_uri,
        bool(inv.get("shadow_world_read")),
        bool(inv.get("passwd_world_write")),
        bool(inv.get("docker_sock_open")),
        None,
    )
    for title, sev, cvss, cwe, rem in parse_sshd_posture(sshd_txt):
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"{title} ({host_lbl})",
            "CIS Benchmark / Local Security Check", sev, cvss,
            "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", cwe,
            "A05:2021 - Security Misconfiguration", asset_uri,
            f"mTLS 1.3 Fleet Sensor sshd_config posture on {host_lbl}",
            "Fleet sensor lokal sshd_config tekshiruvi xavfsizlik me'yoriga zid direktivani aniqladi.",
            rem, confidence=QoD.ACTIVE_VERIFIED,
        )
        written += 1

    distro_hits, _ = evaluate_distro_lsc_inventory(os_rel, pkgs_txt, include_intel_db=True, db_path=intel_db_path)
    for d_adv in distro_hits:
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] {d_adv['title']} ({host_lbl}) [{d_adv['cve']}]",
            "Authenticated Package Audit (LSC)", str(d_adv["severity"]), float(d_adv["cvss"]),
            str(d_adv.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            str(d_adv["cwe"]), str(d_adv.get("owasp") or "A06:2021 - Vulnerable and Outdated Components"),
            asset_uri,
            f"mTLS 1.3 Fleet LSC: {d_adv['pkg']} {d_adv['installed_version']} < {d_adv['fixed']} | {d_adv.get('cpe23', '')}",
            "mTLS 1.3 Fleet Sensor paket inventari xavfsizlik yangilanishidan eski ekanligi tasdiqlandi.",
            str(d_adv["remediation"]), confidence=str(d_adv.get("confidence") or QoD.PACKAGE_LSC),
        )
        written += 1
    if inv.get("installed_apps"):
        written += _store_installed_software_lsc_findings(
            db,
            project_id,
            host_lbl,
            asset_uri,
            list(inv.get("installed_apps") or []),
            os_type=os_t,
            intel_db_path=intel_db_path,
        )
    return written


def ingest_fleet_agent_inventory(
    db: Any,
    project_id: int,
    inventory: dict[str, Any],
    *,
    intel_db_path: Path | None = None,
    force: bool = False,
    log_fn: Any = None,
) -> int:
    import hashlib
    import json

    if not isinstance(inventory, dict):
        return 0
    aid = str(inventory.get("agent_id") or inventory.get("hostname") or "").strip()
    if not aid:
        return 0
    host_lbl = str(inventory.get("hostname") or aid).strip()
    os_t = str(inventory.get("os_type") or "linux").strip().lower()
    raw_json = json.dumps(inventory, ensure_ascii=False, sort_keys=True)
    in_sha = str(inventory.get("inventory_sha256") or "").strip().lower()
    if not in_sha:
        in_sha = hashlib.sha256(raw_json.encode("utf-8", errors="ignore")).hexdigest()
    pkg_cnt = int(inventory.get("package_count") or len((inventory.get("packages_text") or "").splitlines()) or len(inventory.get("installed_kbs") or []))
    changed = db.upsert_fleet_agent(
        project_id, aid, host_lbl, os_t, in_sha, raw_json,
        os_release=str(inventory.get("os_release") or inventory.get("product_name") or ""),
        kernel_version=str(inventory.get("kernel_version") or ""),
        cert_fingerprint=str(inventory.get("cert_fingerprint") or ""),
        package_count=pkg_cnt,
    )
    if not changed and not force:
        return 0
    written = _evaluate_fleet_inventory_record(db, project_id, inventory, intel_db_path=intel_db_path)
    db.log_task(
        project_id, "DEADHAND-Socket-NVT", "deadhand_fleet_agent_lsc", "COMPLETED",
        f"fleet-agent://{host_lbl}", f"Agent={aid} | OS={os_t} | Pkgs={pkg_cnt} | Findings={written}",
    )
    if log_fn:
        log_fn(f"  [FLEET-MTLS-LSC] {host_lbl} ({os_t}, {pkg_cnt} paket) baholandi -> {written} ta topilma.")
    return written


def reevaluate_fleet_agents_zero_touch(
    db: Any,
    project_id: int | None = None,
    *,
    intel_db_path: Path | None = None,
    log_fn: Any = None,
) -> dict[str, int]:
    """Re-evaluates cached mTLS fleet sensor inventories against updated Threat-Intel B-Tree with 0 network packets."""
    import json

    rows = db.get_fleet_agents(project_id)
    evaluated = 0
    total_written = 0
    for row in rows:
        try:
            inv = json.loads(str(row.get("inventory_json") or "{}"))
        except Exception:
            continue
        if not isinstance(inv, dict):
            continue
        pid_r = int(row.get("project_id") or project_id or 0)
        if pid_r <= 0:
            continue
        total_written += _evaluate_fleet_inventory_record(db, pid_r, inv, intel_db_path=intel_db_path)
        evaluated += 1
    if log_fn and evaluated > 0:
        log_fn(f"  [FLEET-ZERO-TOUCH] {evaluated} ta agent inventari 0-trafik rejimida qayta tekshirildi -> {total_written} ta topilma.")
    return {"agents_evaluated": evaluated, "findings_written": total_written}


def run_smb_posture_lsc_audit(
    db: Any,
    project_id: int,
    smb_target: str,
    log_fn: Any = None,
    proxy_url: str = "",
    domain: str = "",
    username: str = "",
    password: str = "",
    share_name: str = "",
    inspect_path: str = "",
    auth_mode: str = "",
    realm: str = "",
    kdc_host_port: str = "",
    aes256_key_hex: str = "",
    collect_winreg: bool = True,
) -> int:
    from core.native_bridge import fast_go_collect_smb_posture, fast_rust_evaluate_windows_lsc
    from core.threat_intel_pack import query_offline_windows_msrc_advisories

    raw_tgt = (smb_target or "").strip()
    if not raw_tgt:
        return 0
    sc_ok, sg, tgt_host = _check_credentialed_scope(db, project_id, raw_tgt, proxy_url=proxy_url)
    if not sc_ok:
        return 0
    eff_dom = domain if domain else os.environ.get("DEADHAND_SMB_DOMAIN", "")
    eff_usr = username if username else os.environ.get("DEADHAND_SMB_USER", "")
    eff_pw = password if password else os.environ.get("DEADHAND_SMB_PASSWORD", "")
    in_sc_m, out_sc_m = sg.serialize_native_lists()
    rep = fast_go_collect_smb_posture(
        raw_tgt,
        domain=eff_dom,
        username=eff_usr,
        password=eff_pw,
        auth_mode=auth_mode or os.environ.get("DEADHAND_KRB5_AUTH_MODE", ""),
        realm=realm or os.environ.get("DEADHAND_KRB5_REALM", ""),
        kdc_host_port=kdc_host_port or os.environ.get("DEADHAND_KRB5_KDC", ""),
        aes256_key_hex=aes256_key_hex,
        collect_winreg=bool(collect_winreg),
        share_name=share_name,
        inspect_path=inspect_path,
        proxy_url=(proxy_url or "").strip(),
        in_scope_hosts=in_sc_m,
        out_of_scope=out_sc_m,
    )
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0
    asset_uri = str(rep.get("asset_uri") or raw_tgt)
    host_lbl = str(rep.get("host") or tgt_host or "windows-smb-host")
    bmaj = int(rep.get("build_major") or 0)
    ubr_i = int(rep.get("ubr") or 0)
    prod_s = str(rep.get("product_name") or "Microsoft Windows Server")
    eval_res = fast_rust_evaluate_windows_lsc({
        "host": host_lbl,
        "asset_uri": asset_uri,
        "product_name": prod_s,
        "build_major": bmaj,
        "ubr": ubr_i,
        "build_branch": str(rep.get("build_branch") or ""),
        "build_lab_ex": str(rep.get("build_lab_ex") or ""),
        "file_version": str(rep.get("file_version") or ""),
        "reboot_pending": bool(rep.get("reboot_pending")),
        "installed_kbs": list(rep.get("installed_kbs") or []),
        "registry": dict(rep.get("registry") or {}),
        "extra_advisories": query_offline_windows_msrc_advisories(bmaj, product_name=prod_s),
    })
    written = 0
    for m_it in eval_res.get("missing_patches") or []:
        if not isinstance(m_it, dict) or not m_it.get("title"):
            continue
        cvss_f = float(m_it.get("cvss") or 7.8)
        qod_i = int(m_it.get("qod") or 99)
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if cvss_f >= 9.0 else "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            str(m_it["title"]),
            "Authenticated SMB2/3 PE FileVersion MSRC Audit (LSC)",
            str(m_it.get("severity") or "High"),
            cvss_f,
            vec,
            str(m_it.get("cwe") or "CWE-1104"),
            "A06:2021 - Vulnerable and Outdated Components",
            str(m_it.get("asset") or asset_uri),
            f"SMB2 PE VS_FIXEDFILEINFO ({rep.get('file_inspected', 'ntoskrnl.exe')}={rep.get('file_version', '')}): {m_it.get('evidence', '')}",
            "SMB2/3 NTLMv2 autentifikatsiyasi orqali yadro PE faylining VS_FIXEDFILEINFO reviziyasi majburiy MSRC yamoq darajasidan pastligi tasdiqlandi.",
            str(m_it.get("remediation") or ""),
            confidence=f"Confirmed-PoC (QoD: {qod_i}%)",
        )
        written += 1
    if rep.get("installed_apps"):
        written += _store_installed_software_lsc_findings(
            db, project_id, host_lbl, asset_uri, list(rep.get("installed_apps") or []), os_type="windows"
        )
    db.log_task(
        project_id,
        "DEADHAND-Socket-NVT",
        "smb2_pe_version_lsc",
        "COMPLETED",
        asset_uri,
        f"Dialect={rep.get('dialect_hex', '')} | Auth={rep.get('auth_protocol_used', 'ntlmv2')} | Build={bmaj}.{ubr_i} | Apps={len(rep.get('installed_apps') or [])} | Findings={written}",
    )
    if log_fn:
        log_fn(f"  [SMB2-PE-LSC] {host_lbl} ({bmaj}.{ubr_i}) tekshirildi -> {written} ta topilma.")
    return written


def run_db_hypervisor_lsc_audit(
    db: Any,
    project_id: int,
    target_uri: str,
    log_fn: Any = None,
    proxy_url: str = "",
    username: str = "",
    password: str = "",
    database: str = "",
    api_token: str = "",
) -> int:
    from core.native_bridge import fast_go_collect_db_hypervisor_lsc

    raw_tgt = (target_uri or "").strip()
    if not raw_tgt:
        return 0
    sc_ok, sg, tgt_host = _check_credentialed_scope(db, project_id, raw_tgt, proxy_url=proxy_url)
    if not sc_ok:
        return 0
    in_sc_d, out_sc_d = sg.serialize_native_lists()
    rep = fast_go_collect_db_hypervisor_lsc(
        raw_tgt,
        username=username or os.environ.get("DEADHAND_DB_USER", ""),
        password=password or os.environ.get("DEADHAND_DB_PASSWORD", ""),
        database=database or os.environ.get("DEADHAND_DB_NAME", ""),
        api_token=api_token or os.environ.get("DEADHAND_HV_TOKEN", ""),
        proxy_url=(proxy_url or "").strip(),
        in_scope_hosts=in_sc_d,
        out_of_scope=out_sc_d,
    )
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0
    asset_uri = str(rep.get("asset_uri") or raw_tgt)
    host_lbl = str(rep.get("host") or tgt_host or "db-hv-node")
    plat = str(rep.get("platform") or "service")
    written = 0
    for c_it in rep.get("cis_findings") or []:
        if not isinstance(c_it, dict) or not c_it.get("title"):
            continue
        qod_i = int(c_it.get("qod") or 98)
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            f"{c_it['title']} ({host_lbl})",
            "Authenticated Database / Hypervisor CIS Posture (LSC)",
            str(c_it.get("severity") or "Medium"),
            float(c_it.get("cvss") or 6.5),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            str(c_it.get("cwe") or "CWE-319"),
            "A05:2021 - Security Misconfiguration",
            asset_uri,
            str(c_it.get("evidence") or ""),
            "Read-only autentifikatsiyalangan ma'lumotlar bazasi/gipervizor sozlamalari CIS me'yoriga zidligi tasdiqlandi.",
            str(c_it.get("remediation") or ""),
            confidence=f"Confirmed-LSC (QoD: {qod_i}%)",
        )
        written += 1
    if rep.get("installed_apps"):
        written += _store_installed_software_lsc_findings(
            db, project_id, host_lbl, asset_uri, list(rep.get("installed_apps") or []), os_type=plat
        )
    db.log_task(
        project_id,
        "DEADHAND-Socket-NVT",
        "db_hypervisor_lsc",
        "COMPLETED",
        asset_uri,
        f"Platform={plat} | Version={rep.get('version', '')} | Build={rep.get('build', '')} | Findings={written}",
    )
    if log_fn:
        log_fn(f"  [DB-HYPERVISOR-LSC] {host_lbl} ({plat} {rep.get('version', '')}) tekshirildi -> {written} ta topilma.")
    return written


def run_snmp_posture_lsc_audit(
    db: Any,
    project_id: int,
    snmp_target: str,
    log_fn: Any = None,
    proxy_url: str = "",
    version: str = "",
    community: str = "",
    username: str = "",
    auth_password: str = "",
    priv_password: str = "",
    security_level: str = "",
) -> int:
    from core.native_bridge import fast_go_collect_snmp_posture, fast_rust_audit_netos_config
    from core.threat_intel_pack import query_offline_netos_psirt_advisories

    raw_tgt = (snmp_target or "").strip()
    if not raw_tgt:
        return 0
    sc_ok, sg, tgt_host = _check_credentialed_scope(db, project_id, raw_tgt, proxy_url=proxy_url)
    if not sc_ok:
        return 0
    in_sc_p, out_sc_p = sg.serialize_native_lists()
    rep = fast_go_collect_snmp_posture(
        raw_tgt,
        version=version,
        community=community or os.environ.get("DEADHAND_SNMP_COMMUNITY", ""),
        username=username or os.environ.get("DEADHAND_SNMP_USER", ""),
        auth_password=auth_password or os.environ.get("DEADHAND_SNMP_AUTH_PASSWORD", ""),
        priv_password=priv_password or os.environ.get("DEADHAND_SNMP_PRIV_PASSWORD", ""),
        security_level=security_level,
        proxy_url=(proxy_url or "").strip(),
        in_scope_hosts=in_sc_p,
        out_of_scope=out_sc_p,
    )
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0
    asset_uri = str(rep.get("asset_uri") or raw_tgt)
    host_lbl = str(rep.get("host") or tgt_host or "snmp-device")
    sys_descr = str(rep.get("sys_descr") or "")
    fam = str(rep.get("vendor_family") or "").strip().lower()
    pkgs = [str(p) for p in (rep.get("installed_packages") or []) if str(p).strip()]
    written = 0
    if bool(rep.get("default_community_exposed")):
        db.upsert_finding(
            project_id,
            "DEADHAND-Socket-NVT",
            f"[CONFIRMED] SNMPv2c Default Read Community Exposed ({host_lbl})",
            "SNMP Default Credential / Telemetry Exposure",
            "High",
            7.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CWE-1392",
            "A07:2021 - Identification and Authentication Failures",
            asset_uri,
            f"SNMPv2c sysDescr.0='{sys_descr[:120]}' | Packages={len(pkgs)}",
            "Qurilma standart SNMPv2c community satri orqali tizim tavsifi va o'rnatilgan paketlar ro'yxatini ochiq qaytarmoqda.",
            "SNMPv1/v2c ni o'chiring va faqat SNMPv3 USM authPriv (HMAC-SHA-256 + AES-128) rejimiga o'tkazing.",
            confidence=QoD.ACTIVE_VERIFIED,
        )
        written += 1
    if fam in ("iosxe", "fortios", "panos", "junos") and sys_descr:
        eval_n = fast_rust_audit_netos_config({
            "host": host_lbl,
            "asset_uri": asset_uri,
            "vendor_hint": fam,
            "version_banner": sys_descr,
            "config_text": "",
            "extra_advisories": query_offline_netos_psirt_advisories(fam),
        })
        for p_it in eval_n.get("psirt_findings") or []:
            if not isinstance(p_it, dict) or not p_it.get("title"):
                continue
            db.upsert_finding(
                project_id,
                "DEADHAND-Socket-NVT",
                str(p_it["title"]),
                "Authenticated SNMPv3 Network OS PSIRT Audit (LSC)",
                str(p_it.get("severity") or "Critical"),
                float(p_it.get("cvss") or 9.0),
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                str(p_it.get("cwe") or "CWE-1104"),
                "A06:2021 - Vulnerable and Outdated Components",
                asset_uri,
                str(p_it.get("evidence") or sys_descr),
                "SNMP sysDescr.0 MIB so'rovi orqali tarmoq operatsion tizimi zaif PSIRT versiyasida ekanligi tasdiqlandi.",
                str(p_it.get("remediation") or ""),
                confidence=f"Confirmed-PoC (QoD: {int(p_it.get('qod') or 98)}%)",
            )
            written += 1
    if pkgs:
        distro_hits, _ = evaluate_distro_lsc_inventory(sys_descr, "\n".join(pkgs), include_intel_db=True)
        for d_adv in distro_hits:
            db.upsert_finding(
                project_id,
                "DEADHAND-Socket-NVT",
                f"[CONFIRMED] {d_adv['title']} ({host_lbl}) [{d_adv['cve']}]",
                "Authenticated SNMP HOST-RESOURCES-MIB Package Audit (LSC)",
                str(d_adv["severity"]),
                float(d_adv["cvss"]),
                str(d_adv["vector"]),
                str(d_adv["cwe"]),
                str(d_adv["owasp"]),
                asset_uri,
                f"SNMP hrSWInstalledName: {d_adv['pkg']} {d_adv['installed_version']} < {d_adv['fixed']}",
                "SNMP HOST-RESOURCES-MIB paket inventari xavfsizlik yangilanishidan eski ekanligi tasdiqlandi.",
                str(d_adv["remediation"]),
                confidence=str(d_adv.get("confidence") or QoD.PACKAGE_LSC),
            )
            written += 1
    db.log_task(
        project_id,
        "DEADHAND-Socket-NVT",
        "snmp_usm_mib_lsc",
        "COMPLETED",
        asset_uri,
        f"Proto={rep.get('protocol_version', '')} | Vendor={fam or 'generic'} | Pkgs={len(pkgs)} | Findings={written}",
    )
    return written


def run_credentialed_ssh_audit(
    db: Any,
    project_id: int,
    ssh_target: str,
    log_fn: Any,
    ssh_key: str = "",
    proxy_url: str = "",
    password: str = "",
    expected_hostkey_sha256: str = "",
    vault_id: str = "",
    vault_master_secret: str = "",
) -> int:
    from core.native_bridge import fast_go_collect_ssh_posture
    from core.scope_guard import ScopeGuard

    raw_tgt = (ssh_target or "").strip()
    if not raw_tgt:
        return 0
    low_tgt = raw_tgt.lower()
    if low_tgt.startswith("vault://") and "@" in raw_tgt[8:]:
        v_part, inner_tgt = raw_tgt[8:].split("@", 1)
        return run_credentialed_ssh_audit(
            db,
            project_id,
            inner_tgt.strip(),
            log_fn,
            ssh_key=ssh_key,
            proxy_url=proxy_url,
            password=password,
            expected_hostkey_sha256=expected_hostkey_sha256,
            vault_id=v_part.strip(),
            vault_master_secret=vault_master_secret,
        )

    vault_secrets: dict[str, str] = {}
    if vault_id and db is not None and hasattr(db, "unseal_vault_credential"):
        is_local_v = (
            low_tgt in ("local", "localhost:local")
            or raw_tgt.startswith("rootfs://")
            or low_tgt.startswith("oci://")
            or (
                low_tgt.endswith((".fortios", ".panos", ".iosxe", ".ios", ".junos", ".tar", ".tar.gz", ".tgz"))
                and not os.path.islink(raw_tgt)
                and os.path.isfile(raw_tgt)
            )
        )
        proj_v = (db.get_project(int(project_id)) if int(project_id or 0) > 0 else None) or {}
        extr_h = ""
        if not is_local_v:
            sc_ok_v, _, extr_h = _check_credentialed_scope(db, project_id, raw_tgt, proxy_url=proxy_url)
            if not sc_ok_v:
                return 0
        m_sec = vault_master_secret or os.environ.get("DEADHAND_VAULT_MASTER_KEY", "")
        raw_scheme_v = low_tgt.split("://", 1)[0] if "://" in low_tgt else "ssh"
        if low_tgt.startswith("smb://"):
            cand_protos = ["smb"]
        elif low_tgt.startswith(("snmp://", "snmpv3://", "snmpv2c://")):
            cand_protos = list(dict.fromkeys(["snmpv3", raw_scheme_v, "snmp"]))
        elif low_tgt.startswith(("winrm://", "winrms://")):
            cand_protos = list(dict.fromkeys(["winrm", raw_scheme_v]))
        elif low_tgt.startswith(("ldap://", "ldaps://")):
            cand_protos = list(dict.fromkeys(["ldap", raw_scheme_v]))
        elif low_tgt.startswith("oci-registry://"):
            cand_protos = ["oci-registry"]
        elif low_tgt.startswith(("panos://", "fortios://", "iosxe://", "junos://", "netos://")):
            cand_protos = list(dict.fromkeys(["netos", raw_scheme_v]))
        elif low_tgt.startswith(("postgres://", "postgresql://", "postgress://", "postgresqls://", "postgres+tls://", "postgresql+tls://")):
            cand_protos = list(dict.fromkeys([raw_scheme_v, "postgres", "postgresql", "db"]))
        elif low_tgt.startswith(("mysql://", "mariadb://")):
            cand_protos = list(dict.fromkeys([raw_scheme_v, "mysql", "db"]))
        elif low_tgt.startswith(("esxi://", "vcenter://", "vsphere://", "proxmox://", "pve://")):
            cand_protos = list(dict.fromkeys([raw_scheme_v, "esxi", "vsphere", "proxmox", "hypervisor"]))
        else:
            cand_protos = ["ssh"]
        cand_scopes = [
            s.strip().lower()
            for s in (
                extr_h,
                ScopeGuard.extract_apex_domain(extr_h) if extr_h else "",
                str(proj_v.get("primary_target") or ""),
            )
            if s and s.strip()
        ]
        unsealed = None
        for scope_v in dict.fromkeys(cand_scopes):
            for proto_try in cand_protos:
                unsealed = db.unseal_vault_credential(vault_id, proto_try, scope_v, m_sec)
                if unsealed is not None:
                    break
            if unsealed is not None:
                break
        if unsealed is None:
            return 0
        vault_secrets = unsealed

    if low_tgt in ("local", "localhost:local"):
        return run_local_or_rootfs_lsc_audit(db, project_id, "/", "localhost", log_fn=log_fn)
    if raw_tgt.startswith("rootfs://"):
        rf_path = raw_tgt[len("rootfs://") :].strip() or "/"
        return run_local_or_rootfs_lsc_audit(db, project_id, rf_path, "rootfs-audit", log_fn=log_fn)
    if low_tgt.startswith("oci-registry://"):
        return run_oci_registry_lsc_audit(
            db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url,
            bearer_token=vault_secrets.get("bearer_token", vault_secrets.get("token", "")),
        )
    if low_tgt.startswith(("ldap://", "ldaps://")):
        return run_ldap_directory_posture_audit(
            db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url,
            bind_dn=vault_secrets.get("bind_dn", vault_secrets.get("username", "")),
            bind_password=vault_secrets.get("bind_password", vault_secrets.get("password", password)),
            auth_mode=vault_secrets.get("auth_mode", ""),
            realm=vault_secrets.get("realm", ""),
            kdc_host_port=vault_secrets.get("kdc_host_port", ""),
        )
    if low_tgt.startswith(("winrm://", "winrms://")):
        return run_windows_posture_lsc_audit(
            db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url,
            username=vault_secrets.get("username", ""),
            password=vault_secrets.get("password", password),
            bearer_token=vault_secrets.get("bearer_token", vault_secrets.get("token", "")),
            auth_mode=vault_secrets.get("auth_mode", ""),
            realm=vault_secrets.get("realm", ""),
            kdc_host_port=vault_secrets.get("kdc_host_port", ""),
        )
    if low_tgt.startswith("smb://"):
        return run_smb_posture_lsc_audit(
            db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url,
            domain=vault_secrets.get("domain", ""),
            username=vault_secrets.get("username", ""),
            password=vault_secrets.get("password", password),
            auth_mode=vault_secrets.get("auth_mode", ""),
            realm=vault_secrets.get("realm", ""),
            kdc_host_port=vault_secrets.get("kdc_host_port", ""),
        )
    if low_tgt.startswith((
        "postgres://", "postgresql://", "postgress://", "postgresqls://",
        "postgres+tls://", "postgresql+tls://", "mysql://", "mariadb://",
        "esxi://", "vcenter://", "vsphere://", "proxmox://", "pve://",
    )):
        return run_db_hypervisor_lsc_audit(
            db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url,
            username=vault_secrets.get("username", ""),
            password=vault_secrets.get("password", password),
            database=vault_secrets.get("database", ""),
            api_token=vault_secrets.get("api_token", vault_secrets.get("token", "")),
        )
    if low_tgt.startswith(("snmp://", "snmpv3://", "snmpv2c://")):
        return run_snmp_posture_lsc_audit(
            db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url,
            community=vault_secrets.get("community", ""),
            username=vault_secrets.get("username", ""),
            auth_password=vault_secrets.get("auth_pw", password),
            priv_password=vault_secrets.get("priv_pw", ""),
        )
    if low_tgt.startswith(("panos://", "fortios://", "iosxe://", "junos://", "netos://")):
        return run_netos_config_lsc_audit(
            db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url,
            api_token=vault_secrets.get("api_token", vault_secrets.get("token", "")),
            username=vault_secrets.get("username", ""),
            password=vault_secrets.get("password", password),
        )
    if low_tgt.endswith((".fortios", ".panos", ".iosxe", ".ios", ".junos")) and not os.path.islink(raw_tgt) and os.path.isfile(raw_tgt):
        return run_netos_config_lsc_audit(db, project_id, raw_tgt, log_fn=log_fn, proxy_url=proxy_url)
    if low_tgt.startswith("oci://"):
        return run_oci_archive_lsc_audit(db, project_id, raw_tgt[6:].strip(), log_fn=log_fn)
    if raw_tgt.lower().endswith((".tar", ".tar.gz", ".tgz")) and not os.path.islink(raw_tgt) and os.path.isfile(raw_tgt):
        return run_oci_archive_lsc_audit(db, project_id, raw_tgt, log_fn=log_fn)

    clean_ssh_tgt = raw_tgt[6:].strip() if low_tgt.startswith("ssh://") else raw_tgt
    parsed_t = _parse_ssh_target_strict(clean_ssh_tgt)
    if parsed_t is None:
        return 0
    user_part, host_part, port_int = parsed_t
    in_scope_list: list[str] = []
    out_scope_list: list[str] = []
    if db is not None and hasattr(db, "get_project") and int(project_id or 0) > 0:
        proj_r = db.get_project(int(project_id)) or {}
        in_sc = str(proj_r.get("in_scope") or "").strip()
        out_sc = str(proj_r.get("out_of_scope") or "").strip()
        if in_sc or out_sc:
            sg = ScopeGuard(in_sc, out_sc)
            in_scope_list, out_scope_list = sg.serialize_native_lists()
            px_ssh_on = bool((proxy_url or "").strip())
            if in_sc:
                ok_sc, rsn_sc = sg.is_in_scope(host_part, proxy_active=px_ssh_on)
            else:
                ok_sc = not any(
                    sg._matches_rule(host_part, r, is_out_of_scope=True, allow_dns_lookup=(not px_ssh_on))
                    for r in sg.out_of_scope
                )
                rsn_sc = "Out-of-Scope"
            if not ok_sc:
                if log_fn:
                    log_fn(f"[SCOPE-BLOCKED] Credentialed SSH '{host_part}' ko'lam tashqarisida ({rsn_sc}).")
                return 0

    key_pem = vault_secrets.get("ssh_private_key", "")
    key_path = ""
    if ssh_key:
        key_clean = ssh_key.strip()
        if key_clean.startswith("-"):
            return 0
        cand_pf = Path(key_clean).expanduser()
        if cand_pf.is_symlink():
            return 0
        if cand_pf.is_file():
            key_path = str(cand_pf.resolve())
        else:
            key_pem = key_clean

    eff_user = user_part or vault_secrets.get("username", "") or os.environ.get("DEADHAND_SSH_USER", "")
    eff_pw = password or vault_secrets.get("password", "") or os.environ.get("DEADHAND_SSH_PASSWORD", "")
    eff_pin = expected_hostkey_sha256 or vault_secrets.get("hostkey_sha256", "") or os.environ.get("DEADHAND_SSH_HOSTKEY_SHA256", "")
    ssh_url_host = ScopeGuard.format_url_host(host_part)

    rep = fast_go_collect_ssh_posture(
        f"ssh://{ssh_url_host}:{port_int}",
        username=eff_user,
        password=eff_pw,
        private_key_pem=key_pem,
        private_key_path=key_path,
        expected_hostkey_sha256=eff_pin,
        mode="linux",
        proxy_url=(proxy_url or "").strip(),
        in_scope_hosts=in_scope_list,
        out_of_scope=out_scope_list,
    )
    if not rep or int(rep.get("abi") or 0) < 1000 or not bool(rep.get("ok")):
        return 0

    port_num = str(port_int)
    uname_s = str(rep.get("kernel_version") or "")[:80]
    os_rel = str(rep.get("os_release") or "")
    sshd_txt = str(rep.get("sshd_config") or "")
    pkgs_txt = str(rep.get("packages_text") or "")
    livepatch_on = bool(rep.get("livepatch_active"))
    sh_read = bool(rep.get("shadow_world_read"))
    pw_write = bool(rep.get("passwd_world_write"))
    dk_open = bool(rep.get("docker_sock_open"))

    pretty_m = re.search(r'PRETTY_NAME="?([^"\n]+)"?', os_rel)
    os_name = pretty_m.group(1) if pretty_m else (uname_s or "Linux")
    db.log_task(project_id, "DEADHAND-Intel", "ssh_lsc_baseline", "COMPLETED", host_part, f"OS: {os_name} | Kernel: {uname_s} | HostKey: {rep.get('hostkey_sha256', '')}")
    ssh_asset_uri = f"ssh://{ssh_url_host}:{port_num}"
    written = _store_cis_fs_findings(db, project_id, host_part, ssh_asset_uri, sh_read, pw_write, dk_open, None)

    for title, sev, cvss, cwe, rem in parse_sshd_posture(sshd_txt):
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"{title} ({host_part})",
            "CIS Benchmark / Local Security Check", sev, cvss,
            "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", cwe,
            "A05:2021 - Security Misconfiguration", ssh_asset_uri,
            f"Pure-Go RFC 4253 SSHv2 check on {host_part} ({os_name})",
            "Lokal sshd_config tekshiruvi xavfsizlik me'yorlariga zid sozlamani aniqladi.",
            rem, confidence=QoD.ACTIVE_VERIFIED,
        )
        written += 1

    distro_hits, covered_prods = evaluate_distro_lsc_inventory(f"{os_name}\n{os_rel}", pkgs_txt, include_intel_db=True)
    for d_adv in distro_hits:
        if livepatch_on and (_is_kernel_pkg_name(str(d_adv.get("pkg") or "")) or _is_kernel_pkg_name(str(d_adv.get("product") or ""))):
            continue
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] {d_adv['title']} ({host_part}) [{d_adv['cve']}]",
            "Authenticated Package Audit (LSC)", d_adv["severity"], float(d_adv["cvss"]), d_adv["vector"],
            d_adv["cwe"], d_adv["owasp"], ssh_asset_uri,
            f"Distro LSC revision check: {d_adv['pkg']} {d_adv['installed_version']} < {d_adv['fixed']} | {d_adv.get('cpe23', '')}",
            "Distro paket reviziyasi xavfsizlik yangilanishidan eski ekanligi aniq tasdiqlandi.",
            d_adv["remediation"], confidence=str(d_adv.get("confidence") or QoD.PACKAGE_LSC),
        )
        written += 1

    norm_lines: list[str] = []
    for pln in pkgs_txt.splitlines():
        ps = pln.strip().split(None, 1)
        if len(ps) == 2:
            pkg_n = _normalize_lsc_pkg_name(ps[0])
            ver_no_epoch = ps[1].split(":", 1)[-1] if re.match(r"^\d+:", ps[1]) else ps[1]
            norm_lines.append(f"{pkg_n} {ver_no_epoch}")
    norm_pkgs = "\n".join(norm_lines)
    for adv in match_version_advisories(f"{os_name}\n{norm_pkgs}"):
        if adv.get("product") in covered_prods or adv.get("distro_backport_likely"):
            continue
        if livepatch_on and _is_kernel_pkg_name(str(adv.get("product") or "")):
            continue
        db.upsert_finding(
            project_id, "DEADHAND-Socket-NVT", f"[CONFIRMED] {adv['title']} ({host_part}) [{adv['cve']}]",
            "Authenticated Package Audit (LSC)", adv["severity"], float(adv["cvss"]), adv["vector"],
            adv["cwe"], adv["owasp"], ssh_asset_uri,
            f"Authenticated dpkg/rpm inventory: {adv['product']} {adv['detected_version']} | {adv.get('cpe23', '')}",
            "Lokal paket inventarizatsiyasi orqali eskirgan tizim paketi tasdiqlandi.",
            adv["remediation"], confidence=QoD.ACTIVE_VERIFIED,
        )
        written += 1

    if log_fn:
        log_fn(f"  [CREDENTIALED-SSH] {host_part} ({os_name}) Pure-Go SSHv2 tekshirildi -> {written} ta lokal CIS/paket topilmasi.")
    return written
