"""
SPECTRE — Strict Database Schema Contracts & Typed Models
=========================================================
Single source of truth for all SQLite table column names and bundle keys.
Prevents invalid dictionary keys across reconnaissance and audit modules.
"""

from __future__ import annotations
import re
from typing import Callable, TypedDict


class ProjectRow(TypedDict, total=False):
    id: int
    name: str
    primary_target: str
    in_scope: str
    out_of_scope: str
    source_code_path: str
    notes: str
    scan_profile: str
    checkpoint_json: str
    status: str
    created_at: str


class DomainRow(TypedDict, total=False):
    id: int
    project_id: int
    domain: str
    ip: str
    cname: str
    records_json: str
    cdn_waf: str
    source: str
    in_scope: int
    created_at: str


class PortRow(TypedDict, total=False):
    id: int
    project_id: int
    host: str
    ip: str
    port: int
    protocol: str
    service: str
    version: str
    banner: str
    source: str
    created_at: str


class HttpServiceRow(TypedDict, total=False):
    id: int
    project_id: int
    url: str
    status_code: int
    title: str
    server: str
    tech_stack: str
    content_length: int
    headers_json: str
    security_headers_json: str
    cookies_json: str
    tls_json: str
    waf: str
    priority_score: int
    source: str
    created_at: str


class EndpointRow(TypedDict, total=False):
    id: int
    project_id: int
    url: str
    method: str
    params_json: str
    category: str
    risk_tags_json: str
    status_code: int
    source: str
    created_at: str


class JsAssetRow(TypedDict, total=False):
    id: int
    project_id: int
    js_url: str
    endpoints_json: str
    params_json: str
    sinks_json: str
    secrets_hints_json: str
    created_at: str


class FindingRow(TypedDict, total=False):
    id: int
    project_id: int
    agent: str
    title: str
    category: str
    severity: str
    cvss_score: float
    cvss_vector: str
    cwe: str
    owasp: str
    asset: str
    evidence: str
    root_cause: str
    remediation: str
    confidence: str
    triage_status: str
    rule_id: str
    qod_score: int
    canonical_host: str
    created_at: str


class BugChainRow(TypedDict, total=False):
    id: int
    project_id: int
    chain_title: str
    severity: str
    cvss_score: float
    nodes_json: str
    attack_scenario: str
    impact: str
    remediation: str
    created_at: str


class TaskLogRow(TypedDict, total=False):
    id: int
    project_id: int
    agent: str
    tool: str
    status: str
    command: str
    summary: str
    created_at: str


BUNDLE_KEYS = frozenset({
    "project", "domains", "ports", "http_services",
    "endpoints", "js_assets", "findings", "bug_chains", "task_logs",
})

FORBIDDEN_HALLUCINATED_KEYS = frozenset({
    "cdn_provider", "ip_address", "tech_stack_json", "params_list",
    "headers_dict", "cookies_list", "sinks_list", "risk_tags_list",
})

SCAN_PROFILES: dict[str, dict[str, object]] = {
    "passive_light": {
        "id": "passive_light",
        "title": "Safe Passive / Light",
        "recon_mode": "subdomains",
        "run_recon": True,
        "run_vuln": True,
        "enable_cli": False,
        "active_dast": False,
        "socket_audit": False,
        "max_origin_ips": 4,
        "port_scan_ips_limit": 0,
        "archive_subdomains_limit": 2,
        "max_deep_hosts": 4,
        "max_bola_endpoints": 0,
        "max_nvt_targets": 0,
        "nvt_timeout_s": 12.0,
        "param_miner_max_endpoints": 0,
    },
    "external_easm": {
        "id": "external_easm",
        "title": "External Domain EASM",
        "recon_mode": "full",
        "run_recon": True,
        "run_vuln": True,
        "enable_cli": True,
        "active_dast": True,
        "socket_audit": True,
        "max_origin_ips": 12,
        "port_scan_ips_limit": 6,
        "archive_subdomains_limit": 5,
        "max_deep_hosts": 16,
        "max_bola_endpoints": 48,
        "max_nvt_targets": 8,
        "nvt_timeout_s": 24.0,
        "param_miner_max_endpoints": 3,
    },
    "internal_lan": {
        "id": "internal_lan",
        "title": "Internal LAN / Lab Subnet",
        "recon_mode": "ports",
        "run_recon": True,
        "run_vuln": True,
        "enable_cli": True,
        "active_dast": True,
        "socket_audit": True,
        "max_origin_ips": 32,
        "port_scan_ips_limit": 16,
        "archive_subdomains_limit": 2,
        "max_deep_hosts": 24,
        "max_bola_endpoints": 64,
        "max_nvt_targets": 12,
        "nvt_timeout_s": 30.0,
        "param_miner_max_endpoints": 4,
    },
    "deep_web_dast": {
        "id": "deep_web_dast",
        "title": "Deep Web, API & Stateful AuthZ",
        "recon_mode": "web_js",
        "run_recon": True,
        "run_vuln": True,
        "enable_cli": True,
        "active_dast": True,
        "socket_audit": False,
        "max_origin_ips": 16,
        "port_scan_ips_limit": 4,
        "archive_subdomains_limit": 10,
        "max_deep_hosts": 32,
        "max_bola_endpoints": 128,
        "max_nvt_targets": 16,
        "nvt_timeout_s": 45.0,
        "param_miner_max_endpoints": 8,
    },
    "credentialed_compliance": {
        "id": "credentialed_compliance",
        "title": "Credentialed LSC, SAST/SCA & 7-Framework Compliance",
        "recon_mode": "full",
        "run_recon": True,
        "run_vuln": True,
        "enable_cli": True,
        "active_dast": False,
        "socket_audit": True,
        "max_origin_ips": 16,
        "port_scan_ips_limit": 8,
        "archive_subdomains_limit": 4,
        "max_deep_hosts": 16,
        "max_bola_endpoints": 32,
        "max_nvt_targets": 4,
        "nvt_timeout_s": 18.0,
        "param_miner_max_endpoints": 0,
    },
    "enterprise_deep": {
        "id": "enterprise_deep",
        "title": "Enterprise Deep Full-Spectrum (49-Native)",
        "recon_mode": "full",
        "run_recon": True,
        "run_vuln": True,
        "enable_cli": True,
        "active_dast": True,
        "socket_audit": True,
        "max_origin_ips": 40,
        "port_scan_ips_limit": 20,
        "archive_subdomains_limit": 25,
        "max_deep_hosts": 60,
        "max_bola_endpoints": 160,
        "max_nvt_targets": 40,
        "nvt_timeout_s": 55.0,
        "param_miner_max_endpoints": 12,
    },
}


def get_scan_profile(profile_id: str | None) -> dict[str, object]:
    key = str(profile_id or "").strip().lower()
    return dict(SCAN_PROFILES.get(key) or SCAN_PROFILES["external_easm"])


def _atomic_write_nofollow_runtime(dst_pf: "Path", raw_bytes: bytes) -> None:
    import os
    import threading
    if dst_pf.is_symlink():
        raise OSError("Refusing symlink target in runtime directory")
    tmp_pf = dst_pf.with_name(f".{dst_pf.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(tmp_pf), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_pf, dst_pf)
    except Exception:
        try:
            if tmp_pf.exists():
                tmp_pf.write_bytes(b"")
        except OSError:
            pass
        raise


def resolve_writable_runtime_dir(base_dir: "os.PathLike[str] | str") -> "Path":
    import os
    from pathlib import Path

    root = Path(base_dir).resolve()
    ws_dir = root / "workspaces"
    if os.access(root, os.W_OK) and not ws_dir.is_symlink() and (not ws_dir.exists() or os.access(ws_dir, os.W_OK)):
        return root

    xdg_base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
    runtime_root = xdg_base / "spectre-recon"
    if runtime_root.is_symlink():
        raise RuntimeError(f"Refusing symlinked runtime directory: {runtime_root}")
    for sub in ("workspaces", "reports", "config"):
        sub_pf = runtime_root / sub
        if sub_pf.is_symlink():
            raise RuntimeError(f"Refusing symlinked runtime subdirectory: {sub_pf}")
        sub_pf.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(sub_pf, 0o700)
        except OSError:
            pass
    src_reg = root / "config" / "tools_registry.yaml"
    dst_reg = runtime_root / "config" / "tools_registry.yaml"
    if src_reg.is_file() and not src_reg.is_symlink() and not dst_reg.is_symlink():
        need_sync = not dst_reg.exists()
        if not need_sync:
            try:
                import yaml as _y_ver
                s_ver = (_y_ver.safe_load(src_reg.read_text(encoding="utf-8")) or {}).get("version")
                d_ver = (_y_ver.safe_load(dst_reg.read_text(encoding="utf-8")) or {}).get("version")
                need_sync = (
                    s_ver != d_ver
                    or src_reg.stat().st_mtime > dst_reg.stat().st_mtime + 1.0
                    or dst_reg.stat().st_size + 512 < src_reg.stat().st_size
                )
            except Exception:
                need_sync = True
        if need_sync:
            try:
                import yaml
                src_bytes = src_reg.read_bytes()
                src_obj = yaml.safe_load(src_bytes.decode("utf-8", errors="ignore")) or {}
                dst_obj = yaml.safe_load(dst_reg.read_text(encoding="utf-8")) if dst_reg.is_file() else {}
                user_toggles = {
                    str(t["id"]): bool(t["enabled"])
                    for t in ((dst_obj or {}).get("tools") or [])
                    if isinstance(t, dict) and t.get("id") and "enabled" in t
                }
                if user_toggles and isinstance(src_obj.get("tools"), list):
                    for st_item in src_obj["tools"]:
                        if isinstance(st_item, dict) and str(st_item.get("id") or "") in user_toggles:
                            st_item["enabled"] = user_toggles[str(st_item["id"])]
                    out_b = yaml.safe_dump(src_obj, sort_keys=False, allow_unicode=True).encode("utf-8")
                    _atomic_write_nofollow_runtime(dst_reg, out_b)
                else:
                    _atomic_write_nofollow_runtime(dst_reg, src_bytes)
            except Exception:
                try:
                    _atomic_write_nofollow_runtime(dst_reg, src_reg.read_bytes())
                except OSError:
                    pass
    return runtime_root


def resolve_default_state_db_path(runtime_dir: "os.PathLike[str] | str") -> "Path":
    import os
    from pathlib import Path

    ws_dir = Path(runtime_dir).resolve() / "workspaces"
    canonical_db = ws_dir / "spectre_state.db"
    legacy_db = ws_dir / "apex_state.db"
    if canonical_db.exists() and not canonical_db.is_symlink():
        return canonical_db
    if (
        legacy_db.is_file()
        and not legacy_db.is_symlink()
        and os.path.getsize(legacy_db) > 0
    ):
        return legacy_db
    return canonical_db


_ASSET_EXTS = frozenset({
    "js", "mjs", "cjs", "jsx", "ts", "tsx", "css", "scss", "less", "map",
    "pdf", "json", "jsonl", "xml", "yaml", "yml", "toml", "ini", "conf",
    "html", "htm", "wasm", "svg", "png", "jpg", "jpeg", "gif", "webp", "ico",
    "woff", "woff2", "ttf", "eot", "otf", "mp4", "mp3", "webm", "m3u8",
    "docx", "xlsx", "pptx", "csv", "txt", "log", "sql", "bak", "gz", "tar",
    "kdbx", "zip", "old", "orig", "hash", "length", "status", "title", "body",
    "header", "headers", "cookie", "cookies", "method", "version", "server",
    "subject", "issuer", "serial", "cipher", "ja3", "mmh3", "sha256", "md5",
    "sha1", "value", "count", "score", "error", "message", "detail", "props",
})
_GENERIC_ROLE_SUBDOMAINS = frozenset({
    "www", "api", "app", "dev", "stage", "staging", "test", "admin", "portal",
    "auth", "sso", "id", "my", "mail", "smtp", "imap", "pop", "vpn", "git",
    "gitlab", "jenkins", "grafana", "harbor", "jira", "cdn", "media", "static",
    "files", "assets", "docs", "status", "metrics", "m", "sub", "sub1", "sub2",
    "c0", "c1", "c2", "c3", "ns", "ns1", "ns2", "ns3",
})
_DOTTED_TECH_PREFIXES = (
    "http.favicon.", "ssl.cert.", "os.path.", "sys.argv.", "urllib.parse.",
    "concurrent.futures.", "socketserver.", "http.server.",
)
_IPV4_CIDR_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?(?![A-Za-z0-9_.-])"
)
_DOM_MASK_RE = re.compile(
    r"([a-zA-Z0-9_-]+)\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|"
    r"([a-zA-Z0-9_-]+)\.(?:uz|com|org|net|ru|me|io|biz|info|one|tv|cc|co|app|dev|ai|xyz|pro|"
    r"online|site|store|tech|cloud|wiki|gg|sh|tm|kz|kg|tj|az|tr|uk|de|fr|nl|eu|local|corp|co\.uk)(?![a-zA-Z0-9_-])",
    re.IGNORECASE,
)


def mask_hosts(text: str) -> str:
    def _sub_ip(m: re.Match[str]) -> str:
        octs = (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))
        if any(o > 255 for o in octs):
            return m.group(0)
        cidr_s = m.group(5)
        if cidr_s is not None:
            return "<CIDR>" if int(cidr_s) <= 32 else f"<IP>/{cidr_s}"
        return "<IP>"

    def _sub_dom(m: re.Match[str]) -> str:
        full_m = m.group(0)
        low_full = full_m.lower()
        if low_full.startswith(_DOTTED_TECH_PREFIXES):
            return full_m
        ext = low_full.rsplit(".", 1)[-1]
        if ext in _ASSET_EXTS:
            return full_m
        parts = low_full.split(".")
        if len(parts) <= 2 or (len(parts) == 3 and parts[1] in ("com", "co", "org", "net", "gov", "edu", "ac") and len(parts[2]) == 2):
            return "<HOST>"
        lbl = parts[0]
        if lbl in _GENERIC_ROLE_SUBDOMAINS:
            return f"{lbl}.<HOST>"
        return "<SUB>.<HOST>"

    s = _IPV4_CIDR_RE.sub(_sub_ip, str(text or ""))
    s = _DOM_MASK_RE.sub(_sub_dom, s)
    return re.sub(r"@[a-zA-Z0-9_]{4,}", "@<HANDLE>", s)


def walk_safe_repo_files(
    root_dir: "os.PathLike[str] | str",
    max_files: int = 240,
    max_bytes: int = 524288,
    skip_dirs: tuple[str, ...] = (
        ".git", "node_modules", "__pycache__", ".venv", "venv",
        ".terraform", "tests", "test", "__tests__", "mocks",
    ),
    match_fn: "Callable[[Path], bool] | None" = None,
) -> list["Path"]:
    """Walks `root_dir` with `followlinks=False`, pruning `.git`/vendor dirs first and rejecting symlinks (`HIGH-11`)."""
    import os
    from pathlib import Path

    import stat as _stat_mod
    if max_files <= 0 or max_bytes < 0:
        return []
    root = Path(root_dir)
    if not root.exists() or root.is_symlink():
        return []
    try:
        root_lst = root.lstat()
    except OSError:
        return []
    if _stat_mod.S_ISLNK(root_lst.st_mode):
        return []
    root_res = root.resolve()
    if not _stat_mod.S_ISDIR(root_lst.st_mode):
        if not _stat_mod.S_ISREG(root_lst.st_mode):
            return []
        if match_fn is not None and not match_fn(root):
            return []
        return [root] if root_lst.st_size <= max_bytes else []
    skip_low = {d.lower() for d in skip_dirs}
    out: list[Path] = []
    for cur_dir, dirs, fnames in os.walk(root, topdown=True, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d.lower() not in skip_low and not (Path(cur_dir) / d).is_symlink()
        )
        for fn in sorted(fnames):
            fp = Path(cur_dir) / fn
            try:
                lst = fp.lstat()
            except OSError:
                continue
            if not _stat_mod.S_ISREG(lst.st_mode) or lst.st_size > max_bytes:
                continue
            if match_fn is not None and not match_fn(fp):
                continue
            try:
                resolved = fp.resolve()
                if not resolved.is_relative_to(root_res):
                    continue
            except OSError:
                continue
            out.append(fp)
            if len(out) >= max_files:
                return out
    return out

