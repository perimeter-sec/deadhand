"""
DEADHAND — Strict Database Schema Contracts & Typed Models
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
    import stat
    import tempfile
    from pathlib import Path

    root = Path(base_dir).resolve()
    ws_dir = root / "workspaces"
    if os.access(root, os.W_OK) and not ws_dir.is_symlink() and (not ws_dir.exists() or os.access(ws_dir, os.W_OK)):
        return root

    def _try_prepare_runtime_root(cand_root: Path, require_owner_uid: bool = False) -> bool:
        if cand_root.is_symlink():
            raise RuntimeError(f"Refusing symlinked runtime directory: {cand_root}")
        try:
            cand_root.mkdir(parents=True, exist_ok=True)
            lst = cand_root.lstat()
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
                return False
            if require_owner_uid and hasattr(os, "getuid") and lst.st_uid != os.getuid():
                return False
            try:
                os.chmod(cand_root, 0o700)
            except OSError:
                pass
            for sub in ("workspaces", "reports", "config"):
                sub_pf = cand_root / sub
                if sub_pf.is_symlink():
                    raise RuntimeError(f"Refusing symlinked runtime subdirectory: {sub_pf}")
                sub_pf.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(sub_pf, 0o700)
                except OSError:
                    pass
                if not os.access(sub_pf, os.W_OK):
                    return False
            probe_pf = cand_root / "workspaces" / ".deadhand_rw_probe"
            _atomic_write_nofollow_runtime(probe_pf, b"ok")
            return True
        except OSError:
            return False

    xdg_base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
    runtime_root = xdg_base / "deadhand"
    if not _try_prepare_runtime_root(runtime_root, require_owner_uid=False):
        uid_tag = str(os.getuid()) if hasattr(os, "getuid") else "user"
        rt_env = os.environ.get("XDG_RUNTIME_DIR") or ""
        fallback_bases = [Path(rt_env)] if rt_env else []
        fallback_bases.append(Path(tempfile.gettempdir()))
        selected: Path | None = None
        for fb_base in fallback_bases:
            cand_fb = fb_base / f"deadhand-runtime-{uid_tag}"
            if _try_prepare_runtime_root(cand_fb, require_owner_uid=True):
                selected = cand_fb
                break
        if selected is None:
            raise RuntimeError("Unable to provision writable runtime directory on read-only filesystem")
        runtime_root = selected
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
    canonical_db = ws_dir / "deadhand_state.db"
    legacy_db = ws_dir / "deadhand_legacy_state.db"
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
        ".git", "node_modules", "vendor", "cargo_vendor", "__pycache__", ".venv", "venv",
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


def _strip_yaml_inline_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_dq and ch == "\\":
            esc = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line.rstrip()


def _split_yaml_kv(text: str) -> tuple[str, bool, str]:
    in_sq = False
    in_dq = False
    esc = False
    depth = 0
    n = len(text)
    for i, ch in enumerate(text):
        if esc:
            esc = False
            continue
        if in_dq and ch == "\\":
            esc = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch in "[{":
                depth += 1
            elif ch in "]}" and depth > 0:
                depth -= 1
            elif ch == ":" and depth == 0 and (i + 1 == n or text[i + 1].isspace()):
                return text[:i].strip(), True, text[i + 1 :].strip()
    return text, False, ""


def _parse_yaml_scalar_stdlib(val: str):
    import json
    import re

    s = val.strip()
    if not s:
        return None
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            return json.loads(s)
        except Exception:
            inner_dq = s[1:-1]
            return (
                inner_dq.replace("\\\\", "\x00")
                .replace('\\"', '"')
                .replace("\\'", "'")
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\x00", "\\")
            )
    if len(s) >= 2 and s[0] == "[" and s[-1] == "]":
        try:
            return json.loads(s)
        except Exception:
            inner = s[1:-1].strip()
            return [_parse_yaml_scalar_stdlib(x) for x in inner.split(",")] if inner else []
    if len(s) >= 2 and s[0] == "{" and s[-1] == "}":
        try:
            return json.loads(s)
        except Exception:
            out_d = {}
            inner = s[1:-1].strip()
            if inner:
                for part in inner.split(","):
                    k_r, ok_c, v_r = _split_yaml_kv(part.strip())
                    if ok_c:
                        out_d[str(_parse_yaml_scalar_stdlib(k_r))] = _parse_yaml_scalar_stdlib(v_r)
            return out_d
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if re.fullmatch(r"[+-]?(?:0|[1-9][0-9]*)", s):
        return int(s)
    if re.fullmatch(r"[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", s):
        return float(s)
    return s


def _stdlib_yaml_load_single(raw_doc: str):
    raw_lines = raw_doc.splitlines()
    total_ln = len(raw_lines)
    idx_ln = [0]

    def _next_token_from(start_i: int) -> tuple[int, int, str] | None:
        i = start_i
        while i < total_ln:
            cleaned = _strip_yaml_inline_comment(raw_lines[i])
            stripped = cleaned.lstrip(" ")
            if stripped and stripped not in ("---", "..."):
                return i, len(cleaned) - len(stripped), stripped
            i += 1
        return None

    def _consume_block(parent_indent: int, style: str) -> str:
        buf: list[str] = []
        blk_indent: int | None = None
        i = idx_ln[0]
        while i < total_ln:
            ln = raw_lines[i]
            sp = ln.lstrip(" ")
            ind = len(ln) - len(sp)
            if not sp:
                buf.append("")
                i += 1
                continue
            if blk_indent is None:
                if ind <= parent_indent:
                    break
                blk_indent = ind
            elif ind < blk_indent:
                break
            buf.append(ln[blk_indent:])
            i += 1
        idx_ln[0] = i
        while buf and buf[-1] == "":
            buf.pop()
        joined = " ".join(x if x else "\n" for x in buf) if style.startswith(">") else "\n".join(buf)
        if style.endswith("-"):
            return joined
        return (joined + "\n") if joined else ""

    def _parse_key(k_raw: str):
        kp = _parse_yaml_scalar_stdlib(k_raw)
        return kp if isinstance(kp, bool) else str(kp if kp is not None else "")

    def _parse_node(min_indent: int):
        tok = _next_token_from(idx_ln[0])
        if tok is None or tok[1] < min_indent:
            return None
        if tok[2] == "-" or tok[2].startswith("- "):
            return _parse_seq(tok[1])
        return _parse_map(tok[1])

    def _parse_map(map_indent: int) -> dict:
        out: dict = {}
        while True:
            tok = _next_token_from(idx_ln[0])
            if tok is None or tok[1] != map_indent or tok[2] == "-" or tok[2].startswith("- "):
                break
            k_raw, has_c, v_raw = _split_yaml_kv(tok[2])
            if not has_c:
                break
            k = _parse_key(k_raw)
            idx_ln[0] = tok[0] + 1
            if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                out[k] = _consume_block(map_indent, v_raw)
            elif v_raw != "":
                out[k] = _parse_yaml_scalar_stdlib(v_raw)
            else:
                ntok = _next_token_from(idx_ln[0])
                if ntok is not None and (
                    ntok[1] > map_indent
                    or (ntok[1] == map_indent and (ntok[2] == "-" or ntok[2].startswith("- ")))
                ):
                    out[k] = _parse_node(ntok[1])
                else:
                    out[k] = None
        return out

    def _parse_seq(seq_indent: int) -> list:
        items: list = []
        while True:
            tok = _next_token_from(idx_ln[0])
            if tok is None or tok[1] != seq_indent or not (tok[2] == "-" or tok[2].startswith("- ")):
                break
            rest_raw = tok[2][1:]
            lead_sp = len(rest_raw) - len(rest_raw.lstrip(" "))
            rest = rest_raw.strip()
            item_col = seq_indent + 1 + max(1, lead_sp)
            idx_ln[0] = tok[0] + 1
            if not rest:
                ntok = _next_token_from(idx_ln[0])
                items.append(_parse_node(ntok[1]) if (ntok is not None and ntok[1] > seq_indent) else None)
            elif rest in ("|", "|-", "|+", ">", ">-", ">+"):
                items.append(_consume_block(seq_indent, rest))
            else:
                k_raw, has_c, v_raw = _split_yaml_kv(rest)
                if has_c:
                    imap: dict = {}
                    k0 = _parse_key(k_raw)
                    if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                        imap[k0] = _consume_block(seq_indent, v_raw)
                    elif v_raw != "":
                        imap[k0] = _parse_yaml_scalar_stdlib(v_raw)
                    else:
                        ntok = _next_token_from(idx_ln[0])
                        if ntok is not None and (
                            ntok[1] > item_col
                            or (ntok[1] == item_col and (ntok[2] == "-" or ntok[2].startswith("- ")))
                        ):
                            imap[k0] = _parse_node(ntok[1])
                        else:
                            imap[k0] = None
                    ntok2 = _next_token_from(idx_ln[0])
                    if ntok2 is not None and ntok2[1] == item_col and not (
                        ntok2[2] == "-" or ntok2[2].startswith("- ")
                    ):
                        imap.update(_parse_map(item_col))
                    items.append(imap)
                else:
                    items.append(_parse_yaml_scalar_stdlib(rest))
        return items

    return _parse_node(0)


def safe_yaml_load_fallback(raw_text: str):
    if not raw_text:
        return None
    try:
        import yaml as _pyyaml  # type: ignore[import-untyped]
    except ImportError:
        _pyyaml = None
    if _pyyaml is not None:
        return _pyyaml.safe_load(raw_text)
    return _stdlib_yaml_load_single(raw_text)


def safe_yaml_load_all_fallback(raw_text: str) -> list:
    if not raw_text:
        return []
    try:
        import yaml as _pyyaml  # type: ignore[import-untyped]
    except ImportError:
        _pyyaml = None
    if _pyyaml is not None:
        return list(_pyyaml.safe_load_all(raw_text))
    import re

    parts = re.split(r"(?m)^---\s*$", raw_text)
    docs = [_stdlib_yaml_load_single(p) for p in parts if p.strip()]
    return [d for d in docs if d is not None]


def release_runtime_memory(db: object = None) -> None:
    """Releases transient scan caches, shrinks SQLite page buffers, and returns freed glibc arenas to OS (<150MB RSS)."""
    import contextlib
    import ctypes
    import gc
    import sys

    if db is not None:
        with contextlib.suppress(Exception):
            bcache = getattr(db, "_bundle_cache", None)
            if isinstance(bcache, dict):
                bcache.clear()
        with contextlib.suppress(Exception):
            lock_obj = getattr(db, "_lock", None)
            conn_obj = getattr(db, "_conn", None)
            if lock_obj is not None and conn_obj is not None:
                with lock_obj:
                    conn_obj.execute("PRAGMA shrink_memory;")
    gc.collect()
    if sys.platform.startswith("linux"):
        with contextlib.suppress(Exception):
            libc = ctypes.CDLL("libc.so.6")
            libc.malloc_trim(0)




