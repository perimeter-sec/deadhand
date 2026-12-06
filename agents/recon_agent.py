import collections, concurrent.futures, contextlib, contextvars, hashlib, ipaddress, os, re
import shlex, shutil, signal, socket, ssl, subprocess, threading, time, urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

import dns.resolver
import requests
import yaml
from bs4 import BeautifulSoup, Comment

from core.database import DatabaseManager
from core.http_engine import _SENSITIVE_AUTH_HEADERS, get_project_js_cache_dir, is_unsafe_redirect_target
from core.scope_guard import ScopeGuard
from agents import (
    active_web_auditor, cli_orchestrator, origin_and_spa, protocol_and_client,
    runtime_and_network, schema_and_iam, surface_prober,
)

urllib3_disable = getattr(requests.packages, "urllib3", None)
if urllib3_disable:
    urllib3_disable.disable_warnings()

_ORIG_SOCKET_GETADDRINFO = getattr(socket, "_spectre_orig_getaddrinfo", socket.getaddrinfo)
_VIRTUAL_HOST_IP_MAP: dict[str, str] = {}
_SCOPED_VHOST_MAPS: dict[str, dict[str, str]] = {}
_ACTIVE_VHOST_SCOPE: contextvars.ContextVar[str] = contextvars.ContextVar("spectre_vhost_scope", default="default")
_VHOST_MAP_LOCK = threading.RLock()

def set_virtual_host_scope(scope_id: str = "default") -> contextvars.Token:
    return _ACTIVE_VHOST_SCOPE.set(str(scope_id or "default"))

def register_virtual_host_ip(host: str, ip_addr: str, scope_id: str | None = None) -> None:
    h_clean, ip_clean = (host or "").strip().lower().strip("[]"), (ip_addr or "").strip().strip("[]")
    if h_clean and ip_clean and h_clean != ip_clean:
        with _VHOST_MAP_LOCK:
            _SCOPED_VHOST_MAPS.setdefault(str(scope_id or _ACTIVE_VHOST_SCOPE.get() or "default"), {})[h_clean] = ip_clean
            _VIRTUAL_HOST_IP_MAP[h_clean] = ip_clean

def clear_virtual_host_ip_map(scope_id: str | None = None) -> None:
    with _VHOST_MAP_LOCK:
        if scope_id:
            _SCOPED_VHOST_MAPS.pop(str(scope_id), None)
        else:
            _SCOPED_VHOST_MAPS.clear()
            _VIRTUAL_HOST_IP_MAP.clear()

def _lookup_scoped_vhost_ip(h_key: str) -> str:
    if not h_key:
        return ""
    with _VHOST_MAP_LOCK:
        s_map = _SCOPED_VHOST_MAPS.get(_ACTIVE_VHOST_SCOPE.get())
        return s_map[h_key] if (s_map and h_key in s_map) else _VIRTUAL_HOST_IP_MAP.get(h_key, "")

def _spectre_vhost_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    h_key = (host.decode("utf-8", errors="ignore") if isinstance(host, bytes) else str(host or "")).strip().lower().strip("[]")
    mapped_ip = _lookup_scoped_vhost_ip(h_key)
    if mapped_ip and mapped_ip != h_key:
        is_v6 = ":" in mapped_ip
        if family == 0 or (family == socket.AF_INET and not is_v6) or (family == socket.AF_INET6 and is_v6):
            with contextlib.suppress(socket.gaierror):
                return _ORIG_SOCKET_GETADDRINFO(mapped_ip, port, family, type, proto, flags)
    try:
        return _ORIG_SOCKET_GETADDRINFO(host, port, family, type, proto, flags)
    except socket.gaierror:
        fallback_ip = _lookup_scoped_vhost_ip(h_key)
        if fallback_ip and fallback_ip != h_key:
            return _ORIG_SOCKET_GETADDRINFO(fallback_ip, port, 0, type, proto, flags)
        raise


if not hasattr(socket, "_spectre_orig_getaddrinfo"):
    socket._spectre_orig_getaddrinfo = _ORIG_SOCKET_GETADDRINFO
    socket.getaddrinfo = _spectre_vhost_getaddrinfo


class ReconSuperAgent:
    """
    Phase 1 Engine: Autonomous Reconnaissance & Attack Surface Mapper.
    YAML Registry dagi barcha CLI vositalarni va ichki (built-in) razvedka
    modullarini 6 bosqichda boshqaradi va natijalarni SQLite Asset Graph ga yozadi.
    """

    EXTRA_PATHS = [
        str(Path.home() / "go" / "bin"),
        str(Path.home() / ".local" / "bin"),
        "/snap/bin",
        "/usr/local/bin",
        "/usr/bin",
    ]

    COMMON_SUBDOMAINS = [
        "www", "api", "dev", "staging", "stage", "test", "admin", "adm", "portal",
        "mail", "webmail", "smtp", "pop", "imap", "vpn", "auth", "sso", "id",
        "beta", "cdn", "static", "media", "files", "storage", "s3", "minio",
        "docs", "doc", "app", "my", "cabinet", "client", "dashboard", "cp", "panel",
        "internal", "intranet", "git", "gitlab", "jenkins", "ci", "grafana",
        "kibana", "prometheus", "zabbix", "status", "monitor", "m", "mobile", "old",
        "new", "v1", "v2", "back", "backend", "cms", "crm", "erp", "pay",
        "billing", "live", "stream", "tv", "radio", "news", "press", "db",
        "lms", "cctv", "reg", "student", "jurnal", "kpi", "syllabus", "hemis",
        "library", "exam", "qabul", "edu", "conference", "verify", "check", "chat",
    ]

    API_DOC_PATHS = [
        "/robots.txt", "/sitemap.xml", "/swagger.json", "/openapi.json",
        "/v1/api-docs", "/v2/api-docs", "/v3/api-docs", "/api/swagger.json",
        "/api-docs", "/swagger-ui.html", "/graphql", "/api/graphql",
        "/.well-known/security.txt", "/.well-known/openid-configuration",
        "/.env", "/.git/HEAD", "/.git/config", "/config.json", "/config.js",
        "/env.js", "/settings.json", "/phpinfo.php", "/server-status",
        "/nginx_status", "/actuator", "/actuator/health", "/actuator/env",
        "/wp-json/wp/v2/users", "/wp-login.php", "/_debugbar", "/telescope",
        "/crossdomain.xml", "/admin", "/api", "/api/v1", "/backup.zip"
    ]

    STANDARD_PORT_SERVICES = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 26: "smtp-alt", 53: "domain", 80: "http",
        110: "pop3", 125: "smtp-relay", 143: "imap", 443: "https", 445: "microsoft-ds", 465: "smtps",
        587: "submission", 993: "imaps", 995: "pop3s", 1022: "ssh-alt", 1500: "ispmanager",
        2082: "cpanel", 2083: "cpanel-ssl", 2086: "whm", 2087: "whm-ssl", 2095: "webmail", 2096: "webmail-ssl",
        3000: "http-alt", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 6379: "redis",
        8000: "http-alt", 8001: "http-alt", 8006: "proxmox", 8080: "http-proxy", 8443: "https-alt",
        8888: "http-alt", 9000: "http-alt", 9200: "elasticsearch",
    }

    def __init__(self, db: DatabaseManager, registry_path: str | Path | None = None):
        self.db = db
        default_reg = Path(__file__).resolve().parent.parent / "config" / "tools_registry.yaml"
        self.registry_path = Path(registry_path) if registry_path else default_reg
        self.session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=30, pool_maxsize=30)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        })
        self.osint_session = requests.Session()
        osint_adapter = requests.adapters.HTTPAdapter(pool_connections=16, pool_maxsize=16)
        self.osint_session.mount("https://", osint_adapter)
        self.osint_session.mount("http://", osint_adapter)
        self.osint_session.headers.update({
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        })
        self._active_scope: ScopeGuard | None = None
        self._http_get_cache: collections.OrderedDict[tuple[str, bool], object] = collections.OrderedDict()
        self._cache_lock = threading.Lock()
        self._probe_tls = threading.local()
        self._host_fail_counts: dict[str, int] = {}
        self._dead_hosts: set[str] = set()
        self._host_to_ip: dict[str, str] = {}
        self._seen_ext_redirects: set[tuple[int, str]] = set()
        self._ran_apex_suites: dict[int, set[str]] = {}
        self._apex_suite_lock = threading.Lock()
        self._seen_js_by_proj: dict[int, set[str]] = {}
        self._web_posture_cache: dict[tuple[int, str], dict] = {}
        self.session._web_posture_cache = self._web_posture_cache
        _orig_get = self.session.get
        _orig_post = self.session.post
        _orig_head = self.session.head
        _orig_options = self.session.options
        _orig_prepare = self.session.prepare_request
        self._raw_session_get = _orig_get

        def _guarded_prepare(request):
            prep = _orig_prepare(request)
            if getattr(self._probe_tls, "strip_auth", False):
                for hk in list(prep.headers.keys()):
                    if hk.lower() in _SENSITIVE_AUTH_HEADERS or hk.lower() == "cookie":
                        prep.headers.pop(hk, None)
            return prep

        _guarded_prepare._spectre_unpatched = True
        self.session.prepare_request = _guarded_prepare

        def _guard_call(fn, url, **kwargs):
            want_redirects = bool(kwargs.pop("allow_redirects", True))
            cur_url = str(url)
            cur_fn = fn
            init_p = urllib.parse.urlparse(cur_url)
            init_orig = f"{init_p.scheme}://{init_p.netloc}".lower() if init_p.netloc else ""
            max_hops = 4 if want_redirects else 0

            for hop in range(max_hops + 1):
                h_extracted = ScopeGuard.extract_host(cur_url)
                if not h_extracted:
                    raise requests.exceptions.InvalidURL(f"Blocked malformed URL: {cur_url}")
                p_u = urllib.parse.urlparse(cur_url)
                if (p_u.scheme or "").lower() not in ("http", "https"):
                    raise requests.exceptions.InvalidURL(f"Blocked unsupported scheme: {cur_url}")
                h_only = h_extracted.lower()
                if hop == 0:
                    px_on = bool(self.session.proxies)
                    sc_cur = self._active_scope
                    has_explicit_in_scope = sc_cur is not None and bool(sc_cur.in_scope)
                    try:
                        hop0_ips = [ipaddress.ip_address(h_only)]
                    except ValueError:
                        if h_only in ("localhost", "metadata.google.internal", "metadata", "instance-data") or h_only.endswith((".localhost", ".internal")):
                            if not (has_explicit_in_scope and sc_cur.is_in_scope(cur_url)[0]):
                                raise requests.exceptions.InvalidURL(f"Blocked internal/metadata host: {cur_url}")
                        hop0_ips = [] if px_on else (sc_cur or ScopeGuard("", ""))._resolve_host_ips(h_only)
                    for ip0 in hop0_ips:
                        if ip0.is_loopback or ip0.is_link_local or ip0.is_multicast or ip0.is_unspecified:
                            explicit_ok = has_explicit_in_scope and (
                                sc_cur.is_in_scope(str(ip0))[0]
                                or (ip0.is_loopback and h_only == "localhost" and sc_cur.is_in_scope(cur_url)[0])
                            )
                            if not explicit_ok:
                                raise requests.exceptions.InvalidURL(f"Blocked loopback/link-local/metadata IP ({ip0}): {cur_url}")
                h_key = f"{p_u.scheme}://{p_u.netloc}".lower() if p_u.netloc else h_only
                ip_key = self._host_to_ip.get(h_only, "")
                with self._cache_lock:
                    if h_key and (h_key in self._dead_hosts or h_only in self._dead_hosts or (ip_key and ip_key in self._dead_hosts)):
                        raise requests.exceptions.ConnectTimeout(f"Circuit-Breaker: {h_key} unreachable")

                hop_kw = dict(kwargs)
                hop_kw["allow_redirects"] = False
                need_strip_auth = (hop > 0 and h_key != init_orig) or (
                    self._active_scope is not None
                    and bool(self._active_scope.in_scope)
                    and not self._active_scope.is_in_scope(cur_url)[0]
                )
                if need_strip_auth:
                    hop_kw.pop("cookies", None)
                    merged_h = dict(self.session.headers)
                    if isinstance(hop_kw.get("headers"), dict):
                        merged_h.update(hop_kw["headers"])
                    for hk in list(merged_h.keys()):
                        if hk.lower() in _SENSITIVE_AUTH_HEADERS or hk.lower() == "cookie":
                            merged_h[hk] = None
                    hop_kw["headers"] = merged_h

                caller_stream = bool(hop_kw.get("stream", False))
                use_cap = (cur_fn is _orig_get) and not caller_stream and hasattr(_orig_get, "__call__")
                if use_cap:
                    hop_kw["stream"] = True
                try:
                    self._probe_tls.strip_auth = need_strip_auth
                    try:
                        resp = cur_fn(cur_url, **hop_kw)
                    finally:
                        self._probe_tls.strip_auth = False
                    status_c = getattr(resp, "status_code", 200)
                    loc_hdr = (getattr(resp, "headers", {}) or {}).get("Location", "")
                    if use_cap and hasattr(resp, "iter_content"):
                        path_l = (p_u.path or "").lower()
                        cap_b = 1800000 if path_l.endswith((".js", ".map", ".json", ".wasm", ".xml")) else 655360
                        if status_c in (204, 301, 302, 303, 304, 307, 308):
                            resp.close()
                            resp._content = b""
                        else:
                            buf = bytearray()
                            t_s = time.monotonic()
                            try:
                                for chunk in resp.iter_content(chunk_size=16384):
                                    if not chunk:
                                        break
                                    buf.extend(chunk)
                                    if len(buf) >= cap_b or (time.monotonic() - t_s) > 7.5:
                                        break
                            finally:
                                resp.close()
                            resp._content = bytes(buf[:cap_b])
                    if h_key:
                        with self._cache_lock:
                            self._host_fail_counts[h_key] = 0
                    if status_c in (429, 503):
                        ra_h = (getattr(resp, "headers", {}) or {}).get("Retry-After", "")
                        time.sleep(min(float(ra_h) if str(ra_h).isdigit() else 1.0, 2.5))
                    if want_redirects and status_c in (301, 302, 303, 307, 308) and loc_hdr and hop < max_hops:
                        nxt_url = urllib.parse.urljoin(cur_url, loc_hdr)
                        if is_unsafe_redirect_target(nxt_url, self._active_scope, proxy_active=bool(self.session.proxies)):
                            return resp
                        if status_c in (301, 302, 303) and cur_fn is _orig_post:
                            cur_fn = _orig_get
                            kwargs.pop("data", None)
                            kwargs.pop("json", None)
                        cur_url = nxt_url
                        continue
                    return resp
                except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError, requests.exceptions.ReadTimeout):
                    if h_key:
                        with self._cache_lock:
                            cnt = self._host_fail_counts.get(h_key, 0) + 1
                            self._host_fail_counts[h_key] = cnt
                            if cnt >= 4:
                                self._dead_hosts.add(h_key)
                    raise
            raise requests.exceptions.TooManyRedirects(f"Redirect limit exceeded: {url}")

        def _cached_session_get(url, **kwargs):
            bypass_cache = bool(kwargs.pop("_bypass_cache", False))
            if not bypass_cache and not kwargs.get("headers") and not kwargs.get("stream") and not kwargs.get("params"):
                ckey = (str(url), bool(kwargs.get("allow_redirects", True)))
                with self._cache_lock:
                    if ckey in self._http_get_cache:
                        self._http_get_cache.move_to_end(ckey)
                        return self._http_get_cache[ckey]
                resp = _guard_call(_orig_get, url, **kwargs)
                if not resp.encoding or resp.encoding.lower() == "iso-8859-1":
                    resp.encoding = "utf-8"
                if (resp.status_code == 200 and len(resp.content) < 1800000) or (resp.status_code == 404 and len(resp.content) < 65536):
                    with self._cache_lock:
                        self._http_get_cache[ckey] = resp
                        self._http_get_cache.move_to_end(ckey)
                        while len(self._http_get_cache) > 1200:
                            self._http_get_cache.popitem(last=False)
                return resp
            resp = _guard_call(_orig_get, url, **kwargs)
            if not kwargs.get("stream") and (not resp.encoding or resp.encoding.lower() == "iso-8859-1"):
                resp.encoding = "utf-8"
            return resp

        def _guarded_post(url, **kw):
            return _guard_call(_orig_post, url, **kw)

        def _guarded_head(url, **kw):
            return _guard_call(_orig_head, url, **kw)

        def _guarded_options(url, **kw):
            return _guard_call(_orig_options, url, **kw)

        _cached_session_get._spectre_unpatched = True
        _guarded_post._spectre_unpatched = True
        _guarded_head._spectre_unpatched = True
        _guarded_options._spectre_unpatched = True
        self.session.get = _cached_session_get
        self.session.post = _guarded_post
        self.session.head = _guarded_head
        self.session.options = _guarded_options
        self.active_procs: dict[int, list[subprocess.Popen]] = {}
        self._proc_lock = threading.Lock()
        self.abort_flags: set[int] = set()
        self.cancel_events: dict[int, threading.Event] = {}

    def _is_aborted(self, project_id: int) -> bool:
        if project_id in self.abort_flags:
            return True
        ev = self.cancel_events.get(project_id)
        return bool(ev is not None and ev.is_set())

    def abort_project(self, project_id: int, log_fn=None):
        self.abort_flags.add(project_id)
        ev = self.cancel_events.get(project_id)
        if ev is not None:
            ev.set()
        with self._proc_lock:
            procs = list(self.active_procs.pop(project_id, []))
        for p in procs:
            if p.poll() is not None:
                continue
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        if log_fn:
            log_fn("[ABORT] Barcha faol razvedka jarayonlari foydalanuvchi tomonidan to'xtatildi.")


    def _find_binary(self, binary_name: str) -> str | None:
        if binary_name == "builtin":
            return "builtin"
        found = shutil.which(binary_name)
        if found:
            return found
        for p in self.EXTRA_PATHS:
            candidate = Path(p) / binary_name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        return None

    def get_tools_status(self) -> list[dict]:
        if not self.registry_path.exists():
            return []
        data = yaml.safe_load(self.registry_path.read_text(encoding="utf-8")) or {}
        tools = data.get("tools", [])
        result = []
        for t in tools:
            bin_path = self._find_binary(t.get("binary", ""))
            t_copy = dict(t)
            t_copy["installed"] = bin_path is not None
            t_copy["resolved_path"] = bin_path or "Not Installed"
            result.append(t_copy)
        return result

    def save_custom_tool(self, tool_data: dict):
        data = yaml.safe_load(self.registry_path.read_text(encoding="utf-8")) or {"version": "2.0", "tools": []}
        tools = [t for t in data.get("tools", []) if t.get("id") != tool_data.get("id")]
        tools.append(tool_data)
        data["tools"] = tools
        self.registry_path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")

    def toggle_tool(self, tool_id: str, enabled: bool):
        data = yaml.safe_load(self.registry_path.read_text(encoding="utf-8")) or {}
        for t in data.get("tools", []):
            if t.get("id") == tool_id:
                t["enabled"] = bool(enabled)
        self.registry_path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")

    def _run_cli(self, cmd: str | list[str], log_fn, timeout: int = 45, project_id: int = 0) -> str:
        if self._is_aborted(project_id):
            return ""
        env = os.environ.copy()
        env["PATH"] = ":".join(self.EXTRA_PATHS) + ":" + env.get("PATH", "")
        sess_px = getattr(self.session, "proxies", None) or {}
        prx_env = str(sess_px.get("https") or sess_px.get("http") or "").strip() if isinstance(sess_px, dict) else ""
        if prx_env:
            for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                env[pk] = prx_env
        disp_cmd = " ".join(shlex.quote(x) for x in cmd) if isinstance(cmd, list) else cmd
        log_fn(f"[CMD] $ {disp_cmd}")
        proc: subprocess.Popen | None = None
        timed_out = False

        if isinstance(cmd, list):
            popen_arg: str | list[str] = [str(x) for x in cmd]
            use_shell = False
        elif not re.search(r"[|&;<>()$`]", cmd):
            try:
                popen_arg = shlex.split(cmd)
                use_shell = False
            except ValueError:
                popen_arg = cmd
                use_shell = True
        else:
            popen_arg = cmd
            use_shell = True

        def _watchdog_kill():
            nonlocal timed_out
            timed_out = True
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

        timer = threading.Timer(timeout, _watchdog_kill)
        timer.daemon = True
        try:
            proc = subprocess.Popen(
                popen_arg,
                shell=use_shell,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
                start_new_session=True,
            )
            timer.start()
            if project_id:
                with self._proc_lock:
                    self.active_procs.setdefault(project_id, []).append(proc)
            output_lines = []
            if proc.stdout:
                for line in proc.stdout:
                    if self._is_aborted(project_id) or timed_out:
                        break
                    clean_line = line.rstrip()
                    if clean_line:
                        output_lines.append(clean_line)
                        if len(output_lines) <= 45:
                            log_fn(f"  │ {clean_line[:160]}")
            proc.wait(timeout=3)
            if timed_out:
                log_fn(f"[WARN] Command timeout ({timeout}s), davom etilmoqda: {disp_cmd}")
            return "\n".join(output_lines)
        except Exception as e:
            if not timed_out:
                log_fn(f"[WARN] CLI yakunlandi: {e}")
            return ""
        finally:
            timer.cancel()
            if proc is not None:
                if project_id:
                    with self._proc_lock:
                        plist = self.active_procs.get(project_id)
                        if plist and proc in plist:
                            plist.remove(proc)
                if proc.poll() is None:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    try:
                        proc.wait(timeout=1)
                    except Exception:
                        pass

    # --- STAGE 1: MULTI-SOURCE PASSIVE OSINT & DNS ---
    def _stage1_crtsh(self, project_id: int, domain: str, scope: ScopeGuard, log_fn):
        from agents import recon_stage12_native
        recon_stage12_native.run_passive_osint_mesh(self, project_id, domain, scope, log_fn)

    def _stage1_dns_enum(self, project_id: int, base_domain: str, scope: ScopeGuard, log_fn, only_unresolved: bool = False):
        from agents import recon_stage12_native
        apex_domain = ScopeGuard.extract_apex_domain(base_domain)
        existing = self.db.get_project_bundle(project_id).get("domains", [])
        if only_unresolved:
            candidates = {d["domain"] for d in existing if not d.get("ip") and not d.get("cname")}
            if not candidates:
                return
            recon_stage12_native.run_native_go_stage1_dns(
                self, project_id, base_domain, scope, log_fn,
                max_wordlist_items=0, extra_candidates=candidates, only_unresolved=True,
            )
        else:
            candidates = {base_domain, apex_domain}
            for prefix in self.COMMON_SUBDOMAINS:
                candidates.add(f"{prefix}.{apex_domain}")
            for reg_p in (
                "1c", "bitrix", "edo", "hr", "jira", "confluence", "payme", "click", "uzum",
                "accounts", "svc", "vod", "upload", "open", "reja", "zakovat", "fikr",
                "cabinet", "lex", "norma", "ijro", "edo-db", "minio", "keycloak", "sso", "id",
            ):
                candidates.add(f"{reg_p}.{apex_domain}")
            log_fn(f"[Stage 1] Go Native DNS yadrosi orqali {apex_domain} (SecLists 1200 + Regional) parallel tekshiruvi...")
            recon_stage12_native.run_native_go_stage1_dns(
                self, project_id, base_domain, scope, log_fn,
                max_wordlist_items=1200, extra_candidates=candidates, only_unresolved=False,
            )

        # Prune 100% dead NXDOMAIN passive OSINT noise while preserving TLS SAN / VHost / PTR discoveries
        with self.db._lock, self.db._get_conn() as conn:
            conn.execute(
                "DELETE FROM domains WHERE project_id = ? AND ip = '' AND cname = '' "
                "AND (records_json = '{}' OR records_json = '') "
                "AND source NOT IN ('go_vhost_sni', 'go_tls_san', 'go_ptr', 'tls_san', 'vhost_fuzz', 'seed') "
                "AND domain NOT IN (?, ?)",
                (project_id, base_domain, apex_domain),
            )

        if only_unresolved:
            return

        # Smart Subdomain Permutation Pass + Recursive 3rd-Level Sub-Zone Discovery
        all_dom_rows = self.db.get_project_bundle(project_id).get("domains", [])
        active_subs = [d["domain"] for d in all_dom_rows if d.get("ip") and d["domain"] != apex_domain]
        perm_candidates = set()
        subzones = set()

        for d in all_dom_rows:
            dn = d["domain"]
            if dn.endswith("." + apex_domain):
                rel = dn[: -(len(apex_domain) + 1)]
                parts = rel.split(".")
                if len(parts) >= 2 and parts[-1] not in ("www", "mail", "ns", "ns1", "ns2"):
                    subzones.add(f"{parts[-1]}.{apex_domain}")

        for sz in sorted(subzones)[:15]:
            perm_candidates.add(sz)
            for sz_pref in ("www", "api", "admin", "my", "portal", "mail", "dev", "auth"):
                perm_candidates.add(f"{sz_pref}.{sz}")

        for sub in active_subs[:25]:
            prefix = sub.replace("." + apex_domain, "").split(".")[0]
            if prefix and prefix not in ("www", "mail", "ns1", "ns2"):
                for mut in (
                    f"{prefix}-dev", f"{prefix}-stage", f"{prefix}-test", f"{prefix}-prod",
                    f"{prefix}-api", f"{prefix}-ip", f"{prefix}-admin", f"{prefix}-v2",
                    f"dev-{prefix}", f"api-{prefix}", f"admin-{prefix}", f"old-{prefix}",
                ):
                    perm_candidates.add(f"{mut}.{apex_domain}")

        existing_set = {d["domain"] for d in all_dom_rows}
        perm_candidates -= existing_set
        if perm_candidates:
            log_fn(f"[SPECTRE Smart Mutator & Sub-Zone Engine] {len(perm_candidates)} ta mutatsiya va 3-darajali sub-zonalar ({len(subzones)} sub-zones) tekshirilmoqda...")
            recon_stage12_native.run_native_go_stage1_dns(
                self, project_id, base_domain, scope, log_fn,
                max_wordlist_items=0, extra_candidates=perm_candidates, only_unresolved=True,
            )
        self.db.log_task(project_id, "SPECTRE-Recon", "dns_enum_builtin", "COMPLETED", f"deep_dns {apex_domain}", f"Checked {len(candidates)} candidates & {len(perm_candidates)} permutations")


    def _stage2_shodan_internetdb(self, project_id: int, scope: ScopeGuard, log_fn):
        domains = self.db.get_project_bundle(project_id).get("domains", [])
        ip_to_hosts: dict[str, list[str]] = {}
        cf_prefixes = ("104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "172.64.", "172.67.", "188.114.")
        cdn_names = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva")
        for d in domains:
            ip = d.get("ip", "").strip()
            cdn_val = str(d.get("cdn_waf", "")).lower()
            if not ip or ip.startswith(cf_prefixes) or any(c in cdn_val for c in cdn_names):
                continue
            try:
                if not ipaddress.ip_address(ip).is_global:
                    continue
            except ValueError:
                continue
            ip_to_hosts.setdefault(ip, []).append(d["domain"])

        if not ip_to_hosts:
            return
        log_fn(f"[SPECTRE Stage 2] Shodan InternetDB orqali {len(ip_to_hosts)} ta noyob IP (portlar, CPE va CVE) parallel tekshirilmoqda...")

        def _host_rank(h_name: str) -> int:
            if h_name.startswith(("ns1.", "ns2.", "ns.", "www.ns")):
                return 0
            if any(k in h_name.split(".")[0] for k in ("api", "admin", "my", "id", "auth", "sso", "portal")):
                return 2
            return 1

        def _query_one_ip(item: tuple[str, list[str]]):
            ip, hosts = item
            try:
                r = self.osint_session.get(f"https://internetdb.shodan.io/{urllib.parse.quote(ip, safe=':')}", timeout=7)
                if r.status_code != 200:
                    return
                data = r.json()
                ports = data.get("ports", [])
                cpes = data.get("cpes", [])
                vulns = data.get("vulns", [])
                hostnames = data.get("hostnames", [])
                sorted_h = sorted(hosts, key=lambda x: (-_host_rank(x), len(x)))
                primary_h = sorted_h[0]
                web_port_set = {80, 443, 1500, 2082, 2083, 2086, 2087, 2095, 2096, 3000, 8000, 8001, 8006, 8080, 8443, 8888, 9000}
                for p in ports:
                    p_int = int(p)
                    svc_lbl = self.STANDARD_PORT_SERVICES.get(p_int, "shodan-port")
                    matched_cpes = []
                    for c_str in cpes:
                        cl = c_str.lower()
                        if p_int == 21 and any(k in cl for k in ("ftpd", "vsftpd", "proftpd", "filezilla")):
                            matched_cpes.append(c_str)
                        elif p_int in (22, 1022) and "ssh" in cl:
                            matched_cpes.append(c_str)
                        elif p_int == 3306 and any(k in cl for k in ("mysql", "mariadb")):
                            matched_cpes.append(c_str)
                        elif p_int in web_port_set and any(k in cl for k in ("nginx", "apache", "litespeed", "openresty", "iis", "caddy", "php")):
                            matched_cpes.append(c_str)
                    self.db.upsert_port(project_id, primary_h, p_int, "tcp", ip=ip, service=svc_lbl, version=", ".join(matched_cpes[:2]), source="shodan_internetdb")
                for hn in hostnames:
                    if scope.is_in_scope(hn)[0]:
                        self.db.upsert_domain(project_id, hn, ip=ip, source="shodan_rdns")
                if vulns:
                    self.db.upsert_finding(
                        project_id, "SPECTRE-Recon", f"Passive Host IP CVE Inventory on {ip} ({len(vulns)} Advisories)",
                        "Vulnerable Components (CVE)", "Medium", 6.5, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
                        "CWE-1104", "A06:2021 - Vulnerable and Outdated Components", f"{primary_h} ({ip})",
                        f"CVEs: {', '.join(vulns[:10])} | CPEs: {', '.join(cpes[:4])}",
                        "Shodan InternetDB passiv indeksiga ko'ra ushbu IP dagi xizmat versiyalarida ehtimoliy CVE yozuvlari qayd etilgan (jonli xizmat banneri bilan solishtirish tavsiya etiladi).",
                        "Servis versiyalarini tekshiring, xavfsizlik yamoqlarini o'rnating va keraksiz tashqi portlarni Firewall orqali cheklang.",
                        confidence="Manual-Review (QoD: 60% [Passive Shodan Cache])",
                    )
                log_fn(f"  [+] Shodan InternetDB ({ip} -> {primary_h}): Ports={ports} | CPEs={len(cpes)} | CVEs={len(vulns)}")
            except Exception:
                pass

        ex_sh = concurrent.futures.ThreadPoolExecutor(max_workers=10)
        futs_sh = [ex_sh.submit(_query_one_ip, item) for item in list(ip_to_hosts.items())[:40]]
        concurrent.futures.wait(futs_sh, timeout=18)
        ex_sh.shutdown(wait=False, cancel_futures=True)

    # --- STAGE 2: NETWORK, PORT & TLS ---
    def _stage2_tls_inspect(self, project_id: int, host: str, scope: ScopeGuard, log_fn, tls_port: int | None = None, single_host_only: bool = False) -> dict:
        tls_info = {}
        sans = []
        port_num = int(tls_port) if tls_port else 443
        host_kind = str(ScopeGuard.classify_target(host).get("kind") or "domain")
        sni_val = host if host_kind == "domain" else None
        with _VHOST_MAP_LOCK:
            mapped_ip = _VIRTUAL_HOST_IP_MAP.get(host.lower(), "")
        if not mapped_ip:
            with self._cache_lock:
                mapped_ip = self._host_to_ip.get(host.lower(), "")
        origin_ip_hint = host if host_kind == "ip" else mapped_ip
        sess_px = getattr(self.session, "proxies", None) or {}
        proxy_u = str(sess_px.get("https") or sess_px.get("http") or "").strip() if isinstance(sess_px, dict) else ""
        dial_host = origin_ip_hint or host
        if proxy_u:
            try:
                from core.native_bridge import fast_go_recon_dns
                go_dial = f"{ScopeGuard.format_url_host(dial_host)}:{port_num}"
                go_tls = fast_go_recon_dns(
                    {
                        "apex_domain": "",
                        "known_ips": [go_dial],
                        "sni_host": sni_val or "",
                        "proxy_url": proxy_u,
                        "enable_tls_inspect": True,
                        "timeout_ms": 2200,
                    },
                    timeout_s=6.0,
                )
                for nd_t in go_tls.get("resolved_domains") or []:
                    tc = nd_t.get("tls_cert") or {}
                    if tc:
                        tls_info["version"] = "TLS (Proxy-Inspected)"
                        tls_info["issuer"] = tc.get("issuer_cn", "")
                        tls_info["notAfter"] = tc.get("not_after", "")
                        sans = list(tc.get("sans") or [])
                        break
            except Exception:
                return tls_info
        else:
            try:
                ctx = ssl.create_default_context()
                if not sni_val:
                    ctx.check_hostname = False
                with socket.create_connection((dial_host, port_num), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=sni_val) as ssock:
                        cert = ssock.getpeercert()
                        tls_info["version"] = ssock.version()
                        tls_info["cipher"] = ssock.cipher()[0] if ssock.cipher() else ""
                        tls_info["notAfter"] = cert.get("notAfter", "")
                        issuer_dict = {k: v for tup in cert.get("issuer", ()) for k, v in tup}
                        tls_info["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or ""
                        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
            except ssl.SSLCertVerificationError:
                try:
                    from core.native_bridge import fast_go_recon_dns
                    go_dial = f"{ScopeGuard.format_url_host(dial_host)}:{port_num}"
                    go_tls = fast_go_recon_dns(
                        {
                            "apex_domain": "",
                            "known_ips": [go_dial],
                            "sni_host": sni_val or "",
                            "enable_tls_inspect": True,
                            "timeout_ms": 1800,
                        },
                        timeout_s=5.0,
                    )
                    for nd_t in go_tls.get("resolved_domains") or []:
                        tc = nd_t.get("tls_cert") or {}
                        if tc:
                            tls_info["version"] = tls_info.get("version") or "TLS (Self-Signed/Unverified)"
                            tls_info["issuer"] = tc.get("issuer_cn", "")
                            tls_info["notAfter"] = tc.get("not_after", "")
                            sans = list(tc.get("sans") or [])
                            break
                except Exception:
                    pass
                try:
                    ctx_u = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx_u.check_hostname = False
                    ctx_u.verify_mode = ssl.CERT_NONE
                    with socket.create_connection((dial_host, port_num), timeout=5) as sock:
                        with ctx_u.wrap_socket(sock, server_hostname=sni_val) as ssock:
                            tls_info["version"] = ssock.version() or tls_info.get("version", "")
                            tls_info["cipher"] = ssock.cipher()[0] if ssock.cipher() else ""
                except Exception:
                    pass
            except Exception:
                return tls_info

        if tls_info.get("version"):
            tls_info["san_count"] = len(sans)
            from agents import recon_stage12_native
            can_bind_ip = bool(origin_ip_hint and not recon_stage12_native.classify_ip_cdn_offline(origin_ip_hint, ""))
            for san in sans:
                clean_san = san.lower().lstrip("*.")
                if clean_san and scope.is_in_scope(clean_san)[0]:
                    if can_bind_ip:
                        register_virtual_host_ip(clean_san, origin_ip_hint)
                        with self._cache_lock:
                            self._host_to_ip.setdefault(clean_san, origin_ip_hint)
                    self.db.upsert_domain(
                        project_id,
                        clean_san,
                        ip=origin_ip_hint if can_bind_ip else "",
                        records={"tls_san_origin": origin_ip_hint or host},
                        source="tls_san",
                    )
            self.db.upsert_port(project_id, host, port_num, "tcp", service="https", version=tls_info.get("version", ""), source="tls_inspector")
            log_fn(f"  [+] TLS {host}:{port_num}: {tls_info.get('version')} | Cipher: {tls_info.get('cipher')} | SANs: {len(sans)}")

        if single_host_only:
            return tls_info

        # Multi-Host Parallel TLS X.509 SAN Sweep across top discovered subdomains
        dom_rows = self.db.get_project_bundle(project_id).get("domains", [])
        known_dom_set = {d["domain"] for d in dom_rows}
        sub_ip_lookup = {d["domain"]: (d.get("ip") or "") for d in dom_rows}
        extra_tls_hosts = [
            d["domain"] for d in dom_rows
            if d.get("ip") and d["domain"] != host and not d["domain"].startswith(("ns1.", "ns2.", "mail."))
        ][:8]
        new_san_found = False
        for san in sans:
            if san.lower().lstrip("*.") not in known_dom_set:
                new_san_found = True

        def _inspect_sub_tls(sub_h: str):
            nonlocal new_san_found
            sub_sans = []
            sub_ip = sub_ip_lookup.get(sub_h, "")
            try:
                from core.native_bridge import fast_go_recon_dns
                dial_s = f"{ScopeGuard.format_url_host(sub_ip or sub_h)}:443"
                go_sub = fast_go_recon_dns(
                    {"apex_domain": "", "known_ips": [dial_s], "sni_host": sub_h, "proxy_url": proxy_u, "enable_tls_inspect": True, "timeout_ms": 1400},
                    timeout_s=4.5,
                )
                for nd_s in go_sub.get("resolved_domains") or []:
                    tc_s = nd_s.get("tls_cert") or {}
                    if tc_s.get("sans"):
                        sub_sans = list(tc_s["sans"])
                        break
            except Exception:
                pass
            for s_san in sub_sans:
                c_san = s_san.lower().lstrip("*.")
                if c_san and scope.is_in_scope(c_san)[0]:
                    if c_san not in known_dom_set:
                        new_san_found = True
                    self.db.upsert_domain(
                        project_id, c_san, records={"tls_san_origin": sub_ip or sub_h}, source="tls_san",
                    )

        if extra_tls_hosts:
            ex_tls = concurrent.futures.ThreadPoolExecutor(max_workers=6)
            futs_tls = [ex_tls.submit(_inspect_sub_tls, sh) for sh in extra_tls_hosts]
            concurrent.futures.wait(futs_tls, timeout=9)
            ex_tls.shutdown(wait=False, cancel_futures=True)

        if new_san_found and host_kind == "domain":
            self._stage1_dns_enum(project_id, host, scope, log_fn, only_unresolved=True)

        return tls_info

    def _parse_nmap_xml(self, project_id: int, host: str, xml_text: str, log_fn):
        if "<nmaprun" not in xml_text:
            return
        try:
            xml_start = xml_text.index("<nmaprun")
            root = ET.fromstring(xml_text[xml_start:])
            for h in root.findall("host"):
                addr_el = h.find("address")
                ip_addr = addr_el.get("addr", "") if addr_el is not None else ""
                for p in h.findall(".//port"):
                    state_el = p.find("state")
                    if state_el is not None and state_el.get("state") == "open":
                        port_id = int(p.get("portid", 0))
                        proto = p.get("protocol", "tcp")
                        svc_el = p.find("service")
                        svc_name = svc_el.get("name", "") if svc_el is not None else ""
                        product = svc_el.get("product", "") if svc_el is not None else ""
                        ver = svc_el.get("version", "") if svc_el is not None else ""
                        full_ver = f"{product} {ver}".strip()
                        self.db.upsert_port(project_id, host, port_id, proto, ip=ip_addr, service=svc_name, version=full_ver, source="nmap")
                        log_fn(f"  [+] Nmap Open Port: {host}:{port_id}/{proto} ({svc_name} {full_ver})")
        except Exception as e:
            log_fn(f"  [!] Nmap XML parse ogohlantirish: {e}")

    # --- STAGE 3: WEB PROBING & TECH STACK ---
    def _stage3_http_probe(
        self, project_id: int, url: str, tls_info: dict, scope: ScopeGuard, log_fn,
        primary_host: str = "", ip_clone_tracker: dict[tuple[str, str], int] | None = None,
        domain_ip: str = "", is_hv_host: bool = True, known_port_live: bool = False,
    ) -> str:
        self._probe_tls.last_status = 0
        if self._active_scope is None and scope is not None:
            self._active_scope = scope
        ok, reason = scope.is_in_scope(url)
        if not ok:
            return ""
        orig_host = ScopeGuard.extract_host(url).lower()
        p_host = (primary_host or "").strip().lower()
        try:
            resp = self.session.get(url, timeout=(3.5, 5.5), verify=False, allow_redirects=False)
            redirect_note = ""
            is_cross_host_redirect = False
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "").strip()
                if loc:
                    loc_full = urllib.parse.urljoin(url, loc)
                    loc_host = ScopeGuard.extract_host(loc_full).lower()
                    if scope.is_in_scope(loc_full)[0]:
                        if loc_host and loc_host != orig_host:
                            self.db.upsert_domain(project_id, loc_host, source="http_redirect")
                        same_or_canonical_www = (
                            loc_host == orig_host
                            or loc_host == f"www.{orig_host}"
                            or orig_host == f"www.{loc_host}"
                        )
                        if same_or_canonical_www:
                            try:
                                resp_f = self.session.get(url, timeout=(3.5, 5.5), verify=False, allow_redirects=True)
                                final_h = ScopeGuard.extract_host(getattr(resp_f, "url", url)).lower()
                                if final_h == orig_host or final_h == loc_host:
                                    resp = resp_f
                                else:
                                    is_cross_host_redirect = True
                                    redirect_note = f"Redirect ({resp.status_code}) -> {getattr(resp_f, 'url', loc_full)[:80]}"
                            except Exception:
                                redirect_note = f"Redirect ({resp.status_code}) -> {loc_full[:80]}"
                                is_cross_host_redirect = True
                        else:
                            is_cross_host_redirect = True
                            redirect_note = f"Redirect ({resp.status_code}) -> {loc_full[:80]}"
                    else:
                        is_cross_host_redirect = True
                        redirect_note = f"External Redirect ({resp.status_code}) -> {loc_full[:80]}"
                        ext_key = (project_id, loc_host or loc_full[:60])
                        with self._cache_lock:
                            first_ext = ext_key not in self._seen_ext_redirects
                            if first_ext:
                                self._seen_ext_redirects.add(ext_key)
                        if first_ext:
                            log_fn(f"  [EXTERNAL-REDIRECT] {url} -> {loc_full} (Scope tashqarisidagi domenga yo'naltirilgan)")
                            self.db.log_task(
                                project_id,
                                "SPECTRE-Intel",
                                "external_redirect",
                                "COMPLETED",
                                url,
                                f"External Redirect ({resp.status_code}) -> {loc_full[:180]}",
                            )
            self._probe_tls.last_status = resp.status_code
            headers = {k: v for k, v in resp.headers.items()}
            headers_l = {k.lower(): v for k, v in headers.items()}

            if not is_cross_host_redirect and resp.status_code == 200 and len(resp.text) < 12000:
                m_meta = re.search(
                    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]*content=["\']?\s*\d+\s*;\s*url=([^"\'\s>;]+)',
                    resp.text[:8000],
                    re.I,
                )
                if m_meta:
                    meta_full = urllib.parse.urljoin(url, m_meta.group(1).strip())
                    meta_host = ScopeGuard.extract_host(meta_full).lower()
                    if meta_host and meta_host != orig_host and not (p_host and orig_host == p_host and meta_host == f"www.{orig_host}"):
                        is_cross_host_redirect = True
                        redirect_note = f"Meta-Refresh -> {meta_full[:80]}"
                        if scope.is_in_scope(meta_full)[0]:
                            self.db.upsert_domain(project_id, meta_host, source="meta_refresh")

            soup = BeautifulSoup(resp.text[:80000], "html.parser")
            raw_title = soup.title.string.strip() if (soup.title and soup.title.string) else ""
            title = redirect_note if is_cross_host_redirect and redirect_note else (raw_title or redirect_note)
            server = headers_l.get("server", "")
            powered = headers_l.get("x-powered-by", "")

            tech = []
            if server:
                tech.append(server)
            if powered:
                tech.append(powered)
            body_l = resp.text[:40000].lower()
            for sig, label in [
                ("wp-content", "WordPress"), ("laravel", "Laravel"), ("django", "Django"),
                ("react", "React"), ("vue", "Vue.js"), ("angular", "Angular"),
                ("next/static", "Next.js"), ("nuxt", "Nuxt.js"), ("graphql", "GraphQL"),
                ("swagger", "Swagger UI"), ("jquery", "jQuery"), ("bootstrap", "Bootstrap"),
            ]:
                if sig in body_l and label not in tech:
                    tech.append(label)

            sec_headers = {
                "Strict-Transport-Security": headers_l.get("strict-transport-security", ""),
                "Content-Security-Policy": headers_l.get("content-security-policy", ""),
                "X-Frame-Options": headers_l.get("x-frame-options", ""),
                "X-Content-Type-Options": headers_l.get("x-content-type-options", ""),
                "Access-Control-Allow-Origin": headers_l.get("access-control-allow-origin", ""),
                "Access-Control-Allow-Credentials": headers_l.get("access-control-allow-credentials", ""),
            }

            # SPECTRE CSP & Header Infrastructure Miner
            header_blob = " ".join(f"{k}: {v}" for k, v in headers.items())
            for cand_host in re.findall(r"(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,10}", header_blob):
                ch_low = cand_host.lower().strip(".")
                if scope.is_in_scope(ch_low)[0]:
                    self.db.upsert_domain(project_id, ch_low, source="http_header_csp")
            for priv_ip in re.findall(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b", header_blob):
                self.db.upsert_finding(
                    project_id, "SPECTRE-Recon", f"Internal Private IP Leaked in HTTP Headers ({priv_ip})",
                    "Information Disclosure", "Low", 3.7, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", url,
                    f"Leaked RFC1918 Private IP in Response Header: {priv_ip}",
                    "HTTP javob headerlarida ichki tarmoq IP manzili oshkor qilingan.",
                    "Reverse-proxy (Nginx/HAProxy) da X-Upstream, Via va X-Backend-Server headerlarini tozalang.",
                )


            cookies_list = []
            raw_set_cookie = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist") else []
            if not raw_set_cookie and "set-cookie" in headers_l:
                raw_set_cookie = [headers_l["set-cookie"]]
            for sc in raw_set_cookie:
                sc_l = sc.lower()
                c_name = sc.split("=", 1)[0].strip()
                cookies_list.append({
                    "name": c_name,
                    "httponly": "httponly" in sc_l,
                    "secure": "secure" in sc_l,
                    "samesite": "samesite" in sc_l,
                    "raw": sc[:200],
                })

            waf = ""
            t_low_probe = title.lower()
            ck_names_l = {str(c.get("name") or "").lower() for c in cookies_list}
            is_isp_or_fw_block = any(
                blk in t_low_probe
                for blk in ("fortinet secure dns", "fortiguard", "web page blocked", "cisco umbrella", "opendns")
            )
            is_ext_parking = redirect_note.startswith("External Redirect") and any(
                pk in redirect_note.lower() for pk in ("/parking", "sedoparking", "parked", "domainparking")
            )
            if is_isp_or_fw_block:
                waf = "FortiGuard / DNS Filter"
            elif is_ext_parking:
                waf = "External-Parking-Redirect"
            elif "cf-ray" in headers_l or "cloudflare" in server.lower() or any(cn.startswith(("__cf_bm", "cf_clearance")) for cn in ck_names_l):
                waf = "Cloudflare"
            elif "x-amz-cf-id" in headers_l or "cloudfront" in server.lower() or "cloudfront" in headers_l.get("via", "").lower():
                waf = "Amazon CloudFront"
            elif "x-sucuri-id" in headers_l or "sucuri" in server.lower():
                waf = "Sucuri"
            elif "x-iinfo" in headers_l or "imperva" in server.lower() or "incapsula" in server.lower() or any(cn.startswith(("incap_ses_", "visid_incap_")) for cn in ck_names_l):
                waf = "Imperva Incapsula"
            elif "akamai" in server.lower() or "x-akamai-transformed" in headers_l or bool({"ak_bmsc", "bm_sz"} & ck_names_l):
                waf = "Akamai"
            elif "x-fastly-request-id" in headers_l or "fastly" in headers_l.get("via", "").lower():
                waf = "Fastly"
            elif "ddos-guard" in server.lower() or any(cn.startswith("__ddg") for cn in ck_names_l):
                waf = "DDoS-Guard"
            elif "qrator" in server.lower() or any(cn.startswith("qrator_") for cn in ck_names_l):
                waf = "Qrator"

            if waf and not is_isp_or_fw_block and orig_host:
                self.db.upsert_domain(project_id, orig_host, cdn_waf=waf)

            is_welcome_stub = any(
                ds in t_low_probe
                for ds in ("welcome to nginx!", "apache2 debian default page", "apache2 ubuntu default page", "test page for the http server")
            )
            # Suppress wildcard/catch-all vhost clones and duplicate default server stubs on the same IP
            if (
                ip_clone_tracker is not None
                and orig_host != p_host
                and not is_cross_host_redirect
                and resp.status_code == 200
                and (is_welcome_stub or not is_hv_host)
            ):
                clone_key = (domain_ip or server, f"{title[:60].lower()}:{len(resp.content) // 2048}")
                with self._cache_lock:
                    seen_c = ip_clone_tracker.get(clone_key, 0) + 1
                    ip_clone_tracker[clone_key] = seen_c
                if seen_c > (1 if is_welcome_stub else 2):
                    return ""

            # High-Value Target priority score
            prio = 15 if (is_isp_or_fw_block or is_cross_host_redirect or is_welcome_stub) else 50
            if not is_isp_or_fw_block and not is_cross_host_redirect and not is_welcome_stub:
                if any(k in url.lower() for k in ("admin", "dev", "stage", "test", "api", "internal", "portal", "auth")):
                    prio += 30
                if resp.status_code in (200, 401, 403):
                    prio += 15

            if orig_host != p_host and (
                resp.status_code in (400, 404, 410)
                or (resp.status_code == 200 and len(resp.content) < 64)
            ):
                if not known_port_live:
                    return ""
                if ip_clone_tracker is not None:
                    err_ck = (domain_ip or orig_host, f"stub_code:{resp.status_code}")
                    with self._cache_lock:
                        seen_ec = ip_clone_tracker.get(err_ck, 0) + 1
                        ip_clone_tracker[err_ck] = seen_ec
                    if seen_ec > 1:
                        return ""

            if ip_clone_tracker is not None and orig_host != p_host and is_cross_host_redirect and resp.status_code in (301, 302, 307, 308):
                redir_ck = (domain_ip or server, f"redir:{resp.status_code}")
                with self._cache_lock:
                    seen_rc = ip_clone_tracker.get(redir_ck, 0) + 1
                    ip_clone_tracker[redir_ck] = seen_rc
                if seen_rc > 3:
                    return ""

            self.db.upsert_http_service(
                project_id=project_id, url=url, status_code=resp.status_code, title=title[:150],
                server=server, tech_stack=tech, content_length=len(resp.content), headers=headers,
                security_headers=sec_headers, cookies=cookies_list, tls_info=tls_info, waf=waf,
                priority_score=min(prio, 100), source="http_prober",
            )
            log_fn(f"  [+] HTTP {resp.status_code} | {url} | Title: '{title[:45]}' | Tech: {', '.join(tech) or 'N/A'}")
            is_default_stub = (
                len(resp.content) < 64
                or (
                    resp.status_code == 403
                    and (
                        (len(resp.content) < 2048 and ("<script" not in body_l or "cloudflare" in waf.lower()))
                        or any(bk in t_low_probe for bk in ("attention required", "just a moment", "not your business", "403 forbidden", "access denied"))
                    )
                )
                or (orig_host != p_host and any(ds in t_low_probe for ds in ("welcome to nginx!", "apache2 debian default page", "apache2 ubuntu default page", "test page for the http server")))
            )
            if is_isp_or_fw_block or is_cross_host_redirect or is_default_stub or resp.status_code in (301, 302, 303, 307, 308, 400, 404, 410, 429, 500, 502, 503, 504):
                return ""
            return resp.text
        except Exception as e:
            log_fn(f"  [-] HTTP probe javob bermadi ({url}): {e}")
            return ""

    @staticmethod
    def _classify_endpoint_risk(url: str, params: list[str]) -> tuple[str, list[str]]:
        u_l = url.lower()
        if any(u_l.endswith(ext) for ext in (".webp", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".mp4", ".m3u8", ".ts", ".mpd", ".m4s", ".mp3", ".aac")):
            return "static_asset", []
        p_l = [p.lower() for p in params]
        risks = []
        cat = "web_page"
        if "/api/" in u_l or "/v1/" in u_l or "/v2/" in u_l or "graphql" in u_l or "api." in u_l:
            cat = "api_endpoint"
        elif u_l.endswith(".js"):
            cat = "javascript"
        elif any(x in u_l for x in ("admin", "dashboard", "internal", "config", "actuator", "swagger", "api-docs")):
            cat = "high_value_endpoint"
            risks.append("Sensitive/Admin Route")

        is_dle_comment_form = u_l.endswith((".html", ".htm")) and "comments" in p_l and "subaction" in p_l
        cms_non_idor_ids = {
            "post_id", "news_id", "newsid", "cat_id", "category_id", "page_id", "parent_id",
            "poll_id", "tag_id", "block_id", "imp_id", "site_id", "valid", "invalid",
            "grid", "fluid", "void", "android",
        }

        for p in p_l:
            if p in ("__viewstate", "__eventvalidation", "__viewstategenerator"):
                if "ViewState_Deserialization_Candidate" not in risks:
                    risks.append("ViewState_Deserialization_Candidate")
                continue
            if not is_dle_comment_form and p not in cms_non_idor_ids:
                if re.search(r"(?:^|_|-)(?:id|uid|uuid|user|userid|account|order|doc|invoice|profile|slug|item)(?:$|_|-)", p) or p.endswith("id"):
                    if "IDOR_Candidate" not in risks:
                        risks.append("IDOR_Candidate")
            if any(k in p for k in ("url", "uri", "redirect", "next", "return", "callback", "webhook", "dest", "host")):
                if "SSRF_or_Redirect_Candidate" not in risks:
                    risks.append("SSRF_or_Redirect_Candidate")
            if any(k in p for k in ("file", "path", "template", "include", "page", "doc", "folder", "item", "view", "tpl", "layout", "load", "read", "filename")):
                if "LFI_PathTraversal_Candidate" not in risks:
                    risks.append("LFI_PathTraversal_Candidate")
            if p == "q" or any(k in p for k in ("search", "query", "filter", "sort", "order", "cmd", "exec")):
                if "Injection_Candidate" not in risks:
                    risks.append("Injection_Candidate")
            if any(k in p for k in ("price", "amount", "qty", "discount", "coupon", "role", "admin", "balance")):
                if "Business_Logic_Candidate" not in risks:
                    risks.append("Business_Logic_Candidate")
        return cat, risks


    def _record_discovered_url(self, project_id: int, raw_url: str, base_url: str, scope: ScopeGuard, source: str, method: str = "GET", extra_params: list | None = None) -> str | None:
        raw_s = (raw_url or "").strip()
        if not raw_s or any(c.isspace() for c in raw_s) or "\\" in raw_s or "%5c" in raw_s.lower() or "{param}{param}" in raw_s:
            return None
        raw_l = raw_s.lower()
        if raw_l.startswith(("javascript:", "mailto:", "tel:", "data:", "#", "about:", "no urls", "error", "[wrn]", "[err]")):
            return None
        full_url = urllib.parse.urljoin(base_url, raw_s)
        full_url = full_url.replace("/assets/assets/", "/assets/").replace("/static/static/", "/static/")
        ok, _ = scope.is_in_scope(full_url)
        if not ok:
            return None
        u_low = full_url.lower()
        if "/cdn-cgi/" in u_low or "%5c" in u_low:
            return None
        if any(bad in u_low for bad in ("/logout", "/signout", "/sign-out", "/log-out", "action=logout", "/account/delete", "/user/delete")):
            return None
        parsed = urllib.parse.urlparse(full_url)
        norm_path = re.sub(r"/{2,}", "/", parsed.path or "/")
        qs_params = list(urllib.parse.parse_qs(parsed.query).keys())
        all_params = sorted(set(qs_params + (extra_params or [])))
        clean_url = f"{parsed.scheme}://{parsed.netloc}{norm_path}"
        if not all_params:
            api_keep_p = ("/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/graphql", "/auth/", "/oauth/", "/admin", "/internal", "/actuator", "/swagger", "/openapi")
            skel_path = ""
            skel_cap = 2
            if re.search(r"/\d+(?:/|$)", norm_path):
                skel_path = re.sub(r"/\d+(?=/|$)", "/{int}", norm_path)
            elif norm_path.count("/") >= 2 and not norm_path.lower().startswith(api_keep_p) and not norm_path.lower().endswith((".js", ".json", ".xml", ".map")):
                segs_p = [s for s in norm_path.split("/") if s]
                if len(segs_p) >= 2:
                    skel_path = "/" + "/".join(segs_p[:-1]) + "/{slug}"
                    skel_cap = 10
            if skel_path:
                with self._cache_lock:
                    skel_map = getattr(self, "_ep_skel_counts", None)
                    if skel_map is None:
                        self._ep_skel_counts = {}
                        skel_map = self._ep_skel_counts
                    sk_k = (project_id, parsed.netloc.lower(), method.upper(), skel_path)
                    seen_u = skel_map.setdefault(sk_k, set())
                    if clean_url not in seen_u and len(seen_u) >= skel_cap:
                        return None
                    seen_u.add(clean_url)
        cat, risks = self._classify_endpoint_risk(clean_url, all_params)
        self.db.upsert_endpoint(project_id, clean_url, method=method, params=all_params, category=cat, risk_tags=risks, source=source)
        return clean_url



    def _extract_html_surface(
        self,
        project_id: int,
        page_url: str,
        html_body: str,
        domain: str,
        scope: ScopeGuard,
        live_js_list: list[str],
        seen_comment_hosts: set[str],
    ) -> list[str]:
        same_host_links: list[str] = []
        if not html_body:
            return same_host_links
        page_host = (urllib.parse.urlparse(page_url).hostname or "").lower()
        page_port = urllib.parse.urlparse(page_url).port
        soup = BeautifulSoup(html_body[:80000], "html.parser")
        static_skip_exts = (
            ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2",
            ".ttf", ".eot", ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz", ".mp4", ".mp3", ".webm", ".avi",
            ".mkv", ".xml", ".json", ".map", ".wasm",
        )
        for a in soup.find_all(["a", "link"], href=True)[:180]:
            raw_href = a["href"]
            rec_u = self._record_discovered_url(project_id, raw_href, page_url, scope, "html_crawler")
            if a.name == "a" and rec_u:
                full_cand = urllib.parse.urljoin(page_url, raw_href.strip()).split("#")[0]
                pu = urllib.parse.urlparse(full_cand)
                if (
                    pu.scheme in ("http", "https")
                    and (pu.hostname or "").lower() == page_host
                    and pu.port == page_port
                    and not any(pu.path.lower().endswith(ext) for ext in static_skip_exts)
                    and not any(bd in full_cand.lower() for bd in ("/logout", "/signout", "/sign-out", "/log-out", "action=logout", "/delete"))
                ):
                    same_host_links.append(full_cand)

        for meta in soup.find_all("meta", content=True):
            m_ref = re.search(r"url\s*=\s*['\"]?([^'\"\s;>]+)", str(meta.get("content", "")), re.IGNORECASE)
            if m_ref:
                self._record_discovered_url(project_id, m_ref.group(1), page_url, scope, "meta_refresh")

        for form in soup.find_all("form"):
            action = form.get("action") or page_url
            method = (form.get("method") or "GET").upper()
            inputs = [inp.get("name") for inp in form.find_all(["input", "select", "textarea"]) if inp.get("name")]
            for btn_fa in form.find_all(["button", "input"], formaction=True):
                self._record_discovered_url(project_id, btn_fa["formaction"], page_url, scope, "html_formaction", method=method, extra_params=inputs)
            clean_f_url = self._record_discovered_url(project_id, action, page_url, scope, "html_form", method=method, extra_params=inputs)
            if clean_f_url and method == "POST" and inputs:
                csrf_markers = ("csrf", "xsrf", "_token", "authenticity_token", "requestverificationtoken", "nonce")
                has_csrf_field = any(any(cm in str(in_n).lower() for cm in csrf_markers) for in_n in inputs)
                if not has_csrf_field:
                    self.db.upsert_endpoint(project_id, clean_f_url, method="POST", params=inputs, risk_tags=["CSRF_Review_Candidate"], source="html_form")

        hidden_inputs = [inp.get("name") for inp in soup.find_all("input", {"type": "hidden"}) if inp.get("name")]
        if hidden_inputs:
            self._record_discovered_url(project_id, page_url, page_url, scope, "hidden_inputs", method="POST", extra_params=hidden_inputs)

        if domain not in seen_comment_hosts:
            comment_kw_re = re.compile(r"\b(?:todo|fixme|hack|xxx|api_key|apikey|secret|token|password|passwd|debug|staging|internal|decommissioned|legacy)\b", re.IGNORECASE)
            comments = [str(c).strip() for c in soup.find_all(string=lambda text: isinstance(text, Comment))]
            interesting_comments = [
                c[:140] for c in comments
                if len(c.strip()) > 6 and "social" not in c.lower() and comment_kw_re.search(c)
            ]
            if interesting_comments:
                seen_comment_hosts.add(domain)
                self.db.upsert_finding(
                    project_id, "SPECTRE-Web (HTML-Miner)", f"Developer Comments / Hints in HTML Source ({domain})",
                    "Information Disclosure", "Low", 3.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-615", "A05:2021 - Security Misconfiguration", page_url,
                    f"Comments: {' | '.join(interesting_comments[:4])}",
                    "HTML sahifa kodida dasturchi izohlari yoki yashirin texnik ma'lumotlar qoldirilgan.",
                    "Production sahifalardan barcha HTML izohlarni (<!-- ... -->) olib tashlang.",
                )

        analytics_ignore = ("googletagmanager.com", "google-analytics.com", "mc.yandex.ru", "connect.facebook.net", "doubleclick.net", "cloudflareinsights.com", "hotjar.com")

        def _collect_script_src(raw_src: str, tag_source: str) -> None:
            s_clean = (raw_src or "").strip()
            if not s_clean or any(c.isspace() for c in s_clean):
                return
            u_in = self._record_discovered_url(project_id, s_clean, page_url, scope, tag_source)
            if u_in and u_in.lower().endswith(".js") and u_in not in live_js_list:
                if not any(ag in u_in.lower() for ag in analytics_ignore):
                    live_js_list.append(u_in)

        for sc in soup.find_all("script", src=True):
            _collect_script_src(sc["src"], "script_tag")

        for lnk in soup.find_all("link", href=True):
            rel_s = " ".join(lnk.get("rel") or []).lower()
            href_v = lnk["href"].strip()
            if ("modulepreload" in rel_s or "preload" in rel_s or href_v.endswith(".js")) and ".js" in href_v:
                _collect_script_src(href_v, "modulepreload_js")

        inline_ep_re = re.compile(r"""['"`]((?:/api/v\d+/|/api/|/v1/|/v2/|/v3/|/graphql|/auth/|/admin/|/internal/)[a-zA-Z0-9_\-/\.?=&{}]+)['"`]""")
        for isc in soup.find_all("script", src=False):
            stxt = isc.string or isc.get_text() or ""
            if len(stxt) > 15:
                for iep in inline_ep_re.findall(stxt[:60000]):
                    self._record_discovered_url(project_id, iep, page_url, scope, "inline_script")
        return same_host_links


    def _stage4_html_and_wayback(self, project_id: int, base_url: str, html_body: str, domain: str, scope: ScopeGuard, log_fn) -> list[str]:
        from agents import recon_stage36_native
        js_urls: set[str] = set()
        live_js_list: list[str] = []
        seen_comment_hosts: set[str] = set()
        if html_body:
            self._extract_html_surface(project_id, base_url, html_body, domain, scope, live_js_list, seen_comment_hosts)

        go_js, _ = recon_stage36_native.run_native_go_stage45_crawler(
            self, project_id, base_url, html_body, domain, scope, log_fn,
            seen_comment_hosts=seen_comment_hosts, probe_openapi=True, probe_diff_params=True,
        )
        for gju in go_js:
            if gju not in live_js_list:
                live_js_list.append(gju)

        d_cls = ScopeGuard.classify_target(domain)
        if d_cls.get("kind") == "domain" and not bool(d_cls.get("is_private")):
            wb_url = f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(domain, safe='')}/*&output=json&fl=original&collapse=urlkey&limit=60"
            try:
                r = self.osint_session.get(wb_url, timeout=6)
                if r.status_code == 200:
                    rows = r.json()
                    for row in rows[1:]:
                        if row:
                            u = self._record_discovered_url(project_id, row[0], base_url, scope, "wayback")
                            if u and u.endswith(".js") and u not in live_js_list:
                                js_urls.add(u)
                    log_fn(f"  [+] Wayback Archive: {max(0, len(rows)-1)} ta tarixiy URL olindi.")
            except Exception:
                pass
        return live_js_list + sorted(js_urls)

    def _stage5_openapi_discovery(self, project_id: int, base_url: str, scope: ScopeGuard, log_fn):
        with self._cache_lock:
            gp_origins = getattr(self, "_go_probed_origins", None) or set()
            if (project_id, base_url.rstrip("/")) in gp_origins:
                return
        from agents import recon_stage36_native
        recon_stage36_native.run_native_go_stage45_crawler(
            self, project_id, base_url, "", ScopeGuard.extract_host(base_url) or "target", scope, log_fn,
            probe_openapi=True, probe_diff_params=False,
        )

    def _prefetch_go_web_posture_suite(
        self,
        project_id: int,
        apex_domain: str,
        base_url: str,
        html_body: str,
        scope: ScopeGuard,
        log_fn,
    ) -> None:
        from core.native_bridge import (
            fast_go_run_web_posture_batch,
            get_go_indexer_bin,
            is_native_eligible_session,
            persist_go_web_posture_report,
        )
        from agents import recon_stage36_native

        if not is_native_eligible_session(self.session) or get_go_indexer_bin() is None:
            return
        norm_u = str(base_url or "").rstrip("/")
        if not norm_u:
            return
        with self._cache_lock:
            if (project_id, norm_u) in self._web_posture_cache:
                return
        js_cdir = get_project_js_cache_dir(project_id)
        if html_body and project_id > 0:
            try:
                js_cdir.mkdir(parents=True, exist_ok=True)
                for u_var in dict.fromkeys([base_url, norm_u]):
                    uh20 = hashlib.sha256(str(u_var).encode("utf-8", errors="ignore")).hexdigest()[:20]
                    cf = js_cdir / f"u_{uh20}.cache"
                    if not cf.is_symlink():
                        cf.write_text(html_body[:350000], encoding="utf-8", errors="ignore")
            except Exception:
                pass
        px_map = getattr(self.session, "proxies", None) or {}
        proxy_str = str(px_map.get("https") or px_map.get("http") or "").strip() if isinstance(px_map, dict) else ""
        vhost_map: dict[str, str] = {}
        with _VHOST_MAP_LOCK:
            vhost_map.update(_VIRTUAL_HOST_IP_MAP)
        with self._cache_lock:
            for hk, hip in self._host_to_ip.items():
                if hk and hip:
                    vhost_map.setdefault(hk.lower(), hip)
            need_apex_dns = (not proxy_str) and bool(apex_domain) and ((project_id, f"apex:{apex_domain.lower()}") not in self._web_posture_cache)

        b_cur = self.db.get_project_bundle(project_id)
        host_eps = [
            str(e.get("url") or "")
            for e in b_cur.get("endpoints", [])[:120]
            if str(e.get("url") or "").startswith(norm_u)
        ][:40]
        dom_inputs = []
        if need_apex_dns:
            for d_r in b_cur.get("domains", [])[:80]:
                if d_r.get("domain") and d_r.get("cname"):
                    dom_inputs.append({
                        "domain": str(d_r["domain"]),
                        "ip": str(d_r.get("ip") or ""),
                        "cname": str(d_r["cname"]),
                    })
        in_hosts = [str(s).lstrip("*.") for s in (getattr(scope, "in_scope", None) or []) if s][:60]
        out_hosts = [str(s).lstrip("*.") for s in (getattr(scope, "out_of_scope", None) or []) if s][:60]
        rep = fast_go_run_web_posture_batch(
            {
                "targets": [{
                    "url": norm_u,
                    "apex_domain": apex_domain if need_apex_dns else "",
                    "endpoints": host_eps,
                }],
                "checks": ["web_suite"],
                "domains": dom_inputs,
                "in_scope_hosts": in_hosts,
                "out_of_scope": out_hosts,
                "vhost_ip_map": vhost_map,
                "auth_headers": recon_stage36_native.collect_session_auth_headers(self.session),
                "proxy_url": proxy_str,
                "js_cache_dir": str(js_cdir) if project_id > 0 else "",
                "timeout_ms": 2800,
            },
            timeout_s=24.0,
        )
        if int(rep.get("abi") or 0) != 1000:
            return
        persist_go_web_posture_report(self.db, project_id, rep)
        hd = (rep.get("host_results") or {}).get(norm_u) or {"checks_completed": ["web_suite"]}
        with self._cache_lock:
            self._web_posture_cache[(project_id, norm_u)] = hd
            if need_apex_dns:
                self._web_posture_cache[(project_id, f"apex:{apex_domain.lower()}")] = hd

    def _stage6_js_analyzer(self, project_id: int, js_urls: list[str], base_url: str, scope: ScopeGuard, log_fn):
        clean_js_urls = []
        for u in js_urls:
            cu = u.replace("/assets/assets/", "/assets/").replace("/static/static/", "/static/")
            if cu not in clean_js_urls:
                clean_js_urls.append(cu)

        log_fn(f"[Stage 6] {len(clean_js_urls[:40])} ta JavaScript bundle fayllarini Rust AST/Lexical dvigateli orqali dekonstruksiya qilish boshlandi...")
        discovered_chunks = set()

        js_cache_dir = get_project_js_cache_dir(project_id)
        if not hasattr(self, "_seen_js_by_proj"):
            self._seen_js_by_proj: dict[int, set[str]] = {}
        seen_js_names = self._seen_js_by_proj.setdefault(project_id, set())

        def analyze_one_js(js_url: str):
            try:
                safe_jname = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", js_url.split("/")[-1].split("?")[0])[-60:] or "bundle.js"
                url_h = hashlib.sha256(js_url.encode("utf-8", errors="ignore")).hexdigest()[:10]
                dedup_jkey = f"{url_h}_{safe_jname}"
                with self._cache_lock:
                    if dedup_jkey in seen_js_names:
                        return
                    seen_js_names.add(dedup_jkey)
                r = self.session.get(js_url, timeout=8, verify=False)
                if r.status_code != 200 or "html" in r.headers.get("Content-Type", "").lower():
                    return
                raw_js = r.text or ""
                content = raw_js if len(raw_js) <= 1500000 else (raw_js[:1000000] + "\n" + raw_js[-65536:])
                try:
                    (js_cache_dir / f"{url_h}_{safe_jname}").write_text(content, encoding="utf-8", errors="ignore")
                except Exception:
                    pass
                from agents import recon_stage36_native
                rust_chunks, rust_maps, handled_rs = recon_stage36_native.analyze_js_bundle_with_rust(
                    self, project_id, js_url, content, base_url, scope, log_fn,
                )
                if handled_rs:
                    with self._cache_lock:
                        for rc_u in rust_chunks:
                            if rc_u not in clean_js_urls:
                                discovered_chunks.add(rc_u)
                        if rust_maps:
                            sm_store = getattr(self, "_rust_sourcemaps_by_proj", None)
                            if sm_store is None:
                                self._rust_sourcemaps_by_proj = {}
                                sm_store = self._rust_sourcemaps_by_proj
                            sm_store.setdefault(project_id, set()).update(rust_maps)
                    return

            except Exception:
                pass

        ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
        futs = [ex.submit(analyze_one_js, u) for u in clean_js_urls[:40]]
        concurrent.futures.wait(futs, timeout=18.0)
        ex.shutdown(wait=False, cancel_futures=True)

        all_analyzed_js = list(clean_js_urls[:40])
        if discovered_chunks:
            new_chunks = sorted(discovered_chunks - set(clean_js_urls))[:20]
            if new_chunks:
                log_fn(f"[SPECTRE Chunk Hunter] JS ichidan {len(new_chunks)} ta yashirin (unlinked) JS chunk topildi, tahlil qilinmoqda...")
                ex2 = concurrent.futures.ThreadPoolExecutor(max_workers=8)
                futs2 = [ex2.submit(analyze_one_js, u) for u in new_chunks]
                concurrent.futures.wait(futs2, timeout=12.0)
                ex2.shutdown(wait=False, cancel_futures=True)
                all_analyzed_js.extend(new_chunks)
        return all_analyzed_js




    def _load_pass_domain_state(self, project_id: int, primary_host: str):
        b_cur = self.db.get_project_bundle(project_id)
        dom_rows = b_cur.get("domains", [])
        raw_domains = [
            d["domain"] for d in dom_rows
            if (d.get("ip") or (d.get("cname") and not str(d.get("cname", "")).startswith("loopback:")) or d["domain"] == primary_host)
            and not d["domain"].startswith("localhost.")
        ]
        dom_ip_map = {d["domain"]: d.get("ip", "") for d in dom_rows}
        cdn_by_dom = {d["domain"]: str(d.get("cdn_waf") or "") for d in dom_rows}
        open_ports_by_ip: dict[str, set[int]] = {}
        live_ports_by_ip: dict[str, set[int]] = {}
        has_active_sweep = False
        for pt in b_cur.get("ports", []):
            pnum = int(pt.get("port", 0))
            pip = pt.get("ip") or pt.get("host") or ""
            if pip:
                open_ports_by_ip.setdefault(pip, set()).add(pnum)
            src_r = str(pt.get("source") or "")
            if src_r and src_r != "shodan_internetdb":
                if src_r in ("cpp_epoll_v10", "cpp_epoll", "naabu", "nmap", "nmap_deep_nse"):
                    has_active_sweep = True
                for pk_h in (pt.get("ip"), pt.get("host")):
                    if pk_h:
                        live_ports_by_ip.setdefault(str(pk_h), set()).add(pnum)
        return raw_domains, dom_ip_map, open_ports_by_ip, live_ports_by_ip, cdn_by_dom, has_active_sweep

    def run_full_recon(self, project_id: int, selected_tools: list[str] | None, log_fn, recon_mode: str = "full", progress_fn=None):
        def _prog(frac: float, text: str):
            if progress_fn:
                try:
                    progress_fn(frac, text)
                except Exception:
                    pass

        proj = self.db.get_project(project_id)
        if not proj:
            log_fn("[ERR] Loyiha topilmadi.")
            return

        self.db.update_project_status(project_id, "RUNNING_RECON")
        _prog(0.05, "Scope va nishon tekshirilmoqda...")
        scope = ScopeGuard(proj["in_scope"], proj["out_of_scope"])
        self._active_scope = scope
        self.osint_session.proxies = dict(getattr(self.session, "proxies", None) or {})
        has_proxy_recon = bool(getattr(self.session, "proxies", None))
        raw_primary = (proj.get("primary_target") or "").strip()
        target_info = ScopeGuard.classify_target(raw_primary)
        target_kind = str(target_info.get("kind") or "domain")
        primary_host = str(target_info.get("host") or ScopeGuard.extract_host(raw_primary))
        ok, reason = scope.is_in_scope(raw_primary if target_kind == "cidr" else primary_host)
        if not ok:
            log_fn(f"[SCOPE BLOCK] Asosiy nishon '{raw_primary}' ruxsat berilgan scope ichida emas: {reason}")
            self.db.update_project_status(project_id, "SCOPE_BLOCKED")
            _prog(0.0, "Scope Blocked")
            return

        explicit_port = target_info.get("explicit_port")
        explicit_scheme = str(target_info.get("scheme") or "")
        is_private_target = bool(target_info.get("is_private"))
        self._active_cidr_ips = (
            scope.expand_in_scope_targets(raw_primary, max_cidr_hosts=256)
            if target_kind == "cidr"
            else ([primary_host] if target_kind == "ip" else [])
        )
        if target_kind == "cidr":
            if not self._active_cidr_ips:
                log_fn(f"[SCOPE BLOCK] CIDR '{raw_primary}' ichida ruxsat etilgan in-scope host qolmadi.")
                self.db.update_project_status(project_id, "SCOPE_BLOCKED")
                _prog(0.0, "Scope Blocked")
                return
            primary_host = self._active_cidr_ips[0]

        tools = self.get_tools_status()
        if selected_tools is not None:
            active_ids = set(selected_tools) | {
                t["id"] for t in tools if t.get("binary") == "builtin" and t.get("enabled", True)
            }
        else:
            active_ids = {t["id"] for t in tools if t.get("enabled") and t.get("installed")}

        self.abort_flags.discard(project_id)
        active_web_auditor.clear_project_dedup_state(project_id)
        protocol_and_client.clear_project_dedup_state(project_id)
        runtime_and_network.clear_project_dedup_state(project_id)
        if hasattr(self, "_seen_js_by_proj"):
            self._seen_js_by_proj.pop(project_id, None)
        with self._apex_suite_lock:
            self._ran_apex_suites.pop(project_id, None)
        seed_doms = self.db.get_project_bundle(project_id).get("domains", [])
        with self._cache_lock:
            self._http_get_cache.clear()
            self._host_fail_counts.clear()
            self._dead_hosts.clear()
            self._host_to_ip.clear()
            for wp_k in [k for k in self._web_posture_cache if k[0] == project_id]:
                self._web_posture_cache.pop(wp_k, None)
            for sd in seed_doms:
                s_nm = (sd.get("domain") or "").strip().lower()
                s_ip = (sd.get("ip") or "").strip()
                if s_nm and s_ip:
                    self._host_to_ip[s_nm] = s_ip
        with _VHOST_MAP_LOCK:
            _VIRTUAL_HOST_IP_MAP.clear()
        for sd in seed_doms:
            s_nm = (sd.get("domain") or "").strip().lower()
            s_ip = (sd.get("ip") or "").strip()
            if s_nm and s_ip:
                register_virtual_host_ip(s_nm, s_ip)
        get_project_js_cache_dir(project_id).mkdir(parents=True, exist_ok=True)
        before_snap = surface_prober.take_recon_snapshot(self.db, project_id)
        collected_html: list[str] = []
        apex_domain = primary_host if target_kind in ("cidr", "ip") else ScopeGuard.extract_apex_domain(primary_host)
        safe_host = shlex.quote(primary_host)
        safe_apex = shlex.quote(apex_domain)

        # Pre-Flight DNS Existence & Typo Guard (System /etc/hosts, Private TLDs & IPv4/IPv6/CIDR aware)
        is_ip_target = target_kind in ("ip", "cidr")
        if not is_ip_target:
            try:
                ipaddress.ip_address(primary_host)
                is_ip_target = True
            except ValueError:
                pass
        if not is_ip_target and not is_private_target and not has_proxy_recon:
            sys_resolved = False
            for h_chk in dict.fromkeys([primary_host, apex_domain]):
                try:
                    if socket.getaddrinfo(h_chk, None):
                        sys_resolved = True
                        break
                except Exception:
                    pass
            if not sys_resolved:
                try:
                    sys_ns_pf = list(dns.resolver.Resolver().nameservers)
                except Exception:
                    sys_ns_pf = []
                pf_res = dns.resolver.Resolver(configure=False)
                pf_res.nameservers = list(dict.fromkeys(sys_ns_pf + ["8.8.8.8", "1.1.1.1", "9.9.9.9"]))
                pf_res.timeout = 1.5
                pf_res.lifetime = 2.5
                apex_exists = False
                for pf_rt in ("NS", "SOA", "A", "AAAA"):
                    try:
                        pf_res.resolve(apex_domain, pf_rt)
                        apex_exists = True
                        break
                    except dns.resolver.NXDOMAIN:
                        apex_exists = False
                        break
                    except Exception:
                        apex_exists = True
                if not apex_exists:
                    log_fn(f"[DNS-NXDOMAIN-BLOCK] '{apex_domain}' domeni tizim va global DNS da mavjud emas (ehtimoliy imlo xatosi / typo).")
                    self.db.update_project_status(project_id, "ABORTED")
                    _prog(0.0, f"NXDOMAIN: {apex_domain} topilmadi")
                    return

        log_fn(f"--- [PHASE 1] SPECTRE v10.1.0 AUTONOMOUS RECON [{recon_mode.upper()}] (Target: {raw_primary} | Kind: {target_kind.upper()}) ---")
        if target_kind == "ip":
            self.db.upsert_domain(project_id, primary_host, ip=primary_host, source="primary_target")
        elif target_kind == "domain":
            self.db.upsert_domain(project_id, primary_host, source="primary_target")
            if apex_domain != primary_host and scope.is_in_scope(apex_domain)[0]:
                self.db.upsert_domain(project_id, apex_domain, source="apex_domain")

        # Stage 1: Subdomains & OSINT (or IP/CIDR Native Preparation)
        if recon_mode in ("full", "subdomains"):
            if target_kind in ("ip", "cidr"):
                from agents import recon_stage12_native
                recon_stage12_native.run_native_go_stage1_dns(self, project_id, raw_primary, scope, log_fn)
            else:
                _prog(0.15, "Stage 1/6: 8-OSINT Mesh, Subfinder, Sublist3r, Amass, Dig AXFR...")
                if "crtsh_builtin" in active_ids:
                    self._stage1_crtsh(project_id, apex_domain, scope, log_fn)
                cli_orchestrator.run_deep_subdomain_tools(self, project_id, apex_domain, scope, active_ids, log_fn)
                _prog(0.30, "Stage 1/6: SecLists DNS Enum, Go Native Recon & Smart Permutations...")
                if "dns_enum_builtin" in active_ids:
                    self._stage1_dns_enum(project_id, primary_host, scope, log_fn)

        # Stage 2: Ports, Shodan, Nmap Deep NSE & NetExec
        tls_info = {}
        if recon_mode in ("full", "ports"):
            from core.plugin_runner import ScanPhase, run_plugin_safely
            tls_port_hint = (
                int(explicit_port)
                if explicit_port and (explicit_port in (443, 8443, 9443) or explicit_scheme == "https")
                else 443
            )
            if target_kind == "cidr":
                _prog(0.45, f"Stage 2/6: C++17 Epoll CIDR Sweep & Network Suite ({raw_primary})...")
                cli_orchestrator.run_deep_network_and_ad_tools(self, project_id, primary_host, active_ids, log_fn)
                if "tls_inspector_builtin" in active_ids:
                    self._stage2_shodan_internetdb(project_id, scope, log_fn)
                    cli_orchestrator.enrich_asn_and_isp_intel(self.db, project_id, log_fn)
            else:
                _prog(0.45, "Stage 2/6: TLS SAN, Shodan InternetDB & ASN/ISP...")
                if "tls_inspector_builtin" in active_ids:
                    tls_info = self._stage2_tls_inspect(project_id, primary_host, scope, log_fn, tls_port=tls_port_hint)
                    self._stage2_shodan_internetdb(project_id, scope, log_fn)
                    cli_orchestrator.enrich_asn_and_isp_intel(self.db, project_id, log_fn)
                    self.db.log_task(project_id, "SPECTRE-Recon", "tls_inspector_builtin", "COMPLETED", f"tls_shodan_asn {primary_host}", "TLS SAN + Shodan InternetDB + ASN/ISP completed")
                _prog(0.55, f"Stage 2/6: Nmap Deep NSE, C++17 Epoll & Network Suite ({primary_host})...")
                cli_orchestrator.run_deep_network_and_ad_tools(self, project_id, primary_host, active_ids, log_fn)
            if not has_proxy_recon:
                run_plugin_safely(self.db, project_id, "r1_subnet_ptr", origin_and_spa.sweep_subnet_neighbors_and_ptr, self.db, project_id, apex_domain, scope, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_custom_web_ports", surface_prober.probe_nonstandard_web_ports, self.db, self.session, project_id, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_SCANNER)
            if target_kind == "domain":
                run_plugin_safely(self.db, project_id, "r1_vhost_hunter", surface_prober.hunt_virtual_hosts, self.db, self.session, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_SCANNER)
                run_plugin_safely(self.db, project_id, "r1_ipv6_dual_stack", runtime_and_network.resolve_and_probe_ipv6_dual_stack, self.db, self.session, project_id, apex_domain, primary_host, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            has_cpp_udp = any(pt.get("source") == "cpp_udp_v10" for pt in self.db.get_project_bundle(project_id).get("ports", []))
            if not has_cpp_udp and not has_proxy_recon:
                run_plugin_safely(self.db, project_id, "r1_udp_prober", runtime_and_network.probe_udp_services_safe, self.db, project_id, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_SCANNER)



        # Stage 3, 4, 5, 6: Web, API & JS Bundles (Smart Priority Sorting + Parallel HTTP Sweep)
        if recon_mode in ("full", "web_js"):
            _prog(0.70, "Stage 3-6: Parallel Web Probing, Katana SPA Crawl & JS Deconstruction...")
            hv_exact = frozenset({"id", "api", "backend", "accounts", "my", "admin", "portal", "dev", "svc", "auth", "sso", "erp", "crm", "lms", "chat", "zabbix", "git", "doc", "document", "smart", "check", "cabinet", "pay", "huquq", "login", "meta"})
            low_prefixes = ("ns1.", "ns2.", "ns3.", "ns.", "www.ns", "www.mail.")
            iso_lang_mode = False

            def _dom_priority(d_name: str) -> int:
                if d_name == primary_host:
                    return 100
                if any(d_name.startswith(lp) for lp in low_prefixes):
                    return 10
                first_lbl = d_name.split(".")[0].lower()
                if iso_lang_mode and len(first_lbl) == 2 and first_lbl.isalpha():
                    return 55
                parts_l = [p for p in re.split(r"[-_0-9]+", first_lbl) if p]
                if first_lbl in hv_exact or any(p in hv_exact and len(p) >= 3 for p in parts_l):
                    return 90
                return 60

            probed_domains = set()
            scanned_app_sigs: dict[tuple, str] = {}
            tarpitted_ips: set[str] = set()
            ip_clone_tracker: dict[tuple[str, str], int] = {}
            for pass_num in (1, 2):
                if pass_num == 2 and recon_mode == "full" and target_kind == "domain":
                    self._stage1_dns_enum(project_id, primary_host, scope, log_fn, only_unresolved=True)
                    self._stage2_shodan_internetdb(project_id, scope, log_fn)
                    cli_orchestrator.enrich_asn_and_isp_intel(self.db, project_id, log_fn)
                raw_domains, dom_ip_map, open_ports_by_ip, live_ports_by_ip, cdn_by_dom, has_active_sweep = self._load_pass_domain_state(project_id, primary_host)
                iso_lang_mode = sum(1 for rd in raw_domains if len(rd.split(".")[0]) == 2 and rd.split(".")[0].isalpha()) >= 10
                if target_kind == "cidr" and raw_domains and primary_host not in raw_domains:
                    primary_host = raw_domains[0]
                elif primary_host not in raw_domains and target_kind != "cidr":
                    raw_domains.insert(0, primary_host)
                domains = sorted(set(raw_domains), key=lambda x: (-_dom_priority(x), x))
                unprobed = [d for d in domains if d not in probed_domains]
                if not unprobed:
                    break

                # Phase A: Fast parallel HTTP/HTTPS probe across up to 60 unprobed live subdomains
                probe_results: dict[str, tuple[str, str]] = {}
                probe_results_lock = threading.Lock()
                with self._cache_lock:
                    for dm_k, dm_ip in dom_ip_map.items():
                        if dm_ip:
                            self._host_to_ip[dm_k.lower()] = dm_ip
                            register_virtual_host_ip(dm_k, dm_ip)

                web_port_candidates = {80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9443, 10000}

                def _fast_probe_host(dom_item: str):
                    if project_id in self.abort_flags:
                        return
                    dip = dom_ip_map.get(dom_item, "")
                    url_host = ScopeGuard.format_url_host(dom_item)
                    is_hv_dom = _dom_priority(dom_item) >= 90
                    live_pts = live_ports_by_ip.get(dip, set()) | live_ports_by_ip.get(dom_item, set())
                    known_pts = open_ports_by_ip.get(dip, set()) | open_ports_by_ip.get(dom_item, set()) | live_pts
                    if (
                        has_active_sweep
                        and not has_proxy_recon
                        and dip
                        and dom_item != primary_host
                        and not cdn_by_dom.get(dom_item)
                        and not (live_pts & web_port_candidates)
                    ):
                        dead_ck = (dip, "no_live_web_port")
                        with self._cache_lock:
                            seen_dw = ip_clone_tracker.get(dead_ck, 0) + 1
                            ip_clone_tracker[dead_ck] = seen_dw
                        if seen_dw > 1:
                            return
                    cand_urls: list[tuple[str, str, int]] = []
                    if dom_item == primary_host and explicit_port:
                        exp_schemes = (
                            (explicit_scheme,)
                            if explicit_scheme in ("http", "https")
                            else (("https", "http") if explicit_port in (443, 8443, 9443) else ("http", "https"))
                        )
                        for sch_e in exp_schemes:
                            cand_urls.append((sch_e, f"{sch_e}://{url_host}:{explicit_port}", int(explicit_port)))
                    std_schemes = ("http", "https") if (80 in (live_pts or known_pts) and 443 not in (live_pts or known_pts)) else ("https", "http")
                    for sch in std_schemes:
                        std_p = 443 if sch == "https" else 80
                        if not (dom_item == primary_host and explicit_port == std_p):
                            cand_urls.append((sch, f"{sch}://{url_host}", std_p))
                    for p_alt in sorted(known_pts & {3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9443, 10000})[:2]:
                        if p_alt != explicit_port:
                            alt_sch = "https" if p_alt in (8443, 9443) else "http"
                            cand_urls.append((alt_sch, f"{alt_sch}://{url_host}:{p_alt}", int(p_alt)))

                    responded_ports: set[int] = set()
                    for sch, u_cand, p_cand in cand_urls:
                        if p_cand in responded_ports:
                            continue
                        h_body = self._stage3_http_probe(
                            project_id, u_cand, tls_info if dom_item == primary_host else {}, scope, log_fn,
                            primary_host=primary_host, ip_clone_tracker=ip_clone_tracker,
                            domain_ip=dip, is_hv_host=is_hv_dom, known_port_live=(p_cand in live_pts),
                        )
                        last_st = int(getattr(self._probe_tls, "last_status", 0) or 0)
                        if last_st > 0:
                            responded_ports.add(p_cand)
                        if h_body:
                            with probe_results_lock:
                                probe_results[dom_item] = (u_cand, h_body)
                            break
                        if sch == "https" and p_cand == 443 and last_st in (200, 201, 204, 301, 302, 303, 307, 308, 401, 403):
                            break

                # Prioritize IP diversity so 500 wildcard subdomains on 1 IP never starve distinct hosts
                batch_to_probe: list[str] = []
                ip_seen_batch: dict[str, int] = {}
                deferred_wildcard: list[str] = []
                for cand_d in unprobed:
                    c_ip = dom_ip_map.get(cand_d, "")
                    if _dom_priority(cand_d) >= 90 or not c_ip or ip_seen_batch.get(c_ip, 0) < 8:
                        batch_to_probe.append(cand_d)
                        if c_ip:
                            ip_seen_batch[c_ip] = ip_seen_batch.get(c_ip, 0) + 1
                    else:
                        deferred_wildcard.append(cand_d)
                    if len(batch_to_probe) >= 60:
                        break
                if len(batch_to_probe) < 60:
                    batch_to_probe.extend(deferred_wildcard[: 60 - len(batch_to_probe)])
                for d_p in batch_to_probe:
                    probed_domains.add(d_p)
                ex_p = concurrent.futures.ThreadPoolExecutor(max_workers=12)
                futs_p = [ex_p.submit(_fast_probe_host, d_i) for d_i in batch_to_probe]
                concurrent.futures.wait(futs_p, timeout=35)
                ex_p.shutdown(wait=False, cancel_futures=True)

                if pass_num == 1:
                    from core.plugin_runner import ScanPhase, run_plugin_safely
                    run_plugin_safely(
                        self.db, project_id, "r1_origin_unmask",
                        origin_and_spa.unmask_cloudflare_origin_ips,
                        self.db, self.session, project_id, apex_domain, primary_host, log_fn,
                        log_fn=log_fn, phase=ScanPhase.ACT_VERIFY,
                    )

                # Phase B: Deep Inspection on top-priority unique live web services (with Smart Clone Deduplication & Tarpit Circuit-Breaker)
                from core.models import get_scan_profile
                stored_p = str(proj.get("scan_profile") or "").strip().lower()
                prof_cfg = get_scan_profile(stored_p or ("deep_web_dast" if recon_mode == "web_js" else ("internal_lan" if recon_mode == "ports" else "external_easm")))
                max_deep_cap = int(prof_cfg.get("max_deep_hosts") or 16)
                with probe_results_lock:
                    probe_snapshot = dict(probe_results)
                live_sorted = sorted(probe_snapshot.keys(), key=lambda x: (-_dom_priority(x), x))
                deep_scanned_count = 0
                for dom in live_sorted[:max_deep_cap]:
                    if project_id in self.abort_flags:
                        break
                    url, html = probe_snapshot[dom]
                    dip = dom_ip_map.get(dom, "")
                    first_lbl = dom.split(".")[0].lower()
                    if dom != primary_host and first_lbl in ("cpcalendars", "cpcontacts", "webdisk", "autodiscover", "ftp", "smtp", "pop", "pop3", "imap", "relay"):
                        log_fn(f"  [Infra-Stub-Skip] {dom} ({url}) -> pochta/fayl servis stabi, og'ir veb-fuzzerlar o'tkazib yuborildi.")
                        continue
                    p_cb = urllib.parse.urlparse(url)
                    cb_origin = f"{p_cb.scheme}://{p_cb.netloc}".lower() if p_cb.netloc else url.lower()
                    cb_ip_origin = f"{p_cb.scheme}://{dip}:{p_cb.port or (443 if p_cb.scheme == 'https' else 80)}".lower() if dip else ""
                    if cb_ip_origin and cb_ip_origin in tarpitted_ips:
                        log_fn(f"  [Firewall-Circuit-Breaker] {dom} ({cb_ip_origin}) origin avvalgi bosqichda tarpit/ban qilingan — ortiqcha kutish o'tkazib yuborildi.")
                        continue
                    try:
                        r_alive = self._raw_session_get(url, timeout=(2.5, 3.5), verify=False, allow_redirects=False, stream=True)
                        r_alive.close()
                    except requests.exceptions.RequestException:
                        with self._cache_lock:
                            self._dead_hosts.add(cb_origin)
                        if cb_ip_origin:
                            tarpitted_ips.add(cb_ip_origin)
                        log_fn(f"  [Firewall-Circuit-Breaker] {dom} ({url}) ulanishni uzdi yoki javob bermayapti (WAF/CSF IP-ban) — sekin modullar o'tkazib yuborildi.")
                        continue
                    m_title = re.search(r"<title[^>]*>(.*?)</title>", html[:80000], re.I | re.S)
                    t_sig = (m_title.group(1).strip().lower()[:60] if m_title else "")
                    if dom != primary_host and t_sig == "telegram web" and "telegram" not in apex_domain.lower() and 10000 <= len(html) <= 25000:
                        if ("reality_decoy", "telegram_web") not in scanned_app_sigs:
                            scanned_app_sigs[("reality_decoy", "telegram_web")] = dom
                            self.db.log_task(
                                project_id,
                                "SPECTRE-Intel",
                                "reality_decoy",
                                "COMPLETED",
                                url,
                                f"Reality Camouflage Decoy ({dom}): 'Telegram Web' ({len(html)}B)",
                            )
                        log_fn(f"  [Decoy-Proxy-Skip] {dom} ({url}) -> 'Telegram Web' TLS maskirovka tuguni, begona JS skan o'tkazib yuborildi.")
                        continue
                    m_gen = re.search(r'<meta[^>]+name=["\']?generator["\']?[^>]*content=["\']([^"\']+)', html[:40000], re.I)
                    gen_fam = (m_gen.group(1).strip().lower().split()[0][:24] if m_gen and m_gen.group(1).strip() else "")
                    raw_scripts = [s.split("/")[-1].split("?")[0] for s in re.findall(r'src=["\']([^"\']+\.js)', html[:80000])]
                    sc_names = tuple(sorted({re.sub(r"[-_.][A-Za-z0-9_-]{6,16}(?=\.js$)", "", fn) for fn in raw_scripts})[:4])
                    norm_chunk = re.sub(r'nonce=["\'][^"\']*["\']|[0-9a-fA-F]{16,}', "", html[:8192])
                    body_sig = "" if (t_sig or sc_names) else hashlib.md5(norm_chunk.encode("utf-8", errors="ignore")).hexdigest()[:10]
                    app_sig = (f"gen:{gen_fam}", sc_names, "") if gen_fam else (t_sig, sc_names, body_sig)
                    if dom != primary_host and html and app_sig in scanned_app_sigs:
                        log_fn(f"  [Smart-Clone-Skip] {dom} ({url}) -> {scanned_app_sigs[app_sig]} bilan bir xil ilova shabloni, takroriy og'ir skan o'tkazib yuborildi.")
                        continue
                    scanned_app_sigs[app_sig] = dom
                    deep_scanned_count += 1
                    total_deep_cap = max(1, min(max_deep_cap, len(live_sorted)))
                    base_frac = 0.68 + 0.20 * ((deep_scanned_count - 1) / total_deep_cap)
                    step_span = 0.20 / total_deep_cap
                    _prog(base_frac, f"Host {deep_scanned_count}/{total_deep_cap} ({dom}): BFS Crawl, Katana & JS Deconstruction...")
                    host_t0 = time.monotonic()
                    is_high_val = (_dom_priority(dom) >= 60) and (deep_scanned_count <= max(8, max_deep_cap // 2))
                    collected_html.append(html[:50000])
                    from core.plugin_runner import ScanPhase, run_plugin_safely
                    js_list = (run_plugin_safely(self.db, project_id, "r1_stage4_html_bfs", self._stage4_html_and_wayback, project_id, url, html, dom, scope, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO) or [])[:35]
                    cli_orchestrator.run_deep_web_and_fuzz_tools(self, project_id, url, dom, primary_host, is_high_val, scope, active_ids, js_list, log_fn, phase="crawl_only")
                    js_list = (run_plugin_safely(self.db, project_id, "r1_stage6_js_deconstruct", self._stage6_js_analyzer, project_id, js_list[:35], url, scope, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO) or js_list)
                    if is_high_val:
                        _prog(base_frac + step_span * 0.45, f"Host {deep_scanned_count}/{total_deep_cap} ({dom}): Parallel OpenAPI, ActiveWeb, Protocol, Schema & Runtime Suites...")
                        self._prefetch_go_web_posture_suite(project_id, apex_domain, url, html, scope, log_fn)
                        suite_jobs = [
                            ("r1_stage5_openapi", self._stage5_openapi_discovery, (project_id, url, scope, log_fn), ScanPhase.ACT_GATHER_INFO),
                            ("r1_active_web_suite", active_web_auditor.run_active_web_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                            ("r1_protocol_suite", protocol_and_client.run_protocol_client_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                            ("r1_schema_iam_suite", schema_and_iam.run_schema_iam_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_GATHER_INFO),
                            ("r1_runtime_suite", runtime_and_network.run_runtime_network_suite, (self, project_id, apex_domain, primary_host, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                        ]
                        ex_hs = concurrent.futures.ThreadPoolExecutor(max_workers=4)
                        futs_hs = [ex_hs.submit(run_plugin_safely, self.db, project_id, j_nm, j_fn, *j_args, log_fn=log_fn, phase=j_ph) for j_nm, j_fn, j_args, j_ph in suite_jobs]
                        concurrent.futures.wait(futs_hs, timeout=34.0)
                        ex_hs.shutdown(wait=False, cancel_futures=True)
                    if dom == primary_host or (time.monotonic() - host_t0) < 90.0:
                        _prog(base_frac + step_span * 0.85, f"Host {deep_scanned_count}/{total_deep_cap} ({dom}): Deep FFUF & Arjun Parameter Discovery...")
                        cli_orchestrator.run_deep_web_and_fuzz_tools(
                            self, project_id, url, dom, primary_host, is_high_val, scope, active_ids, js_list, log_fn, phase="fuzz_only"
                        )
                    else:
                        log_fn(f"  [Time-Budget-Guard] {dom} da tahlil 90s dan oshdi — ortiqcha fuzzing o'tkazib yuborildi.")

            _prog(0.90, "Stage 6/6: Adaptive Brain, SPA Manifests, Secrets, OSINT & DOM Clustering...")
            from core.plugin_runner import ScanPhase, run_plugin_safely
            run_plugin_safely(self.db, project_id, "r1_adaptive_brain", origin_and_spa.run_adaptive_brain_strategy, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
            run_plugin_safely(self.db, project_id, "r1_spa_manifests", origin_and_spa.deconstruct_spa_manifests_and_ssr_state, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_deep_secrets", origin_and_spa.hunt_deep_secrets_and_uz_ecosystem, self.db, self.session, project_id, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_well_known", origin_and_spa.mine_well_known_and_mobile_links, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_oauth_redirects", origin_and_spa.trace_redirect_chains_and_oauth_flows, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
            run_plugin_safely(self.db, project_id, "r1_doc_metadata", origin_and_spa.extract_document_metadata_osint, self.db, self.session, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_ghost_apis", surface_prober.probe_api_versions_and_ghost_endpoints, self.db, project_id, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
            run_plugin_safely(self.db, project_id, "r1_auth_portals", surface_prober.classify_auth_portals_and_schema, self.db, project_id, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_badsecrets", surface_prober.analyze_badsecrets_and_cookies, self.db, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_ssl_deep", cli_orchestrator.audit_ssl_certificates_deep, self.db, project_id, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            run_plugin_safely(self.db, project_id, "r1_osint_emails", surface_prober.harvest_emails_and_osint, self.db, project_id, apex_domain, collected_html, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_END)
            run_plugin_safely(self.db, project_id, "r1_custom_wordlist", surface_prober.build_custom_wordlist_and_params, self.db, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_END)
            run_plugin_safely(self.db, project_id, "r1_cloud_vuln_cli", cli_orchestrator.run_deep_cloud_osint_and_vuln_tools, self, project_id, apex_domain, primary_host, active_ids, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
            run_plugin_safely(self.db, project_id, "r1_dom_clustering", schema_and_iam.cluster_subdomains_by_dom_structure, self.db, self.session, project_id, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_END)

        surface_prober.log_incremental_diff(before_snap, self.db, project_id, log_fn)
        _prog(1.0, "Recon Completed.")

        b_final = self.db.get_project_bundle(project_id)
        unique_ips = sorted({d["ip"] for d in b_final["domains"] if d.get("ip")})
        api_eps = [e["url"] for e in b_final["endpoints"] if e.get("category") in ("api_endpoint", "high_value_endpoint")]
        log_fn("-" * 74)
        log_fn(f"[SPECTRE SURFACE SUMMARY] ({apex_domain})")
        log_fn(f"  - Subdomenlar: {len(b_final['domains'])} ta | Noyob IP/Serverlar: {len(unique_ips)} ta ({', '.join(unique_ips[:4])})")
        log_fn(f"  - Ochiq Portlar: {len(b_final['ports'])} ta | Faol Web Servislar: {len(b_final['http_services'])} ta")
        log_fn(f"  - Jami Endpointlar: {len(b_final['endpoints'])} ta | Yuqori qiymatli API'lar: {len(api_eps)} ta | JS Fayllar: {len(b_final['js_assets'])} ta")
        if api_eps:
            log_fn(f"  - Birinchi navbatda tekshiriladigan API'lar: {', '.join(api_eps[:3])}")
        log_fn("-" * 74)

        self.db.update_project_status(project_id, "RECON_COMPLETED")
        log_fn("--- [PHASE 1] SPECTRE DEEP RECON YAKUNLANDI ---")

    def run_single_subdomain_deep_recon(self, project_id: int, target_host: str, log_fn, progress_fn=None):
        def _prog(frac: float, text: str):
            if progress_fn:
                try:
                    progress_fn(frac, text)
                except Exception:
                    pass

        proj = self.db.get_project(project_id)
        if not proj:
            return
        scope = ScopeGuard(proj["in_scope"], proj["out_of_scope"])
        self._active_scope = scope
        self.osint_session.proxies = dict(getattr(self.session, "proxies", None) or {})
        t_info = ScopeGuard.classify_target(target_host)
        target_host = t_info.get("host") or ScopeGuard.extract_host(target_host)
        explicit_port = t_info.get("explicit_port") or t_info.get("port")
        explicit_scheme = t_info.get("scheme") or ""
        ok, reason = scope.is_in_scope(target_host)
        if not ok:
            log_fn(f"[SCOPE BLOCK] '{target_host}' ruxsat etilgan scope ichida emas: {reason}")
            return

        self.abort_flags.discard(project_id)
        dom_bundle = self.db.get_project_bundle(project_id).get("domains", [])
        with self._cache_lock:
            for k_dead in [k for k in self._dead_hosts if target_host.lower() in k]:
                self._dead_hosts.discard(k_dead)
            for k_fc in [k for k in self._host_fail_counts if target_host.lower() in k]:
                self._host_fail_counts.pop(k_fc, None)
            for wp_k in [k for k in self._web_posture_cache if k[0] == project_id and target_host.lower() in k[1].lower()]:
                self._web_posture_cache.pop(wp_k, None)
            for sd in dom_bundle:
                if sd.get("domain") and sd.get("ip"):
                    self._host_to_ip[sd["domain"].lower()] = sd["ip"]
        for sd in dom_bundle:
            if sd.get("domain") and sd.get("ip"):
                register_virtual_host_ip(sd["domain"], sd["ip"])
        active_ids = {t["id"] for t in self.get_tools_status() if t.get("enabled") and t.get("installed")}
        apex_domain = ScopeGuard.extract_apex_domain(target_host)
        url_host = ScopeGuard.format_url_host(target_host)
        log_fn(f"--- [SINGLE-HOST DEEP RECON] {target_host} ---")

        cancel_ev = self.cancel_events.get(project_id)
        _prog(0.20, f"Single-Host DNS, TLS & Nmap Deep NSE: {target_host}...")
        tls_p = int(explicit_port) if explicit_port and (explicit_port in (443, 8443, 9443) or explicit_scheme == "https") else 443
        tls_info = self._stage2_tls_inspect(project_id, target_host, scope, log_fn, tls_port=tls_p, single_host_only=True)
        if project_id in self.abort_flags or (cancel_ev is not None and cancel_ev.is_set()):
            return
        cli_orchestrator.run_deep_network_and_ad_tools(self, project_id, target_host, active_ids, log_fn, target_host_only=target_host)
        if project_id in self.abort_flags or (cancel_ev is not None and cancel_ev.is_set()):
            return
        surface_prober.probe_nonstandard_web_ports(self.db, self.session, project_id, log_fn, target_host=target_host)

        _prog(0.55, f"Single-Host Deep Web, FFUF, Katana, Arjun & JS: {target_host}...")
        cand_single_urls: list[str] = []
        if explicit_port:
            sch_list = (explicit_scheme,) if explicit_scheme in ("http", "https") else (("https", "http") if explicit_port in (443, 8443, 9443) else ("http", "https"))
            for s_c in sch_list:
                cand_single_urls.append(f"{s_c}://{url_host}:{explicit_port}")
        for s_std in ("https", "http"):
            cand_single_urls.append(f"{s_std}://{url_host}")
        for url in dict.fromkeys(cand_single_urls):
            html = self._stage3_http_probe(project_id, url, tls_info, scope, log_fn)
            if html:
                from core.plugin_runner import ScanPhase, run_plugin_safely
                js_list = run_plugin_safely(self.db, project_id, "r1_single_stage4_bfs", self._stage4_html_and_wayback, project_id, url, html, target_host, scope, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO) or []
                cli_orchestrator.run_deep_web_and_fuzz_tools(
                    self, project_id, url, target_host, target_host, True, scope, active_ids, js_list, log_fn, phase="crawl_only"
                )
                js_list = (run_plugin_safely(self.db, project_id, "r1_single_stage6_js", self._stage6_js_analyzer, project_id, js_list, url, scope, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO) or js_list)
                self._prefetch_go_web_posture_suite(project_id, apex_domain, url, html, scope, log_fn)
                s_jobs = [
                    ("r1_single_openapi", self._stage5_openapi_discovery, (project_id, url, scope, log_fn), ScanPhase.ACT_GATHER_INFO),
                    ("r1_single_active_web", active_web_auditor.run_active_web_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                    ("r1_single_protocol", protocol_and_client.run_protocol_client_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                    ("r1_single_schema_iam", schema_and_iam.run_schema_iam_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_GATHER_INFO),
                    ("r1_single_runtime", runtime_and_network.run_runtime_network_suite, (self, project_id, apex_domain, target_host, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                ]
                ex_s1 = concurrent.futures.ThreadPoolExecutor(max_workers=4)
                futs_s1 = [ex_s1.submit(run_plugin_safely, self.db, project_id, j_nm, j_fn, *j_a, log_fn=log_fn, phase=j_p) for j_nm, j_fn, j_a, j_p in s_jobs]
                concurrent.futures.wait(futs_s1, timeout=34.0)
                ex_s1.shutdown(wait=False, cancel_futures=True)
                cli_orchestrator.run_deep_web_and_fuzz_tools(self, project_id, url, target_host, target_host, True, scope, active_ids, js_list, log_fn, phase="fuzz_only")
                break

        _prog(0.85, f"Single-Host Adaptive Brain, SPA Manifest & SecretHunter: {target_host}...")
        from core.plugin_runner import ScanPhase, run_plugin_safely
        run_plugin_safely(self.db, project_id, "r1_single_adaptive_brain", origin_and_spa.run_adaptive_brain_strategy, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
        run_plugin_safely(self.db, project_id, "r1_single_spa_manifests", origin_and_spa.deconstruct_spa_manifests_and_ssr_state, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
        run_plugin_safely(self.db, project_id, "r1_single_deep_secrets", origin_and_spa.hunt_deep_secrets_and_uz_ecosystem, self.db, self.session, project_id, log_fn, target_host, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
        run_plugin_safely(self.db, project_id, "r1_single_well_known", origin_and_spa.mine_well_known_and_mobile_links, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
        run_plugin_safely(self.db, project_id, "r1_single_oauth_redirects", origin_and_spa.trace_redirect_chains_and_oauth_flows, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
        run_plugin_safely(self.db, project_id, "r1_single_cloud_vuln_cli", cli_orchestrator.run_deep_cloud_osint_and_vuln_tools, self, project_id, apex_domain, target_host, active_ids, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
        _prog(1.0, f"Deep Scan Completed: {target_host}")
        log_fn(f"--- [SINGLE-HOST DEEP RECON YAKUNLANDI] {target_host} ---")

