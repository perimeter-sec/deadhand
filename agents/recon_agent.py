import collections, concurrent.futures, contextlib, contextvars, datetime, hashlib, ipaddress, os, re
import shlex, socket, ssl, threading, time, urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore[assignment]

from core.database import DatabaseManager
from core.models import safe_yaml_load_fallback
from core.http_engine import (
    _SENSITIVE_AUTH_HEADERS,
    _UNSAFE_METADATA_HOSTNAMES,
    _canonical_http_origin,
    DeadHandConnectionError,
    DeadHandConnectTimeout,
    DeadHandHttpError,
    DeadHandHttpSession,
    DeadHandInvalidURL,
    DeadHandReadTimeout,
    DeadHandTooManyRedirects,
    execute_via_go_http_exchange,
    get_project_js_cache_dir,
    is_unsafe_redirect_target,
)
from core.native_bridge import (
    fast_go_crawl_bfs,
    fast_go_fetch_js_batch,
    fast_go_probe_http_batch,
    fast_go_query_dns_batch,
    fast_go_recon_dns,
    fast_rust_extract_html_surface,
    get_go_indexer_bin,
    is_native_eligible_session,
    is_vendor_js_or_map_py,
)


def _is_vendor_js_or_map(url_or_path: str) -> bool:
    return is_vendor_js_or_map_py(url_or_path)
from core.scope_guard import ScopeGuard
from agents import (
    active_web_auditor, cli_orchestrator, origin_and_spa, protocol_and_client,
    runtime_and_network, schema_and_iam, surface_prober,
)

_ORIG_SOCKET_GETADDRINFO = getattr(socket, "_deadhand_orig_getaddrinfo", socket.getaddrinfo)
_VIRTUAL_HOST_IP_MAP: dict[str, str] = {}
_SCOPED_VHOST_MAPS: dict[str, dict[str, str]] = {}
_ACTIVE_VHOST_SCOPE: contextvars.ContextVar[str] = contextvars.ContextVar("deadhand_vhost_scope", default="default")
_VHOST_MAP_LOCK = threading.RLock()

def set_virtual_host_scope(scope_id: str = "default") -> contextvars.Token:
    return _ACTIVE_VHOST_SCOPE.set(str(scope_id or "default"))

def register_virtual_host_ip(host: str, ip_addr: str, scope_id: str | None = None) -> None:
    h_clean, ip_clean = (host or "").strip().lower().strip("[]"), (ip_addr or "").strip().strip("[]")
    if h_clean and ip_clean and h_clean != ip_clean:
        eff_scope = str(scope_id or _ACTIVE_VHOST_SCOPE.get() or "default")
        with _VHOST_MAP_LOCK:
            _SCOPED_VHOST_MAPS.setdefault(eff_scope, {})[h_clean] = ip_clean
            if eff_scope == "default":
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

def _deadhand_vhost_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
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


if not hasattr(socket, "_deadhand_orig_getaddrinfo"):
    socket._deadhand_orig_getaddrinfo = _ORIG_SOCKET_GETADDRINFO
    socket.getaddrinfo = _deadhand_vhost_getaddrinfo


class _ScopedHttpCache(collections.OrderedDict):
    def __contains__(self, key: object) -> bool:
        if isinstance(key, tuple) and len(key) == 2:
            return any(
                isinstance(k, tuple)
                and (
                    (len(k) == 3 and k[1] == key[0] and k[2] == key[1])
                    or (len(k) >= 2 and k[0] == key[0] and k[1] == key[1])
                )
                for k in self.keys()
            )
        return super().__contains__(key)


class DeadHandReconEngine:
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
        self._explicit_registry = registry_path is not None
        self.registry_path = Path(registry_path) if registry_path else default_reg
        self.session = DeadHandHttpSession()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        })
        self.osint_session = DeadHandHttpSession()
        self.osint_session.headers.update({
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        })
        _orig_osint_get = self.osint_session.get

        def _native_osint_get(url, **kw):
            if is_native_eligible_session(self.osint_session) and get_go_indexer_bin() is not None:
                osint_kw = dict(kw)
                osint_kw.pop("stream", None)
                osint_kw.setdefault("verify", True)
                return execute_via_go_http_exchange(
                    self.osint_session,
                    "GET",
                    url,
                    osint_kw,
                    max_bytes=1048576,
                    strict_block_unscoped_loopback=True,
                )
            return _orig_osint_get(url, **kw)

        _native_osint_get._deadhand_unpatched = True
        self.osint_session.get = _native_osint_get
        self._active_scope: ScopeGuard | None = None
        self._http_get_cache: _ScopedHttpCache = _ScopedHttpCache()
        self._cache_lock = threading.Lock()
        self._probe_tls = threading.local()
        self._host_fail_counts: dict[str, int] = {}
        self._dead_hosts: set[str] = set()
        self._host_to_ip: dict[str, str] = {}
        self._seen_ext_redirects: set[tuple[int, str]] = set()
        self._ran_apex_suites: dict[int, set[str]] = {}
        self._apex_suite_lock = threading.Lock()
        self._seen_js_by_proj: dict[int, set[str]] = {}
        self._seen_archive_ips: set[tuple[int, str]] = set()
        self._web_posture_cache: dict[tuple[int, str], dict] = {}
        self.session._web_posture_cache = self._web_posture_cache
        self.session._web_posture_cache_lock = self._cache_lock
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

        _guarded_prepare._deadhand_unpatched = True
        self.session.prepare_request = _guarded_prepare

        def _guard_call(fn, url, **kwargs):
            want_redirects = bool(kwargs.pop("allow_redirects", True))
            cur_url = str(url)
            cur_fn = fn
            _, init_orig = _canonical_http_origin(cur_url)
            crossed_origin = False
            max_hops = 4 if want_redirects else 0

            for hop in range(max_hops + 1):
                h_extracted = ScopeGuard.extract_host(cur_url)
                if not h_extracted:
                    raise DeadHandInvalidURL(f"Blocked malformed URL: {cur_url}")
                p_u = urllib.parse.urlparse(cur_url)
                if (p_u.scheme or "").lower() not in ("http", "https"):
                    raise DeadHandInvalidURL(f"Blocked unsupported scheme: {cur_url}")
                h_only = h_extracted.lower()
                if hop == 0:
                    px_on = bool(self.session.proxies)
                    sc_cur = self._active_scope
                    has_explicit_in_scope = sc_cur is not None and bool(sc_cur.in_scope)
                    try:
                        hop0_ips = [ipaddress.ip_address(h_only)]
                    except ValueError:
                        if h_only in _UNSAFE_METADATA_HOSTNAMES:
                            raise DeadHandInvalidURL(f"Blocked cloud metadata host: {cur_url}")
                        if h_only == "localhost" or h_only.endswith((".localhost", ".internal")):
                            if not (has_explicit_in_scope and sc_cur.is_in_scope(cur_url)[0]):
                                raise DeadHandInvalidURL(f"Blocked internal/metadata host: {cur_url}")
                        hop0_ips = [] if px_on else (sc_cur or ScopeGuard("", ""))._resolve_host_ips(h_only)
                    for ip0 in hop0_ips:
                        if ScopeGuard.is_cloud_metadata_or_nonroutable_ip(ip0):
                            raise DeadHandInvalidURL(f"Blocked cloud metadata/non-routable IP ({ip0}): {cur_url}")
                        eff_ip0 = ScopeGuard._unwrap_ip(ip0)
                        if eff_ip0.is_loopback or eff_ip0.is_link_local or eff_ip0.is_multicast or eff_ip0.is_unspecified:
                            explicit_ok = has_explicit_in_scope and (
                                sc_cur.is_in_scope(str(eff_ip0))[0]
                                or sc_cur.is_in_scope(str(ip0))[0]
                                or (eff_ip0.is_loopback and h_only == "localhost" and sc_cur.is_in_scope(cur_url)[0])
                            )
                            if not explicit_ok:
                                raise DeadHandInvalidURL(f"Blocked loopback/link-local/metadata IP ({ip0}): {cur_url}")
                _, cur_orig = _canonical_http_origin(cur_url)
                if hop > 0 and cur_orig != init_orig:
                    crossed_origin = True
                h_key = cur_orig or (f"{p_u.scheme}://{p_u.netloc}".lower() if p_u.netloc else h_only)
                with self._cache_lock:
                    if h_key and h_key in self._dead_hosts:
                        raise DeadHandConnectTimeout(f"Circuit-Breaker: {h_key} unreachable")

                hop_kw = dict(kwargs)
                hop_kw["allow_redirects"] = False
                need_strip_auth = crossed_origin or (
                    self._active_scope is not None
                    and bool(self._active_scope.in_scope)
                    and not self._active_scope.is_in_scope(cur_url)[0]
                )
                if need_strip_auth:
                    hop_kw.pop("cookies", None)
                    merged_h = dict(self.session.headers)
                    if isinstance(hop_kw.get("headers"), collections.abc.Mapping):
                        merged_h.update(hop_kw["headers"])
                    for hk in list(merged_h.keys()):
                        if hk.lower() in _SENSITIVE_AUTH_HEADERS or hk.lower() == "cookie":
                            merged_h[hk] = None
                    hop_kw["headers"] = merged_h

                caller_stream = bool(hop_kw.get("stream", False))
                path_l = (p_u.path or "").lower()
                cap_b = 1800000 if path_l.endswith((".js", ".map", ".json", ".wasm", ".xml")) else 655360
                use_go_hop = (
                    is_native_eligible_session(self.session)
                    and (get_go_indexer_bin() is not None)
                )
                use_cap = (not use_go_hop) and (cur_fn is _orig_get) and not caller_stream and hasattr(_orig_get, "__call__")
                if use_cap:
                    hop_kw["stream"] = True
                try:
                    if use_go_hop:
                        m_hop = "POST" if cur_fn is _orig_post else ("HEAD" if cur_fn is _orig_head else ("OPTIONS" if cur_fn is _orig_options else "GET"))
                        resp = execute_via_go_http_exchange(
                            self.session,
                            m_hop,
                            cur_url,
                            hop_kw,
                            max_bytes=cap_b,
                            scope=self._active_scope,
                            strict_block_unscoped_loopback=True,
                            strip_auth=need_strip_auth,
                        )
                    else:
                        self._probe_tls.strip_auth = need_strip_auth
                        try:
                            resp = cur_fn(cur_url, **hop_kw)
                        finally:
                            self._probe_tls.strip_auth = False
                    status_c = getattr(resp, "status_code", 200)
                    loc_hdr = (getattr(resp, "headers", {}) or {}).get("Location", "")
                    if use_cap and hasattr(resp, "iter_content"):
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
                            if isinstance(kwargs.get("headers"), dict):
                                kwargs["headers"] = {
                                    hk: hv
                                    for hk, hv in kwargs["headers"].items()
                                    if str(hk).lower() not in ("content-type", "content-length", "transfer-encoding")
                                }
                        cur_url = nxt_url
                        continue
                    return resp
                except (DeadHandInvalidURL, DeadHandTooManyRedirects):
                    raise
                except (DeadHandConnectTimeout, DeadHandConnectionError, DeadHandReadTimeout, OSError) as exc:
                    if type(exc).__name__ in ("InvalidURL", "TooManyRedirects"):
                        raise
                    if h_key:
                        with self._cache_lock:
                            cnt = self._host_fail_counts.get(h_key, 0) + 1
                            self._host_fail_counts[h_key] = cnt
                            if cnt >= 4:
                                self._dead_hosts.add(h_key)
                    raise
            raise DeadHandTooManyRedirects(f"Redirect limit exceeded: {url}")

        def _cached_session_get(url, **kwargs):
            bypass_cache = bool(kwargs.pop("_bypass_cache", False))
            if not bypass_cache and not kwargs.get("headers") and not kwargs.get("stream") and not kwargs.get("params"):
                ckey = (self._http_cache_context_sig(), str(url), bool(kwargs.get("allow_redirects", True)))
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

        _cached_session_get._deadhand_unpatched = True
        _guarded_post._deadhand_unpatched = True
        _guarded_head._deadhand_unpatched = True
        _guarded_options._deadhand_unpatched = True
        self.session.get = _cached_session_get
        self.session.post = _guarded_post
        self.session.head = _guarded_head
        self.session.options = _guarded_options
        self.active_procs: dict[int, list[object]] = {}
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
            self.active_procs.pop(project_id, None)
        if log_fn:
            log_fn("[ABORT] Barcha faol razvedka jarayonlari foydalanuvchi tomonidan to'xtatildi.")

    _SOVEREIGN_CAPABILITY_ALIASES: dict[str, str] = {
        "osint_mesh": "deadhand_osint_mesh",
        "go_recon_dns": "deadhand_dns_resolver",
        "go_tls_san": "deadhand_ct_san_correlator",
        "go_dns_axfr": "deadhand_dns_axfr_verifier",
        "go_tls_posture": "deadhand_tls_asn_intel",
        "cpp_epoll_tcp": "deadhand_epoll_portscan",
        "udp_wire_probe": "deadhand_udp_datagram_prober",
        "go_service_demux": "deadhand_proto_demux",
        "cidr_aggregate": "deadhand_cidr_aggregator",
        "go_smb_ssh_wire": "deadhand_smb_ssh_wire",
        "go_kerberos_kdc": "deadhand_kerberos_kdc_wire",
        "go_ldap_posture": "deadhand_ldap_posture",
        "go_http_probe": "deadhand_http_prober",
        "go_http_cpe_probe": "deadhand_cpe_fingerprinter",
        "rust_cpe_consolidate": "deadhand_cpe_fingerprinter",
        "go_waf_classifier": "deadhand_cdn_waf_classifier",
        "go_http2_bfs": "deadhand_http2_bfs",
        "go_archive_cdx": "deadhand_archive_cdx",
        "go_openapi_schema": "deadhand_openapi_schema",
        "go_route_cataloger": "deadhand_route_cataloger",
        "go_config_verifier": "deadhand_config_artifact_verifier",
        "go_param_bisect": "deadhand_param_miner",
        "rust_dom_route_lexer": "deadhand_dom_route_lexer",
        "rust_js_deconstructor": "deadhand_js_ast_intel",
        "go_cloud_storage_acl": "deadhand_cloud_storage",
        "go_nvt_cluster": "deadhand_nvt_cluster",
        "go_yaml_nvt_v2": "deadhand_yaml_nvt_v2",
        "go_reflection_ast": "deadhand_reflection_ast",
        "rust_secret_vault": "deadhand_secret_vault",
    }

    def _find_binary(self, binary_name: str) -> str | None:
        b_raw = str(binary_name or "").strip()
        b_low = b_raw.lower()
        if b_low in ("builtin", "native") or b_low.startswith(("builtin:", "native:")):
            return "builtin"
        if b_low.startswith("deadhand_"):
            return f"native:{b_low}"
        canon = self._SOVEREIGN_CAPABILITY_ALIASES.get(b_low)
        if canon:
            return f"native:{canon}"
        return None

    def _http_cache_context_sig(self) -> str:
        scope_k = str(_ACTIVE_VHOST_SCOPE.get() or "default")
        px_u = cli_orchestrator._get_session_proxy_url(self.session)
        auth_parts: list[str] = []
        for hk, hv in sorted((getattr(self.session, "headers", None) or {}).items()):
            if str(hk).lower() in _SENSITIVE_AUTH_HEADERS or str(hk).lower() == "cookie":
                auth_parts.append(f"{str(hk).lower()}={hv}")
        jar = getattr(self.session, "cookies", None)
        if jar:
            try:
                for ck in jar:
                    cn = getattr(ck, "name", "")
                    cv = getattr(ck, "value", "")
                    cd = getattr(ck, "domain", "")
                    if cn:
                        auth_parts.append(f"ck:{cd}:{cn}={cv}")
            except Exception:
                pass
        auth_dig = hashlib.sha256("|".join(auth_parts).encode("utf-8", errors="ignore")).hexdigest()[:16] if auth_parts else "anon"
        return f"{scope_k}|{px_u}|{auth_dig}"

    def _is_registry_writable_in_place(self) -> bool:
        target = self.registry_path
        return bool(
            (target.exists() and os.access(target, os.W_OK) and os.access(target.parent, os.W_OK))
            or (not target.exists() and target.parent.is_dir() and os.access(target.parent, os.W_OK))
        )

    def _get_readable_registry_path(self) -> Path:
        if not getattr(self, "_explicit_registry", False) or not self._is_registry_writable_in_place():
            from core.models import resolve_writable_runtime_dir
            rt_reg = resolve_writable_runtime_dir(self.registry_path.parent.parent) / "config" / self.registry_path.name
            if rt_reg.is_file() and not rt_reg.is_symlink():
                return rt_reg
        return self.registry_path

    def _get_writable_registry_path(self) -> Path:
        target = self.registry_path
        if target.is_symlink():
            raise OSError(f"Refusing to write symlinked registry: {target}")
        if self._is_registry_writable_in_place():
            return target
        from core.models import resolve_writable_runtime_dir
        rt_reg = resolve_writable_runtime_dir(target.parent.parent) / "config" / target.name
        if rt_reg.is_symlink():
            raise OSError(f"Refusing to write symlinked runtime registry: {rt_reg}")
        return rt_reg

    def _atomic_write_registry(self, yaml_text: str) -> Path:
        out_pf = self._get_writable_registry_path()
        if out_pf.is_symlink() or (out_pf.parent.exists() and out_pf.parent.is_symlink()):
            raise OSError(f"Refusing symlinked registry path: {out_pf}")
        out_pf.parent.mkdir(parents=True, exist_ok=True)
        tmp_pf = out_pf.with_name(f".{out_pf.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(tmp_pf), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(yaml_text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_pf, out_pf)
        return out_pf

    def get_tools_status(self) -> list[dict]:
        reg_pf = self._get_readable_registry_path()
        if not reg_pf.exists() or reg_pf.is_symlink():
            return []
        data = safe_yaml_load_fallback(reg_pf.read_text(encoding="utf-8")) or {}
        tools = data.get("tools", [])
        result = []
        for t in tools:
            bin_path = self._find_binary(t.get("binary", ""))
            t_copy = dict(t)
            t_copy["installed"] = bin_path is not None
            kern_lbl = str(t.get("kernel") or "").strip()
            t_copy["resolved_path"] = (kern_lbl or bin_path) if bin_path is not None else "Not Installed"
            result.append(t_copy)
        return result

    def resolve_active_tool_ids(self, enable_cli: bool = True, explicit_ids: list[str] | None = None) -> list[str]:
        if explicit_ids is not None:
            return list(dict.fromkeys(explicit_ids))
        tools = self.get_tools_status()
        if not enable_cli:
            return [t["id"] for t in tools if bool(t.get("baseline")) and t.get("enabled", True)]
        return [t["id"] for t in tools if t.get("enabled", True) and t.get("installed")]

    def save_custom_tool(self, tool_data: dict):
        import json as _json
        src_pf = self._get_readable_registry_path()
        raw_txt = src_pf.read_text(encoding="utf-8") if (src_pf.is_file() and not src_pf.is_symlink()) else ""
        data = safe_yaml_load_fallback(raw_txt) or {"version": "2.0", "tools": []}
        tools = [t for t in data.get("tools", []) if t.get("id") != tool_data.get("id")]
        tools.append(tool_data)
        data["tools"] = tools
        dumped = yaml.safe_dump(data, sort_keys=False, allow_unicode=True) if yaml is not None else _json.dumps(data, indent=2, ensure_ascii=False)
        self._atomic_write_registry(dumped)

    def toggle_tool(self, tool_id: str, enabled: bool):
        import json as _json
        src_pf = self._get_readable_registry_path()
        raw_txt = src_pf.read_text(encoding="utf-8") if (src_pf.is_file() and not src_pf.is_symlink()) else ""
        data = safe_yaml_load_fallback(raw_txt) or {}
        for t in data.get("tools", []):
            if t.get("id") == tool_id:
                t["enabled"] = bool(enabled)
        dumped = yaml.safe_dump(data, sort_keys=False, allow_unicode=True) if yaml is not None else _json.dumps(data, indent=2, ensure_ascii=False)
        self._atomic_write_registry(dumped)

    def _run_cli(self, cmd: str | list[str], log_fn, timeout: int = 45, project_id: int = 0) -> str:
        if self._is_aborted(project_id):
            return ""
        prx_env = cli_orchestrator._get_session_proxy_url(self.session)
        if prx_env and not cli_orchestrator._verify_proxy_fail_closed(prx_env):
            return ""

        tokens = [str(x) for x in cmd] if isinstance(cmd, list) else shlex.split(str(cmd or ""), posix=True)
        if not tokens:
            return ""
        head = Path(tokens[0]).name.lower()
        if head == "echo" and "|" in tokens:
            pipe_idx = tokens.index("|")
            head = Path(tokens[pipe_idx + 1]).name.lower() if pipe_idx + 1 < len(tokens) else head
        head = head.removeprefix("builtin:").removeprefix("native:")
        cap_id = self._SOVEREIGN_CAPABILITY_ALIASES.get(head, head or "native_recon")

        target_url = next((t for t in tokens if t.startswith(("http://", "https://"))), "")
        target_dom = ""
        for idx_t, tok in enumerate(tokens):
            if tok in ("-d", "-t", "--domain", "-host") and idx_t + 1 < len(tokens):
                target_dom = tokens[idx_t + 1].strip().lower()
                break
        if not target_dom and target_url:
            target_dom = ScopeGuard.extract_host(target_url).lower()
        if not target_dom:
            for tok in reversed(tokens[1:]):
                if "." in tok and not tok.startswith("-") and "/" not in tok:
                    target_dom = tok.strip().lower()
                    break

        from agents import recon_stage36_native
        sc_cur = self._active_scope or ScopeGuard(target_dom or target_url, "")
        _, vhost_map, in_hosts, out_hosts, auth_hdrs, js_cdir = recon_stage36_native.build_session_transport_ctx(
            self.db, self.session, project_id, scope=sc_cur
        )
        out_lines: list[str] = []
        bound_s = max(4.0, min(float(timeout), 25.0))
        log_fn(f"[NATIVE-CAP] native:{cap_id} ({target_url or target_dom or 'local'})")

        if cap_id in ("deadhand_dns_resolver", "deadhand_ct_san_correlator", "deadhand_dns_axfr_verifier", "deadhand_dns_permutation") and target_dom:
            apex_d = ScopeGuard.extract_apex_domain(target_dom) or target_dom
            rep_d = fast_go_recon_dns(
                {
                    "apex_domain": apex_d,
                    "candidate_subdomains": [target_dom],
                    "max_wordlist_items": 60,
                    "proxy_url": prx_env,
                    "timeout_ms": 2500,
                    "enable_tls_inspect": (cap_id == "deadhand_ct_san_correlator"),
                    "enable_axfr": (cap_id == "deadhand_dns_axfr_verifier" and not prx_env),
                },
                timeout_s=bound_s,
            )
            for nd in rep_d.get("resolved_domains") or []:
                if isinstance(nd, dict) and nd.get("domain"):
                    d_nm = str(nd["domain"]).strip().lower()
                    ips = nd.get("ipv4") or []
                    out_lines.append(f"{d_nm} [A] [{ips[0]}]" if ips else d_nm)
        elif cap_id in ("deadhand_http2_bfs", "deadhand_js_ast_intel") and target_url:
            depth_n = 3 if ("-d" in tokens and "3" in tokens) else 2
            apex_d = ScopeGuard.extract_apex_domain(target_dom) or target_dom
            rep_c = fast_go_crawl_bfs(
                {
                    "base_url": target_url,
                    "apex_domain": apex_d,
                    "in_scope_hosts": in_hosts,
                    "out_of_scope": out_hosts,
                    "vhost_ip_map": vhost_map,
                    "proxy_url": prx_env,
                    "custom_headers": auth_hdrs,
                    "max_depth": depth_n,
                    "max_pages": 24,
                    "concurrency": 6,
                    "timeout_ms": 3500,
                    "probe_openapi": False,
                    "probe_diff_params": False,
                },
                timeout_s=bound_s,
            )
            js_found = [str(j) for j in (rep_c.get("js_bundles") or rep_c.get("js_urls") or []) if j]
            if js_found and js_cdir:
                fast_go_fetch_js_batch(
                    {
                        "urls": js_found[:16],
                        "js_cache_dir": js_cdir,
                        "vhost_ip_map": vhost_map,
                        "proxy_url": prx_env,
                        "custom_headers": auth_hdrs,
                        "in_scope_hosts": in_hosts,
                        "out_of_scope": out_hosts,
                        "concurrency": 6,
                        "timeout_ms": 4000,
                    },
                    timeout_s=min(bound_s, 14.0),
                )
            if cap_id == "deadhand_js_ast_intel":
                out_lines.extend(js_found)
            else:
                out_lines.extend(str(ep.get("url") or "") for ep in (rep_c.get("endpoints") or []) if isinstance(ep, dict) and ep.get("url"))
                out_lines.extend(js_found)
        elif cap_id in ("deadhand_http_prober", "deadhand_cpe_fingerprinter", "deadhand_cdn_waf_classifier") and (target_url or target_dom):
            u_p = target_url or f"https://{target_dom}"
            pu = urllib.parse.urlparse(u_p)
            sch = (pu.scheme or "https").lower()
            hn = (pu.hostname or target_dom).lower()
            pt = int(pu.port or (443 if sch == "https" else 80))
            rep_h = fast_go_probe_http_batch(
                {
                    "hosts": [{"domain": hn, "is_hv": True, "candidates": [{"scheme": sch, "url": u_p, "port": pt, "known_live": True}]}],
                    "primary_host": hn,
                    "in_scope_hosts": in_hosts,
                    "out_of_scope": out_hosts,
                    "vhost_ip_map": vhost_map,
                    "proxy_url": prx_env,
                    "custom_headers": auth_hdrs,
                    "js_cache_dir": js_cdir,
                    "concurrency": 2,
                    "timeout_ms": 3500,
                },
                timeout_s=min(bound_s, 12.0),
            )
            svc0 = (rep_h.get("services") or [{}])[0] if (rep_h.get("services")) else {}
            live_hit = (rep_h.get("live_hosts") or {}).get(hn) or {}
            cf_h = str(live_hit.get("cache_file") or "")
            live_b = Path(cf_h).read_text(encoding="utf-8", errors="ignore") if (cf_h and Path(cf_h).is_file() and not Path(cf_h).is_symlink()) else str(live_hit.get("body") or "")
            surf_h = fast_rust_extract_html_surface(live_b[:80000]) if live_b else {}
            techs = list(dict.fromkeys([str(x) for x in (svc0.get("tech_stack") or []) if x] + [str(x) for x in (surf_h.get("dom_tech_versions") or []) if x]))
            if cap_id == "deadhand_cdn_waf_classifier" and svc0.get("waf"):
                out_lines.append(f"The site {u_p} is behind {svc0['waf']}")
            elif cap_id == "deadhand_http_prober" and svc0.get("url"):
                out_lines.append(str(svc0["url"]))
            elif svc0:
                import json as _json_rc
                out_lines.append(_json_rc.dumps({"url": svc0.get("url", u_p), "status_code": svc0.get("status_code", 0), "tech": techs}))

        if project_id > 0:
            self.db.log_task(
                project_id, "DEADHAND-Recon", cap_id, "COMPLETED",
                f"native:{cap_id} {(target_url or target_dom)[:120]}".strip(),
                f"Native Go/Rust execution yielded {len(out_lines)} records",
            )
        return "\n".join(x for x in out_lines if x)

    # --- STAGE 1: MULTI-SOURCE PASSIVE OSINT & DNS ---
    def _stage1_crtsh(self, project_id: int, domain: str, scope: ScopeGuard, log_fn):
        from agents import recon_stage12_native
        recon_stage12_native.run_passive_osint_mesh(self, project_id, domain, scope, log_fn)

    def _stage1_dns_enum(self, project_id: int, base_domain: str, scope: ScopeGuard, log_fn, only_unresolved: bool = False):
        if getattr(self.session, "proxies", None):
            return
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
            log_fn(f"[DEADHAND Smart Mutator & Sub-Zone Engine] {len(perm_candidates)} ta mutatsiya va 3-darajali sub-zonalar ({len(subzones)} sub-zones) tekshirilmoqda...")
            recon_stage12_native.run_native_go_stage1_dns(
                self, project_id, base_domain, scope, log_fn,
                max_wordlist_items=0, extra_candidates=perm_candidates, only_unresolved=True,
            )
        self.db.log_task(project_id, "DEADHAND-Recon", "deadhand_dns_permutation", "COMPLETED", f"native:go_dns_permutation {apex_domain}", f"Checked {len(candidates)} candidates & {len(perm_candidates)} permutations")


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
        log_fn(f"[DEADHAND Stage 2] Shodan InternetDB orqali {len(ip_to_hosts)} ta noyob IP (portlar, CPE va CVE) parallel tekshirilmoqda...")

        def _host_rank(h_name: str) -> int:
            if h_name.startswith(("ns1.", "ns2.", "ns.", "www.ns")):
                return 0
            if any(k in h_name.split(".")[0] for k in ("api", "admin", "my", "id", "auth", "sso", "portal")):
                return 2
            return 1

        cve_re = re.compile(r"^CVE-(1999|20[0-2]\d)-\d{4,7}$")
        max_cve_year = datetime.date.today().year
        shodan_cve_hits: list[tuple[str, str, list[str], list[str]]] = []
        shodan_lock = threading.Lock()

        def _query_one_ip(item: tuple[str, list[str]]):
            ip, hosts = item
            try:
                r = self.osint_session.get(f"https://internetdb.shodan.io/{urllib.parse.quote(ip, safe=':')}", timeout=7)
                if r.status_code != 200:
                    return
                data = r.json()
                ports = data.get("ports", [])
                cpes = [str(c) for c in (data.get("cpes") or []) if c]
                raw_vulns = data.get("vulns", [])
                valid_vulns: list[str] = []
                for rv in (raw_vulns or []):
                    cv_u = str(rv or "").strip().upper()
                    m_cv = cve_re.match(cv_u)
                    if m_cv and int(m_cv.group(1)) <= max_cve_year and cv_u not in valid_vulns:
                        valid_vulns.append(cv_u)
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
                if valid_vulns:
                    with shodan_lock:
                        shodan_cve_hits.append((ip, primary_h, valid_vulns, cpes))
                log_fn(f"  [+] Shodan InternetDB ({ip} -> {primary_h}): Ports={ports} | CPEs={len(cpes)} | CVEs={len(valid_vulns)}")
            except Exception:
                pass

        ex_sh = concurrent.futures.ThreadPoolExecutor(max_workers=10)
        futs_sh = [ex_sh.submit(_query_one_ip, item) for item in list(ip_to_hosts.items())[:40]]
        concurrent.futures.wait(futs_sh, timeout=18)
        ex_sh.shutdown(wait=False, cancel_futures=True)

        if shodan_cve_hits:
            shodan_cve_hits.sort(key=lambda x: x[0])
            if len(shodan_cve_hits) == 1:
                ip0, ph0, vulns0, cpes0 = shodan_cve_hits[0]
                sh_title = f"Passive Host IP CVE Inventory on {ip0} ({len(vulns0)} Advisories)"
                sh_asset = f"{ph0} ({ip0})"
                sh_ev = f"CVEs: {', '.join(vulns0[:10])} | CPEs: {', '.join(cpes0[:4])}"
            else:
                uniq_cves = list(dict.fromkeys(cv for _, _, vs, _ in shodan_cve_hits for cv in vs))
                per_ip_s = " ; ".join(f"{ph} ({ip_s}): {', '.join(vs[:5])}" for ip_s, ph, vs, _ in shodan_cve_hits[:8])
                sh_title = f"Passive Host IP CVE Inventory (Across {len(shodan_cve_hits)} Origin IPs)"
                sh_asset = f"{shodan_cve_hits[0][1]} (+{len(shodan_cve_hits) - 1} origin IPs)"
                sh_ev = f"Origin IPs ({len(shodan_cve_hits)}), Unique CVEs ({len(uniq_cves)}): {per_ip_s}"
            self.db.upsert_finding(
                project_id, "DEADHAND-Recon", sh_title,
                "Vulnerable Components (CVE)", "Medium", 6.5, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
                "CWE-1104", "A06:2021 - Vulnerable and Outdated Components", sh_asset, sh_ev,
                "Shodan InternetDB passiv indeksiga ko'ra ushbu IP dagi xizmat versiyalarida ehtimoliy CVE yozuvlari qayd etilgan (jonli xizmat banneri bilan solishtirish tavsiya etiladi).",
                "Servis versiyalarini tekshiring, xavfsizlik yamoqlarini o'rnating va keraksiz tashqi portlarni Firewall orqali cheklang.",
                confidence="Manual-Review (QoD: 60% [Passive Shodan Cache])",
            )

    # --- STAGE 2: NETWORK, PORT & TLS ---
    def _stage2_tls_inspect(self, project_id: int, host: str, scope: ScopeGuard, log_fn, tls_port: int | None = None, single_host_only: bool = False) -> dict:
        tls_info = {}
        sans = []
        port_num = int(tls_port) if tls_port else 443
        host_kind = str(ScopeGuard.classify_target(host).get("kind") or "domain")
        sni_val = host if host_kind == "domain" else None
        mapped_ip = _lookup_scoped_vhost_ip(host.lower())
        if not mapped_ip:
            with self._cache_lock:
                mapped_ip = self._host_to_ip.get(host.lower(), "")
        origin_ip_hint = host if host_kind == "ip" else mapped_ip
        sess_px = getattr(self.session, "proxies", None) or {}
        proxy_u = ""
        if isinstance(sess_px, dict) and sess_px:
            proxy_u = str(sess_px.get("https") or sess_px.get("http") or sess_px.get("all") or next(iter(sess_px.values()), "")).strip()
            if not proxy_u or not proxy_u.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
                proxy_u = "http://127.0.0.1:1"
        dial_host = origin_ip_hint or host
        try:
            from core.native_bridge import fast_go_audit_tls_posture, fast_go_recon_dns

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
                    tls_info["version"] = "TLS (Proxy-Inspected)" if proxy_u else "TLS (Native-Go)"
                    tls_info["issuer"] = tc.get("issuer_cn", "")
                    tls_info["notAfter"] = tc.get("not_after", "")
                    sans = list(tc.get("sans") or [])
                    break
            if not proxy_u and tls_info:
                tls_p = fast_go_audit_tls_posture(
                    [{"host": sni_val or dial_host, "ip": origin_ip_hint or "", "port": port_num}],
                    timeout_ms=2200,
                )
                t_res = (tls_p.get("results") or [{}])[0] if isinstance(tls_p, dict) and tls_p.get("results") else {}
                if isinstance(t_res, dict):
                    if t_res.get("tls_version"):
                        tls_info["version"] = str(t_res["tls_version"])
                    if t_res.get("cipher_suite"):
                        tls_info["cipher"] = str(t_res["cipher_suite"])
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
                        register_virtual_host_ip(clean_san, origin_ip_hint, scope_id=str(project_id))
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

    # --- STAGE 3: WEB PROBING & TECH STACK ---
    def _stage3_http_probe(
        self, project_id: int, url: str, tls_info: dict, scope: ScopeGuard, log_fn,
        primary_host: str = "", ip_clone_tracker: dict[tuple[str, str], int] | None = None,
        domain_ip: str = "", is_hv_host: bool = True, known_port_live: bool = False,
    ) -> str:
        from agents import recon_stage36_native

        self._probe_tls.last_status = 0
        if self._active_scope is None and scope is not None:
            self._active_scope = scope
        ok, _ = scope.is_in_scope(url)
        if not ok:
            return ""
        if is_native_eligible_session(self.session) and get_go_indexer_bin() is not None:
            orig_host = ScopeGuard.extract_host(url).lower()
            p_u = urllib.parse.urlparse(url)
            sch = (p_u.scheme or "https").lower()
            port_n = int(p_u.port or (443 if sch == "https" else 80))
            go_counts: dict[str, int] = {}
            if ip_clone_tracker is not None:
                with self._cache_lock:
                    go_counts = {f"{k[0]}|{k[1]}": int(v) for k, v in ip_clone_tracker.items()}
            go_live = recon_stage36_native.run_native_go_stage3_batch(
                self, project_id,
                [{
                    "domain": orig_host, "ip": domain_ip, "is_hv": bool(is_hv_host), "tls_info": tls_info or {},
                    "candidates": [{"scheme": sch, "url": url, "port": port_n, "known_live": bool(known_port_live)}],
                }],
                primary_host, scope, get_project_js_cache_dir(project_id), go_counts, log_fn,
                concurrency=1, timeout_s=12.0,
            )
            if go_live is not None:
                if ip_clone_tracker is not None:
                    with self._cache_lock:
                        for gk, gv in go_counts.items():
                            if "|" in gk:
                                ga, gb = gk.split("|", 1)
                                ip_clone_tracker[(ga, gb)] = int(gv)
                hit = go_live.get(orig_host)
                return hit[1] if hit else ""
        return recon_stage36_native.probe_single_http_python_fallback(
            self, project_id, url, tls_info, scope, log_fn,
            primary_host=primary_host, ip_clone_tracker=ip_clone_tracker,
            domain_ip=domain_ip, is_hv_host=is_hv_host, known_port_live=known_port_live,
        )

    @staticmethod
    def _classify_endpoint_risk(url: str, params: list[str]) -> tuple[str, list[str]]:
        u_l = url.lower()
        u_path = u_l.split("?", 1)[0].split("#", 1)[0]
        if _is_vendor_js_or_map(u_l) or _is_vendor_js_or_map(u_path):
            return "static_asset", []
        if any(u_path.endswith(ext) for ext in (".webp", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".map", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".m3u8", ".ts", ".mpd", ".m4s", ".mp3", ".aac", ".pdf", ".zip", ".gz")):
            return "static_asset", []
        if u_path.endswith((".js", ".mjs", ".cjs")):
            return "javascript", []
        p_l = [p.lower() for p in params]
        risks = []
        cat = "web_page"
        if "/api/" in u_l or "/v1/" in u_l or "/v2/" in u_l or "graphql" in u_l or "api." in u_l:
            cat = "api_endpoint"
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


    def _record_discovered_url(
        self,
        project_id: int,
        raw_url: str,
        base_url: str,
        scope: ScopeGuard,
        source: str,
        method: str = "GET",
        extra_params: list | None = None,
        status_code: int = 0,
    ) -> str | None:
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
        p_low = norm_path.lower()
        if (
            p_low.startswith(("/application/", "/image/", "/text/", "/multipart/", "/audio/", "/video/", "/font/", "/model/", "/chemical/", "/x-shader/", "/zz-application/"))
            or any(
                mt in p_low
                for mt in (
                    "/x-www-form-urlencoded", "/octet-stream", "/svg+xml", "/xhtml+xml",
                    "/ld+json", "/manifest+json", "/x-icon", "/vnd.", "/zz-application",
                    "/image/image/", "/text/text/", "/application/application/",
                )
            )
            or re.search(r"/([^/]{2,32})/\1/\1(?:/|$)", p_low)
        ):
            return None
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
        self.db.upsert_endpoint(
            project_id,
            clean_url,
            method=method,
            params=all_params,
            category=cat,
            risk_tags=risks,
            status_code=int(status_code or 0),
            source=source,
        )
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
        surf = fast_rust_extract_html_surface(html_body)
        html_tech_adds: list[str] = []
        gen_full_s = str(surf.get("generator_full") or "").strip()
        if gen_full_s:
            html_tech_adds.append(gen_full_s)
        for dtv in surf.get("dom_tech_versions") or []:
            dtv_s = str(dtv or "").strip()
            if dtv_s and dtv_s not in html_tech_adds:
                html_tech_adds.append(dtv_s)
        if html_tech_adds and hasattr(self.db, "merge_http_tech_stack"):
            self.db.merge_http_tech_stack(project_id, page_url, html_tech_adds)
        parsed_page = urllib.parse.urlparse(page_url)
        page_host = (parsed_page.hostname or "").lower()
        page_port = parsed_page.port
        static_skip_exts = (
            ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2",
            ".ttf", ".eot", ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz", ".mp4", ".mp3", ".webm", ".avi",
            ".mkv", ".xml", ".json", ".map", ".wasm",
        )
        for a in (surf.get("anchors") or [])[:180]:
            raw_href = str(a.get("href") or "")
            rec_u = self._record_discovered_url(project_id, raw_href, page_url, scope, "html_crawler")
            if a.get("tag") == "a" and rec_u:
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

        for m_ref in surf.get("meta_refreshes") or []:
            self._record_discovered_url(project_id, str(m_ref), page_url, scope, "meta_refresh")

        for form in surf.get("forms") or []:
            action = str(form.get("action") or "") or page_url
            method = str(form.get("method") or "GET").upper()
            inputs = [str(x) for x in (form.get("inputs") or []) if x]
            for btn_fa in form.get("formactions") or []:
                self._record_discovered_url(project_id, str(btn_fa), page_url, scope, "html_formaction", method=method, extra_params=inputs)
            clean_f_url = self._record_discovered_url(project_id, action, page_url, scope, "html_form", method=method, extra_params=inputs)
            if clean_f_url and form.get("csrf_missing") and method == "POST" and inputs:
                self.db.upsert_endpoint(project_id, clean_f_url, method="POST", params=inputs, risk_tags=["CSRF_Review_Candidate"], source="html_form")

        hidden_inputs = [str(x) for x in (surf.get("hidden_inputs") or []) if x]
        if hidden_inputs:
            self._record_discovered_url(project_id, page_url, page_url, scope, "hidden_inputs", method="POST", extra_params=hidden_inputs)

        if domain not in seen_comment_hosts:
            interesting_comments = [str(c) for c in (surf.get("comments") or []) if c]
            if interesting_comments:
                seen_comment_hosts.add(domain)
                self.db.upsert_finding(
                    project_id, "DEADHAND-Web (HTML-Miner)", f"Developer Comments / Hints in HTML Source ({domain})",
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

        for sc in surf.get("scripts") or []:
            _collect_script_src(str(sc.get("src") if isinstance(sc, dict) else sc), "script_tag")

        for p_src in surf.get("preload_scripts") or []:
            _collect_script_src(str(p_src), "modulepreload_js")

        for iep in surf.get("inline_routes") or []:
            self._record_discovered_url(project_id, str(iep), page_url, scope, "inline_script")
        return same_host_links


    def _stage4_html_and_wayback(
        self,
        project_id: int,
        base_url: str,
        html_body: str,
        domain: str,
        scope: ScopeGuard,
        log_fn,
        enable_wayback: bool = True,
        probe_openapi: bool = True,
    ) -> list[str]:
        from agents import recon_stage36_native
        js_urls: set[str] = set()
        live_js_list: list[str] = []
        seen_comment_hosts: set[str] = set()
        if html_body:
            self._extract_html_surface(project_id, base_url, html_body, domain, scope, live_js_list, seen_comment_hosts)

        go_js, _ = recon_stage36_native.run_native_go_stage45_crawler(
            self, project_id, base_url, html_body, domain, scope, log_fn,
            seen_comment_hosts=seen_comment_hosts, probe_openapi=probe_openapi, probe_diff_params=True,
        )
        for gju in go_js:
            if gju not in live_js_list:
                live_js_list.append(gju)

        d_cls = ScopeGuard.classify_target(domain)
        if enable_wayback and d_cls.get("kind") == "domain" and not bool(d_cls.get("is_private")):
            bu_path = (urllib.parse.urlparse(base_url).path or "").rstrip("/")
            wb_target = f"{domain}{bu_path}" if (bu_path and ScopeGuard._is_multi_label_psl(domain)) else domain
            wb_url = f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(wb_target, safe='/')}/*&output=json&fl=original&collapse=urlkey&limit=60"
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

    def _probe_api_only_stub_services(self, project_id: int, live_hosts_map: dict, scope: ScopeGuard, log_fn) -> None:
        svcs_all = self.db.get_project_bundle(project_id).get("http_services", [])
        checked_n = 0
        for svc_st in svcs_all:
            su_st = str(svc_st.get("url") or "").strip()
            sc_st = int(svc_st.get("status_code") or 0)
            srv_st = str(svc_st.get("server") or "").lower()
            cl_st = int(svc_st.get("content_length") or 0)
            h_st = ScopeGuard.extract_host(su_st).lower()
            if not su_st or h_st in live_hosts_map or sc_st not in (401, 404, 405):
                continue
            is_api_srv = (
                any(k in srv_st for k in ("uvicorn", "hypercorn", "gunicorn", "werkzeug", "fastapi", "starlette", "ktor", "daphne"))
                or h_st.startswith(("api.", "rest.", "backend.", "gateway.", "svc."))
                or (sc_st == 404 and 10 <= cl_st <= 160 and not svc_st.get("waf"))
            )
            if is_api_srv:
                self._stage5_openapi_discovery(project_id, su_st, scope, log_fn)
                checked_n += 1
                if checked_n >= 8:
                    break

    def _prefetch_go_web_posture_suite(
        self,
        project_id: int,
        apex_domain: str,
        base_url: str,
        html_body: str,
        scope: ScopeGuard,
        log_fn,
        js_urls: list[str] | None = None,
    ) -> None:
        from core.native_bridge import (
            fast_go_run_web_posture_batch,
            get_go_indexer_bin,
            is_native_eligible_session,
            persist_go_web_posture_report,
        )
        from agents import recon_stage36_native

        from agents.active_web_auditor import canonicalize_web_origin_url

        if not is_native_eligible_session(self.session) or get_go_indexer_bin() is None:
            return
        raw_trim_u = str(base_url or "").rstrip("/")
        norm_u = canonicalize_web_origin_url(base_url, keep_subpath=True)
        orig_u = canonicalize_web_origin_url(base_url, keep_subpath=False)
        if not norm_u:
            return
        with self._cache_lock:
            if (
                (project_id, norm_u) in self._web_posture_cache
                or (orig_u and (project_id, orig_u) in self._web_posture_cache)
                or (raw_trim_u and (project_id, raw_trim_u) in self._web_posture_cache)
            ):
                return
        js_cdir = get_project_js_cache_dir(project_id)
        b_cur = self.db.get_project_bundle(project_id)
        svc_sc = 200
        for s_it in b_cur.get("http_services", []):
            s_it_u = str(s_it.get("url") or "").rstrip("/")
            if s_it_u == norm_u:
                svc_sc = int(s_it.get("status_code") or 200)
                break
        if html_body and project_id > 0 and svc_sc == 200:
            try:
                js_cdir.mkdir(parents=True, exist_ok=True)
                for u_var in dict.fromkeys([base_url, norm_u]):
                    uh20 = hashlib.sha256(str(u_var).encode("utf-8", errors="ignore")).hexdigest()[:20]
                    cf = js_cdir / f"u_{uh20}.cache"
                    if not cf.is_symlink() and not js_cdir.is_symlink():
                        fd_c = os.open(str(cf), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
                        with os.fdopen(fd_c, "wb") as fhc:
                            fhc.write(html_body[:350000].encode("utf-8", errors="ignore"))
            except Exception:
                pass
        vhost_map, proxy_str = recon_stage36_native._collect_vhost_and_proxy(self, project_id)
        host_only = ScopeGuard.extract_host(norm_u).lower()
        dom_cdn_waf = ""
        dom_ip = ""
        for d_r in b_cur.get("domains", []):
            if str(d_r.get("domain") or "").strip().lower() == host_only:
                dom_cdn_waf = str(d_r.get("cdn_waf") or "").strip()
                dom_ip = str(d_r.get("ip") or "").split(",")[0].strip()
                break
        with self._cache_lock:
            need_apex_dns = (not proxy_str) and bool(apex_domain) and ((project_id, f"apex:{apex_domain.lower()}") not in self._web_posture_cache)
            orig_ip = (dom_ip or vhost_map.get(host_only, "")).split(",")[0].strip()
            skip_archive = False
            if orig_ip and not dom_cdn_waf:
                if (project_id, orig_ip) in self._seen_archive_ips:
                    skip_archive = True
                else:
                    self._seen_archive_ips.add((project_id, orig_ip))

        host_eps: list[str] = []
        for e in b_cur.get("endpoints", []):
            ep_u = str(e.get("url") or "")
            if ep_u == norm_u or ep_u.startswith(norm_u + "/") or ep_u.startswith(norm_u + "?"):
                host_eps.append(ep_u)
                if len(host_eps) >= 80:
                    break
        dom_inputs = []
        if need_apex_dns:
            for d_r in b_cur.get("domains", [])[:80]:
                if d_r.get("domain") and d_r.get("cname"):
                    dom_inputs.append({
                        "domain": str(d_r["domain"]),
                        "ip": str(d_r.get("ip") or ""),
                        "cname": str(d_r["cname"]),
                    })
        cdn_kw = (
            "cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva",
            "ddos-guard", "servicepipe", "stormwall", "variti", "gcore", "sucuri", "qrator", "external-parking",
        )
        base_is_cdn = any(k in dom_cdn_waf.lower() for k in cdn_kw)
        if not base_is_cdn:
            for svc_r in b_cur.get("http_services", []):
                if ScopeGuard.extract_host(str(svc_r.get("url") or "")).lower() == host_only:
                    if any(k in f"{svc_r.get('waf', '')} {svc_r.get('server', '')}".lower() for k in cdn_kw):
                        base_is_cdn = True
                    break
        cand_ips = sorted({
            str(d_r.get("ip") or "").split(",")[0].strip()
            for d_r in b_cur.get("domains", [])
            if base_is_cdn
            and str(d_r.get("ip") or "").strip()
            and str(d_r.get("ip") or "").split(",")[0].strip() != dom_ip
            and "." in str(d_r.get("ip") or "")
            and not any(k in str(d_r.get("cdn_waf") or "").lower() for k in cdn_kw)
        })[:8]
        host_js_urls = list(js_urls or [])[:20]
        if not host_js_urls:
            host_js_urls = [
                str(j.get("js_url") or "")
                for j in b_cur.get("js_assets", [])
                if str(j.get("js_url") or "").startswith(norm_u)
            ][:20]
        in_hosts, out_hosts = recon_stage36_native.serialize_scope_lists(scope)
        rep = fast_go_run_web_posture_batch(
            {
                "targets": [{
                    "url": norm_u,
                    "apex_domain": apex_domain,
                    "skip_apex_dns": not need_apex_dns,
                    "skip_archive": skip_archive,
                    "endpoints": host_eps,
                    "js_urls": host_js_urls,
                    "candidate_ips": cand_ips,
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
            timeout_s=28.0,
        )
        if int(rep.get("abi") or 0) != 1000:
            with self._cache_lock:
                fail_hd = {"_failed": True, "checks_completed": []}
                self._web_posture_cache[(project_id, norm_u)] = fail_hd
                if orig_u and orig_u != norm_u:
                    self._web_posture_cache[(project_id, orig_u)] = fail_hd
            return
        persist_go_web_posture_report(self.db, project_id, rep)
        hr_map = rep.get("host_results") or {}
        hd = hr_map.get(norm_u) or (hr_map.get(orig_u) if orig_u else None) or hr_map.get(raw_trim_u) or {"checks_completed": ["web_suite"]}
        with self._cache_lock:
            self._web_posture_cache[(project_id, norm_u)] = hd
            if orig_u and orig_u != norm_u:
                self._web_posture_cache[(project_id, orig_u)] = hd
            if raw_trim_u and raw_trim_u not in (norm_u, orig_u):
                self._web_posture_cache[(project_id, raw_trim_u)] = hd
            if need_apex_dns:
                self._web_posture_cache[(project_id, f"apex:{apex_domain.lower()}")] = hd

    def _stage6_js_analyzer(self, project_id: int, js_urls: list[str], base_url: str, scope: ScopeGuard, log_fn):
        from agents import recon_stage36_native

        clean_js_urls = []
        for u in js_urls:
            cu = u.replace("/assets/assets/", "/assets/").replace("/static/static/", "/static/")
            if not _is_vendor_js_or_map(cu) and cu not in clean_js_urls:
                clean_js_urls.append(cu)

        log_fn(f"[Stage 6] {len(clean_js_urls[:40])} ta JavaScript bundle fayllarini Rust AST/Lexical dvigateli orqali dekonstruksiya qilish boshlandi...")
        discovered_chunks = set()
        js_cache_dir = get_project_js_cache_dir(project_id)
        with self._cache_lock:
            if not hasattr(self, "_seen_js_by_proj"):
                self._seen_js_by_proj: dict[int, set[str]] = {}
            seen_js_names = self._seen_js_by_proj.setdefault(project_id, set())

        def _record_rust_js_result(u_item: str, content: str) -> None:
            rust_chunks, rust_maps, handled_rs = recon_stage36_native.analyze_js_bundle_with_rust(
                self, project_id, u_item, content, base_url, scope, log_fn,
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

        def _fetch_one_fallback(u_item: str) -> None:
            try:
                r = self.session.get(u_item, timeout=8, verify=False)
                if r.status_code != 200 or "html" in r.headers.get("Content-Type", "").lower():
                    return
                raw_js = r.text or ""
                content = raw_js if len(raw_js) <= 1500000 else (raw_js[:1000000] + "\n" + raw_js[-65536:])
                if project_id > 0:
                    try:
                        uh20 = hashlib.sha256(u_item.encode("utf-8", errors="ignore")).hexdigest()[:20]
                        cf = js_cache_dir / f"u_{uh20}.js"
                        if not cf.is_symlink() and not js_cache_dir.is_symlink():
                            fd_j = os.open(str(cf), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
                            with os.fdopen(fd_j, "wb") as fhj:
                                fhj.write(content.encode("utf-8", errors="ignore"))
                    except Exception:
                        pass
                _record_rust_js_result(u_item, content)
            except Exception:
                pass

        def _run_js_batch(batch_urls: list[str], timeout_s: float) -> None:
            todo_urls: list[str] = []
            with self._cache_lock:
                for u_cand in batch_urls:
                    uh20 = hashlib.sha256(u_cand.encode("utf-8", errors="ignore")).hexdigest()[:20]
                    dk = f"u_{uh20}.js"
                    if dk not in seen_js_names:
                        seen_js_names.add(dk)
                        todo_urls.append(u_cand)
            if not todo_urls:
                return
            if is_native_eligible_session(self.session) and get_go_indexer_bin() is not None:
                fetched_pairs = recon_stage36_native.fetch_js_batch_with_go(
                    self, project_id, todo_urls, scope, js_cache_dir, timeout_s=timeout_s + 4.0,
                )
                if fetched_pairs is not None:
                    for u_got, js_txt in fetched_pairs:
                        _record_rust_js_result(u_got, js_txt)
                    return
            ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
            futs = [ex.submit(_fetch_one_fallback, u_it) for u_it in todo_urls]
            concurrent.futures.wait(futs, timeout=timeout_s)
            ex.shutdown(wait=False, cancel_futures=True)

        _run_js_batch(clean_js_urls[:60], 18.0)
        all_analyzed_js = list(clean_js_urls[:60])
        if discovered_chunks:
            new_chunks = sorted(discovered_chunks - set(clean_js_urls))[:30]
            if new_chunks:
                log_fn(f"[DEADHAND Chunk Hunter] JS ichidan {len(new_chunks)} ta yashirin (unlinked) JS chunk topildi, tahlil qilinmoqda...")
                _run_js_batch(new_chunks, 12.0)
                all_analyzed_js.extend(new_chunks)
        return all_analyzed_js

    def _run_post_discovery_catchup(
        self,
        project_id: int,
        apex_domain: str,
        scope: ScopeGuard,
        active_ids: set,
        log_fn,
    ) -> None:
        from agents import recon_stage36_native
        from core.native_bridge import (
            fast_go_run_web_posture_batch,
            get_go_indexer_bin,
            is_native_eligible_session,
            persist_go_web_posture_report,
        )

        if "deadhand_js_ast_intel" in active_ids:
            b_js = self.db.get_project_bundle(project_id)
            done_js = {
                str(j.get("js_url") or "").strip()
                for j in (b_js.get("js_assets") or [])
                if str(j.get("js_url") or "").strip()
            }
            js_by_origin: dict[str, list[str]] = {}
            total_pending_js = 0
            for ep_r in b_js.get("endpoints") or []:
                eu = str(ep_r.get("url") or "").strip()
                if not eu or eu in done_js or _is_vendor_js_or_map(eu):
                    continue
                pu = urllib.parse.urlsplit(eu)
                if not pu.scheme or not pu.netloc or not pu.path.lower().endswith((".js", ".mjs")):
                    continue
                if not scope.is_in_scope(eu)[0]:
                    continue
                orig_u = f"{pu.scheme}://{pu.netloc}"
                with self._cache_lock:
                    if orig_u in self._dead_hosts:
                        continue
                bucket = js_by_origin.setdefault(orig_u, [])
                if eu not in bucket and len(bucket) < 30:
                    bucket.append(eu)
                    total_pending_js += 1
                if total_pending_js >= 75:
                    break
            for orig_u, pend_list in list(js_by_origin.items())[:10]:
                if self._is_aborted(project_id):
                    return
                self._stage6_js_analyzer(project_id, pend_list, orig_u, scope, log_fn)

        if not is_native_eligible_session(self.session) or get_go_indexer_bin() is None:
            return
        b_post = self.db.get_project_bundle(project_id)
        exp_tokens = (
            "/metrics", "/actuator", "/.env", "/.git", "/swagger", "/openapi", "/api-docs",
            "/graphql", "/ftp", "/backup", "/dump", "/server-status", "/nginx_status",
            "/debug/", "/phpinfo", "/info.php", ".bak", ".sql", ".zip", ".kdbx",
            "docker-compose", "appsettings", "application.yml", "package.json", "composer.",
        )
        fuzz_prefixes = ("deadhand_route_", "deadhand_config_")
        delta_by_origin: dict[str, list[str]] = {}
        for ep_d in b_post.get("endpoints") or []:
            eu_d = str(ep_d.get("url") or "").strip()
            src_d = str(ep_d.get("source") or "").strip().lower()
            sc_d = int(ep_d.get("status_code") or 0)
            if not eu_d or not scope.is_in_scope(eu_d)[0]:
                continue
            pu_d = urllib.parse.urlsplit(eu_d)
            if not pu_d.scheme or not pu_d.netloc:
                continue
            p_low_d = pu_d.path.lower()
            is_fuzz_hit = src_d.startswith(fuzz_prefixes) and sc_d not in (404, 429, 502, 503)
            is_exp_path = any(tok in p_low_d for tok in exp_tokens)
            if not (is_fuzz_hit or (src_d in ("deadhand_http2_bfs", "js_intelligence", "service_worker", "native_dom_surface") and is_exp_path)):
                continue
            orig_d = f"{pu_d.scheme}://{pu_d.netloc}"
            lst_d = delta_by_origin.setdefault(orig_d, [])
            if eu_d not in lst_d and len(lst_d) < 40:
                lst_d.append(eu_d)
            if len(delta_by_origin) >= 12 and orig_d not in delta_by_origin:
                break
        if not delta_by_origin:
            return
        vhost_map_d, proxy_d = recon_stage36_native._collect_vhost_and_proxy(self, project_id)
        in_h_d, out_h_d = recon_stage36_native.serialize_scope_lists(scope)
        targets_d = [
            {"url": orig_k, "apex_domain": apex_domain, "skip_apex_dns": True, "skip_archive": True, "endpoints": eps_k}
            for orig_k, eps_k in list(delta_by_origin.items())[:12]
        ]
        log_fn(f"[Stage 6B -> Post-Fuzz Exposure Delta] {sum(len(t['endpoints']) for t in targets_d)} ta yangi kashf etilgan yo'l Go ekspozitsiya verifikatoridan o'tkazilmoqda...")
        rep_d = fast_go_run_web_posture_batch(
            {
                "targets": targets_d,
                "checks": ["discovered_exposures"],
                "in_scope_hosts": in_h_d,
                "out_of_scope": out_h_d,
                "vhost_ip_map": vhost_map_d,
                "auth_headers": recon_stage36_native.collect_session_auth_headers(self.session),
                "proxy_url": proxy_d,
                "timeout_ms": 2600,
            },
            timeout_s=20.0,
        )
        if isinstance(rep_d, dict) and int(rep_d.get("abi") or 0) == 1000:
            persist_go_web_posture_report(self.db, project_id, rep_d)




    def _load_pass_domain_state(self, project_id: int, primary_host: str):
        b_cur = self.db.get_project_bundle(project_id)
        dom_rows = b_cur.get("domains", [])
        has_px_dom = bool(getattr(self.session, "proxies", None))
        raw_domains = [
            d["domain"] for d in dom_rows
            if (has_px_dom or d.get("ip") or (d.get("cname") and not str(d.get("cname", "")).startswith("loopback:")) or d["domain"] == primary_host)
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
                if src_r in ("cpp_epoll_v10", "cpp_epoll", "deadhand_socket"):
                    has_active_sweep = True
                for pk_h in (pt.get("ip"), pt.get("host")):
                    if pk_h:
                        live_ports_by_ip.setdefault(str(pk_h), set()).add(pnum)
        return raw_domains, dom_ip_map, open_ports_by_ip, live_ports_by_ip, cdn_by_dom, has_active_sweep

    def _load_port_service_hints(self, project_id: int) -> tuple[dict[tuple[str, int], tuple[str, str]], dict[str, set[int]]]:
        port_meta_map: dict[tuple[str, int], tuple[str, str]] = {}
        dyn_web_by_host: dict[str, set[int]] = {}
        web_svc_tokens = (
            "http", "https", "ssl", "tls", "web", "proxy", "wsman", "traefik",
            "elasticsearch", "kibana", "prometheus", "consul", "vault", "docker",
            "kube", "etcd", "influx", "clickhouse", "couchdb", "rabbitmq",
        )
        for pt_row in self.db.get_project_bundle(project_id).get("ports", []):
            if str(pt_row.get("protocol") or "tcp").lower() != "tcp":
                continue
            p_i = int(pt_row.get("port") or 0)
            if p_i <= 0:
                continue
            svc_i = str(pt_row.get("service") or "").strip().lower()
            bnr_i = str(pt_row.get("banner") or "").strip()
            is_dyn_web = any(tok in svc_i for tok in web_svc_tokens) or ("HTTP/" in bnr_i)
            for hk_raw in (pt_row.get("ip"), pt_row.get("host")):
                hk = str(hk_raw or "").strip().lower()
                if hk:
                    prev_s, prev_b = port_meta_map.get((hk, p_i), ("", ""))
                    port_meta_map[(hk, p_i)] = (
                        svc_i if svc_i not in ("", "tcp-open", "shodan-port") else prev_s,
                        bnr_i or prev_b,
                    )
                    if is_dyn_web and str(pt_row.get("source") or "").lower() != "shodan_internetdb":
                        dyn_web_by_host.setdefault(hk, set()).add(p_i)
        return port_meta_map, dyn_web_by_host

    def run_full_recon(
        self,
        project_id: int,
        selected_tools: list[str] | None,
        log_fn,
        recon_mode: str = "full",
        progress_fn=None,
        cancel_event: threading.Event | None = None,
        *,
        resume_skip_completed: bool = False,
    ):
        tok_vh = set_virtual_host_scope(str(project_id))
        try:
            return self._run_full_recon_scoped(
                project_id,
                selected_tools,
                log_fn,
                recon_mode=recon_mode,
                progress_fn=progress_fn,
                cancel_event=cancel_event,
                resume_skip_completed=resume_skip_completed,
            )
        finally:
            _ACTIVE_VHOST_SCOPE.reset(tok_vh)

    def _run_full_recon_scoped(
        self,
        project_id: int,
        selected_tools: list[str] | None,
        log_fn,
        recon_mode: str = "full",
        progress_fn=None,
        cancel_event: threading.Event | None = None,
        *,
        resume_skip_completed: bool = False,
    ):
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
        self.session.scope = scope
        self.osint_session.proxies = dict(getattr(self.session, "proxies", None) or {})
        has_proxy_recon = bool(getattr(self.session, "proxies", None))
        raw_primary = (proj.get("primary_target") or "").strip()
        seed_url_note = ""
        raw_notes_j = str(proj.get("notes") or "").strip()
        if raw_notes_j.startswith("{") and raw_notes_j.endswith("}"):
            with contextlib.suppress(Exception):
                import json as _json_rn
                n_obj = _json_rn.loads(raw_notes_j)
                if isinstance(n_obj, dict):
                    seed_url_note = str(n_obj.get("seed_url") or "").strip()
        seed_url_eff = seed_url_note or ScopeGuard.extract_seed_url(raw_primary)
        seed_path_query = ScopeGuard.extract_seed_path_query(seed_url_eff or raw_primary)
        target_info = ScopeGuard.classify_target(raw_primary)
        target_kind = str(target_info.get("kind") or "domain")
        primary_host = str(target_info.get("host") or ScopeGuard.extract_host(raw_primary))
        ok, reason = scope.is_in_scope(raw_primary if target_kind == "cidr" else primary_host)
        if not ok:
            msg_sb = f"[SCOPE BLOCK] Asosiy nishon '{raw_primary}' ruxsat berilgan scope ichida emas: {reason}"
            log_fn(msg_sb)
            self.db.log_task(project_id, "DEADHAND-Recon", "scope_guard", "BLOCKED", f"verify_scope {raw_primary}", msg_sb)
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
                msg_cb = f"[SCOPE BLOCK] CIDR '{raw_primary}' ichida ruxsat etilgan in-scope host qolmadi."
                log_fn(msg_cb)
                self.db.log_task(project_id, "DEADHAND-Recon", "scope_guard", "BLOCKED", f"verify_cidr {raw_primary}", msg_cb)
                self.db.update_project_status(project_id, "SCOPE_BLOCKED")
                _prog(0.0, "Scope Blocked")
                return
            primary_host = self._active_cidr_ips[0]

        from core.models import get_scan_profile
        stored_prof_init = str(proj.get("scan_profile") or "").strip().lower()
        prof_cfg = get_scan_profile(
            stored_prof_init
            or ("deep_web_dast" if recon_mode == "web_js" else ("internal_lan" if recon_mode == "ports" else "external_easm"))
        )
        active_ids = set(
            self.resolve_active_tool_ids(
                enable_cli=bool(prof_cfg.get("enable_cli", True)),
                explicit_ids=selected_tools,
            )
        )
        if not hasattr(self, "_active_ids_by_proj"):
            self._active_ids_by_proj = {}
        self._active_ids_by_proj[project_id] = set(active_ids)
        self.session._active_ids_by_proj = self._active_ids_by_proj

        self.abort_flags.discard(project_id)
        if cancel_event is not None:
            self.cancel_events[project_id] = cancel_event
        if self._is_aborted(project_id):
            self.db.update_project_status(project_id, "ABORTED")
            return
        active_web_auditor.clear_project_dedup_state(project_id)
        protocol_and_client.clear_project_dedup_state(project_id)
        runtime_and_network.clear_project_dedup_state(project_id)
        with self._cache_lock:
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
            for ar_k in [k for k in self._seen_archive_ips if k[0] == project_id]:
                self._seen_archive_ips.discard(ar_k)
            for sd in seed_doms:
                s_nm = (sd.get("domain") or "").strip().lower()
                s_ip = (sd.get("ip") or "").strip()
                if s_nm and s_ip:
                    self._host_to_ip[s_nm] = s_ip
        set_virtual_host_scope(str(project_id))
        clear_virtual_host_ip_map(str(project_id))
        for sd in seed_doms:
            s_nm = (sd.get("domain") or "").strip().lower()
            s_ip = (sd.get("ip") or "").strip()
            if s_nm and s_ip:
                register_virtual_host_ip(s_nm, s_ip, scope_id=str(project_id))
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
                pf_rep = fast_go_query_dns_batch(
                    [{"target": apex_domain, "qtype": "EXISTS"}],
                    timeout_ms=2000,
                )
                pf_items = pf_rep.get("results") or []
                pf_it0 = pf_items[0] if (pf_items and isinstance(pf_items[0], dict)) else {}
                apex_exists = not (bool(pf_it0.get("nxdomain")) and not bool(pf_it0.get("exists")))
                if not apex_exists:
                    msg_nx = f"[DNS-NXDOMAIN-BLOCK] '{apex_domain}' domeni tizim va global DNS da mavjud emas (ehtimoliy imlo xatosi / typo)."
                    log_fn(msg_nx)
                    self.db.log_task(project_id, "DEADHAND-Recon", "preflight_dns_guard", "ABORTED", f"verify_dns {apex_domain}", msg_nx)
                    self.db.update_project_status(project_id, "ABORTED")
                    _prog(0.0, f"NXDOMAIN: {apex_domain} topilmadi")
                    return

        log_fn(f"--- [PHASE 1] DEADHAND v0.1.0 AUTONOMOUS RECON [{recon_mode.upper()}] (Target: {seed_url_eff or raw_primary} | Kind: {target_kind.upper()}) ---")
        if target_kind == "ip":
            self.db.upsert_domain(project_id, primary_host, ip=primary_host, source="primary_target")
        elif target_kind == "domain":
            self.db.upsert_domain(project_id, primary_host, source="primary_target")
            if apex_domain != primary_host and scope.is_in_scope(apex_domain)[0]:
                self.db.upsert_domain(project_id, apex_domain, source="apex_domain")
        if seed_url_eff and scope.is_in_scope(seed_url_eff)[0]:
            sp_seed = urllib.parse.urlsplit(seed_url_eff)
            seed_q_keys = list(dict.fromkeys(k for k, _ in urllib.parse.parse_qsl(sp_seed.query, keep_blank_values=True) if k))
            if seed_q_keys:
                clean_ep_u = urllib.parse.urlunsplit((sp_seed.scheme, sp_seed.netloc, sp_seed.path or "/", "", ""))
                self.db.upsert_endpoint(
                    project_id, clean_ep_u, "GET", params=seed_q_keys,
                    category="user_seed_url", status_code=0, source="primary_seed_url",
                )

        ckpt_init = (
            self.db.get_project_checkpoint(project_id)
            if (resume_skip_completed and hasattr(self.db, "get_project_checkpoint"))
            else {}
        )
        done_recon_waves = {str(w) for w in (ckpt_init.get("completed_waves") or [])}
        waves_map = ckpt_init.get("waves") or {}
        done_full_s36_hosts = {
            str(h).strip().lower()
            for h in ((waves_map.get("recon_stage3_6") or {}).get("completed_hosts") or [])
            if str(h).strip()
        }
        done_crawl_hosts = done_full_s36_hosts | {
            str(h).strip().lower()
            for h in ((waves_map.get("recon_stage3_5_crawl") or {}).get("completed_hosts") or [])
            if str(h).strip()
        }
        done_fuzz_hosts = done_full_s36_hosts | {
            str(h).strip().lower()
            for h in ((waves_map.get("recon_stage6a_fuzz") or {}).get("completed_hosts") or [])
            if str(h).strip()
        }
        done_stage36_hosts = done_crawl_hosts
        skip_stage12 = bool(resume_skip_completed and "recon_stage1_2" in done_recon_waves)
        skip_stage6b = bool(resume_skip_completed and ("recon_stage3_6" in done_recon_waves or "recon_stage6b_posture" in done_recon_waves))

        if has_proxy_recon:
            px_chk_u = cli_orchestrator._get_session_proxy_url(self)
            if not px_chk_u or not cli_orchestrator._verify_proxy_fail_closed(px_chk_u):
                px_disp = cli_orchestrator._redact_proxy_for_msg(px_chk_u) if px_chk_u else "invalid"
                msg_px = f"[PROXY-FAIL-CLOSED] Sozlangan proksi ({px_disp}) mavjud emas — razvedka to'xtatildi."
                log_fn(msg_px)
                self.db.log_task(project_id, "DEADHAND-Recon", "proxy_opsec_guard", "ABORTED", "verify_proxy_fail_closed", msg_px)
                self.db.update_project_status(project_id, "ABORTED")
                return

        is_psl_apex_portal = bool(target_kind == "domain" and ScopeGuard._is_multi_label_psl(apex_domain))

        # Stage 1: Subdomains & OSINT (or IP/CIDR Native Preparation)
        if skip_stage12:
            log_fn("  [CHECKPOINT-SKIP] Stage 1-2 allaqachon bajarilgan — checkpointdan davom ettirilmoqda.")
        elif recon_mode in ("full", "subdomains"):
            if target_kind in ("ip", "cidr"):
                from agents import recon_stage12_native
                recon_stage12_native.run_native_go_stage1_dns(self, project_id, raw_primary, scope, log_fn)
            else:
                _prog(0.15, "Stage 1/6: 8-Source Passive OSINT Mesh, Wire DNS & AXFR...")
                if not is_psl_apex_portal:
                    if "deadhand_osint_mesh" in active_ids:
                        self._stage1_crtsh(project_id, apex_domain, scope, log_fn)
                    cli_orchestrator.run_deep_subdomain_tools(self, project_id, apex_domain, scope, active_ids, log_fn)
                _prog(0.30, "Stage 1/6: SecLists DNS Enum, Go Wire Resolver & Smart Permutations...")
                if "deadhand_dns_resolver" in active_ids and not has_proxy_recon:
                    self._stage1_dns_enum(project_id, primary_host, scope, log_fn)

        # Stage 2: Transport, C++17 Epoll Ports, TLS Posture & Socket Demux
        tls_info = {}
        if not skip_stage12 and recon_mode in ("full", "ports"):
            from core.plugin_runner import ScanPhase, run_plugin_safely
            tls_port_hint = (
                int(explicit_port)
                if explicit_port and (explicit_port in (443, 8443, 9443) or explicit_scheme == "https")
                else 443
            )
            if target_kind == "cidr":
                _prog(0.45, f"Stage 2/6: C++17 Epoll CIDR Sweep & Native Socket Demux ({raw_primary})...")
                cli_orchestrator.run_deep_network_and_ad_tools(self, project_id, primary_host, active_ids, log_fn)
                if "deadhand_tls_asn_intel" in active_ids:
                    self._stage2_shodan_internetdb(project_id, scope, log_fn)
                    cli_orchestrator.enrich_asn_and_isp_intel(self.db, project_id, log_fn)
            else:
                _prog(0.45, "Stage 2/6: X.509 TLS SAN, Shodan InternetDB & ASN/ISP...")
                if "deadhand_tls_asn_intel" in active_ids:
                    tls_info = self._stage2_tls_inspect(project_id, primary_host, scope, log_fn, tls_port=tls_port_hint)
                    self._stage2_shodan_internetdb(project_id, scope, log_fn)
                    cli_orchestrator.enrich_asn_and_isp_intel(self.db, project_id, log_fn)
                    self.db.log_task(project_id, "DEADHAND-Recon", "deadhand_tls_asn_intel", "COMPLETED", f"native:go_tls_posture {primary_host}", "TLS SAN + Shodan InternetDB + ASN/ISP completed")
                _prog(0.55, f"Stage 2/6: C++17 Epoll TCP/UDP & 83-Protocol Socket Demux ({primary_host})...")
                cli_orchestrator.run_deep_network_and_ad_tools(self, project_id, primary_host, active_ids, log_fn)
            if not has_proxy_recon and not is_psl_apex_portal and not (target_kind == "ip" and primary_host.startswith("127.")):
                run_plugin_safely(self.db, project_id, "r1_subnet_ptr", origin_and_spa.sweep_subnet_neighbors_and_ptr, self.db, project_id, apex_domain, scope, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            if "deadhand_http_prober" in active_ids:
                run_plugin_safely(self.db, project_id, "r1_custom_web_ports", surface_prober.probe_nonstandard_web_ports, self.db, self.session, project_id, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_SCANNER)
            if target_kind == "domain":
                if "deadhand_http_prober" in active_ids and not is_psl_apex_portal:
                    run_plugin_safely(self.db, project_id, "r1_vhost_hunter", surface_prober.hunt_virtual_hosts, self.db, self.session, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_SCANNER)
                run_plugin_safely(self.db, project_id, "r1_ipv6_dual_stack", runtime_and_network.resolve_and_probe_ipv6_dual_stack, self.db, self.session, project_id, apex_domain, primary_host, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
            has_cpp_udp = any(pt.get("source") == "cpp_udp_v10" for pt in self.db.get_project_bundle(project_id).get("ports", []))
            if not has_cpp_udp and not has_proxy_recon and not (target_kind == "ip" and explicit_port and primary_host.startswith("127.")):
                run_plugin_safely(self.db, project_id, "r1_udp_prober", runtime_and_network.probe_udp_services_safe, self.db, project_id, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_SCANNER)

        if not skip_stage12 and not self._is_aborted(project_id) and hasattr(self.db, "save_project_checkpoint"):
            s12_hosts = [
                str(d.get("domain") or "").strip().lower()
                for d in self.db.get_project_bundle(project_id).get("domains", [])
                if str(d.get("domain") or "").strip()
            ] or [primary_host.lower()]
            self.db.save_project_checkpoint(
                project_id,
                "recon_stage1_2",
                s12_hosts,
                meta={"recon_mode": recon_mode, "target_kind": target_kind},
            )



        # Stage 3, 4, 5, 6: Web, API & JS Bundles (Smart Priority Sorting + Parallel HTTP Sweep)
        if recon_mode in ("full", "web_js"):
            _prog(0.70, "Stage 3-6: Parallel HTTP/2 Probing, BFS Crawl & Rust JS Deconstruction...")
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

            probed_domains = set(done_stage36_hosts) if resume_skip_completed else set()
            scanned_app_sigs: dict[tuple, str] = {}
            tarpitted_ips: set[str] = set()
            ip_clone_tracker: dict[tuple[str, str], int] = {}
            go_clone_counts: dict[str, int] = {}
            html_by_url: dict[str, str] = {}
            fuzz_candidates: list[tuple[str, str, bool, list[str], float]] = []
            archive_hosts_seen: set[str] = set()
            for pass_num in (1, 2):
                if pass_num == 2 and recon_mode == "full" and target_kind == "domain" and not has_proxy_recon:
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
                go_fresh_probed: set[str] = set()
                with self._cache_lock:
                    for dm_k, dm_ip in dom_ip_map.items():
                        if dm_ip:
                            self._host_to_ip[dm_k.lower()] = dm_ip
                            register_virtual_host_ip(dm_k, dm_ip, scope_id=str(project_id))

                alt_web_ports_static = {
                    3000, 4443, 5000, 5001, 5601, 7001, 7443, 8000, 8006, 8008, 8080, 8081,
                    8086, 8088, 8161, 8200, 8443, 8444, 8500, 8834, 8888, 8983, 9000, 9090,
                    9091, 9200, 9443, 10000, 10250, 10443, 15672, 18080,
                }
                web_port_candidates = {80, 443} | alt_web_ports_static
                stored_prof_cur = str(proj.get("scan_profile") or "").strip().lower()
                alt_port_cap = 32 if stored_prof_cur == "enterprise_deep" else 12
                port_meta_map, dyn_web_by_host = self._load_port_service_hints(project_id)

                def _build_host_candidates(dom_item: str) -> tuple[str, bool, set[int], list[tuple[str, str, int]]] | None:
                    dip = dom_ip_map.get(dom_item, "")
                    url_host = ScopeGuard.format_url_host(dom_item)
                    is_hv_dom = _dom_priority(dom_item) >= 90
                    live_pts = live_ports_by_ip.get(dip, set()) | live_ports_by_ip.get(dom_item, set())
                    known_pts = open_ports_by_ip.get(dip, set()) | open_ports_by_ip.get(dom_item, set()) | live_pts
                    dyn_pts = dyn_web_by_host.get(dip.lower(), set()) | dyn_web_by_host.get(dom_item.lower(), set())
                    if (
                        has_active_sweep
                        and not has_proxy_recon
                        and dip
                        and dom_item != primary_host
                        and not cdn_by_dom.get(dom_item)
                        and not (live_pts & (web_port_candidates | dyn_pts))
                    ):
                        dead_ck = (dip, "no_live_web_port")
                        with self._cache_lock:
                            seen_dw = ip_clone_tracker.get(dead_ck, 0) + 1
                            ip_clone_tracker[dead_ck] = seen_dw
                        if seen_dw > 1:
                            return None
                    cand_urls: list[tuple[str, str, int]] = []
                    host_seed_pq = seed_path_query if (dom_item == primary_host and seed_path_query) else ""
                    if dom_item == primary_host and explicit_port:
                        exp_schemes = (
                            (explicit_scheme,)
                            if explicit_scheme in ("http", "https")
                            else (("https", "http") if explicit_port in (443, 8443, 9443) else ("http", "https"))
                        )
                        for sch_e in exp_schemes:
                            if host_seed_pq:
                                cand_urls.append((sch_e, f"{sch_e}://{url_host}:{explicit_port}{host_seed_pq}", int(explicit_port)))
                            cand_urls.append((sch_e, f"{sch_e}://{url_host}:{explicit_port}", int(explicit_port)))
                    std_schemes = ("http", "https") if (80 in (live_pts or known_pts) and 443 not in (live_pts or known_pts)) else ("https", "http")
                    for sch in std_schemes:
                        std_p = 443 if sch == "https" else 80
                        if not (dom_item == primary_host and explicit_port == std_p):
                            if host_seed_pq:
                                cand_urls.append((sch, f"{sch}://{url_host}{host_seed_pq}", std_p))
                            cand_urls.append((sch, f"{sch}://{url_host}", std_p))
                    raw_alt_set = ((known_pts & alt_web_ports_static) | dyn_pts) - {80, 443}
                    sorted_alt_pts = sorted(
                        raw_alt_set,
                        key=lambda p_x: (0 if p_x in dyn_pts else (1 if p_x in live_pts else 2), p_x),
                    )[:alt_port_cap]
                    for p_alt in sorted_alt_pts:
                        if dom_item == primary_host and p_alt == explicit_port:
                            continue
                        svc_h, bnr_h = (
                            port_meta_map.get((dom_item.lower(), p_alt))
                            or port_meta_map.get((dip.lower(), p_alt))
                            or ("", "")
                        )
                        if svc_h == "http" or ("HTTP/" in bnr_h and "https" not in svc_h and "ssl" not in svc_h and "tls" not in svc_h):
                            alt_schemes = ("http", "https")
                        else:
                            alt_schemes = ("https", "http")
                        for alt_sch in alt_schemes:
                            cand_urls.append((alt_sch, f"{alt_sch}://{url_host}:{p_alt}", int(p_alt)))
                    return dip, is_hv_dom, live_pts | dyn_pts, cand_urls

                def _fast_probe_host(dom_item: str):
                    if self._is_aborted(project_id):
                        return
                    built = _build_host_candidates(dom_item)
                    if built is None:
                        return
                    dip, is_hv_dom, live_pts, cand_urls = built
                    responded_ports: set[int] = set()
                    std_web_done = False
                    for sch, u_cand, p_cand in cand_urls:
                        is_std_p = p_cand in (80, 443)
                        if is_std_p and std_web_done:
                            continue
                        if p_cand in responded_ports:
                            continue
                        h_body = self._stage3_http_probe(
                            project_id, u_cand, tls_info if dom_item == primary_host else {}, scope, log_fn,
                            primary_host=primary_host, ip_clone_tracker=ip_clone_tracker,
                            domain_ip=dip, is_hv_host=is_hv_dom, known_port_live=(p_cand in live_pts),
                        )
                        last_st = int(getattr(self._probe_tls, "last_status", 0) or 0)
                        sp_uc = urllib.parse.urlsplit(u_cand)
                        subpath_404 = bool((not h_body) and last_st in (404, 410) and ((sp_uc.path and sp_uc.path != "/") or sp_uc.query))
                        if last_st > 0 and not (sch == "http" and last_st == 400) and not subpath_404:
                            responded_ports.add(p_cand)
                        if h_body:
                            with probe_results_lock:
                                if dom_item not in probe_results:
                                    probe_results[dom_item] = (u_cand, h_body)
                            if is_std_p:
                                std_web_done = True
                            continue
                        if sch == "https" and p_cand == 443 and last_st in (200, 201, 204, 301, 302, 303, 307, 308, 401, 403):
                            std_web_done = True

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

                used_go_batch = False
                if "deadhand_http_prober" in active_ids:
                    if batch_to_probe and not self._is_aborted(project_id) and is_native_eligible_session(self.session) and get_go_indexer_bin() is not None:
                        from agents import recon_stage36_native
                        go_host_specs: list[dict] = []
                        for d_i in batch_to_probe:
                            built_g = _build_host_candidates(d_i)
                            if built_g is None:
                                continue
                            dip_g, is_hv_g, live_pts_g, cands_g = built_g
                            go_host_specs.append({
                                "domain": d_i,
                                "ip": dip_g,
                                "is_hv": is_hv_g,
                                "tls_info": tls_info if d_i == primary_host else {},
                                "candidates": [
                                    {"scheme": s_g, "url": u_g, "port": p_g, "known_live": (p_g in live_pts_g)}
                                    for s_g, u_g, p_g in cands_g
                                ],
                            })
                        go_live = recon_stage36_native.run_native_go_stage3_batch(
                            self, project_id, go_host_specs, primary_host, scope,
                            get_project_js_cache_dir(project_id), go_clone_counts, log_fn,
                        )
                        if go_live is not None:
                            used_go_batch = True
                            with probe_results_lock:
                                probe_results.update(go_live)
                                go_fresh_probed.update(go_live.keys())
                    if not used_go_batch:
                        ex_p = concurrent.futures.ThreadPoolExecutor(max_workers=12)
                        futs_p = [ex_p.submit(contextvars.copy_context().run, _fast_probe_host, d_i) for d_i in batch_to_probe]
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
                    if "deadhand_openapi_schema" in active_ids:
                        self._probe_api_only_stub_services(project_id, probe_results, scope, log_fn)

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
                    if self._is_aborted(project_id):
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
                    if dom not in go_fresh_probed:
                        try:
                            r_alive = self._raw_session_get(url, timeout=(2.5, 3.5), verify=False, allow_redirects=False, stream=True)
                            r_alive.close()
                        except (DeadHandHttpError, OSError):
                            with self._cache_lock:
                                self._dead_hosts.add(cb_origin)
                            if cb_ip_origin:
                                tarpitted_ips.add(cb_ip_origin)
                            log_fn(f"  [Firewall-Circuit-Breaker] {dom} ({url}) ulanishni uzdi yoki javob bermayapti (WAF/CSF IP-ban) — sekin modullar o'tkazib yuborildi.")
                            continue
                    surf_sig = fast_rust_extract_html_surface(html)
                    t_sig = str(surf_sig.get("title") or "").strip().lower()[:100]
                    if dom != primary_host and (
                        any(
                            ps in t_sig
                            for ps in (
                                "welcome to nginx!",
                                "apache2 debian default page",
                                "apache2 ubuntu default page",
                                "test page for the http server",
                                " is ready. the content is to be added",
                                "web server's default page",
                                "domain default page",
                                "default web site page",
                                "cgi-sys/defaultwebpage.cgi",
                                "site successfully created",
                            )
                        )
                        or "cgi-sys/defaultwebpage.cgi" in html[:4096].lower()
                    ):
                        log_fn(f"  [Parking-Stub-Skip] {dom} ({url}) -> standart bo'sh hosting parking shabloni, Stage 4-6 ilova skanerlari o'tkazib yuborildi.")
                        continue
                    if dom != primary_host and t_sig == "telegram web" and "telegram" not in apex_domain.lower() and 10000 <= len(html) <= 25000:
                        if ("reality_decoy", "telegram_web") not in scanned_app_sigs:
                            scanned_app_sigs[("reality_decoy", "telegram_web")] = dom
                            self.db.log_task(
                                project_id,
                                "DEADHAND-Intel",
                                "reality_decoy",
                                "COMPLETED",
                                url,
                                f"Reality Camouflage Decoy ({dom}): 'Telegram Web' ({len(html)}B)",
                            )
                        log_fn(f"  [Decoy-Proxy-Skip] {dom} ({url}) -> 'Telegram Web' TLS maskirovka tuguni, begona JS skan o'tkazib yuborildi.")
                        continue
                    gen_fam = str(surf_sig.get("generator") or "").strip().lower()[:24]
                    sc_names = tuple(str(x) for x in (surf_sig.get("norm_scripts") or [])[:4])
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
                    _prog(base_frac, f"Host {deep_scanned_count}/{total_deep_cap} ({dom}): Go HTTP/2 BFS Crawl & Rust JS Deconstruction...")
                    host_t0 = time.monotonic()
                    is_high_val = (_dom_priority(dom) >= 60) and (deep_scanned_count <= max(8, max_deep_cap // 2))
                    collected_html.append(html[:50000])
                    html_by_url[url] = html
                    archive_key = apex_domain.lower() if target_kind == "domain" else dom.lower()
                    allow_archive = archive_key not in archive_hosts_seen
                    if allow_archive:
                        archive_hosts_seen.add(archive_key)
                    from core.plugin_runner import ScanPhase, run_plugin_safely
                    js_list = (
                        run_plugin_safely(
                            self.db, project_id, "r1_stage4_html_bfs", self._stage4_html_and_wayback,
                            project_id, url, html, dom, scope, log_fn,
                            ("deadhand_archive_cdx" in active_ids), ("deadhand_openapi_schema" in active_ids),
                            log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO,
                        ) or []
                    )[:60]
                    cli_orchestrator.run_deep_web_and_fuzz_tools(
                        self, project_id, url, dom, primary_host, is_high_val, scope, active_ids, js_list, log_fn,
                        phase="crawl_only", allow_archive=allow_archive, prof_spec=prof_cfg,
                    )
                    if "deadhand_js_ast_intel" in active_ids:
                        js_list = (
                            run_plugin_safely(
                                self.db, project_id, "r1_stage6_js_deconstruct", self._stage6_js_analyzer,
                                project_id, js_list[:60], url, scope, log_fn,
                                log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO,
                            ) or js_list
                        )
                    if is_high_val:
                        _prog(base_frac + step_span * 0.45, f"Host {deep_scanned_count}/{total_deep_cap} ({dom}): Parallel OpenAPI, ActiveWeb, Protocol, Schema & Runtime Suites...")
                        if "deadhand_openapi_schema" in active_ids:
                            self._prefetch_go_web_posture_suite(project_id, apex_domain, url, html, scope, log_fn, js_urls=list(js_list))
                        suite_jobs = []
                        if "deadhand_openapi_schema" in active_ids:
                            suite_jobs.append(("r1_stage5_openapi", self._stage5_openapi_discovery, (project_id, url, scope, log_fn), ScanPhase.ACT_GATHER_INFO))
                            suite_jobs.append(("r1_active_web_suite", active_web_auditor.run_active_web_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY))
                        suite_jobs.extend([
                            ("r1_protocol_suite", protocol_and_client.run_protocol_client_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                            ("r1_schema_iam_suite", schema_and_iam.run_schema_iam_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_GATHER_INFO),
                            ("r1_runtime_suite", runtime_and_network.run_runtime_network_suite, (self, project_id, apex_domain, primary_host, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                        ])
                        ex_hs = concurrent.futures.ThreadPoolExecutor(max_workers=4)
                        futs_hs = [
                            ex_hs.submit(
                                contextvars.copy_context().run,
                                lambda _nm=j_nm, _fn=j_fn, _ar=j_args, _ph=j_ph: run_plugin_safely(
                                    self.db, project_id, _nm, _fn, *_ar, log_fn=log_fn, phase=_ph
                                ),
                            )
                            for j_nm, j_fn, j_args, j_ph in suite_jobs
                        ]
                        concurrent.futures.wait(futs_hs, timeout=34.0)
                        ex_hs.shutdown(wait=False, cancel_futures=True)
                    host_crawl_dur = time.monotonic() - host_t0
                    fuzz_candidates.append((dom, url, is_high_val, list(js_list), host_crawl_dur))
                    if not self._is_aborted(project_id) and hasattr(self.db, "save_project_checkpoint"):
                        self.db.save_project_checkpoint(
                            project_id,
                            "recon_stage3_5_crawl",
                            [dom.lower()],
                            meta={"pass_num": pass_num, "deep_scanned": deep_scanned_count},
                        )

            if resume_skip_completed and (done_crawl_hosts - done_fuzz_hosts):
                pending_fz = done_crawl_hosts - done_fuzz_hosts
                for svc_fz in self.db.get_project_bundle(project_id).get("http_services", []):
                    u_fz = str(svc_fz.get("url") or "").strip()
                    d_fz = ScopeGuard.extract_host(u_fz).lower()
                    if u_fz and d_fz in pending_fz and all(x[0].lower() != d_fz for x in fuzz_candidates):
                        fuzz_candidates.append((d_fz, u_fz, _dom_priority(d_fz) >= 90, [], 1.0))

            _prog(0.86, "Stage 6A/6: DOM Clone Clustering & Custom Project Vocabulary Synthesis...")
            from core.plugin_runner import ScanPhase, run_plugin_safely
            max_cluster_cap = int(prof_cfg.get("max_deep_hosts") or 16)
            rep_urls_list = run_plugin_safely(
                self.db, project_id, "r1_dom_clustering",
                schema_and_iam.cluster_subdomains_by_dom_structure,
                self.db, self.session, project_id, log_fn, html_by_url, max_cluster_cap,
                log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO,
            ) or []
            rep_url_set = {str(u).rstrip("/") for u in rep_urls_list if isinstance(u, str) and u.strip()}
            custom_wl_path = run_plugin_safely(
                self.db, project_id, "r1_custom_wordlist",
                surface_prober.build_custom_wordlist_and_params,
                self.db, project_id, apex_domain, log_fn,
                log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO,
            ) or ""

            fuzz_loop_t0 = time.monotonic()
            fuzz_loop_budget = max(180.0, float(int(prof_cfg.get("max_deep_hosts") or 16)) * 22.0)
            for fz_dom, fz_url, fz_hv, fz_js, fz_crawl_dur in fuzz_candidates:
                if self._is_aborted(project_id):
                    break
                if resume_skip_completed and fz_dom.lower() in done_fuzz_hosts:
                    continue
                if rep_url_set and fz_url.rstrip("/") not in rep_url_set and fz_dom != primary_host:
                    log_fn(f"  [DOM-Cluster-Dedup] {fz_dom} ({fz_url}) -> klon shablon vakili emas, takroriy CLI kashfiyot o'tkazib yuborildi.")
                elif fz_dom == primary_host or (fz_crawl_dur < 90.0 and (time.monotonic() - fuzz_loop_t0) < fuzz_loop_budget):
                    cli_orchestrator.run_deep_web_and_fuzz_tools(
                        self, project_id, fz_url, fz_dom, primary_host, fz_hv, scope, active_ids, fz_js, log_fn,
                        phase="fuzz_only", custom_wordlist=str(custom_wl_path), representative_urls=rep_url_set, prof_spec=prof_cfg,
                    )
                else:
                    log_fn(f"  [Time-Budget-Guard] {fz_dom} da tahlil 90s dan oshdi — ortiqcha kashfiyot o'tkazib yuborildi.")
                if not self._is_aborted(project_id) and hasattr(self.db, "save_project_checkpoint"):
                    self.db.save_project_checkpoint(project_id, "recon_stage6a_fuzz", [fz_dom.lower()])

            if not skip_stage6b and not self._is_aborted(project_id):
                _prog(0.92, "Stage 6B/6: Adaptive Brain, SPA Manifests, Catch-Up JS/Exposures, Secrets & OSINT...")
                run_plugin_safely(self.db, project_id, "r1_adaptive_brain", origin_and_spa.run_adaptive_brain_strategy, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
                if "deadhand_js_ast_intel" in active_ids:
                    run_plugin_safely(self.db, project_id, "r1_spa_manifests", origin_and_spa.deconstruct_spa_manifests_and_ssr_state, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
                run_plugin_safely(self.db, project_id, "r1_post_discovery_catchup", self._run_post_discovery_catchup, project_id, apex_domain, scope, active_ids, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
                if "deadhand_js_ast_intel" in active_ids:
                    run_plugin_safely(self.db, project_id, "r1_deep_secrets", origin_and_spa.hunt_deep_secrets_and_uz_ecosystem, self.db, self.session, project_id, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
                run_plugin_safely(self.db, project_id, "r1_well_known", origin_and_spa.mine_well_known_and_mobile_links, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
                run_plugin_safely(self.db, project_id, "r1_oauth_redirects", origin_and_spa.trace_redirect_chains_and_oauth_flows, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
                run_plugin_safely(self.db, project_id, "r1_doc_metadata", origin_and_spa.extract_document_metadata_osint, self.db, self.session, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
                if "deadhand_archive_cdx" in active_ids:
                    run_plugin_safely(self.db, project_id, "r1_ghost_apis", surface_prober.probe_api_versions_and_ghost_endpoints, self.db, project_id, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
                run_plugin_safely(self.db, project_id, "r1_auth_portals", surface_prober.classify_auth_portals_and_schema, self.db, project_id, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
                run_plugin_safely(self.db, project_id, "r1_badsecrets", surface_prober.analyze_badsecrets_and_cookies, self.db, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
                run_plugin_safely(self.db, project_id, "r1_ssl_deep", cli_orchestrator.audit_ssl_certificates_deep, self.db, project_id, log_fn, self.session, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
                run_plugin_safely(self.db, project_id, "r1_osint_emails", surface_prober.harvest_emails_and_osint, self.db, project_id, apex_domain, collected_html, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_END)
                run_plugin_safely(self.db, project_id, "r1_cloud_vuln_cli", cli_orchestrator.run_deep_cloud_osint_and_vuln_tools, self, project_id, apex_domain, primary_host, active_ids, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
                if not self._is_aborted(project_id) and hasattr(self.db, "save_project_checkpoint"):
                    done_h_out = sorted(probed_domains) or [primary_host.lower()]
                    self.db.save_project_checkpoint(project_id, "recon_stage6b_posture", done_h_out)
                    self.db.save_project_checkpoint(
                        project_id,
                        "recon_stage3_6",
                        done_h_out,
                        meta={"recon_mode": recon_mode, "probed_count": len(probed_domains)},
                    )

        if self._is_aborted(project_id):
            self.db.update_project_status(project_id, "ABORTED")
            return

        surface_prober.log_incremental_diff(before_snap, self.db, project_id, log_fn)
        _prog(1.0, "Recon Completed.")

        b_final = self.db.get_project_bundle(project_id)
        unique_ips = sorted({d["ip"] for d in b_final["domains"] if d.get("ip")})
        api_eps = [e["url"] for e in b_final["endpoints"] if e.get("category") in ("api_endpoint", "high_value_endpoint")]
        log_fn("-" * 74)
        log_fn(f"[DEADHAND SURFACE SUMMARY] ({apex_domain})")
        log_fn(f"  - Subdomenlar: {len(b_final['domains'])} ta | Noyob IP/Serverlar: {len(unique_ips)} ta ({', '.join(unique_ips[:4])})")
        log_fn(f"  - Ochiq Portlar: {len(b_final['ports'])} ta | Faol Web Servislar: {len(b_final['http_services'])} ta")
        log_fn(f"  - Jami Endpointlar: {len(b_final['endpoints'])} ta | Yuqori qiymatli API'lar: {len(api_eps)} ta | JS Fayllar: {len(b_final['js_assets'])} ta")
        if api_eps:
            log_fn(f"  - Birinchi navbatda tekshiriladigan API'lar: {', '.join(api_eps[:3])}")
        log_fn("-" * 74)

        self.db.update_project_status(project_id, "RECON_COMPLETED")
        log_fn("--- [PHASE 1] DEADHAND DEEP RECON YAKUNLANDI ---")

    def run_single_subdomain_deep_recon(self, project_id: int, target_host: str, log_fn, progress_fn=None):
        tok_vh = set_virtual_host_scope(str(project_id))
        try:
            return self._run_single_subdomain_deep_recon_scoped(project_id, target_host, log_fn, progress_fn=progress_fn)
        finally:
            _ACTIVE_VHOST_SCOPE.reset(tok_vh)

    def _run_single_subdomain_deep_recon_scoped(self, project_id: int, target_host: str, log_fn, progress_fn=None):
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
        self.session.scope = scope
        self.osint_session.proxies = dict(getattr(self.session, "proxies", None) or {})
        px_single = cli_orchestrator._get_session_proxy_url(self.session)
        if px_single and not cli_orchestrator._verify_proxy_fail_closed(px_single):
            log_fn(f"[PROXY-FAIL-CLOSED] Single-host recon to'xtatildi: proksi ({cli_orchestrator._redact_proxy_for_msg(px_single)}) mavjud emas.")
            return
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
                register_virtual_host_ip(sd["domain"], sd["ip"], scope_id=str(project_id))
        active_ids = {t["id"] for t in self.get_tools_status() if t.get("enabled") and t.get("installed")}
        apex_domain = ScopeGuard.extract_apex_domain(target_host)
        url_host = ScopeGuard.format_url_host(target_host)
        log_fn(f"--- [SINGLE-HOST DEEP RECON] {target_host} ---")

        cancel_ev = self.cancel_events.get(project_id)
        _prog(0.20, f"Single-Host DNS, TLS & Native C++17/Go Socket Demux: {target_host}...")
        tls_p = int(explicit_port) if explicit_port and (explicit_port in (443, 8443, 9443) or explicit_scheme == "https") else 443
        tls_info = self._stage2_tls_inspect(project_id, target_host, scope, log_fn, tls_port=tls_p, single_host_only=True)
        if self._is_aborted(project_id) or (cancel_ev is not None and cancel_ev.is_set()):
            return
        cli_orchestrator.run_deep_network_and_ad_tools(self, project_id, target_host, active_ids, log_fn, target_host_only=target_host)
        if self._is_aborted(project_id) or (cancel_ev is not None and cancel_ev.is_set()):
            return
        surface_prober.probe_nonstandard_web_ports(self.db, self.session, project_id, log_fn, target_host=target_host)

        _prog(0.55, f"Single-Host HTTP/2 BFS, Route Cataloger, Param Miner & Rust JS: {target_host}...")
        cand_single_urls: list[str] = []
        if explicit_port:
            sch_list = (explicit_scheme,) if explicit_scheme in ("http", "https") else (("https", "http") if explicit_port in (443, 8443, 9443) else ("http", "https"))
            for s_c in sch_list:
                cand_single_urls.append(f"{s_c}://{url_host}:{explicit_port}")
        for s_std, std_p in (("https", 443), ("http", 80)):
            if explicit_port != std_p:
                cand_single_urls.append(f"{s_std}://{url_host}")
        th_ip_s = self._host_to_ip.get(target_host.lower(), "")
        for pt_s in self.db.get_project_bundle(project_id).get("ports", []):
            if str(pt_s.get("protocol") or "tcp").lower() != "tcp" or str(pt_s.get("source") or "").lower() == "shodan_internetdb":
                continue
            ps_h = str(pt_s.get("host") or "").strip().lower()
            ps_ip = str(pt_s.get("ip") or "").strip()
            ps_num = int(pt_s.get("port") or 0)
            if ps_num in (0, 80, 443) or ps_num == explicit_port:
                continue
            if ps_h == target_host.lower() or (th_ip_s and ps_ip == th_ip_s):
                ps_svc = str(pt_s.get("service") or "").lower()
                ps_bnr = str(pt_s.get("banner") or "")
                if ps_num in {3000, 5000, 5601, 8000, 8006, 8008, 8080, 8081, 8086, 8088, 8161, 8443, 8444, 8834, 8888, 8983, 9000, 9090, 9091, 9443, 10000, 10250, 15672, 18080} or any(k in ps_svc for k in ("http", "https", "ssl", "tls", "web", "proxy")) or "HTTP/" in ps_bnr:
                    for s_alt in (("http", "https") if ps_svc == "http" else ("https", "http")):
                        cand_single_urls.append(f"{s_alt}://{url_host}:{ps_num}")
        dedup_single_urls = list(dict.fromkeys(cand_single_urls))[:32]
        single_hit: tuple[str, str] | None = None
        if dedup_single_urls and is_native_eligible_session(self.session) and get_go_indexer_bin() is not None:
            from agents import recon_stage36_native
            s_cands = []
            for u_s in dedup_single_urls:
                p_u = urllib.parse.urlparse(u_s)
                s_cands.append({
                    "scheme": p_u.scheme or "https",
                    "url": u_s,
                    "port": int(p_u.port or (443 if p_u.scheme == "https" else 80)),
                    "known_live": True,
                })
            s_live = recon_stage36_native.run_native_go_stage3_batch(
                self, project_id,
                [{"domain": target_host, "ip": self._host_to_ip.get(target_host.lower(), ""), "is_hv": True, "tls_info": tls_info, "candidates": s_cands}],
                target_host, scope, get_project_js_cache_dir(project_id), {}, log_fn, concurrency=2, timeout_s=18.0,
            )
            if s_live is not None:
                single_hit = s_live.get(target_host)
        else:
            for u_cand_s in dedup_single_urls:
                h_cand_s = self._stage3_http_probe(project_id, u_cand_s, tls_info, scope, log_fn)
                if h_cand_s and single_hit is None:
                    single_hit = (u_cand_s, h_cand_s)
        if single_hit:
            url, html = single_hit
            from core.plugin_runner import ScanPhase, run_plugin_safely
            js_list = run_plugin_safely(self.db, project_id, "r1_single_stage4_bfs", self._stage4_html_and_wayback, project_id, url, html, target_host, scope, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO) or []
            cli_orchestrator.run_deep_web_and_fuzz_tools(
                self, project_id, url, target_host, target_host, True, scope, active_ids, js_list, log_fn, phase="crawl_only"
            )
            js_list = (run_plugin_safely(self.db, project_id, "r1_single_stage6_js", self._stage6_js_analyzer, project_id, js_list, url, scope, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO) or js_list)
            self._prefetch_go_web_posture_suite(project_id, apex_domain, url, html, scope, log_fn, js_urls=list(js_list))
            s_jobs = [
                ("r1_single_openapi", self._stage5_openapi_discovery, (project_id, url, scope, log_fn), ScanPhase.ACT_GATHER_INFO),
                ("r1_single_active_web", active_web_auditor.run_active_web_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                ("r1_single_protocol", protocol_and_client.run_protocol_client_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
                ("r1_single_schema_iam", schema_and_iam.run_schema_iam_suite, (self, project_id, apex_domain, url, list(js_list), log_fn), ScanPhase.ACT_GATHER_INFO),
                ("r1_single_runtime", runtime_and_network.run_runtime_network_suite, (self, project_id, apex_domain, target_host, url, list(js_list), log_fn), ScanPhase.ACT_VERIFY),
            ]
            ex_s1 = concurrent.futures.ThreadPoolExecutor(max_workers=4)
            futs_s1 = [
                ex_s1.submit(
                    contextvars.copy_context().run,
                    lambda _nm=j_nm, _fn=j_fn, _ar=j_a, _ph=j_p: run_plugin_safely(
                        self.db, project_id, _nm, _fn, *_ar, log_fn=log_fn, phase=_ph
                    ),
                )
                for j_nm, j_fn, j_a, j_p in s_jobs
            ]
            concurrent.futures.wait(futs_s1, timeout=34.0)
            ex_s1.shutdown(wait=False, cancel_futures=True)
            cli_orchestrator.run_deep_web_and_fuzz_tools(self, project_id, url, target_host, target_host, True, scope, active_ids, js_list, log_fn, phase="fuzz_only")

        _prog(0.85, f"Single-Host Adaptive Brain, SPA Manifest & SecretHunter: {target_host}...")
        from core.plugin_runner import ScanPhase, run_plugin_safely
        run_plugin_safely(self.db, project_id, "r1_single_adaptive_brain", origin_and_spa.run_adaptive_brain_strategy, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
        run_plugin_safely(self.db, project_id, "r1_single_spa_manifests", origin_and_spa.deconstruct_spa_manifests_and_ssr_state, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
        run_plugin_safely(self.db, project_id, "r1_single_deep_secrets", origin_and_spa.hunt_deep_secrets_and_uz_ecosystem, self.db, self.session, project_id, log_fn, target_host, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
        run_plugin_safely(self.db, project_id, "r1_single_well_known", origin_and_spa.mine_well_known_and_mobile_links, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
        run_plugin_safely(self.db, project_id, "r1_single_oauth_redirects", origin_and_spa.trace_redirect_chains_and_oauth_flows, self.db, self.session, project_id, scope, log_fn, self._record_discovered_url, target_host, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
        run_plugin_safely(self.db, project_id, "r1_single_cloud_vuln_cli", cli_orchestrator.run_deep_cloud_osint_and_vuln_tools, self, project_id, apex_domain, target_host, active_ids, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
        _prog(1.0, f"Deep Scan Completed: {target_host}")
        try:
            from core.models import release_runtime_memory
            sm_dict = getattr(self, "_rust_sourcemaps_by_proj", None)
            if isinstance(sm_dict, dict):
                sm_dict.pop(project_id, None)
            release_runtime_memory(self.db)
        except Exception:
            pass
        log_fn(f"--- [SINGLE-HOST DEEP RECON YAKUNLANDI] {target_host} ---")


ReconSuperAgent = DeadHandReconEngine

