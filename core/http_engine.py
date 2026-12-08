"""
SPECTRE — Rate-Limited & Circuit-Protected Concurrent HTTP Engine
=================================================================
Provides per-host token-bucket pacing, fast circuit-breaking on unreachable
or firewall-tarpitted origins, and non-blocking parallel batch fetching.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.cookies
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import urllib.parse
from typing import Any

import requests

from core.scope_guard import ScopeGuard

_SENSITIVE_AUTH_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie",
    "x-api-key", "x-auth-token", "x-access-token", "api-key",
})


_UNSAFE_PROXY_HOSTNAMES = frozenset({
    "localhost",
    "metadata.google.internal",
    "metadata",
    "instance-data",
})


def is_unsafe_redirect_target(url: str, scope: ScopeGuard | None = None, proxy_active: bool = False) -> bool:
    if "://" in (url or "") and str(url).split("://", 1)[0].strip().lower() not in ("http", "https"):
        return True
    host = ScopeGuard.extract_host(url)
    if not host:
        return True
    if scope is not None:
        if scope.in_scope and not scope.is_in_scope(url)[0]:
            return True
        if any(scope._matches_rule(host, r, is_out_of_scope=True) for r in scope.out_of_scope):
            return True
    host_l = host.lower().rstrip(".")
    try:
        ip_list = [ipaddress.ip_address(host)]
    except ValueError:
        if host_l in _UNSAFE_PROXY_HOSTNAMES or host_l.endswith((".localhost", ".internal")):
            if scope is None or not scope.in_scope or not scope.is_in_scope(url)[0]:
                return True
        if proxy_active:
            return False
        ip_list = (scope or ScopeGuard("", ""))._resolve_host_ips(host)
    for ip_obj in ip_list:
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            if scope is None or not scope.in_scope or not scope.is_in_scope(str(ip_obj))[0]:
                return True
        if scope is not None and any(scope._matches_rule(str(ip_obj), r, is_out_of_scope=True) for r in scope.out_of_scope):
            return True
    return False


def execute_via_go_http_exchange(
    session: Any,
    method: str,
    url: str,
    hop_kw: dict[str, Any],
    max_bytes: int,
    scope: ScopeGuard | None = None,
    strict_block_unscoped_loopback: bool = False,
    strip_auth: bool = False,
) -> requests.Response:
    """Executes a single HTTP hop via Go `-engine-daemon` (`-http-exchange`) and returns a `requests.Response`."""
    from core.native_bridge import fast_go_http_exchange

    target_u = str(url or "").strip()
    params = hop_kw.get("params")
    if params:
        q_s = urllib.parse.urlencode(params, doseq=True) if isinstance(params, (dict, list, tuple)) else str(params)
        if q_s:
            target_u = f"{target_u}{'&' if '?' in target_u else '?'}{q_s}"

    merged_hdrs: dict[str, str] = {}
    if session is not None:
        for hk, hv in (getattr(session, "headers", None) or {}).items():
            if hk and hv is not None:
                merged_hdrs[str(hk)] = str(hv)
    call_hdrs = hop_kw.get("headers")
    removed_ci: set[str] = set()
    if isinstance(call_hdrs, dict):
        for hk, hv in call_hdrs.items():
            if not hk:
                continue
            if hv is None:
                removed_ci.add(str(hk).lower())
            else:
                merged_hdrs[str(hk)] = str(hv)
    if strip_auth:
        removed_ci.update(_SENSITIVE_AUTH_HEADERS)
        removed_ci.add("cookie")
    if removed_ci:
        merged_hdrs = {k: v for k, v in merged_hdrs.items() if k.lower() not in removed_ci}

    has_cookie_hdr = any(k.lower() == "cookie" for k in merged_hdrs)
    if not has_cookie_hdr and not strip_auth and "cookie" not in removed_ci:
        ck_pairs: list[str] = []
        if session is not None and getattr(session, "cookies", None):
            for c_obj in session.cookies:
                if getattr(c_obj, "name", None):
                    ck_pairs.append(f"{c_obj.name}={c_obj.value}")
        call_ck = hop_kw.get("cookies")
        if isinstance(call_ck, dict):
            for ck_k, ck_v in call_ck.items():
                if ck_k and ck_v is not None:
                    ck_pairs.append(f"{ck_k}={ck_v}")
        if ck_pairs:
            merged_hdrs["Cookie"] = "; ".join(ck_pairs[:32])

    body_b: bytes | None = None
    if hop_kw.get("json") is not None:
        body_b = json.dumps(hop_kw["json"], ensure_ascii=False).encode("utf-8")
        if not any(k.lower() == "content-type" for k in merged_hdrs):
            merged_hdrs["Content-Type"] = "application/json"
    elif hop_kw.get("data") is not None:
        raw_d = hop_kw["data"]
        if isinstance(raw_d, (bytes, bytearray, memoryview)):
            body_b = bytes(raw_d)
        elif isinstance(raw_d, str):
            body_b = raw_d.encode("utf-8", errors="ignore")
        elif isinstance(raw_d, (dict, list, tuple)):
            body_b = urllib.parse.urlencode(raw_d, doseq=True).encode("utf-8")
            if not any(k.lower() == "content-type" for k in merged_hdrs):
                merged_hdrs["Content-Type"] = "application/x-www-form-urlencoded"

    px_map = hop_kw.get("proxies")
    if px_map is None and session is not None:
        px_map = getattr(session, "proxies", None)
    px_u = ""
    if isinstance(px_map, dict) and px_map:
        sch_l = (urllib.parse.urlparse(target_u).scheme or "http").lower()
        px_u = str(px_map.get(sch_l) or px_map.get("https") or px_map.get("http") or px_map.get("all") or "").strip()

    vhost_map: dict[str, str] = {}
    ra_mod = sys.modules.get("agents.recon_agent")
    if ra_mod is not None:
        lock_v = getattr(ra_mod, "_VHOST_MAP_LOCK", None)
        if lock_v is not None:
            with lock_v:
                vhost_map.update(getattr(ra_mod, "_VIRTUAL_HOST_IP_MAP", {}) or {})
                act_cv = getattr(ra_mod, "_ACTIVE_VHOST_SCOPE", None)
                sc_maps = getattr(ra_mod, "_SCOPED_VHOST_MAPS", {}) or {}
                if act_cv is not None:
                    cur_m = sc_maps.get(act_cv.get())
                    if isinstance(cur_m, dict):
                        vhost_map.update(cur_m)

    in_hosts: list[str] = []
    out_hosts: list[str] = []
    out_paths: list[str] = []
    if scope is not None:
        for raw_in in getattr(scope, "in_scope", []) or []:
            s_in = str(raw_in or "").strip()
            if s_in and not s_in.startswith("/"):
                if s_in.startswith("*."):
                    s_in = s_in[2:]
                info = ScopeGuard.classify_target(s_in)
                tok = str(info.get("cidr") if info.get("kind") == "cidr" else (info.get("host") or s_in)).lower().strip("[]")
                if tok:
                    in_hosts.append(tok)
        for raw_out in getattr(scope, "out_of_scope", []) or []:
            s_out = str(raw_out or "").strip()
            if not s_out:
                continue
            if s_out.startswith("/"):
                out_paths.append(s_out)
            else:
                if s_out.startswith("*."):
                    s_out = s_out[2:]
                info = ScopeGuard.classify_target(s_out)
                tok = str(info.get("cidr") if info.get("kind") == "cidr" else (info.get("host") or s_out)).lower().strip("[]")
                if tok:
                    out_hosts.append(tok)

    raw_to = hop_kw.get("timeout", 4.5)
    if isinstance(raw_to, (tuple, list)) and raw_to:
        to_s = max(float(x or 1.0) for x in raw_to)
    else:
        to_s = float(raw_to or 4.5)
    timeout_ms = max(350, min(30000, int(to_s * 1000)))

    rep = fast_go_http_exchange(
        method=method,
        url=target_u,
        headers=merged_hdrs,
        body_bytes=body_b,
        proxy_url=px_u,
        vhost_ip_map=vhost_map,
        in_scope_hosts=in_hosts[:120],
        out_of_scope=out_hosts[:120],
        out_of_scope_paths=out_paths[:60],
        verify_tls=bool(hop_kw.get("verify", False)),
        follow_redirects=False,
        strict_block_unscoped_loopback=strict_block_unscoped_loopback,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
    )
    if not rep.get("ok"):
        ek = str(rep.get("error_kind") or "")
        err_msg = str(rep.get("error") or f"Go HTTP exchange failed for {target_u}")
        if ek == "invalid_url":
            raise requests.exceptions.InvalidURL(err_msg)
        if ek == "timeout":
            raise requests.exceptions.ReadTimeout(err_msg)
        raise requests.exceptions.ConnectionError(err_msg)

    resp = requests.Response()
    resp.status_code = int(rep.get("status_code") or 0)
    resp.reason = str(rep.get("reason") or "")
    resp.url = str(rep.get("final_url") or target_u)
    resp._content = bytes(rep.get("body_bytes") or b"")[:max_bytes]
    resp.encoding = "utf-8"
    for hk, hv in (rep.get("headers") or {}).items():
        if hk:
            resp.headers[str(hk)] = str(hv)
    for raw_sc in (rep.get("set_cookies") or []):
        sc_jar = http.cookies.SimpleCookie()
        try:
            sc_jar.load(str(raw_sc))
            for morsel in sc_jar.values():
                resp.cookies.set(morsel.key, morsel.value)
                if session is not None and not strip_auth and getattr(session, "cookies", None) is not None:
                    session.cookies.set(morsel.key, morsel.value)
        except Exception:
            pass
    return resp


def get_project_js_cache_dir(project_id: int) -> Path:
    uid = os.geteuid() if hasattr(os, "geteuid") else 0
    cdir = Path(tempfile.gettempdir()) / f"spectre_js_cache_{uid}_{int(project_id)}"
    if project_id > 0 and not cdir.exists():
        cdir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(cdir, 0o700)
        except OSError:
            pass
    return cdir


def fetch_cached_text(
    session: Any,
    project_id: int,
    url: str,
    timeout: float = 5.5,
    max_chars: int = 350000,
) -> str:
    """Fetches a JS/HTML asset once per project using disk + session LRU cache."""
    if not url or not ScopeGuard.extract_host(url):
        return ""
    url_hash = hashlib.sha256(url.encode("utf-8", errors="ignore")).hexdigest()[:20]
    clean_p = url.split("?", 1)[0].split("#", 1)[0].lower()
    ext = ".js" if clean_p.endswith((".js", ".mjs")) else ".cache"
    cache_dir = get_project_js_cache_dir(project_id)
    cache_file = cache_dir / f"u_{url_hash}{ext}"
    if project_id > 0 and cache_file.is_file() and not cache_file.is_symlink():
        try:
            return cache_file.read_text(encoding="utf-8", errors="ignore")[:max_chars]
        except Exception:
            pass
    try:
        from core.native_bridge import get_go_indexer_bin, is_native_eligible_session

        if is_native_eligible_session(session) and get_go_indexer_bin() is not None:
            resp = execute_via_go_http_exchange(
                session,
                "GET",
                url,
                {"timeout": timeout, "verify": False},
                max_bytes=min(max_chars * 2, 1800000),
            )
        else:
            resp = session.get(url, timeout=timeout, verify=False, allow_redirects=False)
        if getattr(resp, "status_code", 0) != 200:
            return ""
        txt = (resp.text or "")[:max_chars]
        if project_id > 0 and txt and not cache_file.is_symlink():
            try:
                cache_dir.mkdir(parents=True, exist_ok=True)
                cache_file.write_text(txt, encoding="utf-8", errors="ignore")
            except Exception:
                pass
        return txt
    except Exception:
        return ""


class RateLimitedHttpEngine:
    """Thread-safe HTTP client pool with per-host RPS pacing and circuit-breaker."""

    def __init__(
        self,
        session: requests.Session | None = None,
        max_rps_per_host: float = 12.0,
        fail_threshold: int = 4,
        max_response_bytes: int = 524288,
        scope: ScopeGuard | None = None,
    ) -> None:
        self.session = session or requests.Session()
        self.scope: ScopeGuard | None = scope
        adapter = requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=32)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.max_rps_per_host = max(1.0, float(max_rps_per_host))
        self.min_interval = 1.0 / self.max_rps_per_host
        self.fail_threshold = max(2, int(fail_threshold))
        self.max_response_bytes = max(32768, int(max_response_bytes))
        self._lock = threading.Lock()
        self._last_req_ts: dict[str, float] = {}
        self._backoff_until: dict[str, float] = {}
        self._origin_interval: dict[str, float] = {}
        self._ok_streak: dict[str, int] = {}
        self._rtt_stats: dict[str, tuple[int, float, float]] = {}
        self._fail_counts: dict[str, int] = {}
        self._dead_origins: set[str] = set()
        self._dead_hosts: set[str] = set()

    def reset(self) -> None:
        with self._lock:
            self._last_req_ts.clear()
            self._backoff_until.clear()
            self._origin_interval.clear()
            self._ok_streak.clear()
            self._rtt_stats.clear()
            self._fail_counts.clear()
            self._dead_origins.clear()
            self._dead_hosts.clear()

    def get_adaptive_timeout(self, url_or_host: str, default_read: float = 4.5) -> tuple[float, float]:
        """Returns `(connect_s, read_s)` calibrated via OpenVAS-style `mean + 3 * std_dev` RTT stats."""
        _, orig = self._parse_keys(url_or_host)
        with self._lock:
            st = self._rtt_stats.get(orig)
        if not st or st[0] < 3:
            return (3.0, default_read)
        cnt, sum_s, sum_sq = st
        mean = sum_s / cnt
        var = max(0.0, (sum_sq / cnt) - (mean * mean))
        sd = var ** 0.5
        est_read = min(default_read, max(1.8, mean + 3.0 * sd + 0.85))
        est_conn = min(3.0, max(1.2, mean + 2.5 * sd + 0.55))
        return (round(est_conn, 2), round(est_read, 2))

    @staticmethod
    def _parse_keys(url_or_host: str) -> tuple[str, str]:
        s = str(url_or_host or "").strip()
        if "://" not in s:
            raw = s.lower().split("/", 1)[0]
            if raw.startswith("[") and "]" in raw:
                h = raw[1 : raw.index("]")]
                return h, raw
            if raw.count(":") >= 2:
                return raw, f"[{raw}]"
            h = raw.split(":", 1)[0]
            return h, h
        p = urllib.parse.urlparse(s)
        h = (p.hostname or "").lower()
        orig = f"{p.scheme}://{p.netloc}".lower() if p.netloc else h
        return h, orig

    def is_host_dead(self, url_or_host: str) -> bool:
        h, orig = self._parse_keys(url_or_host)
        with self._lock:
            return h in self._dead_hosts or orig in self._dead_origins

    def _pace_origin(self, host: str, orig: str) -> None:
        if not orig:
            return
        sleep_needed = 0.0
        with self._lock:
            if host in self._dead_hosts or orig in self._dead_origins:
                raise requests.exceptions.ConnectTimeout(f"Circuit-Breaker: {orig} unreachable")
            now = time.monotonic()
            eff_iv = self._origin_interval.get(orig, self.min_interval)
            base_start = max(now, self._backoff_until.get(orig, 0.0))
            nxt = max(base_start, self._last_req_ts.get(orig, 0.0) + eff_iv)
            if nxt > now:
                sleep_needed = nxt - now
                self._last_req_ts[orig] = nxt
            else:
                self._last_req_ts[orig] = now
        if sleep_needed > 0:
            time.sleep(min(sleep_needed, 2.5))

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        want_redirects = bool(kwargs.pop("allow_redirects", False))
        cur_url = str(url)
        cur_method = method.upper()
        init_host, init_orig = self._parse_keys(cur_url)
        if self.scope is not None and not self.scope.is_in_scope(cur_url)[0]:
            raise requests.exceptions.InvalidURL(f"ScopeGuard blocked request: {cur_url}")

        max_hops = 4 if want_redirects else 0
        for hop in range(max_hops + 1):
            host, orig = self._parse_keys(cur_url)
            self._pace_origin(host, orig)
            hop_kw = dict(kwargs)
            max_bytes = int(hop_kw.pop("max_bytes", self.max_response_bytes))
            caller_stream = bool(hop_kw.get("stream", False))
            hop_kw.setdefault("timeout", (3.0, 4.5))
            hop_kw.setdefault("verify", False)
            hop_kw["allow_redirects"] = False
            if hop > 0 and orig != init_orig:
                merged_h = dict(self.session.headers)
                if isinstance(hop_kw.get("headers"), dict):
                    merged_h.update(hop_kw["headers"])
                for hk in list(merged_h.keys()):
                    if hk.lower() in _SENSITIVE_AUTH_HEADERS:
                        merged_h[hk] = None
                hop_kw["headers"] = merged_h
            if not caller_stream:
                hop_kw["stream"] = True
            t_req0 = time.monotonic()
            try:
                from core.native_bridge import get_go_indexer_bin, is_native_eligible_session

                use_go_tx = (not caller_stream) and is_native_eligible_session(self.session) and (get_go_indexer_bin() is not None)
                if use_go_tx:
                    resp = execute_via_go_http_exchange(
                        self.session,
                        cur_method,
                        cur_url,
                        hop_kw,
                        max_bytes=max_bytes,
                        scope=self.scope,
                    )
                    req_rtt = max(0.001, time.monotonic() - t_req0)
                    is_redir = resp.status_code in (301, 302, 303, 307, 308) and bool(resp.headers.get("Location"))
                else:
                    resp = self.session.request(cur_method, cur_url, **hop_kw)
                    req_rtt = max(0.001, time.monotonic() - t_req0)
                    is_redir = resp.status_code in (301, 302, 303, 307, 308) and bool(resp.headers.get("Location"))
                if not caller_stream and not use_go_tx:
                    if resp.status_code in (204, 301, 302, 303, 304, 307, 308):
                        resp.close()
                        resp._content = b""
                    else:
                        buf = bytearray()
                        t0 = time.monotonic()
                        try:
                            for chunk in resp.iter_content(chunk_size=16384):
                                if not chunk:
                                    break
                                buf.extend(chunk)
                                if len(buf) >= max_bytes or (time.monotonic() - t0) > 7.5:
                                    break
                        finally:
                            resp.close()
                        resp._content = bytes(buf[:max_bytes])
                    if not resp.encoding or resp.encoding.lower() == "iso-8859-1":
                        resp.encoding = "utf-8"
                if orig:
                    with self._lock:
                        self._fail_counts[orig] = 0
                        if req_rtt < 4.0:
                            c_n, c_s, c_sq = self._rtt_stats.get(orig, (0, 0.0, 0.0))
                            if c_n < 64:
                                self._rtt_stats[orig] = (c_n + 1, c_s + req_rtt, c_sq + req_rtt * req_rtt)
                        if resp.status_code in (429, 503):
                            ra = resp.headers.get("Retry-After", "").strip()
                            wait_s = min(float(ra) if ra.isdigit() else 1.5, 4.0)
                            self._backoff_until[orig] = time.monotonic() + wait_s
                            cur_iv = self._origin_interval.get(orig, self.min_interval)
                            self._origin_interval[orig] = min(1.0, max(self.min_interval * 2.0, cur_iv * 2.0))
                            self._ok_streak[orig] = 0
                        elif 200 <= resp.status_code < 500:
                            st_k = self._ok_streak.get(orig, 0) + 1
                            self._ok_streak[orig] = st_k
                            if st_k >= 6 and orig in self._origin_interval:
                                relaxed = self._origin_interval[orig] * 0.85
                                if relaxed <= self.min_interval * 1.05:
                                    self._origin_interval.pop(orig, None)
                                else:
                                    self._origin_interval[orig] = relaxed
                                self._ok_streak[orig] = 0
                if want_redirects and is_redir and hop < max_hops:
                    nxt_url = urllib.parse.urljoin(cur_url, resp.headers["Location"])
                    if is_unsafe_redirect_target(nxt_url, self.scope, proxy_active=bool(getattr(self.session, "proxies", None))):
                        return resp
                    if resp.status_code in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
                        cur_method = "GET"
                        kwargs.pop("data", None)
                        kwargs.pop("json", None)
                    cur_url = nxt_url
                    continue
                return resp
            except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError, requests.exceptions.ReadTimeout) as exc:
                if orig:
                    err_s = str(exc)
                    dns_dead = any(k in err_s for k in ("NameResolutionError", "Failed to resolve", "Errno -2", "Errno -3", "Errno -5"))
                    with self._lock:
                        if dns_dead and host:
                            self._dead_hosts.add(host)
                        cnt = self.fail_threshold if dns_dead else (self._fail_counts.get(orig, 0) + 1)
                        self._fail_counts[orig] = cnt
                        if cnt >= self.fail_threshold:
                            self._dead_origins.add(orig)
                raise
        raise requests.exceptions.TooManyRedirects(f"Redirect limit exceeded: {url}")

    def fetch_many(
        self,
        urls: list[str],
        method: str = "GET",
        headers: dict[str, str] | None = None,
        allow_redirects: bool = False,
        max_workers: int = 8,
        overall_timeout: float = 16.0,
    ) -> dict[str, requests.Response]:
        results: dict[str, requests.Response] = {}
        res_lock = threading.Lock()

        def _one(u: str) -> None:
            try:
                r = self.request(method, u, headers=headers, allow_redirects=allow_redirects)
                with res_lock:
                    results[u] = r
            except Exception:
                pass

        if not urls:
            return results
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(urls))))
        futs = [ex.submit(_one, u) for u in urls]
        concurrent.futures.wait(futs, timeout=overall_timeout)
        ex.shutdown(wait=False, cancel_futures=True)
        return results
