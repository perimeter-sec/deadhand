"""
SPECTRE v10.0 Thin Python Orchestration Glue for Pillar 2 (Stage 4-6 Native Go & Rust)
======================================================================================
Delegates HTTP/2 Smart BFS Web Crawling, OpenAPI/GraphQL/Manifest Extraction, Dual-Baseline
Soft-200 Calibration, and Comment-Immune JS/SourceMap Lexical/AST Analysis to compiled
Go (`spectre-intel-indexer -crawl-bfs`) and Rust (`libspectre_rust_core.so`) kernels.
"""

from __future__ import annotations

import urllib.parse
from core.native_bridge import (
    fast_go_crawl_bfs,
    fast_rust_extract_js_surface,
    fast_rust_parse_sourcemap,
)
from core.scope_guard import ScopeGuard


def collect_session_auth_headers(session) -> dict[str, str]:
    headers: dict[str, str] = {}
    if session is None:
        return headers
    try:
        for hk, hv in (getattr(session, "headers", None) or {}).items():
            if hk.lower() in ("authorization", "cookie", "x-api-key") and hv:
                headers[str(hk)] = str(hv)
        jar = getattr(session, "cookies", None)
        if jar and "Cookie" not in headers and "cookie" not in headers:
            pairs = [f"{c.name}={c.value}" for c in jar if getattr(c, "name", None)]
            if pairs:
                headers["Cookie"] = "; ".join(pairs[:25])
    except Exception:
        pass
    return headers


def run_native_go_stage45_crawler(
    agent,
    project_id: int,
    base_url: str,
    html_body: str,
    domain: str,
    scope: ScopeGuard,
    log_fn,
    seen_comment_hosts: set[str] | None = None,
    probe_openapi: bool = True,
    probe_diff_params: bool = True,
) -> tuple[list[str], bool]:
    proxy_map = getattr(agent.session, "proxies", None) or {}
    proxy_str = str(proxy_map.get("https") or proxy_map.get("http") or "").strip()
    from agents.recon_agent import _VHOST_MAP_LOCK, _VIRTUAL_HOST_IP_MAP

    vhost_map: dict[str, str] = {}
    with _VHOST_MAP_LOCK:
        vhost_map.update(_VIRTUAL_HOST_IP_MAP)
    with agent._cache_lock:
        for hk, hip in getattr(agent, "_host_to_ip", {}).items():
            if hk and hip:
                vhost_map.setdefault(hk.lower(), hip)

    def _norm_scope_item(raw_item: str) -> str:
        s_it = (raw_item or "").strip()
        if not s_it:
            return ""
        if s_it.startswith("*."):
            s_it = s_it[2:]
        info = ScopeGuard.classify_target(s_it)
        if info.get("kind") == "cidr":
            return str(info.get("cidr") or s_it)
        return str(info.get("host") or s_it).lower().strip("[]")

    apex_dom = ScopeGuard.extract_apex_domain(domain)
    in_hosts = [x for x in (_norm_scope_item(s) for s in getattr(scope, "in_scope", [])) if x]
    out_hosts = [x for x in (_norm_scope_item(s) for s in getattr(scope, "out_of_scope", [])) if x]

    req_payload = {
        "base_url": base_url,
        "apex_domain": apex_dom,
        "in_scope_hosts": in_hosts[:60],
        "out_of_scope": out_hosts[:60],
        "vhost_ip_map": vhost_map,
        "proxy_url": proxy_str,
        "custom_headers": collect_session_auth_headers(agent.session),
        "seed_html": (html_body or "")[:120000],
        "max_depth": 3,
        "max_pages": 24,
        "concurrency": 8,
        "timeout_ms": 3800,
        "probe_openapi": bool(probe_openapi),
        "probe_diff_params": bool(probe_diff_params),
    }
    rep = fast_go_crawl_bfs(req_payload, timeout_s=24.0)
    if not rep or not isinstance(rep, dict):
        return [], False

    if probe_openapi:
        with agent._cache_lock:
            gp_set = getattr(agent, "_go_probed_origins", None)
            if gp_set is None:
                agent._go_probed_origins = set()
                gp_set = agent._go_probed_origins
            gp_set.add((project_id, base_url.rstrip("/")))

    js_discovered: list[str] = []
    for d_host in rep.get("discovered_hosts") or []:
        if d_host and scope.is_in_scope(d_host)[0]:
            agent.db.upsert_domain(project_id, d_host, source="go_bfs_crawler")

    for ep in rep.get("endpoints") or []:
        if not isinstance(ep, dict) or not ep.get("url"):
            continue
        ep_u = str(ep["url"])
        ep_m = str(ep.get("method") or "GET").upper()
        ep_p = [str(p) for p in (ep.get("params") or []) if p]
        ep_src = str(ep.get("source") or "go_bfs")
        clean_ep = agent._record_discovered_url(
            project_id, ep_u, base_url, scope, ep_src, method=ep_m, extra_params=ep_p,
        )
        if clean_ep and ep.get("csrf_missing") and ep_m == "POST":
            agent.db.upsert_endpoint(
                project_id, clean_ep, method="POST", params=ep_p,
                risk_tags=["CSRF_Review_Candidate"], source=ep_src,
            )

    for js_u in rep.get("js_bundles") or []:
        rec_js = agent._record_discovered_url(project_id, str(js_u), base_url, scope, "go_bfs_js")
        if rec_js and rec_js.lower().endswith(".js") and rec_js not in js_discovered:
            js_discovered.append(rec_js)

    comments = [str(c) for c in (rep.get("html_comments") or []) if c]
    if comments and (seen_comment_hosts is None or domain not in seen_comment_hosts):
        if seen_comment_hosts is not None:
            seen_comment_hosts.add(domain)
        agent.db.upsert_finding(
            project_id,
            "SPECTRE-Web (HTML-Miner)",
            f"Developer Comments / Hints in HTML Source ({domain})",
            "Information Disclosure",
            "Low",
            3.1,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-615",
            "A05:2021 - Security Misconfiguration",
            base_url,
            f"Comments: {' | '.join(comments[:4])}",
            "HTML sahifa kodida dasturchi izohlari yoki texnik eslatmalar qoldirilgan.",
            "Production sahifalardan barcha HTML izohlarni olib tashlang.",
        )

    for fd in rep.get("findings") or []:
        if not isinstance(fd, dict) or not fd.get("title"):
            continue
        agent.db.upsert_finding(
            project_id,
            str(fd.get("module") or "SPECTRE-Web"),
            str(fd["title"]),
            str(fd.get("category") or "Security Misconfiguration"),
            str(fd.get("severity") or "Medium"),
            float(fd.get("cvss") or 5.3),
            str(fd.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
            str(fd.get("cwe") or "CWE-200"),
            "A05:2021 - Security Misconfiguration",
            str(fd.get("asset") or base_url),
            str(fd.get("evidence") or "")[:300],
            str(fd.get("description") or ""),
            str(fd.get("remediation") or ""),
        )

    pages_n = int(rep.get("pages_crawled") or 0)
    eps_n = len(rep.get("endpoints") or [])
    if pages_n > 0 or eps_n > 0 or js_discovered:
        log_fn(
            f"  [SPECTRE-Go-BFS] {base_url} -> Depth-3 crawl: {pages_n} sahifa, "
            f"{eps_n} endpoint, {len(js_discovered)} JS paket."
        )
    return js_discovered, True


def analyze_js_bundle_with_rust(
    agent,
    project_id: int,
    js_url: str,
    js_content: str,
    base_url: str,
    scope: ScopeGuard,
    log_fn,
) -> tuple[set[str], list[str], bool]:
    """
    Executes Rust comment-immune JS/TS lexical surface extractor on `js_content`.
    Returns `(new_chunk_urls, sourcemap_urls, handled_by_rust)`.
    """
    rep = fast_rust_extract_js_surface(js_content, js_url=js_url)
    if not isinstance(rep, dict):
        return set(), [], False

    discovered_chunks: set[str] = set()
    for ch in rep.get("chunks") or []:
        ch_s = str(ch).strip()
        if not ch_s:
            continue
        ch_full = urllib.parse.urljoin(base_url, "/" + ch_s.lstrip("/"))
        ch_full = ch_full.replace("/assets/assets/", "/assets/").replace("/static/static/", "/static/")
        discovered_chunks.add(ch_full)

    sourcemap_urls: list[str] = []
    for sm in rep.get("sourcemaps") or []:
        sm_s = str(sm).strip()
        if sm_s and not sm_s.lower().startswith("data:"):
            sourcemap_urls.append(urllib.parse.urljoin(js_url, sm_s))

    raw_routes = [str(r) for r in (rep.get("routes") or []) if r]
    method_map = {str(k): str(v).upper() for k, v in (rep.get("methods") or {}).items() if k and v}
    extracted_params = sorted({str(p) for p in (rep.get("params") or []) if p})
    sinks = sorted({str(s) for s in (rep.get("sinks") or []) if s})
    secrets = sorted({str(s) for s in (rep.get("secrets") or []) if s})

    valid_eps: set[str] = set()
    for ep in raw_routes:
        if ep.lower().startswith(("http://", "https://", "ws://", "wss://")):
            ok, _ = scope.is_in_scope(ep)
            if not ok:
                continue
            host = ScopeGuard.extract_host(ep)
            if host:
                agent.db.upsert_domain(project_id, host, source="js_bundle")
            valid_eps.add(ep)
        elif ep.startswith("/"):
            valid_eps.add(ep)

    sorted_eps = sorted(valid_eps)
    agent.db.upsert_js_asset(
        project_id,
        js_url,
        endpoints=sorted_eps,
        params=extracted_params,
        sinks=sinks,
        secrets_hints=secrets,
    )
    for ep in sorted_eps:
        ep_params: list[str] = []
        if "{param}" in ep:
            ep_params.append("id")
        if "?" in ep:
            ep_qs = urllib.parse.parse_qs(urllib.parse.urlparse(ep).query)
            for qk in ep_qs:
                if qk not in ep_params:
                    ep_params.append(qk)
        http_m = method_map.get(ep, "GET")
        agent._record_discovered_url(
            project_id, ep, base_url, scope, "js_intelligence", method=http_m, extra_params=ep_params,
        )

    if sorted_eps or sinks or secrets:
        log_fn(
            f"  [+] JS Bundle [Rust-AST] ({js_url.split('/')[-1]}): "
            f"{len(sorted_eps)} API route, {len(extracted_params)} param, "
            f"{len(sinks)} sink, {len(secrets)} config."
        )
    return discovered_chunks, sourcemap_urls, True


def inspect_sourcemap_with_rust(map_bytes: bytes | str) -> dict | None:
    rep = fast_rust_parse_sourcemap(map_bytes)
    if isinstance(rep, dict) and rep.get("valid"):
        return rep
    return None


