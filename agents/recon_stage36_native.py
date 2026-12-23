"""
DEADHAND Stage 3-6 Native Go & Rust Web Surface Orchestration Bridge
===================================================================
Delegates HTTP/2 BFS Web Crawling, OpenAPI/GraphQL/Manifest Extraction, Dual-Baseline
Soft-200 Calibration, and Comment-Immune JS/SourceMap Lexical/AST Analysis to compiled
Go (`deadhand-intel-indexer -crawl-bfs`) and Rust (`libdeadhand_rust_core.so`) kernels.
"""

from __future__ import annotations

from pathlib import Path
import json
import re
import urllib.parse
from core.native_bridge import (
    fast_go_crawl_bfs,
    fast_go_fetch_js_batch,
    fast_go_probe_http_batch,
    fast_rust_audit_spa_hydration_rsc,
    fast_rust_extract_html_surface,
    fast_rust_extract_js_surface,
    fast_rust_parse_sourcemap,
)
from core.scope_guard import ScopeGuard


class _CaseInsensitiveHeaders(dict):
    def get(self, key: str, default=None):
        kl = str(key or "").lower()
        for k, v in self.items():
            if str(k).lower() == kl:
                return v
        return default


class _CachedNativeHttpResponse:
    def __init__(self, url: str, status_code: int, body_text: str, headers: dict[str, str]):
        self.url = url
        self.status_code = int(status_code)
        self.encoding = "utf-8"
        self._text = body_text
        self._content = body_text.encode("utf-8", errors="ignore")
        self.headers = _CaseInsensitiveHeaders(headers)
        self.raw = None

    @property
    def content(self) -> bytes:
        return self._content

    @property
    def text(self) -> str:
        return self._text

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    def json(self):
        return json.loads(self._text)

    def close(self) -> None:
        return None


def _collect_vhost_and_proxy(agent, project_id: int = 0) -> tuple[dict[str, str], str]:
    proxy_map = getattr(agent.session, "proxies", None) or {}
    proxy_str = ""
    if isinstance(proxy_map, dict) and proxy_map:
        proxy_str = str(proxy_map.get("https") or proxy_map.get("http") or proxy_map.get("all") or next(iter(proxy_map.values()), "")).strip()
        if not proxy_str or not proxy_str.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
            proxy_str = "http://127.0.0.1:1"
    from agents.recon_agent import (
        _ACTIVE_VHOST_SCOPE,
        _SCOPED_VHOST_MAPS,
        _VHOST_MAP_LOCK,
        _VIRTUAL_HOST_IP_MAP,
    )

    vhost_map: dict[str, str] = {}
    with _VHOST_MAP_LOCK:
        vhost_map.update(_VIRTUAL_HOST_IP_MAP)
        cur_scope_map = _SCOPED_VHOST_MAPS.get(_ACTIVE_VHOST_SCOPE.get())
        if isinstance(cur_scope_map, dict):
            vhost_map.update(cur_scope_map)
        if project_id > 0:
            for sk_p in (str(project_id), int(project_id)):
                proj_scope_map = _SCOPED_VHOST_MAPS.get(sk_p)
                if isinstance(proj_scope_map, dict):
                    vhost_map.update(proj_scope_map)
    with agent._cache_lock:
        for hk, hip in getattr(agent, "_host_to_ip", {}).items():
            if hk and hip:
                vhost_map.setdefault(hk.lower(), hip)
    db_obj = getattr(agent, "db", None)
    if project_id > 0 and db_obj is not None and hasattr(db_obj, "get_project_bundle"):
        try:
            for d_row in (db_obj.get_project_bundle(project_id).get("domains") or []):
                if isinstance(d_row, dict) and d_row.get("domain") and d_row.get("ip"):
                    d_ip = str(d_row["ip"]).split(",")[0].strip()
                    if d_ip:
                        vhost_map.setdefault(str(d_row["domain"]).strip().lower(), d_ip)
        except Exception:
            pass
    return vhost_map, proxy_str


def serialize_scope_lists(scope: ScopeGuard) -> tuple[list[str], list[str]]:
    def _norm_scope_item(raw_item: str, *, is_out: bool = False) -> str:
        s_it = (raw_item or "").strip()
        if not s_it:
            return ""
        if is_out and s_it.startswith("/") and not s_it.startswith("//"):
            return s_it
        if s_it.startswith("*."):
            s_it = s_it[2:]
        info = ScopeGuard.classify_target(s_it)
        if info.get("kind") == "cidr":
            return str(info.get("cidr") or s_it)
        return str(info.get("host") or s_it).lower().strip("[]")

    in_hosts = [x for x in (_norm_scope_item(s, is_out=False) for s in getattr(scope, "in_scope", [])) if x]
    out_hosts = [x for x in (_norm_scope_item(s, is_out=True) for s in getattr(scope, "out_of_scope", [])) if x]
    return in_hosts[:2000], out_hosts[:2000]


def collect_session_auth_headers(session, target_urls: list[str] | None = None) -> dict[str, str]:
    from core.http_engine import _SENSITIVE_AUTH_HEADERS, serialize_cookie_jar_for_urls

    headers: dict[str, str] = {}
    if session is None:
        return headers
    allow_auth_keys = (_SENSITIVE_AUTH_HEADERS - {"proxy-authorization"}) | {"cookie"}
    try:
        for hk, hv in (getattr(session, "headers", None) or {}).items():
            if hk.lower() in allow_auth_keys and hv:
                headers[str(hk)] = str(hv)
        jar = getattr(session, "cookies", None)
        if jar and "Cookie" not in headers and "cookie" not in headers:
            ck_hdr = serialize_cookie_jar_for_urls(jar, target_urls, limit=25)
            if ck_hdr:
                headers["Cookie"] = ck_hdr
    except Exception:
        pass
    return headers


def build_session_transport_ctx(
    db,
    session,
    project_id: int,
    scope: ScopeGuard | None = None,
    domains_rows: list[dict] | None = None,
) -> tuple[str, dict[str, str], list[str], list[str], dict[str, str], str]:
    from core.http_engine import get_project_js_cache_dir
    from agents.recon_agent import (
        _ACTIVE_VHOST_SCOPE,
        _SCOPED_VHOST_MAPS,
        _VHOST_MAP_LOCK,
        _VIRTUAL_HOST_IP_MAP,
    )

    px_map = getattr(session, "proxies", None) or {}
    proxy_str = ""
    if isinstance(px_map, dict) and px_map:
        proxy_str = str(px_map.get("https") or px_map.get("http") or px_map.get("all") or next(iter(px_map.values()), "")).strip()
        if not proxy_str or not proxy_str.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
            proxy_str = "http://127.0.0.1:1"
    vhost_map: dict[str, str] = {}
    with _VHOST_MAP_LOCK:
        vhost_map.update(_VIRTUAL_HOST_IP_MAP)
        for scope_k in (_ACTIVE_VHOST_SCOPE.get(), str(project_id), int(project_id)):
            s_map = _SCOPED_VHOST_MAPS.get(scope_k)
            if isinstance(s_map, dict):
                vhost_map.update(s_map)
    for d_r in domains_rows or []:
        if isinstance(d_r, dict) and d_r.get("domain") and d_r.get("ip"):
            dip = str(d_r["ip"]).split(",")[0].strip()
            if dip:
                vhost_map.setdefault(str(d_r["domain"]).strip().lower(), dip)
    if scope is None and db is not None and hasattr(db, "get_project"):
        proj = db.get_project(project_id) or {}
        scope = ScopeGuard(proj.get("in_scope") or "", proj.get("out_of_scope") or "")
    in_hosts, out_hosts = serialize_scope_lists(scope) if scope is not None else ([], [])
    auth_hdrs = collect_session_auth_headers(session)
    js_cdir = str(get_project_js_cache_dir(project_id)) if project_id > 0 else ""
    return proxy_str, vhost_map, in_hosts, out_hosts, auth_hdrs, js_cdir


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
    vhost_map, proxy_str = _collect_vhost_and_proxy(agent, project_id)
    apex_dom = ScopeGuard.extract_apex_domain(domain)
    in_hosts, out_hosts = serialize_scope_lists(scope)

    req_payload = {
        "base_url": base_url,
        "apex_domain": apex_dom,
        "in_scope_hosts": in_hosts,
        "out_of_scope": out_hosts,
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
    if html_body:
        surf_st4 = fast_rust_extract_html_surface(html_body)
        if hasattr(agent.db, "merge_http_tech_stack"):
            st4_techs: list[str] = []
            gf_st4 = str(surf_st4.get("generator_full") or "").strip()
            if gf_st4:
                st4_techs.append(gf_st4)
            for dtv_st4 in surf_st4.get("dom_tech_versions") or []:
                dtv_s = str(dtv_st4 or "").strip()
                if dtv_s and dtv_s not in st4_techs:
                    st4_techs.append(dtv_s)
            for hfw_st4 in surf_st4.get("hydration_frameworks") or []:
                hfw_s = str(hfw_st4 or "").strip()
                if hfw_s and hfw_s not in st4_techs:
                    st4_techs.append(hfw_s)
            if st4_techs:
                agent.db.merge_http_tech_stack(project_id, base_url, st4_techs)
        html_na = [str(a).strip().lower() for a in (surf_st4.get("next_actions") or []) if a]
        if html_na and hasattr(agent.db, "upsert_endpoint") and scope.is_in_scope(base_url)[0]:
            agent.db.upsert_endpoint(
                project_id,
                base_url,
                method="POST",
                params=[],
                category="api_endpoint",
                risk_tags=["NEXT_SERVER_ACTION", *(f"next-action:{aid}" for aid in html_na[:16])],
                source="html_next_action",
            )
        rsc_rep = fast_rust_audit_spa_hydration_rsc({"html": html_body})
        for rf in rsc_rep.get("findings") or []:
            if not isinstance(rf, dict) or not rf.get("key_path"):
                continue
            fw_n = str(rf.get("framework") or "SPA-RSC")
            kp_n = str(rf["key_path"])
            rid_n = str(rf.get("rule_id") or "RSC_SERVER_SECRET_EXPOSURE")
            cwe_n = str(rf.get("cwe") or "CWE-200")
            sev_n = str(rf.get("severity") or "High")
            cvss_n = float(rf.get("cvss") or 8.4)
            qod_n = int(rf.get("qod") or 95)
            f_title = (
                f"[CONFIRMED] {fw_n} User Credential / MFA Prop Over-Serialization ({kp_n})"
                if rid_n == "RSC_USER_CREDENTIAL_HASH_LEAK"
                else (
                    f"[CONFIRMED] {fw_n} Sensitive PII Prop Over-Exposure ({kp_n})"
                    if rid_n == "RSC_SENSITIVE_PII_PROP_OVEREXPOSURE"
                    else f"[CONFIRMED] {fw_n} Hydration / RSC Prop Secret Exposure ({kp_n})"
                )
            )
            agent.db.upsert_finding(
                project_id,
                "DEADHAND-Web (SPA-RSC-Auditor)",
                f_title,
                "Next.js RSC / SPA Hydration Prop Exposure",
                sev_n,
                cvss_n,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N" if cvss_n >= 8.0 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                cwe_n,
                "A04:2021 - Insecure Design" if cwe_n == "CWE-359" else "A05:2021 - Security Misconfiguration",
                base_url,
                f"Rule={rid_n} | Framework={fw_n} | Path={kp_n} | Value={rf.get('redacted_preview') or '<REDACTED>'} | {rf.get('reason') or ''}",
                "Server Component yoki SSR hydration daraxtida maxfiy server kaliti yoxud sezgir foydalanuvchi maydoni mijoz brauzeriga serializatsiya qilingan.",
                "Client Component'ga faqat minimal DTO obyektini uzating va `import 'server-only'` qo'llang.",
                confidence=f"Confirmed (QoD: {qod_n}%)",
                rule_id=rid_n,
            )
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
            "DEADHAND-Web (HTML-Miner)",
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
            str(fd.get("module") or "DEADHAND-Web"),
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
            f"  [DEADHAND-Go-BFS] {base_url} -> Depth-3 crawl: {pages_n} sahifa, "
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
        elif ep.startswith("/") and not ep.startswith("//"):
            valid_eps.add(ep)

    next_actions = sorted({str(a).strip().lower() for a in (rep.get("next_actions") or []) if a})
    trpc_procs = rep.get("trpc_procedures") if isinstance(rep.get("trpc_procedures"), dict) else {}
    grpc_routes = sorted({str(g).strip() for g in (rep.get("grpc_web_routes") or []) if g})

    rpc_asset_eps: set[str] = set()
    for aid in next_actions[:16]:
        rpc_asset_eps.add(f"next-action:{aid}")
    for proc_n in list(trpc_procs.keys())[:32]:
        pc = str(proc_n).strip().lstrip("/")
        if pc:
            rpc_asset_eps.add(("/" + pc) if pc.startswith(("api/trpc/", "trpc/")) else f"/api/trpc/{pc}")
    for gr in grpc_routes[:32]:
        if gr:
            rpc_asset_eps.add(gr)

    sorted_eps = sorted(valid_eps)
    all_js_eps = sorted(valid_eps | rpc_asset_eps)
    agent.db.upsert_js_asset(
        project_id,
        js_url,
        endpoints=all_js_eps,
        params=extracted_params,
        sinks=sinks,
        secrets_hints=secrets,
    )
    for ep in sorted_eps:
        if ep in rpc_asset_eps:
            continue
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

    if next_actions:
        p_base = urllib.parse.urlsplit(base_url)
        act_url = urllib.parse.urlunsplit((p_base.scheme, p_base.netloc, p_base.path or "/", "", ""))
        if act_url and scope.is_in_scope(act_url)[0]:
            agent.db.upsert_endpoint(
                project_id,
                act_url,
                method="POST",
                params=[],
                category="api_endpoint",
                risk_tags=["NEXT_SERVER_ACTION", *(f"next-action:{aid}" for aid in next_actions[:16])],
                source="js_next_action",
            )

    for proc_name, proc_verb in sorted(trpc_procs.items())[:32]:
        p_clean = str(proc_name).strip().lstrip("/")
        if not p_clean:
            continue
        trpc_rt = ("/" + p_clean) if p_clean.startswith(("api/trpc/", "trpc/")) else f"/api/trpc/{p_clean}"
        full_tu = urllib.parse.urljoin(base_url, trpc_rt)
        p_tu = urllib.parse.urlsplit(full_tu)
        clean_tu = urllib.parse.urlunsplit((p_tu.scheme, p_tu.netloc, p_tu.path or "/", "", ""))
        if clean_tu and scope.is_in_scope(clean_tu)[0]:
            verb_u = "POST" if str(proc_verb).upper() == "POST" else "GET"
            agent.db.upsert_endpoint(
                project_id,
                clean_tu,
                method=verb_u,
                params=["input"] if verb_u == "GET" else [],
                category="api_endpoint",
                risk_tags=["TRPC_PROCEDURE"],
                source="js_trpc",
            )

    for gr in grpc_routes[:32]:
        if gr.startswith("//"):
            continue
        full_gu = gr if gr.lower().startswith(("http://", "https://")) else urllib.parse.urljoin(base_url, gr)
        p_gu = urllib.parse.urlsplit(full_gu)
        clean_gu = urllib.parse.urlunsplit((p_gu.scheme, p_gu.netloc, p_gu.path or "/", "", ""))
        if clean_gu and scope.is_in_scope(clean_gu)[0]:
            if gr.lower().startswith(("http://", "https://")):
                host_g = ScopeGuard.extract_host(clean_gu)
                if host_g:
                    agent.db.upsert_domain(project_id, host_g, source="js_bundle")
            agent.db.upsert_endpoint(
                project_id,
                clean_gu,
                method="POST",
                params=[],
                category="api_endpoint",
                risk_tags=["GRPC_WEB_ENDPOINT"],
                source="js_grpc_web",
            )

    api_schemas = rep.get("api_schemas") if isinstance(rep.get("api_schemas"), dict) else {}
    for raw_rt, sch_obj in api_schemas.items():
        if not raw_rt or not isinstance(sch_obj, dict):
            continue
        verbs = [str(m).upper() for m in (sch_obj.get("methods") or []) if m] or [method_map.get(str(raw_rt), "GET")]
        body_keys = [str(bk) for bk in (sch_obj.get("body_keys") or []) if bk][:12]
        cust_hdrs = [str(ch) for ch in (sch_obj.get("headers") or []) if ch][:6]
        for verb in verbs[:4]:
            clean_ep = agent._record_discovered_url(
                project_id, str(raw_rt), base_url, scope, "js_ast_dto", method=verb, extra_params=body_keys,
            )
            if clean_ep:
                agent.db.upsert_endpoint(
                    project_id,
                    clean_ep,
                    method=verb,
                    params=body_keys,
                    category="api_endpoint",
                    risk_tags=["JS_AST_DTO", *(f"hdr:{h}" for h in cust_hdrs[:6])],
                    source="js_ast_dto",
                )

    if all_js_eps or sinks or secrets:
        log_fn(
            f"  [+] JS Bundle [Rust-AST] ({js_url.split('/')[-1]}): "
            f"{len(all_js_eps)} API/RPC route, {len(extracted_params)} param, "
            f"{len(sinks)} sink, {len(secrets)} config."
        )
    return discovered_chunks, sourcemap_urls, True


def inspect_sourcemap_with_rust(map_bytes: bytes | str) -> dict | None:
    rep = fast_rust_parse_sourcemap(map_bytes)
    if isinstance(rep, dict) and rep.get("valid"):
        return rep
    return None


def run_native_go_stage3_batch(
    agent,
    project_id: int,
    host_specs: list[dict],
    primary_host: str,
    scope: ScopeGuard,
    js_cache_dir: Path,
    clone_counts: dict[str, int],
    log_fn,
    concurrency: int = 16,
    timeout_ms: int = 4500,
    timeout_s: float = 38.0,
) -> dict[str, tuple[str, str]] | None:
    if not host_specs:
        return {}
    vhost_map, proxy_str = _collect_vhost_and_proxy(agent, project_id)
    in_hosts, out_hosts = serialize_scope_lists(scope)
    req_payload = {
        "hosts": host_specs,
        "primary_host": primary_host,
        "in_scope_hosts": in_hosts,
        "out_of_scope": out_hosts,
        "vhost_ip_map": vhost_map,
        "proxy_url": proxy_str,
        "custom_headers": collect_session_auth_headers(agent.session),
        "js_cache_dir": str(js_cache_dir) if project_id > 0 else "",
        "clone_counts": dict(clone_counts),
        "concurrency": int(concurrency),
        "timeout_ms": int(timeout_ms),
    }
    rep = fast_go_probe_http_batch(req_payload, timeout_s=timeout_s)
    if not isinstance(rep, dict) or int(rep.get("abi") or 0) != 1000:
        return None
    if isinstance(rep.get("clone_counts"), dict):
        clone_counts.clear()
        for ck, cv in rep["clone_counts"].items():
            clone_counts[str(ck)] = int(cv)
    for rd in rep.get("redirect_domains") or []:
        if isinstance(rd, dict) and rd.get("domain"):
            d_s = str(rd["domain"]).strip().lower()
            if d_s and scope.is_in_scope(d_s)[0]:
                agent.db.upsert_domain(project_id, d_s, source=str(rd.get("source") or "http_redirect"))
    for ext in rep.get("external_redirects") or []:
        if not isinstance(ext, dict) or not ext.get("url"):
            continue
        ext_key = (project_id, str(ext.get("host_key") or ext.get("target") or "")[:60])
        with agent._cache_lock:
            first_ext = ext_key not in agent._seen_ext_redirects
            if first_ext:
                agent._seen_ext_redirects.add(ext_key)
        if first_ext:
            t_str = str(ext.get("target") or "")
            sc_i = int(ext.get("status_code") or 301)
            log_fn(f"  [EXTERNAL-REDIRECT] {ext['url']} -> {t_str} (Scope tashqarisidagi domenga yo'naltirilgan)")
            agent.db.log_task(
                project_id,
                "DEADHAND-Intel",
                "external_redirect",
                "COMPLETED",
                str(ext["url"]),
                f"External Redirect ({sc_i}) -> {t_str[:180]}",
            )
    for pl in rep.get("private_ip_leaks") or []:
        if isinstance(pl, dict) and pl.get("ip") and pl.get("url"):
            pip = str(pl["ip"])
            agent.db.upsert_finding(
                project_id,
                "DEADHAND-Recon",
                f"Internal Private IP Leaked in HTTP Headers ({pip})",
                "Information Disclosure",
                "Low",
                3.7,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "CWE-200",
                "A05:2021 - Security Misconfiguration",
                str(pl["url"]),
                f"Leaked RFC1918 Private IP in Response Header: {pip}",
                "HTTP javob headerlarida ichki tarmoq IP manzili oshkor qilingan.",
                "Reverse-proxy (Nginx/HAProxy) da X-Upstream, Via va X-Backend-Server headerlarini tozalang.",
            )
    if isinstance(rep.get("host_statuses"), dict):
        hs_map = rep["host_statuses"]
        if len(host_specs) == 1:
            only_d = str(host_specs[0].get("domain") or "").lower()
            if only_d in hs_map:
                agent._probe_tls.last_status = int(hs_map[only_d] or 0)
            elif hs_map:
                agent._probe_tls.last_status = int(next(iter(hs_map.values())) or 0)
        elif hs_map:
            agent._probe_tls.last_status = int(next(reversed(list(hs_map.values()))) or 0)
    svc_by_url: dict[str, dict] = {}
    for svc in rep.get("services") or []:
        if not isinstance(svc, dict) or not svc.get("url"):
            continue
        s_url = str(svc["url"])
        svc_by_url[s_url] = svc
        cdn_w = str(svc.get("cdn_waf") or "")
        orig_h = ScopeGuard.extract_host(s_url).lower()
        if cdn_w and orig_h:
            agent.db.upsert_domain(project_id, orig_h, cdn_waf=cdn_w)
        tech_l = [str(t) for t in (svc.get("tech_stack") or []) if t]
        title_s = str(svc.get("title") or "")
        sc_code = int(svc.get("status_code") or 0)
        agent.db.upsert_http_service(
            project_id=project_id,
            url=s_url,
            status_code=sc_code,
            title=title_s[:150],
            server=str(svc.get("server") or ""),
            tech_stack=tech_l,
            content_length=int(svc.get("content_length") or 0),
            headers=dict(svc.get("headers") or {}),
            security_headers=dict(svc.get("security_headers") or {}),
            cookies=list(svc.get("cookies") or []),
            tls_info=dict(svc.get("tls_info") or {}),
            waf=str(svc.get("waf") or ""),
            priority_score=min(int(svc.get("priority_score") or 50), 100),
            source="http_prober",
        )
        log_fn(f"  [+] HTTP {sc_code} | {s_url} | Title: '{title_s[:45]}' | Tech: {', '.join(tech_l) or 'N/A'}")
    live_out: dict[str, tuple[str, str]] = {}
    for dom_k, hit in (rep.get("live_hosts") or {}).items():
        if not isinstance(hit, dict) or not hit.get("url"):
            continue
        body_txt = ""
        cf_path = str(hit.get("cache_file") or "")
        if cf_path:
            try:
                p_cf = Path(cf_path)
                if p_cf.is_file() and not p_cf.is_symlink():
                    body_txt = p_cf.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                body_txt = ""
        if not body_txt:
            body_txt = str(hit.get("body") or "")
        if body_txt:
            s_url_live = str(hit["url"])
            live_out[str(dom_k)] = (s_url_live, body_txt)
            if hasattr(agent.db, "merge_http_tech_stack"):
                surf_st3 = fast_rust_extract_html_surface(body_txt[:80000])
                st3_techs = [
                    str(x).strip()
                    for x in ([surf_st3.get("generator_full")] + list(surf_st3.get("dom_tech_versions") or []))
                    if str(x or "").strip()
                ]
                if st3_techs:
                    agent.db.merge_http_tech_stack(project_id, s_url_live, st3_techs)
            svc_meta = svc_by_url.get(s_url_live) or svc_by_url.get(s_url_live.rstrip("/")) or {}
            hit_sc = int(hit.get("status_code") or svc_meta.get("status_code") or 0)
            if hit_sc == 200 and len(body_txt) < 1800000:
                resp_c = _CachedNativeHttpResponse(
                    url=s_url_live,
                    status_code=200,
                    body_text=body_txt,
                    headers=dict(svc_meta.get("headers") or {}),
                )
                ctx_sig = (
                    agent._http_cache_context_sig()
                    if hasattr(agent, "_http_cache_context_sig")
                    else str(project_id)
                )
                with agent._cache_lock:
                    for redir_flag in (True, False):
                        ck = (ctx_sig, s_url_live, redir_flag)
                        agent._http_get_cache[ck] = resp_c
                        agent._http_get_cache.move_to_end(ck)
                    while len(agent._http_get_cache) > 1200:
                        agent._http_get_cache.popitem(last=False)
    return live_out


def fetch_js_batch_with_go(
    agent,
    project_id: int,
    urls: list[str],
    scope: ScopeGuard,
    js_cache_dir: Path,
    timeout_s: float = 22.0,
) -> list[tuple[str, str]] | None:
    if not urls:
        return []
    vhost_map, proxy_str = _collect_vhost_and_proxy(agent, project_id)
    in_hosts, out_hosts = serialize_scope_lists(scope)
    rep = fast_go_fetch_js_batch(
        {
            "urls": urls[:60],
            "js_cache_dir": str(js_cache_dir) if project_id > 0 else "",
            "vhost_ip_map": vhost_map,
            "proxy_url": proxy_str,
            "custom_headers": collect_session_auth_headers(agent.session),
            "in_scope_hosts": in_hosts,
            "out_of_scope": out_hosts,
            "concurrency": 10,
            "timeout_ms": 7500,
        },
        timeout_s=timeout_s,
    )
    if not isinstance(rep, dict) or int(rep.get("abi") or 0) != 1000:
        return None
    out_pairs: list[tuple[str, str]] = []
    for item in rep.get("fetched") or []:
        if not isinstance(item, dict) or not item.get("url"):
            continue
        txt = ""
        cf = str(item.get("cache_file") or "")
        if cf:
            try:
                p_js = Path(cf)
                if p_js.is_file() and not p_js.is_symlink():
                    txt = p_js.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                txt = ""
        if not txt:
            txt = str(item.get("body") or "")
        if txt:
            out_pairs.append((str(item["url"]), txt))
    return out_pairs


def probe_single_http_python_fallback(
    agent,
    project_id: int,
    url: str,
    tls_info: dict,
    scope: ScopeGuard,
    log_fn,
    primary_host: str = "",
    ip_clone_tracker: dict[tuple[str, str], int] | None = None,
    domain_ip: str = "",
    is_hv_host: bool = True,
    known_port_live: bool = False,
) -> str:
    orig_host = ScopeGuard.extract_host(url).lower()
    p_host = (primary_host or "").strip().lower()
    try:
        resp = agent.session.get(url, timeout=(3.5, 5.5), verify=False, allow_redirects=False)
        redirect_note = ""
        is_cross_host_redirect = False
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location", "").strip()
            if loc:
                loc_full = urllib.parse.urljoin(url, loc)
                loc_host = ScopeGuard.extract_host(loc_full).lower()
                if scope.is_in_scope(loc_full)[0]:
                    if loc_host and loc_host != orig_host:
                        agent.db.upsert_domain(project_id, loc_host, source="http_redirect")
                    same_or_canonical_www = (
                        loc_host == orig_host
                        or loc_host == f"www.{orig_host}"
                        or orig_host == f"www.{loc_host}"
                    )
                    if same_or_canonical_www:
                        try:
                            resp_f = agent.session.get(url, timeout=(3.5, 5.5), verify=False, allow_redirects=True)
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
                    with agent._cache_lock:
                        first_ext = ext_key not in agent._seen_ext_redirects
                        if first_ext:
                            agent._seen_ext_redirects.add(ext_key)
                    if first_ext:
                        log_fn(f"  [EXTERNAL-REDIRECT] {url} -> {loc_full} (Scope tashqarisidagi domenga yo'naltirilgan)")
                        agent.db.log_task(
                            project_id, "DEADHAND-Intel", "external_redirect", "COMPLETED",
                            url, f"External Redirect ({resp.status_code}) -> {loc_full[:180]}",
                        )
        agent._probe_tls.last_status = resp.status_code
        headers = {k: v for k, v in resp.headers.items()}
        headers_l = {k.lower(): v for k, v in headers.items()}

        if not is_cross_host_redirect and resp.status_code == 200 and len(resp.text) < 12000:
            m_meta = re.search(
                r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]*content=["\']?\s*\d+\s*;\s*url=([^"\'\s>;]+)',
                resp.text[:8000], re.I,
            )
            if m_meta:
                meta_full = urllib.parse.urljoin(url, m_meta.group(1).strip())
                meta_host = ScopeGuard.extract_host(meta_full).lower()
                if meta_host and meta_host != orig_host and not (p_host and orig_host == p_host and meta_host == f"www.{orig_host}"):
                    is_cross_host_redirect = True
                    redirect_note = f"Meta-Refresh -> {meta_full[:80]}"
                    if scope.is_in_scope(meta_full)[0]:
                        agent.db.upsert_domain(project_id, meta_host, source="meta_refresh")

        surf_fb = fast_rust_extract_html_surface(resp.text[:80000])
        raw_title = str(surf_fb.get("title") or "").strip()
        title = redirect_note if is_cross_host_redirect and redirect_note else (raw_title or redirect_note)
        server = headers_l.get("server", "")
        powered = headers_l.get("x-powered-by", "")

        tech = [x for x in (server, powered) if x]
        for extra_t in ([surf_fb.get("generator_full")] + list(surf_fb.get("dom_tech_versions") or [])):
            et_s = str(extra_t or "").strip()
            if et_s and et_s not in tech:
                tech.append(et_s)
        body_l = resp.text[:40000].lower()
        for sig, label in (
            ("wp-content", "WordPress"), ("laravel", "Laravel"), ("django", "Django"),
            ("react", "React"), ("vue", "Vue.js"), ("angular", "Angular"),
            ("next/static", "Next.js"), ("nuxt", "Nuxt.js"), ("graphql", "GraphQL"),
            ("swagger", "Swagger UI"), ("jquery", "jQuery"), ("bootstrap", "Bootstrap"),
        ):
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
        header_blob = " ".join(f"{k}: {v}" for k, v in headers.items())
        for cand_host in re.findall(r"(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,10}", header_blob):
            ch_low = cand_host.lower().strip(".")
            if scope.is_in_scope(ch_low)[0]:
                agent.db.upsert_domain(project_id, ch_low, source="http_header_csp")
        for priv_ip in re.findall(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b", header_blob):
            agent.db.upsert_finding(
                project_id, "DEADHAND-Recon", f"Internal Private IP Leaked in HTTP Headers ({priv_ip})",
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
            cookies_list.append({
                "name": sc.split("=", 1)[0].strip(),
                "httponly": "httponly" in sc_l, "secure": "secure" in sc_l,
                "samesite": "samesite" in sc_l, "raw": sc[:200],
            })

        waf = ""
        t_low_probe = title.lower()
        ck_names_l = {str(c.get("name") or "").lower() for c in cookies_list}
        is_isp_or_fw_block = any(blk in t_low_probe for blk in ("fortinet secure dns", "fortiguard", "web page blocked", "cisco umbrella", "opendns"))
        is_ext_parking = redirect_note.startswith("External Redirect") and any(pk in redirect_note.lower() for pk in ("/parking", "sedoparking", "parked", "domainparking"))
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
        if waf and not is_isp_or_fw_block and not is_ext_parking and waf != "Sucuri" and orig_host:
            agent.db.upsert_domain(project_id, orig_host, cdn_waf=waf)

        is_welcome_stub = (
            any(
                ds in t_low_probe
                for ds in (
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
            or "cgi-sys/defaultwebpage.cgi" in body_l
        )
        if ip_clone_tracker is not None and orig_host != p_host and not is_cross_host_redirect and resp.status_code == 200 and (is_welcome_stub or not is_hv_host):
            clone_key = (domain_ip or server, f"{title[:60].lower()}:{len(resp.content) // 2048}")
            with agent._cache_lock:
                seen_c = ip_clone_tracker.get(clone_key, 0) + 1
                ip_clone_tracker[clone_key] = seen_c
            if seen_c > (1 if is_welcome_stub else 2):
                return ""

        prio = 15 if (is_isp_or_fw_block or is_cross_host_redirect or is_welcome_stub) else 50
        if not is_isp_or_fw_block and not is_cross_host_redirect and not is_welcome_stub:
            if any(k in url.lower() for k in ("admin", "dev", "stage", "test", "api", "internal", "portal", "auth")):
                prio += 30
            if resp.status_code in (200, 401, 403):
                prio += 15

        if orig_host != p_host and (resp.status_code in (400, 404, 410) or (resp.status_code == 200 and len(resp.content) < 64)):
            if not known_port_live:
                return ""
            if ip_clone_tracker is not None:
                err_ck = (domain_ip or orig_host, f"stub_code:{resp.status_code}")
                with agent._cache_lock:
                    seen_ec = ip_clone_tracker.get(err_ck, 0) + 1
                    ip_clone_tracker[err_ck] = seen_ec
                if seen_ec > 1:
                    return ""

        if ip_clone_tracker is not None and orig_host != p_host and is_cross_host_redirect and resp.status_code in (301, 302, 307, 308):
            redir_ck = (domain_ip or server, f"redir:{resp.status_code}")
            with agent._cache_lock:
                seen_rc = ip_clone_tracker.get(redir_ck, 0) + 1
                ip_clone_tracker[redir_ck] = seen_rc
            if seen_rc > 3:
                return ""

        agent.db.upsert_http_service(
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
            or (orig_host != p_host and is_welcome_stub)
        )
        if is_isp_or_fw_block or is_cross_host_redirect or is_default_stub or resp.status_code in (301, 302, 303, 307, 308, 400, 404, 410, 429, 500, 502, 503, 504):
            return ""
        return resp.text
    except Exception as e:
        log_fn(f"  [-] HTTP probe javob bermadi ({url}): {e}")
        return ""


