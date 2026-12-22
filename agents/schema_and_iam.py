"""
DEADHAND — IAM/OIDC Discovery, OpenAPI Schema Synthesis & DOM Clustering
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import pathlib
import re
import threading
import urllib.parse
from typing import Any
from core.http_engine import fetch_cached_text, is_unsafe_redirect_target
from core.native_bridge import is_native_eligible_session, is_vendor_js_or_map_py

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent


def _is_vendor_js_or_map(url_or_path: str) -> bool:
    return is_vendor_js_or_map_py(url_or_path)


def _get_go_web_suite_cache(session: Any, project_id: int, base_url: str) -> dict[str, Any] | None:
    from agents.active_web_auditor import _get_go_web_suite_cache as _get_ws_cache
    return _get_ws_cache(session, project_id, base_url)


# 1. KEYCLOAK / OIDC IAM REALM & DISCOVERY MAPPER

def map_iam_and_keycloak_realms(db, session, project_id: int, base_url: str, log_fn) -> int:
    from agents.active_web_auditor import canonicalize_web_origin_url

    def _canon_no_q(u_val: str) -> str:
        c_u = canonicalize_web_origin_url(u_val, keep_subpath=True)
        return c_u.split("?", 1)[0] if c_u else str(u_val or "").rstrip("/")

    orig_base = canonicalize_web_origin_url(base_url, keep_subpath=False) or str(base_url or "").rstrip("/")
    bundle = db.get_project_bundle(project_id)
    parity_logged = any(
        str(tl.get("status") or "") == "COMPLETED"
        and str(tl.get("tool") or "") in ("active_web_suite", "proxy_oidc_parity")
        and canonicalize_web_origin_url(str(tl.get("command") or "").split(" ", 1)[-1], keep_subpath=False) == orig_base
        for tl in (bundle.get("task_logs") or [])
    )
    go_hd = _get_go_web_suite_cache(session, project_id, base_url)
    if go_hd is None and not parity_logged and is_native_eligible_session(session):
        from agents.active_web_auditor import _ensure_go_web_suite_host_data
        go_hd = _ensure_go_web_suite_host_data(db, session, project_id, orig_base)
    go_oidc_map = (go_hd.get("oidc_configs") or {}) if isinstance(go_hd, dict) else None
    realm_candidates: set[tuple[str, str]] = set()
    realm_re = re.compile(r"(?i)(https?://[^/?#\s]+(?:/auth)?/realms/([a-zA-Z0-9_\-]+))")

    for ep in bundle.get("endpoints", []):
        m = realm_re.search(ep.get("url", ""))
        if m:
            realm_candidates.add((_canon_no_q(m.group(1)), m.group(2)))
    for f in bundle.get("findings", []):
        for txt in (f.get("asset", ""), f.get("evidence", "")):
            m = realm_re.search(str(txt))
            if m:
                realm_candidates.add((_canon_no_q(m.group(1)), m.group(2)))

    for r_name in ("master", "smart-realm", "main", "public"):
        if any(k in orig_base for k in ("://id.", "://sso.", "://auth.", "://keycloak.")):
            realm_candidates.add((f"{orig_base}/realms/{r_name}", r_name))
    norm_oidc_map: dict[str, str] | None = None
    if isinstance(go_oidc_map, dict):
        norm_oidc_map = {}
        for ou_k, ou_v in go_oidc_map.items():
            ck = _canon_no_q(str(ou_k))
            if ck and ou_v:
                norm_oidc_map[ck] = str(ou_v)
            m_o = realm_re.search(str(ou_k))
            if m_o:
                realm_candidates.add((_canon_no_q(m_o.group(1)), m_o.group(2)))
            else:
                realm_candidates.add((orig_base, "default"))
    elif not parity_logged:
        realm_candidates.add((orig_base, "default"))

    mapped = 0
    for realm_url, realm_name in sorted(realm_candidates)[:6]:
        can_r = _canon_no_q(realm_url)
        oidc_url = f"{can_r}/.well-known/openid-configuration"
        oauth_url = f"{can_r}/.well-known/oauth-authorization-server"
        try:
            raw_oidc_txt = ""
            if norm_oidc_map is not None:
                if oidc_url in norm_oidc_map:
                    raw_oidc_txt = norm_oidc_map[oidc_url]
                elif oauth_url in norm_oidc_map:
                    oidc_url = oauth_url
                    raw_oidc_txt = norm_oidc_map[oauth_url]
                if not raw_oidc_txt:
                    continue
            elif parity_logged or is_native_eligible_session(session):
                continue
            else:
                r = session.get(oidc_url, timeout=5, verify=False)
                if r.status_code == 200 and '"issuer"' in r.text:
                    raw_oidc_txt = r.text
            if raw_oidc_txt and '"issuer"' in raw_oidc_txt:
                data = json.loads(raw_oidc_txt)
                grants = data.get("grant_types_supported", [])
                for k in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "end_session_endpoint", "jwks_uri", "registration_endpoint"):
                    ep_val = str(data.get(k) or "").strip()
                    if ep_val and (urllib.parse.urlparse(ep_val).hostname or "").lower() == (urllib.parse.urlparse(orig_base).hostname or "").lower():
                        db.upsert_endpoint(project_id, ep_val, method="POST" if "token" in k else "GET", params=[], category="api_endpoint", risk_tags=["oidc_iam"], source="keycloak_mapper")
                mapped += 1
                has_reg = "registration_endpoint" in data
                has_direct_grant = "password" in grants
                pkce_methods = data.get("code_challenge_methods_supported") or []
                missing_pkce = ("authorization_code" in grants) and ("S256" not in pkce_methods)
                from core.native_bridge import fast_rust_audit_jwt_and_oidc
                rs_oidc = fast_rust_audit_jwt_and_oidc([{"kind": "OIDC", "asset": oidc_url, "value": raw_oidc_txt}])
                cleartext_hits = [h for h in rs_oidc if h.get("rule") == "OIDC_CLEARTEXT_ENDPOINT"]
                has_cleartext_oidc = bool(cleartext_hits)
                parity_done = parity_logged or (
                    isinstance(go_hd, dict)
                    and any(x in (go_hd.get("checks_completed") or []) for x in ("proxy_oidc_parity", "web_suite"))
                )
                should_emit_legacy_oidc = (
                    (has_reg or has_direct_grant)
                    if parity_done
                    else (has_reg or has_direct_grant or missing_pkce or has_cleartext_oidc)
                )
                if should_emit_legacy_oidc:
                    sev_o = "High" if has_cleartext_oidc else "Medium"
                    cvss_o = 7.4 if has_cleartext_oidc else 5.3
                    cwe_o = "CWE-319" if has_cleartext_oidc else "CWE-200"
                    ct_det = f" | {cleartext_hits[0].get('detail', '')}" if cleartext_hits else ""
                    db.upsert_finding(
                        project_id, "DEADHAND-Schema (IAM-Mapper)",
                        f"Keycloak / OIDC Realm Configuration Weakness ({realm_name})",
                        "IAM & SSO Architecture", sev_o, cvss_o,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", cwe_o, "A07:2021 - Identification and Authentication Failures",
                        oidc_url,
                        f"Realm: {realm_name} | Grants: {', '.join(grants[:6])} | PKCE S256: {'No' if missing_pkce else 'Yes'} | Registration: {'Yes' if has_reg else 'No'}{ct_det}",
                        "OIDC realm konfiguratsiyasida ochiq ro'yxatdan o'tish, Direct Access Grants ('password'), shifrlanmagan HTTP endpoint yoki PKCE ('S256') yo'qligi aniqlandi.",
                        "Production OIDC provayderda HTTPS transport va PKCE (`S256`) ni majburiy qiling hamda `password` grant turini o'chiring.",
                    )
                else:
                    db.log_task(
                        project_id, "DEADHAND-Intel", "keycloak_realm", "COMPLETED", oidc_url,
                        f"Realm '{realm_name}' | Grants: {', '.join(grants[:5])}",
                    )
                log_fn(f"  [IAM-MAPPER] Realm '{realm_name}' ({oidc_url}) -> Grants: {', '.join(grants[:5])}")
        except Exception:
            pass
    return mapped


# 2. OPENAPI / SWAGGER $REF SCHEMA PARAMETER & BODY SYNTHESIZER

def audit_openapi_spectral_rules(spec: dict[str, Any]) -> list[tuple[str, str, float, str, str, str]]:
    """
    Enterprise OpenAPI Security Linter (`AgentSecOps/api-spectral` parity):
      1. Mass Assignment `additionalProperties: true` (`CWE-915`);
      2. Cleartext `http://` production server URL or scheme (`CWE-319`);
      3. Unbounded request array schema lacking `maxItems` (`CWE-770`).
    """
    issues: list[tuple[str, str, float, str, str, str]] = []
    if not isinstance(spec, dict):
        return issues

    http_srvs = [
        str(sv.get("url") or "") for sv in (spec.get("servers") or [])
        if isinstance(sv, dict)
        and str(sv.get("url") or "").lower().startswith("http://")
        and not re.search(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)", str(sv.get("url") or ""), re.I)
    ]
    schemes = [str(s).lower() for s in (spec.get("schemes") or []) if isinstance(s, str)]
    if http_srvs or ("http" in schemes and "https" not in schemes):
        ev = ", ".join(http_srvs[:3]) if http_srvs else f"schemes={schemes}"
        issues.append((
            "OpenAPI Specification Declares Unencrypted HTTP Transport",
            "Medium", 5.9, "CWE-319", ev,
            "OpenAPI `servers` va `schemes` bo'limlarida faqat `https://` shifrlangan transportni qoldiring.",
        ))

    mass_assign_schemas: list[str] = []
    unbounded_arrays: list[str] = []
    comp_schemas = ((spec.get("components") or {}).get("schemas") or spec.get("definitions") or {})
    if isinstance(comp_schemas, dict):
        for s_nm, s_obj in comp_schemas.items():
            if isinstance(s_obj, dict) and s_obj.get("additionalProperties") is True:
                mass_assign_schemas.append(str(s_nm))
            props = s_obj.get("properties") if isinstance(s_obj, dict) else None
            if isinstance(props, dict):
                for p_nm, p_cfg in props.items():
                    if isinstance(p_cfg, dict) and p_cfg.get("type") == "array" and "maxItems" not in p_cfg:
                        unbounded_arrays.append(f"{s_nm}.{p_nm}")

    for p_str, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        for verb, op in methods.items():
            if str(verb).upper() not in ("POST", "PUT", "PATCH") or not isinstance(op, dict):
                continue
            req_c = ((op.get("requestBody") or {}).get("content") or {})
            for ct_obj in req_c.values():
                sch = ct_obj.get("schema") if isinstance(ct_obj, dict) else None
                if isinstance(sch, dict):
                    if sch.get("additionalProperties") is True:
                        mass_assign_schemas.append(f"{verb.upper()} {p_str}")
                    if sch.get("type") == "array" and "maxItems" not in sch:
                        unbounded_arrays.append(f"{verb.upper()} {p_str}[]")

    if mass_assign_schemas:
        issues.append((
            f"OpenAPI Schema Allows Arbitrary Object Properties / Mass Assignment ({len(mass_assign_schemas)} schemas)",
            "Medium", 6.5, "CWE-915", f"additionalProperties=true in: {', '.join(mass_assign_schemas[:6])}",
            "DTO va OpenAPI sxemalarida `additionalProperties: false` o'rnatib, ruxsat etilmagan maydonlarni rad eting.",
        ))
    if unbounded_arrays:
        issues.append((
            f"OpenAPI Schema Defines Unbounded Array Input Without 'maxItems' ({len(unbounded_arrays)} fields)",
            "Low", 4.3, "CWE-770", f"Unbounded arrays: {', '.join(unbounded_arrays[:6])}",
            "DoS va batch-overload hujumlarining oldini olish uchun massiv maydonlariga qat'iy `maxItems` chegarasini qo'ying.",
        ))
    return issues


def resolve_openapi_schema_refs(db, session, project_id: int, base_url: str, log_fn) -> int:
    doc_paths = ("/v3/api-docs", "/v2/api-docs", "/openapi.json", "/swagger.json", "/api/openapi.json")
    synthesized = 0

    def _extract_schema_props(spec: dict, schema_obj: dict, depth: int = 0) -> list[str]:
        if depth > 4 or not isinstance(schema_obj, dict):
            return []
        ref = schema_obj.get("$ref", "")
        if ref.startswith("#/"):
            parts = ref.lstrip("#/").split("/")
            cur: Any = spec
            for p in parts:
                cur = cur.get(p, {}) if isinstance(cur, dict) else {}
            return _extract_schema_props(spec, cur, depth + 1)
        props = list((schema_obj.get("properties") or {}).keys())
        for sub_k in ("allOf", "oneOf", "anyOf"):
            for item in schema_obj.get(sub_k, []):
                props.extend(_extract_schema_props(spec, item, depth + 1))
        if schema_obj.get("items"):
            props.extend(_extract_schema_props(spec, schema_obj["items"], depth + 1))
        return sorted(set(props))

    go_hd = _get_go_web_suite_cache(session, project_id, base_url)
    prefetched_specs: dict[str, str] | None = (go_hd.get("openapi_specs") or {}) if isinstance(go_hd, dict) else None
    if prefetched_specs is not None and not prefetched_specs:
        return 0
    cand_urls = list(prefetched_specs.keys()) if prefetched_specs is not None else [urllib.parse.urljoin(base_url, dp) for dp in doc_paths]

    for u in cand_urls:
        try:
            if prefetched_specs is not None:
                raw_spec_txt = str(prefetched_specs.get(u) or "")
                if not raw_spec_txt.lstrip().startswith("{"):
                    continue
                spec = json.loads(raw_spec_txt)
            else:
                r = session.get(u, timeout=6, verify=False)
                if r.status_code != 200 or not r.text.lstrip().startswith("{"):
                    continue
                spec = r.json()
            paths = spec.get("paths") or {}
            if not isinstance(paths, dict) or not paths:
                continue
            global_sec = spec.get("security")
            sec_schemes = ((spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {})
            if isinstance(sec_schemes, dict):
                q_keys = [
                    str(sk_nm) for sk_nm, sk_cfg in sec_schemes.items()
                    if isinstance(sk_cfg, dict) and str(sk_cfg.get("type") or "").lower() == "apikey" and str(sk_cfg.get("in") or "").lower() == "query"
                ]
                if q_keys:
                    db.upsert_finding(
                        project_id, "DEADHAND-Schema (OpenAPI-Audit)",
                        f"OpenAPI Security Scheme Transmits API Key in URL Query ({', '.join(q_keys[:4])})",
                        "API Credential Exposure", "Medium", 5.3,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-598", "A07:2021 - Identification and Authentication Failures",
                        u, f"securitySchemes in=query: {', '.join(q_keys[:6])}",
                        "OpenAPI spetsifikatsiyasida API kalitni URL query parametri orqali yuborish belgilangan — kalit proksi loglari va Referer sarlavhasida oshkor bo'ladi.",
                        "API kalitlarni URL query o'rniga `Authorization` yoki maxsus HTTP sarlavha (`in: header`) orqali uzating.",
                        confidence="Header/Config-Verified (QoD: 90%)",
                    )
            servers_arr = spec.get("servers") or []
            priv_srvs = [
                str(sv.get("url") or "") for sv in servers_arr
                if isinstance(sv, dict) and re.search(r"https?://(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[a-z0-9.\-]+\.(?:internal|local|corp|lan))\b", str(sv.get("url") or ""), re.I)
            ]
            if priv_srvs:
                db.upsert_finding(
                    project_id, "DEADHAND-Schema (OpenAPI-Audit)",
                    f"Internal Network Backend Host Leaked in OpenAPI 'servers' ({len(priv_srvs)} URLs)",
                    "Internal Topology Disclosure", "Low", 3.7,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200", "A05:2021 - Security Misconfiguration",
                    u, f"Leaked Internal Server URLs: {', '.join(priv_srvs[:4])}",
                    "Ommaviy OpenAPI hujjatining `servers` bo'limida ichki RFC-1918 IP yoki korporativ `.internal/.local` xost manzillari qolib ketgan.",
                    "Production OpenAPI spetsifikatsiyasida faqat ommaviy API Gateway manzilini qoldiring.",
                    confidence="Header/Config-Verified (QoD: 90%)",
                )
            for sp_title, sp_sev, sp_cvss, sp_cwe, sp_ev, sp_rem in audit_openapi_spectral_rules(spec):
                db.upsert_finding(
                    project_id, "DEADHAND-Schema (OpenAPI-Audit)", sp_title,
                    "API Schema Security Review", sp_sev, sp_cvss,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", sp_cwe,
                    "A04:2021 - Insecure Design", u, sp_ev,
                    "OpenAPI spetsifikatsiyasi Spectral API xavfsizlik qoidalariga javob bermaydi.",
                    sp_rem, confidence="Header/Config-Verified (QoD: 90%)",
                )
            from core.scope_guard import ScopeGuard
            proj_oa = (db.get_project(project_id) if hasattr(db, "get_project") else None) or {}
            sg_oa = ScopeGuard(str(proj_oa.get("in_scope") or ""), str(proj_oa.get("out_of_scope") or ""))
            px_oa = bool(getattr(session, "proxies", None))
            all_dto_fields: set[str] = set()
            unauth_mutations: list[str] = []
            auth_skip_paths = ("/login", "/signin", "/auth", "/register", "/signup", "/token", "/refresh", "/forgot", "/reset", "/public", "/webhook")
            for p_str, methods in paths.items():
                p_raw_s = str(p_str or "").strip()
                if not isinstance(methods, dict) or not p_raw_s.startswith("/") or p_raw_s.startswith("//"):
                    continue
                for verb, op in methods.items():
                    v_up = verb.upper()
                    if v_up not in ("GET", "POST", "PUT", "DELETE", "PATCH") or not isinstance(op, dict):
                        continue
                    p_names = []
                    for param in op.get("parameters") or []:
                        if isinstance(param, dict):
                            if param.get("name"):
                                p_names.append(str(param["name"]))
                            if param.get("schema"):
                                p_names.extend(_extract_schema_props(spec, param["schema"]))
                    req_body = (op.get("requestBody") or {}).get("content") or {}
                    for ctype_obj in req_body.values():
                        if isinstance(ctype_obj, dict) and ctype_obj.get("schema"):
                            body_props = _extract_schema_props(spec, ctype_obj["schema"])
                            p_names.extend(body_props)
                            all_dto_fields.update(body_props)
                    clean_params = sorted(set(p_names))[:20]
                    full_ep = urllib.parse.urljoin(base_url, p_raw_s)
                    if (sg_oa.in_scope and not sg_oa.is_in_scope(full_ep)[0]) or is_unsafe_redirect_target(full_ep, sg_oa, proxy_active=px_oa):
                        continue
                    r_tags = ["openapi_ref_resolved"]
                    op_sec = op.get("security", global_sec)
                    if v_up in ("POST", "PUT", "DELETE", "PATCH") and not op_sec and not any(ak in p_str.lower() for ak in auth_skip_paths):
                        unauth_mutations.append(f"{v_up} {p_str}")
                        r_tags.append("Unauthenticated_Mutation_Schema")
                    db.upsert_endpoint(project_id, full_ep, method=v_up, params=clean_params, category="api_endpoint", risk_tags=r_tags, source="openapi_schema")
                    synthesized += 1
            if unauth_mutations:
                db.upsert_finding(
                    project_id, "DEADHAND-Schema (OpenAPI-Audit)",
                    f"OpenAPI State-Changing Routes Declared Without Security Scheme ({len(unauth_mutations)} routes)",
                    "API Schema Security Review", "Medium", 5.8,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-306", "A01:2021 - Broken Access Control",
                    u, f"Unprotected Schema Mutations: {', '.join(unauth_mutations[:10])}",
                    "OpenAPI/Swagger spetsifikatsiyasida POST/PUT/DELETE operatsiyalari uchun `security` talabi belgilanmagan.",
                    "Ushbu endpointlarda server tomonida real autentifikatsiya mavjudligini tekshiring va OpenAPI `securitySchemes` ni to'ldiring.",
                )
            if synthesized:
                db.log_task(
                    project_id,
                    "DEADHAND-Intel",
                    "openapi_dto_synth",
                    "COMPLETED",
                    u,
                    f"OpenAPI Synthesized: {synthesized} ops | DTO fields ({len(all_dto_fields)}): {', '.join(sorted(all_dto_fields)[:15])}",
                )
                log_fn(f"  [OPENAPI-SYNTH] {u} -> {synthesized} ta operatsiya va {len(all_dto_fields)} ta DTO maydoni tiklandi!")
                break
        except Exception:
            pass
    return synthesized


# 3. STRUCTURAL DOM FINGERPRINTING & SUBDOMAIN CLUSTERING

def cluster_subdomains_by_dom_structure(
    db,
    session,
    project_id: int,
    log_fn,
    html_by_url: dict[str, str] | None = None,
    max_hosts: int = 40,
) -> list[str]:
    bundle = db.get_project_bundle(project_id)
    services = bundle.get("http_services", [])
    if not services:
        return []
    if len(services) == 1:
        only_u = str(services[0].get("url") or "").strip()
        return [only_u] if only_u else []

    from core.native_bridge import fast_hamming64, fast_simhash64

    proj_row = db.get_project(project_id) or {}
    prim_raw = str(proj_row.get("primary_target") or "").strip().lower()
    ordered_svcs = sorted(
        enumerate(services),
        key=lambda it: (
            0 if (prim_raw and prim_raw in str(it[1].get("url") or "").lower()) else 1,
            -int(it[1].get("priority_score") or 0),
            it[0],
        ),
    )

    tag_re = re.compile(r"<([a-zA-Z0-9]+)")
    clusters: dict[str, list[str]] = {}
    sim_reps: list[tuple[int, str]] = []
    html_map = html_by_url or {}
    cap_n = max(2, int(max_hosts or 40))
    for _, svc in ordered_svcs[:cap_n]:
        u = str(svc.get("url") or "").strip()
        if not u:
            continue
        try:
            body_txt = html_map.get(u) or html_map.get(u.rstrip("/")) or ""
            if not body_txt and session is not None:
                body_txt = fetch_cached_text(session, project_id, u, timeout=4.5, max_chars=80000)
            st_code = int(svc.get("status_code") or 200)
            tags = tag_re.findall(body_txt[:60000].lower())[:160] if body_txt else []
            if tags:
                sig_str = f"{st_code}:{svc.get('server', '')}:{' '.join(tags)}"
            else:
                sig_str = f"{st_code}:{svc.get('server', '')}:{svc.get('title', '')}:{int(svc.get('content_length') or 0) // 128}"
            sh_val = fast_simhash64(sig_str)
            matched_fp = ""
            for rep_sh, rep_fp in sim_reps:
                if fast_hamming64(sh_val, rep_sh) <= 3:
                    matched_fp = rep_fp
                    break
            if not matched_fp:
                matched_fp = f"{sh_val:016x}"[:12]
                sim_reps.append((sh_val, matched_fp))
            clusters.setdefault(matched_fp, []).append(u)
        except Exception:
            pass

    representatives = [urls[0] for urls in clusters.values() if urls]
    if clusters:
        unique_apps = [urls[0] for urls in clusters.values() if len(urls) == 1]
        cloned_groups = [f"[{fp}: {len(urls)} hosts ({', '.join(urls[:3])})]" for fp, urls in clusters.items() if len(urls) > 1]
        summary = f"Total Clusters: {len(clusters)} | Representatives: {len(representatives)} | Unique Apps ({len(unique_apps)}): {', '.join(unique_apps[:6])}"
        if cloned_groups:
            summary += f" | Shared Templates: {' ; '.join(cloned_groups[:4])}"
        db.log_task(
            project_id,
            "DEADHAND-Intel",
            "dom_clustering",
            "COMPLETED",
            f"project:{project_id}",
            summary[:240],
        )
        log_fn(f"  [DOM-CLUSTER] {len(ordered_svcs[:cap_n])} ta servis {len(clusters)} ta noyob klaster vakiliga ajratildi!")
    return representatives


# 4. WEBPACK / VITE LAZY-LOADED CHUNK HASH PREDICTOR

def predict_and_fetch_webpack_chunks(db, session, project_id: int, base_url: str, js_urls: list[str], log_fn) -> list[str]:
    map_re = re.compile(r"\{((?:\s*['\"]?[a-zA-Z0-9_\-]+['\"]?\s*:\s*['\"][a-f0-9]{6,20}['\"]\s*,?){2,40})\}")
    kv_re = re.compile(r"['\"]?([a-zA-Z0-9_\-]+)['\"]?\s*:\s*['\"]([a-f0-9]{6,20})['\"]")
    vite_dyn_re = re.compile(r"""import\(\s*['"`](\.?/[a-zA-Z0-9_\-./]+\.js)['"`]\s*\)""")
    nextjs_chunk_re = re.compile(r"""['"`]((?:static/chunks/|/_next/static/chunks/)[a-zA-Z0-9_\-./]+\.js)['"`]""")
    route_re = re.compile(r"""['"`]((?:/api/v\d+/|/api/|/v1/|/v2/|/internal/|/admin/|/graphql)[a-zA-Z0-9_\-/\.?=&{}]+)['"`]""")
    from core.scope_guard import ScopeGuard
    proj_wp = (db.get_project(project_id) if hasattr(db, "get_project") else None) or {}
    sg_wp = ScopeGuard(str(proj_wp.get("in_scope") or ""), str(proj_wp.get("out_of_scope") or ""))
    px_wp = bool(getattr(session, "proxies", None))
    found_chunks: list[str] = []

    for ju in list(js_urls[:15]):
        if _is_vendor_js_or_map(ju):
            continue
        try:
            txt_slice = fetch_cached_text(session, project_id, ju, timeout=5.0, max_chars=250000)
            if not txt_slice:
                continue
            base_js_dir = ju.rsplit("/", 1)[0] + "/"

            direct_rel_cands = set(vite_dyn_re.findall(txt_slice)) | set(nextjs_chunk_re.findall(txt_slice))
            for rel_c in list(direct_rel_cands)[:12]:
                if rel_c.startswith("//"):
                    continue
                cand_u = urllib.parse.urljoin(ju if rel_c.startswith(".") else base_url, rel_c)
                if (sg_wp.in_scope and not sg_wp.is_in_scope(cand_u)[0]) or is_unsafe_redirect_target(cand_u, sg_wp, proxy_active=px_wp):
                    continue
                if not _is_vendor_js_or_map(cand_u) and cand_u not in js_urls and cand_u not in found_chunks:
                    rc = session.get(cand_u, timeout=3.5, verify=False)
                    if rc.status_code == 200 and "javascript" in rc.headers.get("Content-Type", "").lower():
                        found_chunks.append(cand_u)
                        js_urls.append(cand_u)
                        db.upsert_endpoint(project_id, cand_u, method="GET", params=[], category="javascript", status_code=200, source="vite_nextjs_chunk")
                        for rt in route_re.findall(rc.text[:200000]):
                            if not rt.startswith("//"):
                                full_rt_c = urllib.parse.urljoin(base_url, rt)
                                if (not sg_wp.in_scope or sg_wp.is_in_scope(full_rt_c)[0]) and not is_unsafe_redirect_target(full_rt_c, sg_wp, proxy_active=px_wp):
                                    db.upsert_endpoint(project_id, full_rt_c, method="GET", params=[], category="api_endpoint", source="vite_nextjs_chunk")

            for m_map in map_re.findall(txt_slice):
                pairs = kv_re.findall(m_map)
                for chunk_id, chunk_hash in pairs[:12]:
                    for pattern in (f"{chunk_id}.{chunk_hash}.js", f"{chunk_id}.{chunk_hash}.chunk.js", f"chunk-{chunk_id}.{chunk_hash}.js"):
                        cand_u = urllib.parse.urljoin(base_js_dir, pattern)
                        if cand_u in js_urls or cand_u in found_chunks:
                            continue
                        if (sg_wp.in_scope and not sg_wp.is_in_scope(cand_u)[0]) or is_unsafe_redirect_target(cand_u, sg_wp, proxy_active=px_wp):
                            continue
                        rc = session.get(cand_u, timeout=3.5, verify=False)
                        if rc.status_code == 200 and "javascript" in rc.headers.get("Content-Type", "").lower():
                            found_chunks.append(cand_u)
                            js_urls.append(cand_u)
                            db.upsert_endpoint(project_id, cand_u, method="GET", params=[], category="javascript", status_code=200, source="webpack_lazy_chunk")
                            for rt in route_re.findall(rc.text[:200000]):
                                if not rt.startswith("//"):
                                    full_rt_w = urllib.parse.urljoin(base_url, rt)
                                    if (not sg_wp.in_scope or sg_wp.is_in_scope(full_rt_w)[0]) and not is_unsafe_redirect_target(full_rt_w, sg_wp, proxy_active=px_wp):
                                        db.upsert_endpoint(project_id, full_rt_w, method="GET", params=[], category="api_endpoint", source="webpack_lazy_chunk")
                            break
        except Exception:
            pass

    if found_chunks:
        db.log_task(
            project_id,
            "DEADHAND-Intel",
            "webpack_lazy_chunks",
            "COMPLETED",
            base_url,
            f"Reconstructed Lazy Chunks ({len(found_chunks)}): {', '.join(found_chunks[:6])}"[:240],
        )
        log_fn(f"  [WEBPACK-PREDICTOR] {len(found_chunks)} ta yashirin lazy-chunk tiklandi va JS tahliliga uzatildi!")
    return found_chunks


# 5. INTERNATIONALIZATION (i18n / LOCALES JSON) FEATURE & ADMIN MINER

def mine_i18n_translation_dictionaries(db, session, project_id: int, base_url: str, log_fn) -> list[str]:
    i18n_paths = [
        "/assets/i18n/uz.json", "/assets/i18n/ru.json", "/assets/i18n/en.json",
        "/locales/en.json", "/locales/ru.json", "/locales/uz.json",
        "/i18n/en.json", "/static/locales/en/translation.json",
    ]
    priv_keywords = ("admin", "moderator", "super", "role", "permission", "delete", "approve", "reject", "export", "internal", "secret", "audit", "config")
    discovered_keys: set[str] = set()

    i18n_lock = threading.Lock()

    def _probe_i18n_path(ipath: str):
        u = urllib.parse.urljoin(base_url, ipath)
        try:
            r = session.get(u, timeout=3.2, verify=False, allow_redirects=False)
            if r.status_code == 200 and r.text.lstrip().startswith("{"):
                data = r.json()
                local_keys: set[str] = set()
                def _walk_local(obj: Any, prefix: str = ""):
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            full_k = f"{prefix}.{k}" if prefix else str(k)
                            if any(pk in full_k.lower() for pk in priv_keywords):
                                local_keys.add(full_k)
                            _walk_local(v, full_k)
                _walk_local(data)
                if local_keys:
                    with i18n_lock:
                        discovered_keys.update(local_keys)
                    k_list = sorted(local_keys)
                    db.log_task(project_id, "DEADHAND-Intel", "i18n_capabilities", "COMPLETED", u, f"Privileged i18n Keys ({len(k_list)}): {', '.join(k_list[:15])}")
                    log_fn(f"  [i18n-MINER] {u} -> {len(k_list)} ta ichki funksiya/rol kaliti topildi!")
        except Exception:
            pass

    ex_i18n = concurrent.futures.ThreadPoolExecutor(max_workers=4)
    futs_i18n = [ex_i18n.submit(_probe_i18n_path, ip) for ip in i18n_paths]
    concurrent.futures.wait(futs_i18n, timeout=6.0)
    ex_i18n.shutdown(wait=False, cancel_futures=True)
    return sorted(discovered_keys)


# 6. LOAD-BALANCER NODE, CLOCK SKEW & ETAG INODE FINGERPRINTER

def fingerprint_load_balancer_and_etag(db, session, project_id: int, base_url: str, log_fn) -> dict[str, Any]:
    etags: list[str] = []
    upstreams: set[str] = set()
    try:
        for _ in range(2):
            r = session.get(base_url, timeout=4.5, verify=False)
            et = r.headers.get("ETag", "").strip()
            if et:
                etags.append(et)
            for hk in ("X-Upstream", "X-Backend-Server", "X-Served-By", "X-Server-Name"):
                if r.headers.get(hk):
                    upstreams.add(r.headers[hk])

        if etags:
            clean_et = etags[0].lstrip("W/").strip('"')
            parts = clean_et.split("-")
            if len(parts) == 3 and all(re.fullmatch(r"[0-9a-fA-F]{2,16}", p) for p in parts):
                inode_val = int(parts[0], 16)
                size_val = int(parts[1], 16)
                db.upsert_finding(
                    project_id, "DEADHAND-Schema (ETag-Auditor)",
                    f"Filesystem Inode Disclosed in HTTP ETag Header (Inode: {inode_val})",
                    "Information Disclosure", "Low", 3.1,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200", "A05:2021 - Security Misconfiguration",
                    base_url, f"ETag: {etags[0]} -> Decoded Inode={inode_val}, Size={size_val} bytes",
                    "Veb-server ETag sarlavhasida fayl tizimi Inode raqamini oshkor qilmoqda (CVE-2003-1418).",
                    "Apache 'FileETag MTime Size' direktivasini o'rnating (Inode'ni olib tashlang).",
                )
                log_fn(f"  [ETAG-INODE] {base_url} -> ETag ichidan Inode={inode_val} aniqlandi!")
    except Exception:
        pass
    return {"etags": etags, "upstreams": sorted(upstreams)}


# 7. CORS PREFLIGHT (OPTIONS) ALLOWED-METHODS & CUSTOM-HEADERS HARVESTER

def harvest_cors_preflight_capabilities(db, session, project_id: int, base_url: str, log_fn) -> dict[str, list[str]]:
    go_hd = _get_go_web_suite_cache(session, project_id, base_url)
    if isinstance(go_hd, dict):
        ch_list = sorted({str(x) for x in (go_hd.get("preflight_headers") or []) if x})
        m_list = sorted({str(x) for x in (go_hd.get("preflight_methods") or []) if x})
        if ch_list:
            db.log_task(
                project_id,
                "DEADHAND-Intel",
                "cors_preflight_headers",
                "COMPLETED",
                base_url,
                f"Custom Allowed Headers ({len(ch_list)}): {', '.join(ch_list[:12])} | Methods: {', '.join(m_list)}",
            )
            log_fn(f"  [PREFLIGHT-HEADERS] {base_url} -> Custom Headers: {', '.join(ch_list[:8])}")
        return {"custom_headers": ch_list, "methods": m_list}
    custom_headers: set[str] = set()
    allowed_methods: set[str] = set()
    standard_hdrs = {
        "accept", "accept-language", "content-language", "content-type", "origin",
        "authorization", "cache-control", "pragma", "expires", "x-requested-with",
        "x-custom-check",
    }

    for p in ("/", "/api", "/api/v1", "/v1"):
        u = urllib.parse.urljoin(base_url, p)
        try:
            r = session.options(
                u,
                headers={"Origin": base_url, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "X-Custom-Check"},
                timeout=4,
                verify=False,
            )
            acah = r.headers.get("Access-Control-Allow-Headers", "")
            acam = r.headers.get("Access-Control-Allow-Methods", "") or r.headers.get("Allow", "")
            for h in acah.split(","):
                hc = h.strip()
                if hc and hc.lower() not in standard_hdrs and hc != "*":
                    custom_headers.add(hc)
            for m in acam.split(","):
                mc = m.strip().upper()
                if mc:
                    allowed_methods.add(mc)
        except Exception:
            pass

    if custom_headers:
        ch_list = sorted(custom_headers)
        m_list = sorted(allowed_methods)
        db.log_task(
            project_id,
            "DEADHAND-Intel",
            "cors_preflight_headers",
            "COMPLETED",
            base_url,
            f"Custom Allowed Headers ({len(ch_list)}): {', '.join(ch_list[:12])} | Methods: {', '.join(m_list)}",
        )
        log_fn(f"  [PREFLIGHT-HEADERS] {base_url} -> Custom Headers: {', '.join(ch_list[:8])}")
    return {"custom_headers": sorted(custom_headers), "methods": sorted(allowed_methods)}


# 8. SMART SCOPE EXPANSION RECOMMENDER (RELATED APEX / SISTER DOMAINS)

def discover_related_sister_domains(db, project_id: int, apex_domain: str, log_fn) -> list[str]:
    from core.scope_guard import ScopeGuard

    bundle = db.get_project_bundle(project_id)
    ignore_apex = {
        apex_domain.lower(), "cloudflare.com", "google.com", "googleapis.com", "gstatic.com",
        "googletagmanager.com", "yandex.ru", "facebook.com", "w3.org", "jsdelivr.net", "cdnjs.cloudflare.com",
        "amazonaws.com", "googleusercontent.com", "cloudfront.net", "azure.com", "digitalocean.com",
        "hetzner.com", "linode.com", "ovh.net", "akamaitechnologies.com", "fastly.net", "contabo.net",
    }
    sister_apexes: set[str] = set()
    dom_re = re.compile(r"\b([a-z0-9\-]+\.(?:uz|com|net|org|io|gov\.uz|com\.uz))\b", re.IGNORECASE)

    for f in bundle.get("findings", []):
        if "TLS" in f.get("title", "") or "Certificate" in f.get("title", "") or "CSP" in f.get("title", ""):
            for m in dom_re.findall(f.get("evidence", "")):
                ap = ScopeGuard.extract_apex_domain(m.lower())
                if ap and ap not in ignore_apex and "." in ap:
                    sister_apexes.add(ap)

    if sister_apexes:
        s_list = sorted(sister_apexes)
        db.log_task(
            project_id,
            "DEADHAND-Intel",
            "sister_domains",
            "COMPLETED",
            apex_domain,
            f"Related Apex Domains ({len(s_list)}): {', '.join(s_list[:12])}",
        )
        log_fn(f"  [SISTER-DOMAINS] Bog'liq tashkilot domenlari: {', '.join(s_list[:8])}")
    return sorted(sister_apexes)


def audit_jwt_header_posture(token: str, asset_url: str = "") -> list[tuple[str, str, float, str]]:
    """Checks JWT Jose Header via Rust FFI (`fast_rust_audit_jwt_and_oidc`) with first-party domain awareness."""
    from core.native_bridge import fast_rust_audit_jwt_and_oidc

    issues: list[tuple[str, str, float, str]] = []
    hdr_rules = {
        "JWT_UNTRUSTED_KEY_URL": ("JWT Header Embeds Untrusted Remote Key URL (jku/x5u)", "High", 8.2, "CWE-347"),
        "JWT_KID_INJECTION_RISK": ("JWT Header 'kid' Contains Path Traversal or SQL Metacharacters", "Critical", 9.1, "CWE-22"),
        "JWT_EMBEDDED_JWK_HEADER": ("JWT Header Embeds Self-Signed Inline JWK Key", "Critical", 9.4, "CWE-347"),
    }
    for hit in fast_rust_audit_jwt_and_oidc([{"kind": "JWT", "asset": asset_url or "jwt-header", "value": token}]):
        rule_k = str(hit.get("rule") or "")
        if rule_k in hdr_rules:
            issues.append(hdr_rules[rule_k])
    return issues


def audit_graphql_batching_and_suggestions(db, session, project_id: int, base_url: str, log_fn) -> int:
    if _get_go_web_suite_cache(session, project_id, base_url) is not None:
        return 0
    from core.plugin_runner import QoD
    hits = 0
    existing_cwe770 = {
        str(f.get("asset") or "")
        for f in db.get_project_bundle(project_id).get("findings", [])
        if str(f.get("cwe") or "") == "CWE-770"
    }
    for gp in ("/graphql", "/api/graphql"):
        gu = urllib.parse.urljoin(base_url, gp)
        if gu in existing_cwe770:
            continue
        try:
            batch_q = [{"query": "{__typename}"}, {"query": "{__typename}"}, {"query": "{__typename}"}]
            r = session.post(gu, json=batch_q, timeout=4.5, verify=False, allow_redirects=False)
            if r.status_code == 200 and "json" in r.headers.get("Content-Type", "").lower():
                arr = r.json()
                if isinstance(arr, list) and len(arr) == 3 and all(isinstance(x, dict) and "data" in x for x in arr):
                    db.upsert_finding(
                        project_id, "DEADHAND-Schema (GraphQL-Audit)",
                        f"[CONFIRMED] GraphQL Array Query Batching Enabled ({urllib.parse.urlparse(gu).netloc})",
                        "GraphQL Rate-Limit / DoS Posture", "Medium", 5.8,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L", "CWE-770",
                        "API4:2023 - Unrestricted Resource Consumption", gu,
                        "POST [3x {__typename}] executed as batched JSON array response",
                        "GraphQL serveri bitta HTTP so'rov ichida massiv (batch) so'rovlarni cheklovsiz bajarmoqda (2FA/OTP brute-force va DoS xavfi).",
                        "GraphQL Gateway da query batching limitini (`allowBatchedHttpRequests: false`) o'chiring.",
                        confidence=QoD.ACTIVE_VERIFIED,
                    )
                    hits += 1
                    break
        except Exception:
            pass
    return hits


def audit_discovered_jwt_headers_in_bundle(db, project_id: int, base_url: str) -> int:
    from core.plugin_runner import QoD
    tok_re = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
    hits = 0
    for j_row in db.get_project_bundle(project_id).get("js_assets", [])[:20]:
        blob = str(j_row.get("secrets_hints_json") or "")
        for tok in tok_re.findall(blob)[:4]:
            for title, sev, cvss, cwe in audit_jwt_header_posture(tok, asset_url=base_url):
                db.upsert_finding(
                    project_id, "DEADHAND-Schema (JWT-Header)", title,
                    "JWT Header Posture", sev, cvss,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cwe,
                    "A02:2021 - Cryptographic Failures", base_url,
                    f"JWT Header Token Sample: {tok[:36]}...",
                    "JWT JOSE sarlavhasida xavfli dinamik kalit manzili yoki metabelgilar aniqlandi.",
                    "JWT kutubxonasida jku/x5u/jwk sarlavhalarini o'chiring va statik JWKS ishlating.",
                    confidence=QoD.HEADER_CONFIG,
                )
                hits += 1
    return hits


_SCHEMA_SUITE_LOCK = threading.Lock()


def run_schema_iam_suite(agent, project_id: int, apex_domain: str, base_url: str, js_urls: list[str], log_fn) -> None:
    from core.plugin_runner import ScanPhase, run_plugin_safely

    log_fn(f"  [Schema-IAM-Suite] {base_url} ustida 8 ta IAM, OpenAPI va klaster moduli ishga tushirildi...")
    db = agent.db
    session = agent.session

    suite_lock = getattr(agent, "_apex_suite_lock", None) or _SCHEMA_SUITE_LOCK
    with suite_lock:
        ran_apex = getattr(agent, "_ran_apex_suites", None)
        if ran_apex is None:
            agent._ran_apex_suites = {}
            ran_apex = agent._ran_apex_suites
        proj_done = ran_apex.setdefault(project_id, set())
        run_sis = "sister_domains" not in proj_done
        if run_sis:
            proj_done.add("sister_domains")

    proj_active = (getattr(agent, "_active_ids_by_proj", None) or {}).get(project_id)
    allow_openapi = (proj_active is None) or ("deadhand_openapi_schema" in proj_active)
    allow_js_intel = (proj_active is None) or ("deadhand_js_ast_intel" in proj_active)

    run_plugin_safely(db, project_id, "si_iam_keycloak", map_iam_and_keycloak_realms, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    if allow_openapi:
        run_plugin_safely(db, project_id, "si_openapi_refs", resolve_openapi_schema_refs, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
        run_plugin_safely(db, project_id, "si_graphql_batch", audit_graphql_batching_and_suggestions, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_VERIFY)
    run_plugin_safely(db, project_id, "si_jwt_hdr_posture", audit_discovered_jwt_headers_in_bundle, db, project_id, base_url, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    if allow_js_intel:
        run_plugin_safely(db, project_id, "si_webpack_chunks", predict_and_fetch_webpack_chunks, db, session, project_id, base_url, js_urls, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "si_i18n_miner", mine_i18n_translation_dictionaries, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "si_lb_etag", fingerprint_load_balancer_and_etag, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    run_plugin_safely(db, project_id, "si_cors_preflight", harvest_cors_preflight_capabilities, db, session, project_id, base_url, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_GATHER_INFO)
    if run_sis:
        run_plugin_safely(db, project_id, "si_sister_domains", discover_related_sister_domains, db, project_id, apex_domain, log_fn, log_fn=log_fn, phase=ScanPhase.ACT_END)
    db.log_task(project_id, "DEADHAND-Schema", "schema_iam_suite", "COMPLETED", f"schema_suite {base_url}", f"Executed 8 schema/IAM modules on {base_url}")





