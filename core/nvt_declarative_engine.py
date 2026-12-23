"""DEADHAND Declarative NVT Signature Engine."""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any

from core.native_bridge import (
    fast_cpp_lookup_nvt,
    fast_go_run_nvt_batch,
    fast_go_run_yaml_plugins,
    fast_nvt_body_sig_mask,
    fast_structural_hash,
)
from core.plugin_runner import QoD

ROOT_DIR = Path(__file__).resolve().parent.parent
CATALOG_PATH = ROOT_DIR / "config" / "nvt_catalog.json"
PLUGINS_DIR = ROOT_DIR / "plugins"
CUSTOM_NVTS_DIR = ROOT_DIR / "config" / "custom_nvts"
_CACHED_RULES: list[dict[str, Any]] | None = None


_ALLOWED_READONLY_VERBS = frozenset({"GET", "HEAD", "OPTIONS", "POST"})
_DESTRUCTIVE_POST_RE = re.compile(
    r"(?is)(?:\bmutation\b|\b(?:drop|truncate)\s+table\b|\bdelete\s+from\b|\binsert\s+into\b|"
    r"\bupdate\s+[a-z0-9_]+\s+set\b|\brm\s+-[rf]\b|\b(?:shutdown|reboot|mkfs)\b|"
    r'"method"\s*:\s*"(?:delete|remove|drop|destroy|create|update|write|exec|eval|reset|grant|revoke)[^"]*")'
)


def _is_safe_readonly_step_py(method: str, path: str, body: str = "") -> bool:
    m = str(method or "GET").strip().upper()
    if m not in _ALLOWED_READONLY_VERBS:
        return False
    p = str(path or "").strip()
    if not p.startswith("/") or p.startswith("//") or any(ch in p for ch in ("\r", "\n", "\x00")):
        return False
    b_str = str(body or "")
    if m != "POST":
        return not b_str.strip()
    if len(b_str) > 4096 or _DESTRUCTIVE_POST_RE.search(b_str):
        return False
    return True


def _normalize_extractors_py(raw_exts: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_exts, list):
        return []
    out: list[dict[str, Any]] = []
    for ex in raw_exts:
        if not isinstance(ex, dict):
            continue
        nm = str(ex.get("name") or ex.get("variable") or "").strip()
        et = str(ex.get("type") or "").strip().lower()
        if et == "kval":
            et = "header"
        pat = ex.get("pattern") or ex.get("regex") or ex.get("json_path") or ex.get("key") or ""
        if isinstance(pat, list):
            pat = pat[0] if pat else ""
        pat_s = str(pat or "").strip().lstrip(".") if et == "json" else str(pat or "").strip()
        if not nm or et not in ("regex", "json", "header", "cookie") or not pat_s:
            continue
        out.append({
            "name": nm,
            "type": et,
            "part": str(ex.get("part") or "body").strip().lower(),
            "pattern": pat_s,
            "group": int(ex.get("group") or 0),
            "internal": bool(ex.get("internal", False)),
        })
    return out


def _normalize_ver_constraints_py(raw_vcs: Any) -> list[dict[str, str]]:
    if not isinstance(raw_vcs, list):
        return []
    out: list[dict[str, str]] = []
    for vc in raw_vcs:
        if not isinstance(vc, dict):
            continue
        var_n = str(vc.get("variable") or vc.get("name") or "").strip()
        max_e = str(vc.get("max_excl") or vc.get("max") or "").strip()
        min_i = str(vc.get("min_inc") or vc.get("min") or "").strip()
        if var_n and max_e:
            out.append({"variable": var_n, "min_inc": min_i, "max_excl": max_e})
    return out


def _has_valid_nvt_fields(r: Any) -> bool:
    if not isinstance(r, dict) or not r.get("id"):
        return False
    raw_steps = r.get("steps")
    if isinstance(raw_steps, list) and raw_steps:
        if len(raw_steps) > 4:
            return False
        norm_steps: list[dict[str, Any]] = []
        any_pos_matcher = bool(r.get("version_constraints"))
        for st in raw_steps:
            if not isinstance(st, dict):
                return False
            s_m = str(st.get("method") or "GET").strip().upper()
            s_p = str(st.get("path") or "").strip()
            s_b = str(st.get("body") or "")
            if not _is_safe_readonly_step_py(s_m, s_p, s_b):
                return False
            exts = _normalize_extractors_py(st.get("extractors"))
            vcs = _normalize_ver_constraints_py(st.get("version_constraints"))
            if st.get("match_all") or st.get("match_any") or st.get("match_regex") or st.get("header_match_any") or st.get("header_any") or vcs:
                any_pos_matcher = True
            st_copy = dict(st)
            st_copy["method"] = s_m
            st_copy["path"] = s_p
            if exts:
                st_copy["extractors"] = exts
            if vcs:
                st_copy["version_constraints"] = vcs
            if st.get("header_any") and not st.get("header_match_any"):
                st_copy["header_match_any"] = list(st["header_any"])
            norm_steps.append(st_copy)
        if not any_pos_matcher:
            return False
        r["steps"] = norm_steps
        last_st = norm_steps[-1]
        if not r.get("path"):
            r["path"] = norm_steps[0]["path"]
            r["method"] = norm_steps[0]["method"]
        if not r.get("match_all") and last_st.get("match_all"):
            r["match_all"] = list(last_st["match_all"])
        if not r.get("match_any") and last_st.get("match_any"):
            r["match_any"] = list(last_st["match_any"])
        if not r.get("content_type_any") and last_st.get("content_type_any"):
            r["content_type_any"] = list(last_st["content_type_any"])
        if not r.get("exclude_any") and (last_st.get("exclude_any") or last_st.get("negative_words")):
            r["exclude_any"] = list(last_st.get("exclude_any") or last_st.get("negative_words") or [])
        if r.get("extractors"):
            r["extractors"] = _normalize_extractors_py(r["extractors"])
        if r.get("version_constraints"):
            r["version_constraints"] = _normalize_ver_constraints_py(r["version_constraints"])
        return True

    if not r.get("path"):
        return False
    m_top = str(r.get("method") or "GET").strip().upper()
    p_top = str(r.get("path") or "")
    b_top = str(r.get("body") or "")
    if not r.get("passive_only") and not _is_safe_readonly_step_py(m_top, p_top, b_top):
        return False
    r["method"] = m_top
    if r.get("extractors"):
        r["extractors"] = _normalize_extractors_py(r["extractors"])
    if r.get("version_constraints"):
        r["version_constraints"] = _normalize_ver_constraints_py(r["version_constraints"])
    return bool(
        r.get("match_all")
        or r.get("match_any")
        or r.get("match_regex")
        or r.get("header_any")
        or r.get("header_match_any")
        or r.get("version_constraints")
    )


def _check_yaml_node_budget(node: Any, _budget: list[int] | None = None, _depth: int = 0) -> bool:
    b = [25000] if _budget is None else _budget
    b[0] -= 1
    if b[0] < 0 or _depth > 48:
        return False
    if isinstance(node, dict):
        return all(_check_yaml_node_budget(v, b, _depth + 1) for v in node.values())
    if isinstance(node, list):
        return all(_check_yaml_node_budget(x, b, _depth + 1) for x in node)
    return True


def parse_custom_yaml_nvt(raw_yaml: str) -> list[dict[str, Any]]:
    """Parses native DEADHAND YAML rules or Nuclei-compatible HTTP YAML templates (including negative matchers)."""
    from core.models import safe_yaml_load_fallback
    if not raw_yaml or len(raw_yaml) > 524288 or raw_yaml.count("*") > 64:
        return []
    try:
        doc = safe_yaml_load_fallback(raw_yaml)
    except Exception:
        return []
    if not _check_yaml_node_budget(doc):
        return []
    if isinstance(doc, list):
        return [r for r in doc if _has_valid_nvt_fields(r)]
    if not isinstance(doc, dict):
        return []
    if isinstance(doc.get("rules"), list):
        return [r for r in doc["rules"] if _has_valid_nvt_fields(r)]
    if _has_valid_nvt_fields(doc):
        return [doc]
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    reqs = doc.get("http") or doc.get("requests") or []
    if doc.get("id") and info.get("name") and isinstance(reqs, list) and reqs and len(reqs) <= 4:
        sev_map = {"critical": ("Critical", 9.1), "high": ("High", 7.8), "medium": ("Medium", 5.8), "low": ("Low", 3.7)}
        sev_lbl, cvss_v = sev_map.get(str(info.get("severity") or "medium").lower(), ("Medium", 5.8))
        raw_cwes = (info.get("classification") or {}).get("cwe-id") if isinstance(info.get("classification"), dict) else None
        if isinstance(raw_cwes, list) and raw_cwes:
            cwe_id = str(raw_cwes[0])
        elif isinstance(raw_cwes, str) and raw_cwes.strip():
            cwe_id = raw_cwes.strip()
        else:
            cwe_id = "CWE-200"
        rem_txt = str(info.get("remediation") or "Custom YAML NVT qoidasi asosida ushbu endpoint ruxsatini cheklang.")
        built_steps: list[dict[str, Any]] = []
        cookie_reuse = False
        follow_redirs = False
        stop_first = False
        for req_it in reqs:
            if not isinstance(req_it, dict):
                continue
            if req_it.get("cookie-reuse") or req_it.get("cookie_reuse"):
                cookie_reuse = True
            if req_it.get("redirects") or req_it.get("follow_redirects") or req_it.get("host-redirects"):
                follow_redirs = True
            if req_it.get("stop-at-first-match") or req_it.get("stop_at_first_match"):
                stop_first = True
            paths = req_it.get("path") or []
            raw_p = str(paths[0]) if isinstance(paths, list) and paths else str(req_it.get("path") or "")
            clean_p = "/" + raw_p.split("}}/", 1)[-1].lstrip("/") if raw_p else ""
            s_method = str(req_it.get("method") or "GET").strip().upper()
            s_body = str(req_it.get("body") or "")
            if not _is_safe_readonly_step_py(s_method, clean_p, s_body):
                return []
            words_all: list[str] = []
            words_any: list[str] = []
            hdr_any: list[str] = []
            pos_regex: list[str] = []
            neg_words: list[str] = []
            neg_regex: list[str] = []
            neg_hdrs: list[str] = []
            neg_status: list[int] = []
            status_any: list[int] = []
            m_cond = str(req_it.get("matchers-condition") or req_it.get("matchers_condition") or "and").lower()
            for mt in (req_it.get("matchers") or []):
                if not isinstance(mt, dict):
                    continue
                is_neg = bool(mt.get("negative"))
                part = str(mt.get("part") or "body").lower()
                mtype = str(mt.get("type") or "").lower()
                if mtype == "word":
                    w_items = [str(w) for w in (mt.get("words") or []) if w]
                    if is_neg:
                        if "header" in part:
                            neg_hdrs.extend(w_items)
                        else:
                            neg_words.extend(w_items)
                    elif "header" in part:
                        hdr_any.extend(w_items)
                    elif str(mt.get("condition") or "and").lower() == "or":
                        words_any.extend(w_items)
                    else:
                        words_all.extend(w_items)
                elif mtype == "regex":
                    rx_items = [str(rx) for rx in (mt.get("regex") or []) if rx]
                    if is_neg:
                        neg_regex.extend(rx_items)
                    else:
                        pos_regex.extend(rx_items)
                elif mtype == "status" and mt.get("status"):
                    st_items = [int(s) for s in mt["status"] if str(s).isdigit()]
                    if is_neg:
                        neg_status.extend(st_items)
                    elif st_items:
                        status_any.extend(st_items)
            exts = _normalize_extractors_py(req_it.get("extractors"))
            vcs = _normalize_ver_constraints_py(req_it.get("version_constraints"))
            s_hdrs = {str(k): str(v) for k, v in (req_it.get("headers") or {}).items()} if isinstance(req_it.get("headers"), dict) else {}
            built_steps.append({
                "method": s_method,
                "path": clean_p,
                "headers": s_hdrs,
                "body": s_body,
                "status": status_any[0] if status_any else 200,
                "status_any": status_any,
                "match_all": words_all,
                "match_any": words_any,
                "header_match_any": hdr_any,
                "match_regex": pos_regex,
                "negative_words": neg_words,
                "negative_header_any": neg_hdrs,
                "negative_regex": neg_regex,
                "negative_status": neg_status,
                "matchers_condition": m_cond,
                "extractors": exts,
                "version_constraints": vcs,
            })
        if len(built_steps) == 1 and not cookie_reuse and not follow_redirs and not built_steps[0].get("body"):
            s0 = built_steps[0]
            cand_single: dict[str, Any] = {
                "id": f"CUSTOM-{doc['id']}",
                "title": str(info["name"]),
                "category": "Custom YAML NVT",
                "severity": sev_lbl,
                "cvss": cvss_v,
                "cwe": cwe_id,
                "method": s0["method"],
                "path": s0["path"],
                "headers": s0["headers"],
                "status": s0["status"],
                "status_any": s0["status_any"],
                "match_all": s0["match_all"],
                "match_any": s0["match_any"],
                "header_match_any": s0["header_match_any"],
                "match_regex": s0["match_regex"],
                "exclude_any": s0["negative_words"],
                "negative_words": s0["negative_words"],
                "negative_header_any": s0["negative_header_any"],
                "negative_regex": s0["negative_regex"],
                "negative_status": s0["negative_status"],
                "matchers_condition": s0["matchers_condition"],
                "extractors": s0["extractors"],
                "version_constraints": s0["version_constraints"],
                "remediation": rem_txt,
            }
            return [cand_single] if _has_valid_nvt_fields(cand_single) else []
        if built_steps:
            cand_multi: dict[str, Any] = {
                "id": f"CUSTOM-{doc['id']}",
                "title": str(info["name"]),
                "category": "Custom YAML NVT",
                "severity": sev_lbl,
                "cvss": cvss_v,
                "cwe": cwe_id,
                "method": built_steps[0]["method"],
                "path": built_steps[0]["path"],
                "cookie_reuse": cookie_reuse,
                "follow_redirects": follow_redirs,
                "stop_at_first_match": stop_first,
                "steps": built_steps,
                "remediation": rem_txt,
            }
            return [cand_multi] if _has_valid_nvt_fields(cand_multi) else []
    return []


def load_nvt_catalog(extra_dir: Path | None = None) -> list[dict[str, Any]]:
    global _CACHED_RULES
    if _CACHED_RULES is not None and extra_dir is None:
        return _CACHED_RULES
    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    if CATALOG_PATH.is_file():
        data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        for r in (list(data.get("rules", [])) if isinstance(data, dict) else []):
            rid = str(r.get("id") or "")
            if rid and rid not in seen_ids:
                seen_ids.add(rid)
                rules.append(r)
    if extra_dir is None:
        from core.threat_intel_pack import INTEL_NVT_PACK_PATH, ensure_offline_intel_pack
        ensure_offline_intel_pack()
        if INTEL_NVT_PACK_PATH.is_file():
            try:
                kdata = json.loads(INTEL_NVT_PACK_PATH.read_text(encoding="utf-8"))
                for kr in (kdata.get("rules") or []):
                    krid = str(kr.get("id") or "")
                    if krid and krid not in seen_ids:
                        seen_ids.add(krid)
                        rules.append(kr)
            except Exception:
                pass
    scan_dirs = [extra_dir] if extra_dir is not None else [PLUGINS_DIR, CUSTOM_NVTS_DIR]
    for scan_dir in scan_dirs:
        if not scan_dir.is_dir():
            continue
        for pf in sorted(scan_dir.glob("*")):
            if pf.is_symlink() or not pf.is_file():
                continue
            try:
                if pf.stat().st_size > 524288:
                    continue
            except OSError:
                continue
            if pf.suffix.lower() in (".yaml", ".yml"):
                for yr in parse_custom_yaml_nvt(pf.read_text(encoding="utf-8", errors="ignore")):
                    yrid = str(yr.get("id") or "")
                    if yrid and yrid not in seen_ids:
                        seen_ids.add(yrid)
                        rules.append(yr)
            elif pf.suffix.lower() == ".json":
                try:
                    jd = json.loads(pf.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(jd, dict) and isinstance(jd.get("rules"), list):
                        for jr in jd["rules"]:
                            if not isinstance(jr, dict) or not _has_valid_nvt_fields(jr):
                                continue
                            jrid = str(jr.get("id") or "")
                            if jrid and jrid not in seen_ids:
                                seen_ids.add(jrid)
                                rules.append(jr)
                except Exception:
                    pass
    if extra_dir is None:
        _CACHED_RULES = rules
    return rules


def _sig16(text: str) -> str:
    return hashlib.sha256((text or "")[:4096].encode("utf-8", errors="ignore")).hexdigest()[:16]


def _is_calibrated_hit(resp: Any, rule: dict[str, Any], cal: tuple[int, int, str, int, str]) -> bool:
    neg_sts = {int(s) for s in (rule.get("negative_status") or []) if str(s).isdigit()}
    if resp.status_code in neg_sts:
        return False
    exp_st = int(rule.get("status", 200))
    if resp.status_code != exp_st:
        return False
    body = resp.text or ""
    if len(body) < int(rule.get("min_bytes", 16)):
        return False
    ct_any = [str(x).lower() for x in (rule.get("content_type_any") or [])]
    if ct_any:
        ct_hdr = str(resp.headers.get("Content-Type") or "").lower()
        if not any(c in ct_hdr for c in ct_any):
            return False
    raw_hdrs_orig = "\n".join(f"{k}: {v}" for k, v in (resp.headers or {}).items())
    raw_hdrs = raw_hdrs_orig.lower()
    neg_hdrs = [str(x).lower() for x in (rule.get("negative_header_any") or []) if str(x)]
    if neg_hdrs and any(nh in raw_hdrs for nh in neg_hdrs):
        return False
    low_b = body.lower()
    neg_w = [str(ex).lower() for ex in (rule.get("exclude_any") or []) + (rule.get("negative_words") or []) if str(ex)]
    if any(ex in low_b for ex in neg_w):
        return False
    for nrx in (rule.get("negative_regex") or []):
        if nrx and (re.search(str(nrx), body) or re.search(str(nrx), raw_hdrs_orig)):
            return False
    hdr_any = [str(x).lower() for x in (rule.get("header_any") or []) + (rule.get("header_match_any") or []) if str(x)]
    req_all = [str(m).lower() for m in (rule.get("match_all") or []) if str(m)]
    req_any = [str(m).lower() for m in (rule.get("match_any") or []) if str(m)]
    req_rx = [str(rx) for rx in (rule.get("match_regex") or []) if str(rx)]
    is_or = str(rule.get("matchers_condition") or "and").lower() == "or"
    checks: list[bool] = []
    if hdr_any:
        checks.append(any(h in raw_hdrs for h in hdr_any))
    if req_all:
        checks.append(all(m in low_b for m in req_all))
    if req_any:
        checks.append(any(m in low_b for m in req_any))
    if req_rx:
        checks.append(any(bool(re.search(rx, body)) for rx in req_rx) if is_or else all(bool(re.search(rx, body)) for rx in req_rx))
    if not checks or (is_or and not any(checks)) or (not is_or and not all(checks)):
        return False
    cal_st, cal_ln, cal_sg, cal_skel, cal_low = cal[:5]
    cal_jit = int(cal[5]) if len(cal) > 5 else 0
    if cal_st == exp_st:
        if _sig16(body) == cal_sg:
            return False
        if req_all and all(m in cal_low for m in req_all):
            return False
        if req_any and not req_all and any(m in cal_low for m in req_any):
            return False
        body_skel = fast_structural_hash(body[:16384])
        if cal_skel and body_skel == cal_skel and abs(len(body) - cal_ln) < max(512, cal_jit * 4, int(cal_ln * 0.35)):
            return False
    return True


def build_host_kb_facts(
    svc: dict[str, Any],
    open_ports: Any = None,
    domain_waf: str = "",
) -> dict[str, Any]:
    """Builds a per-origin Host Posture Knowledge Base (KB) dictionary for NVT pre-flight gating."""
    raw_url = str(svc.get("url") or "").rstrip("/")
    parsed = urllib.parse.urlparse(raw_url)
    scheme = (parsed.scheme or "http").lower()
    target_host = (parsed.hostname or "").strip("[]").lower()
    inferred_port = parsed.port or (443 if scheme == "https" else 80)
    ports_set: set[int] = {int(inferred_port)}
    if open_ports:
        for p in open_ports:
            p_raw = p
            if isinstance(p, dict):
                if str(p.get("protocol") or "tcp").lower() != "tcp":
                    continue
                p_host = str(p.get("host") or "").strip("[]").lower()
                p_ip = str(p.get("ip") or "").strip("[]").lower()
                if target_host and (p_host or p_ip) and target_host not in (p_host, p_ip):
                    continue
                p_raw = p.get("port")
            try:
                p_int = int(p_raw)
                if 0 < p_int <= 65535:
                    ports_set.add(p_int)
            except (TypeError, ValueError):
                continue

    raw_tech = svc.get("tech_stack") or ""
    tech_str = raw_tech
    if isinstance(raw_tech, str) and raw_tech.strip().startswith("["):
        try:
            tech_str = " ".join(str(x) for x in json.loads(raw_tech) if x)
        except Exception:
            tech_str = raw_tech
    elif isinstance(raw_tech, (list, tuple, set)):
        tech_str = " ".join(str(x) for x in raw_tech if x)

    srv = str(svc.get("server") or "").strip()
    title = str(svc.get("title") or "").strip()
    waf = str(svc.get("waf") or svc.get("cdn_waf") or domain_waf or "").strip()
    hdr_blob = str(svc.get("headers_json") or "")[:2048]
    nvt_sig = fast_nvt_body_sig_mask(f"{title}\n{srv}\n{hdr_blob}")
    os_blob = f"{srv} {tech_str} {hdr_blob}".lower()
    os_fam = ""
    if any(k in os_blob for k in ("ubuntu", "debian", "rhel", "centos", "alpine", "unix", "freebsd")):
        os_fam = "linux"
    elif any(k in os_blob for k in ("microsoft-iis", "win32", "win64", "asp.net")):
        os_fam = "windows"
    detected_cves_s = str(svc.get("detected_cves") or "").strip().lower()
    if not detected_cves_s and (srv or tech_str):
        try:
            from core.advisory_kb import match_version_advisories
            adv_hits = match_version_advisories(f"{srv}\n{tech_str}", host_os_hint=os_fam)
            c_tokens: list[str] = []
            for ah in adv_hits:
                for rc in str(ah.get("cve") or "").replace("/", ",").split(","):
                    rc_clean = rc.strip().lower()
                    if rc_clean.startswith("cve-") and rc_clean not in c_tokens:
                        c_tokens.append(rc_clean)
            detected_cves_s = " ".join(c_tokens)
        except Exception:
            detected_cves_s = ""
    return {
        "url": raw_url,
        "http/status": str(svc.get("status_code") or ""),
        "http/server": srv,
        "http/title": title,
        "http/nvt_sig_mask": str(nvt_sig),
        "tech/stack": f"{srv} {tech_str}".strip(),
        "cve/detected": detected_cves_s,
        "os/family": os_fam,
        "cdn/waf": waf,
        "tls/enabled": "true" if scheme == "https" else "false",
        "ports/tcp": ports_set,
    }


def _kb_expr_matches(host_kb: dict[str, Any], expr: str) -> bool:
    raw = str(expr or "").strip()
    if not raw:
        return False
    if raw.startswith("!"):
        return not _kb_expr_matches(host_kb, raw[1:])
    if "=" not in raw:
        val = host_kb.get(raw)
        if isinstance(val, (set, list, tuple)):
            return len(val) > 0
        return bool(str(val or "").strip())
    k_part, pat_part = raw.split("=", 1)
    k_part = k_part.strip()
    pat_part = pat_part.strip()
    raw_val = host_kb.get(k_part)
    if raw_val is None:
        return False
    val_str = " ".join(str(x) for x in raw_val) if isinstance(raw_val, (set, list, tuple)) else str(raw_val)
    if not val_str.strip():
        return False
    try:
        return bool(re.search(pat_part, val_str, re.IGNORECASE))
    except re.error:
        return pat_part.lower() in val_str.lower()


def evaluate_nvt_kb_gate(host_kb: dict[str, Any], rule: dict[str, Any]) -> tuple[bool, str]:
    """
    Evaluates declarative NVT pre-flight gates (`os/family` mutual exclusion, `required_ports`,
    `excluded_keys`, `mandatory_keys`, and `tech_any`) against `host_kb` prior to issuing HTTP probes.
    """
    os_fam = str(host_kb.get("os/family") or "").strip().lower()
    if os_fam:
        stack_low = f"{host_kb.get('http/server', '')} {host_kb.get('tech/stack', '')}".lower()
        path_low = str(rule.get("path") or "").strip().lower().split("?", 1)[0]
        if os_fam == "linux" and not any(k in stack_low for k in ("iis", "asp.net", "kestrel", "mono")):
            if path_low.endswith((".axd", ".ashx", ".asmx")) or path_low == "/web.config":
                return False, "cross_os_incompatible:linux_vs_iis"
        elif os_fam == "windows" and not any(k in stack_low for k in ("linux", "wsl", "docker")):
            if path_low.startswith(("/proc/self/", "/etc/passwd", "/etc/shadow")):
                return False, "cross_os_incompatible:windows_vs_posix"

    req_ports = [int(p) for p in (rule.get("required_ports") or []) if int(p) > 0]
    if req_ports:
        open_tcp = host_kb.get("ports/tcp") or set()
        if not any(p in open_tcp for p in req_ports):
            return False, f"missing_required_port:{req_ports}"

    for ex_expr in (rule.get("excluded_keys") or []):
        if _kb_expr_matches(host_kb, str(ex_expr)):
            return False, f"excluded_key:{ex_expr}"

    for req_expr in (rule.get("mandatory_keys") or []):
        if not _kb_expr_matches(host_kb, str(req_expr)):
            return False, f"missing_mandatory_key:{req_expr}"

    req_tech = [str(t).lower() for t in (rule.get("tech_any") or []) if str(t)]
    if req_tech:
        t_blob = (
            f"{host_kb.get('http/title', '')} {host_kb.get('http/server', '')} "
            f"{host_kb.get('tech/stack', '')} {host_kb.get('url', '')}"
        ).lower()
        if not any(t in t_blob for t in req_tech):
            return False, "missing_tech_any"

    vcs_rule = rule.get("version_constraints") or []
    if vcs_rule:
        kb_stack_blob = f"{host_kb.get('http/server', '')} {host_kb.get('tech/stack', '')}".strip()
        if kb_stack_blob:
            from core.advisory_kb import parse_semver, version_in_range
            for req_expr in (rule.get("mandatory_keys") or []):
                s_ex = str(req_expr or "").strip()
                if not s_ex.startswith("tech/stack="):
                    continue
                prod_pat = s_ex.split("=", 1)[1].strip()
                if not prod_pat:
                    continue
                try:
                    m_ver = re.search(
                        rf"(?i)(?:^|[\s/;,])(?:{prod_pat})[/\s\-:]+v?(\d+\.\d+(?:\.\d+){{0,3}}(?:p\d+|[a-z]{{1,3}})?(?:[-~][a-z0-9._]+)?)",
                        kb_stack_blob,
                    )
                except re.error:
                    m_ver = None
                if not m_ver:
                    continue
                kb_ver = m_ver.group(1).strip()
                if parse_semver(kb_ver) is None:
                    continue
                for vc in vcs_rule:
                    if not isinstance(vc, dict):
                        continue
                    max_e = str(vc.get("max_excl") or "").strip()
                    min_i = str(vc.get("min_inc") or "0.0.0").strip()
                    if min_i in ("", "*"):
                        min_i = "0.0.0"
                    if max_e and not version_in_range(kb_ver, min_i, max_e):
                        return False, f"kb_version_out_of_range:{kb_ver}"

    return True, "OK"


def run_declarative_nvt_catalog(
    db: Any,
    http_engine: Any,
    project_id: int,
    http_services: list[dict[str, Any]],
    log_fn: Any,
) -> int:
    rules = load_nvt_catalog()
    if not rules or not http_services:
        return 0

    host_ports_map: dict[str, set[int]] = {}
    dom_waf_map: dict[str, str] = {}
    dom_ip_map: dict[str, str] = {}
    oos_list: list[str] = []
    existing_confirmed_urls: set[str] = set()
    if hasattr(db, "get_project_bundle"):
        try:
            bnd = db.get_project_bundle(project_id)
            raw_oos = str((bnd.get("project") or {}).get("out_of_scope") or "")
            oos_list = [tok.strip() for tok in re.split(r"[\r\n,;]+", raw_oos) if tok.strip()]
            for ex_f in bnd.get("findings", []):
                ex_tl = str(ex_f.get("title") or "")
                ex_as = str(ex_f.get("asset") or "").strip().split("?", 1)[0].rstrip("/").lower()
                if "[CONFIRMED]" in ex_tl and "cve-" not in ex_tl.lower() and ex_as.startswith(("http://", "https://")):
                    existing_confirmed_urls.add(ex_as)
            for d_row in bnd.get("domains", []):
                dn = str(d_row.get("domain") or "").strip().lower()
                dip = str(d_row.get("ip") or "").split(",")[0].strip()
                dw = str(d_row.get("cdn_waf") or "").strip()
                if dn:
                    if dw:
                        dom_waf_map[dn] = dw
                    if dip:
                        dom_ip_map[dn] = dip
            for p_row in bnd.get("ports", []):
                if str(p_row.get("protocol") or "tcp").lower() != "tcp":
                    continue
                pnum = int(p_row.get("port") or 0)
                if pnum <= 0:
                    continue
                for hk in (str(p_row.get("host") or "").lower(), str(p_row.get("ip") or "").lower()):
                    if hk:
                        host_ports_map.setdefault(hk, set()).add(pnum)
        except Exception:
            pass

    targets: list[tuple[str, dict[str, Any]]] = []
    seen_origins: set[str] = set()
    ordered = sorted(
        http_services,
        key=lambda s: (
            0 if int(s.get("status_code") or 0) == 200 else 1,
            1 if (urllib.parse.urlparse(str(s.get("url") or "")).hostname or "").lower().startswith("www.") else 0,
        ),
    )
    for svc in ordered:
        sc_v = int(svc.get("status_code") or 0)
        if sc_v not in (200, 401, 403):
            continue
        t_s = str(svc.get("title") or "").strip().lower()
        c_ln = int(svc.get("content_length") or 0)
        srv_s = f"{svc.get('server', '')} {svc.get('waf', '')}".lower()
        if sc_v == 403 and (
            (0 < c_ln < 64)
            or (0 < c_ln < 2048 and "cloudflare" in srv_s)
            or any(bk in t_s for bk in ("attention required", "just a moment", "not your business", "403 forbidden"))
        ):
            continue
        u = str(svc.get("url") or "").rstrip("/")
        if not u or http_engine.is_host_dead(u):
            continue
        pu = urllib.parse.urlparse(u)
        hn = (pu.hostname or "").lower()
        orig_k = f"{(pu.scheme or 'http').lower()}://{pu.netloc.lower()}"
        if orig_k in seen_origins:
            continue
        seen_origins.add(orig_k)
        h_ports = set(host_ports_map.get(hn, set()))
        if hn in dom_ip_map:
            h_ports.update(host_ports_map.get(dom_ip_map[hn], set()))
        targets.append((u, build_host_kb_facts(svc, open_ports=h_ports, domain_waf=dom_waf_map.get(hn, ""))))
        if len(targets) >= 16:
            break

    if not targets:
        return 0

    if len(rules) >= 500:
        try:
            from core.threat_intel_pack import query_defensive_mit_nvts_for_kb

            kb_toks: set[str] = set()
            for _, t_kb in targets[:16]:
                for kb_f in ("tech/stack", "http/server", "http/title"):
                    for tk in re.split(r"[^a-z0-9._\-]+", str(t_kb.get(kb_f) or "").lower()):
                        if len(tk) >= 2:
                            kb_toks.add(tk)
            mit_extra = query_defensive_mit_nvts_for_kb(kb_toks, include_generic_limit=80, tech_limit=600)
            if mit_extra:
                seen_rids = {str(r.get("id") or "") for r in rules}
                rules = list(rules)
                for mr in mit_extra:
                    m_id = str(mr.get("id") or "")
                    if m_id and m_id not in seen_rids:
                        seen_rids.add(m_id)
                        rules.append(mr)
        except Exception:
            pass

    active_rules = [rl for rl in rules if not rl.get("passive_only")]
    passive_rules = [rl for rl in rules if rl.get("passive_only")]
    rule_by_id = {str(rl.get("id") or ""): rl for rl in rules}
    sess_obj = getattr(http_engine, "session", None)
    proxies_map = getattr(sess_obj, "proxies", None) or {}
    has_proxy = bool(proxies_map)
    hits_by_rule: dict[str, list[tuple[dict[str, Any], str, int]]] = {}

    go_batch_rep: dict[str, Any] | None = None
    if type(http_engine).__module__ == "core.http_engine":
        proxy_u = ""
        if isinstance(proxies_map, dict) and proxies_map:
            proxy_u = str(proxies_map.get("https") or proxies_map.get("http") or proxies_map.get("all") or next(iter(proxies_map.values()), "")).strip()
            if not proxy_u or not proxy_u.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
                proxy_u = "http://127.0.0.1:1"
        skip_h = {"user-agent", "accept", "accept-encoding", "connection"}
        extra_hdrs = {
            str(hk): str(hv)
            for hk, hv in (getattr(sess_obj, "headers", None) or {}).items()
            if str(hk).lower() not in skip_h and hv
        }
        eng_auth = getattr(http_engine, "extra_auth_headers", None)
        if isinstance(eng_auth, dict):
            for ak, av in eng_auth.items():
                if ak and av:
                    extra_hdrs[str(ak)] = str(av)
        jar = getattr(sess_obj, "cookies", None)
        if jar and "Cookie" not in extra_hdrs and "cookie" not in extra_hdrs:
            try:
                from core.http_engine import serialize_cookie_jar_for_urls
                ck_hdr = serialize_cookie_jar_for_urls(jar, [t_u for t_u, _ in targets[:16]], limit=25)
                if ck_hdr:
                    extra_hdrs["Cookie"] = ck_hdr
            except Exception:
                pass
        go_targets = []
        for t_url, t_kb in targets[:16]:
            kb_str_map = {str(k): str(v) for k, v in t_kb.items() if isinstance(v, str) and v}
            pts = t_kb.get("ports/tcp")
            if isinstance(pts, (set, list, tuple)) and pts:
                kb_str_map["ports/tcp"] = ",".join(str(p) for p in sorted(pts))
            go_targets.append({"url": t_url, "kb": kb_str_map})
        go_batch_rep = fast_go_run_nvt_batch(
            go_targets,
            rules,
            plugins_dir="",
            proxy_url=proxy_u,
            extra_headers=extra_hdrs,
            vhost_ip_map=dom_ip_map,
            timeout_ms=2600,
            out_of_scope=oos_list,
        )
        if isinstance(go_batch_rep, dict):
            best_go_by_asset: dict[str, tuple[str, dict[str, Any], str, int]] = {}
            for gf in (go_batch_rep.get("findings") or []):
                pid = str(gf.get("plugin_id") or "")
                base_rl = rule_by_id.get(pid) or gf
                rl_obj = dict(base_rl)
                if gf.get("evidence"):
                    rl_obj["_go_evidence"] = str(gf["evidence"])
                if gf.get("qod"):
                    rl_obj["qod"] = str(gf["qod"])
                a_raw = str(gf.get("asset") or "")
                a_norm = a_raw.split("?", 1)[0].rstrip("/").lower()
                has_cve = "cve-" in str(rl_obj.get("title") or "").lower() or bool(rl_obj.get("cve"))
                if a_norm in existing_confirmed_urls and not has_cve:
                    continue
                b_ln = int(gf.get("body_length") or 64)
                dedup_k = f"{a_norm}#{pid}" if rl_obj.get("steps") else a_norm
                prev_g = best_go_by_asset.get(dedup_k)
                if prev_g is None or float(rl_obj.get("cvss") or 0.0) > float(prev_g[1].get("cvss") or 0.0):
                    best_go_by_asset[dedup_k] = (pid, rl_obj, a_raw, b_ln)
            for pid, rl_obj, a_raw, b_ln in best_go_by_asset.values():
                hits_by_rule.setdefault(pid, []).append((rl_obj, a_raw, b_ln))

    def _eval_host(item: tuple[str, dict[str, Any]]) -> list[tuple[dict[str, Any], str, int]]:
        base_u, host_kb = item
        local_hits: list[tuple[dict[str, Any], str, int]] = []
        raw_kb_blob = f"{host_kb.get('http/server', '')} {host_kb.get('http/title', '')} {host_kb.get('tech/stack', '')}".lower()
        for prl in passive_rules:
            ok_pg, _ = evaluate_nvt_kb_gate(host_kb, prl)
            if ok_pg:
                m_all = [str(x).strip('"').lower() for x in (prl.get("match_all") or []) if str(x)]
                if m_all and all(tok in raw_kb_blob for tok in m_all):
                    local_hits.append((prl, base_u, len(raw_kb_blob)))
        go_handled_ids: set[str] = set()
        if not has_proxy and PLUGINS_DIR.is_dir():
            kb_parts = [f"{k}={v}" for k, v in host_kb.items() if isinstance(v, str) and v and ";" not in v]
            tcp_pts = host_kb.get("ports/tcp")
            if isinstance(tcp_pts, (set, list, tuple)) and tcp_pts:
                kb_parts.append("ports/tcp=" + ",".join(str(p) for p in sorted(tcp_pts)))
            kb_s = ";".join(kb_parts)
            go_rep = fast_go_run_yaml_plugins(base_u, str(PLUGINS_DIR), kb_hints=kb_s, timeout_ms=2600)
            if isinstance(go_rep, dict):
                go_handled_ids = {str(r.get("id") or "") for r in active_rules if str(r.get("id") or "").startswith("YAML-NVT-")}
                for gf in (go_rep.get("findings") or []):
                    pid = str(gf.get("plugin_id") or "")
                    rl_g = rule_by_id.get(pid) or gf
                    local_hits.append((rl_g, str(gf.get("asset") or base_u), 64))
        try:
            rc1 = http_engine.request("GET", f"{base_u}/deadhand-decl-cal-7741", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=16384)
            rc2 = http_engine.request("GET", f"{base_u}/deadhand-decl-cal-8852", timeout=(2.0, 2.8), allow_redirects=False, max_bytes=16384)
            rc_txt = rc1.text or ""
            cal_jit = abs(len(rc_txt) - len(rc2.text or ""))
            cal = (rc1.status_code, len(rc_txt), _sig16(rc_txt), fast_structural_hash(rc_txt[:16384]), rc_txt[:2048].lower(), cal_jit)
        except Exception:
            return local_hits
        resp_by_probe_u: dict[tuple[str, str, str], Any] = {}
        best_by_probe_u: dict[str, tuple[dict[str, Any], str, int]] = {}
        for rl in active_rules:
            if str(rl.get("id") or "") in go_handled_ids:
                continue
            ok_gate, _ = evaluate_nvt_kb_gate(host_kb, rl)
            if not ok_gate:
                continue
            probe_u = f"{base_u}{rl['path']}"
            m_verb = str(rl.get("method") or "GET").upper()
            r_hdrs = rl.get("headers") if isinstance(rl.get("headers"), dict) else None
            hdr_sig = json.dumps(r_hdrs, sort_keys=True) if r_hdrs else ""
            cache_k = (m_verb, probe_u, hdr_sig)
            try:
                if cache_k in resp_by_probe_u:
                    rp = resp_by_probe_u[cache_k]
                else:
                    rp = http_engine.request(m_verb, probe_u, headers=r_hdrs, timeout=(2.0, 2.8), allow_redirects=False, max_bytes=24576)
                    resp_by_probe_u[cache_k] = rp
                if rp is not None and _is_calibrated_hit(rp, rl, cal):
                    cand_hit = (rl, probe_u, len(rp.text or ""))
                    prev_hit = best_by_probe_u.get(probe_u)
                    if prev_hit is None or float(rl.get("cvss") or 0.0) > float(prev_hit[0].get("cvss") or 0.0):
                        best_by_probe_u[probe_u] = cand_hit
            except Exception:
                resp_by_probe_u.setdefault(cache_k, None)
        local_hits.extend(best_by_probe_u.values())
        return local_hits

    if not isinstance(go_batch_rep, dict):
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(targets)))
        futs = [ex.submit(_eval_host, t) for t in targets[:16]]
        done, _ = concurrent.futures.wait(futs, timeout=22.0)
        ex.shutdown(wait=False, cancel_futures=True)

        for fut in done:
            try:
                for rl, p_u, b_len in fut.result() or []:
                    p_norm = str(p_u or "").split("?", 1)[0].rstrip("/").lower()
                    has_cve = "cve-" in str(rl.get("title") or "").lower() or bool(rl.get("cve"))
                    if p_norm in existing_confirmed_urls and not has_cve:
                        continue
                    hits_by_rule.setdefault(str(rl["id"]), []).append((rl, p_u, b_len))
            except Exception:
                pass

    total_written = 0
    for rid, items in hits_by_rule.items():
        rl, first_u, first_len = items[0]
        cpp_meta = fast_cpp_lookup_nvt(rid)
        cwe_val = str(rl.get("cwe") or (cpp_meta or {}).get("cwe") or "CWE-200")
        host0 = urllib.parse.urlparse(first_u).netloc or first_u
        suffix = f"({len(items)} Hosts)" if len(items) > 1 else f"({host0})"
        ev_urls = ", ".join(u_i for _, u_i, _ in items[:5])
        go_ev_note = str(rl.get("_go_evidence") or "").strip()
        ev_str = (
            f"NVT {rid} | {go_ev_note} | Verified ({first_len}B): {ev_urls}"
            if go_ev_note
            else f"NVT {rid} | Verified ({first_len}B): {ev_urls}"
        )
        db.upsert_finding(
            project_id,
            "DEADHAND-Web",
            f"[CONFIRMED] {rl['title']} {suffix}",
            str(rl.get("category") or "Security Misconfiguration"),
            str(rl.get("severity") or "Medium"),
            float(rl.get("cvss") or 5.3),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cwe_val,
            str(rl.get("owasp") or "A05:2021 - Security Misconfiguration"),
            first_u,
            ev_str,
            f"Kalibratsiyalangan deklarativ NVT ({rid}) tekshiruvi orqali ochiq ma'muriy yoki diagnostik resurs tasdiqlandi.",
            str(rl.get("remediation") or "Ushbu diagnostik resursga tashqi tarmoqdan kirishni cheklang."),
            confidence=str(rl.get("qod") or QoD.ACTIVE_VERIFIED),
        )
        total_written += 1

    if total_written and log_fn:
        log_fn(f"  [DECLARATIVE-NVT] {len(rules)} ta NVT qoidasidan {total_written} ta tasdiqlangan holat aniqlandi.")
    return total_written


NVT_V3_ENTERPRISE_PACK_PATH = Path(__file__).resolve().parent.parent / "config" / "nvt_v3_enterprise_pack.json"


def load_nvt_v3_enterprise_pack(pack_path: Path | None = None) -> list[dict[str, Any]]:
    pf = Path(pack_path) if pack_path is not None else NVT_V3_ENTERPRISE_PACK_PATH
    if not pf.is_file():
        return []
    doc = json.loads(pf.read_text(encoding="utf-8"))
    return [r for r in (doc.get("rules") or []) if isinstance(r, dict) and r.get("id")]


def run_hostkb_nvt_v3_dag_audit(
    db: Any,
    project_id: int,
    target_url: str,
    *,
    initial_host_kb: dict[str, list[str]] | None = None,
    rules: list[dict[str, Any]] | None = None,
    proxy_url: str = "",
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    resolve_detected_cpes: bool = False,
    log_fn: Any = None,
) -> dict[str, Any]:
    """Plans Kahn topological Detect->Gate->Verify waves in Rust and executes zero-blind-probe NVT v3 in Go."""
    from core.native_bridge import (
        fast_go_run_nvt_v3_dag,
        fast_rust_plan_nvt_v3_dag,
        persist_go_cpe_advisories_to_db,
    )

    active_rules = list(rules) if rules is not None else load_nvt_v3_enterprise_pack()
    raw_u = str(target_url or "").strip()
    if not active_rules or not raw_u:
        return {"ok": False, "findings_written": 0, "requests_saved_by_kb": 0}
    parsed_u = urllib.parse.urlsplit(raw_u)
    host_only = (parsed_u.hostname or "").strip().lower()
    if parsed_u.scheme.lower() not in ("http", "https") or not host_only:
        return {"ok": False, "findings_written": 0, "requests_saved_by_kb": 0, "error": "invalid_http_target"}
    eff_in_scope = list(in_scope_hosts) if in_scope_hosts is not None else None
    eff_out_scope = list(out_of_scope) if out_of_scope is not None else None
    vh_map: dict[str, str] = {}
    if db is not None and hasattr(db, "get_project") and int(project_id or 0) > 0:
        proj_r = db.get_project(int(project_id)) or {}
        in_s = str(proj_r.get("in_scope") or "").strip()
        out_s = str(proj_r.get("out_of_scope") or "").strip()
        if in_s or out_s:
            from agents.recon_stage36_native import serialize_scope_lists
            from core.scope_guard import ScopeGuard
            sg = ScopeGuard(in_s, out_s)
            px_on = bool(str(proxy_url or "").strip())
            if sg.out_of_scope and sg.is_out_of_scope(raw_u, proxy_active=px_on)[0]:
                return {"ok": False, "findings_written": 0, "requests_saved_by_kb": 0, "error": "out_of_scope"}
            if sg.in_scope and not sg.is_in_scope(raw_u, proxy_active=px_on)[0]:
                return {"ok": False, "findings_written": 0, "requests_saved_by_kb": 0, "error": "not_in_scope"}
            ser_in, ser_out = serialize_scope_lists(sg)
            if eff_in_scope is None:
                eff_in_scope = ser_in
            if eff_out_scope is None:
                eff_out_scope = ser_out
        if hasattr(db, "get_project_bundle"):
            for d_row in (db.get_project_bundle(int(project_id)) or {}).get("domains") or []:
                if isinstance(d_row, dict) and d_row.get("domain") and d_row.get("ip"):
                    dip = str(d_row["ip"]).split(",")[0].strip()
                    if dip:
                        vh_map.setdefault(str(d_row["domain"]).strip().lower(), dip)
    kb_map = dict(initial_host_kb or {})
    plan = fast_rust_plan_nvt_v3_dag(kb_map, active_rules)
    waves = list(plan.get("waves") or [])
    rep = fast_go_run_nvt_v3_dag(
        raw_u,
        active_rules,
        host=host_only,
        host_kb=kb_map,
        waves=waves,
        proxy_url=proxy_url,
        vhost_ip_map=vh_map or None,
        in_scope_hosts=eff_in_scope,
        out_of_scope=eff_out_scope,
        resolve_detected_cpes=bool(resolve_detected_cpes),
    )
    written = 0
    if db is not None and int(project_id or 0) > 0:
        for f_it in rep.get("findings") or []:
            if not isinstance(f_it, dict) or not f_it.get("title"):
                continue
            qod_i = int(f_it.get("qod") or 95)
            db.upsert_finding(
                project_id,
                "DEADHAND-Web",
                str(f_it["title"]),
                str(f_it.get("category") or "KB-Gated Enterprise NVT v3"),
                str(f_it.get("severity") or "High"),
                float(f_it.get("cvss") or 8.0),
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                str(f_it.get("cwe") or "CWE-306"),
                str(f_it.get("owasp") or "A05:2021 - Security Misconfiguration"),
                str(f_it.get("asset") or target_url),
                str(f_it.get("evidence") or ""),
                str(f_it.get("description") or "HostKB DAG 2-bosqichli tekshiruvi orqali tasdiqlandi."),
                str(f_it.get("remediation") or "Xizmatni yangilang va tarmoq kirishini cheklang."),
                confidence=f"Confirmed-PoC (QoD: {qod_i}%)",
            )
            written += 1
        if resolve_detected_cpes and rep.get("cpe_vulnerabilities"):
            written += persist_go_cpe_advisories_to_db(
                db,
                int(project_id),
                list(rep.get("cpe_vulnerabilities") or []),
                asset_override=raw_u,
            )
        db.log_task(
            project_id,
            "DEADHAND-Web",
            "deadhand_nvt_v3_dag",
            "COMPLETED",
            target_url,
            f"Sent={rep.get('requests_sent', 0)} | SavedByKB={rep.get('requests_saved_by_kb', 0)} | Findings={written}",
        )
    if log_fn and written > 0:
        log_fn(f"  [HOSTKB-NVT-V3] {host_only} -> {written} ta topilma (SavedByKB={rep.get('requests_saved_by_kb', 0)}).")
    return {
        "ok": bool(rep.get("ok")),
        "plan": plan,
        "report": rep,
        "findings_written": written,
        "requests_saved_by_kb": int(rep.get("requests_saved_by_kb") or 0),
    }

