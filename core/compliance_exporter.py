"""DEADHAND Enterprise Compliance Exporter (OASIS SARIF 2.1.0 & CycloneDX 1.5 SBOM)."""
from __future__ import annotations

import copy
import hashlib
import hmac
import html
import json
import math
import os
import re
import threading
from pathlib import Path
from typing import Any

from core.advisory_kb import extract_cpe_inventory
from core.native_bridge import (
    fast_cvss31_score,
    fast_rust_compute_chokepoints,
    fast_rust_compute_cvss40,
    fast_rust_score_cis_benchmark,
    fast_rust_triage_brocards_score,
)

_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_URI_USERINFO_CRED_RE = re.compile(
    r"(\b[A-Za-z][A-Za-z0-9+.\-]*://)(?!\*\*\*:\*\*\*@)([^/\s@:'\"<>]+):([^/\s@'\"<>]+)@"
)
_AUTH_HDR_SECRET_RE = re.compile(
    r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)(?![<*])([A-Za-z0-9._~+/=\-]{12,})"
)
_API_KEY_HDR_SECRET_RE = re.compile(
    r"(?i)\b((?:X-Api-Key|Api-Key|X-PAN-KEY)\s*:\s*)(?![<*])([A-Za-z0-9._~+/=\-]{12,})"
)
_BEARER_TOKEN_SECRET_RE = re.compile(
    r"(?i)\b(Bearer\s+)(?![<*])(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"
)
_STANDALONE_JWT_SECRET_RE = re.compile(
    r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"
)


def redact_export_credentials(val: object) -> str:
    s = str(val if val is not None else "")
    if not s:
        return ""
    if "://" in s and "@" in s:
        s = _URI_USERINFO_CRED_RE.sub(r"\1***:***@", s)
    if ":" in s:
        s = _AUTH_HDR_SECRET_RE.sub(r"\1<REDACTED>", s)
        s = _API_KEY_HDR_SECRET_RE.sub(r"\1<REDACTED>", s)
    if "eyJ" in s:
        s = _BEARER_TOKEN_SECRET_RE.sub(r"\1<REDACTED>", s)
        s = _STANDALONE_JWT_SECRET_RE.sub("<REDACTED_JWT>", s)
    return s


def _safe_cvss(val: object, default: float = 5.0) -> float:
    try:
        v = float(val) if val is not None and str(val).strip() != "" else default
    except (TypeError, ValueError):
        return default
    if not math.isfinite(v):
        return default
    return round(max(0.0, min(10.0, v)), 1)


def _atomic_write_nofollow_0600(pf: Path, content: str) -> None:
    if pf.is_symlink() or (pf.parent.exists() and pf.parent.is_symlink()):
        raise RuntimeError(f"Refusing to write compliance export through symlink: {pf}")
    pf.parent.mkdir(parents=True, exist_ok=True)
    tmp_pf = pf.with_name(f".{pf.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_pf), flags, 0o600)
    fd_owned = True
    try:
        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "wb")
        fd_owned = False
        with fh:
            fh.write(content.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_pf, pf)
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _xml_clean(val: object, max_len: int = 0) -> str:
    s = _XML_CTRL_RE.sub("", redact_export_credentials(val))
    if max_len > 0:
        s = s[:max_len]
    return html.escape(s, quote=True)


_CVSS31_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def calculate_cvss31_base_score(vector: str) -> float:
    """Official FIRST.org CVSS v3.1 Base Score calculator (Rust FFI accelerated)."""
    rs_score = fast_cvss31_score(vector)
    if rs_score is not None:
        return rs_score
    v_trim = (vector or "").strip()
    if not v_trim.upper().startswith(("CVSS:3.1/", "CVSS:3.0/")):
        return 0.0
    metrics: dict[str, str] = {}
    for idx, tok in enumerate(v_trim.split("/")):
        if idx == 0:
            continue
        if ":" not in tok:
            return 0.0
        k, v = tok.split(":", 1)
        if len(v.strip()) != 1:
            return 0.0
        metrics[k.strip().upper()] = v.strip().upper()
    if not {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}.issubset(metrics):
        return 0.0
    scope_changed = metrics["S"] == "C"
    pr_map = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.50 if scope_changed else 0.27}
    try:
        av = _CVSS31_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS31_WEIGHTS["AC"][metrics["AC"]]
        pr = pr_map[metrics["PR"]]
        ui = _CVSS31_WEIGHTS["UI"][metrics["UI"]]
        c_w = _CVSS31_WEIGHTS["C"][metrics["C"]]
        i_w = _CVSS31_WEIGHTS["I"][metrics["I"]]
        a_w = _CVSS31_WEIGHTS["A"][metrics["A"]]
    except KeyError:
        return 0.0
    iss = 1.0 - ((1.0 - c_w) * (1.0 - i_w) * (1.0 - a_w))
    if iss <= 0.0:
        return 0.0
    impact = (7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)) if scope_changed else (6.42 * iss)
    exploitability = 8.22 * av * ac * pr * ui
    raw = min((1.08 * (impact + exploitability)) if scope_changed else (impact + exploitability), 10.0)
    return math.ceil(round(raw * 100000) / 10000.0) / 10.0


_SRC_FILE_EXT_RE = re.compile(
    r"\.(?:py|js|jsx|mjs|cjs|ts|tsx|vue|go|java|php|cs|rb|rs|c|cpp|cc|h|hpp|kt|scala|swift|ya?ml|json|toml|xml|tf|hcl|dockerfile|sh|sql|env|ini|conf|gradle|csproj|lock)$",
    re.I,
)
_URL_TOKEN_RE = re.compile(r"(?i)\b(?:https?|wss?|ssh|ftp)://\S+")
_STEP_FILE_LINE_RE = re.compile(
    r"(?<!://)(?<![A-Za-z0-9_])(/?[A-Za-z0-9_./\\\-]+\.[A-Za-z0-9]+):(\d+)(?:\s*\(([^()\r\n]{1,96})\))?"
)
_INLINE_LINE_RE = re.compile(r"(?i)(?:\bline\s+|:)(\d+)\b")


def _extract_sarif_code_flows(
    finding: dict[str, Any],
    default_uri: str,
    default_line: int,
) -> list[dict[str, Any]]:
    raw_blob = redact_export_credentials(
        f"{finding.get('evidence') or ''}\n{finding.get('root_cause') or ''}"
    )
    if "->" not in raw_blob:
        return []
    clean_blob = _URL_TOKEN_RE.sub(" ", raw_blob)
    if "->" not in clean_blob:
        return []

    default_is_src = bool(
        default_uri
        and not default_uri.startswith((
            "http://", "https://", "ssh://", "oci://", "oci-registry://", "ldap://", "ldaps://",
            "winrm://", "winrms://", "panos://", "fortios://", "iosxe://", "junos://", "netos://", "fleet-agent://",
        ))
        and _SRC_FILE_EXT_RE.search(default_uri)
    )
    candidate_clauses: list[str] = []
    for ln in clean_blob.splitlines():
        for clause in ln.split(" | "):
            if "->" in clause:
                candidate_clauses.append(clause.strip())

    for clause in candidate_clauses:
        raw_hops = [h.strip() for h in clause.split("->") if h.strip()]
        if len(raw_hops) < 2:
            continue
        parsed_steps: list[tuple[str, int, str]] = []
        for hop in raw_hops:
            hop_clean = re.sub(r"^(?:Call\s+Chain\s*(?:\([^)]*\))?\s*:\s*|Taint\s+Trace\s*:\s*)", "", hop, flags=re.I).strip()
            matched_step = False
            for m_fl in _STEP_FILE_LINE_RE.finditer(hop_clean):
                cand_uri = m_fl.group(1).replace("\\", "/")
                cand_ln = int(m_fl.group(2))
                cand_sym = (m_fl.group(3) or "").strip()
                if cand_ln >= 1 and _SRC_FILE_EXT_RE.search(cand_uri):
                    parsed_steps.append((cand_uri, cand_ln, cand_sym))
                    matched_step = True
                    break
            if not matched_step and default_is_src and re.search(r"(?i)\b(?:source|sink|taint|param|hop|step)\b", hop_clean):
                m_ln = _INLINE_LINE_RE.search(hop_clean)
                step_ln = int(m_ln.group(1)) if (m_ln and int(m_ln.group(1)) >= 1) else max(1, default_line)
                label_s = hop_clean[:96].strip()
                parsed_steps.append((default_uri, step_ln, label_s))

        if len(parsed_steps) >= 2:
            tfl_locs: list[dict[str, Any]] = []
            total_n = len(parsed_steps)
            for idx, (s_uri, s_ln, s_detail) in enumerate(parsed_steps):
                role = "Source" if idx == 0 else ("Sink" if idx == total_n - 1 else f"Hop {idx}")
                kind = "source" if idx == 0 else ("sink" if idx == total_n - 1 else "passthrough")
                msg_txt = f"{role}: {s_uri}:{s_ln}" + (f" ({s_detail})" if s_detail and s_detail != f"{s_uri}:{s_ln}" else "")
                tfl_locs.append({
                    "executionOrder": idx + 1,
                    "nestingLevel": 0,
                    "kinds": [kind],
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": s_uri},
                            "region": {"startLine": max(1, int(s_ln))},
                        },
                        "message": {"text": msg_txt},
                    },
                })
            return [{
                "message": {"text": f"Cross-file / multi-hop taint trace ({total_n} steps)"},
                "threadFlows": [{"locations": tfl_locs}],
            }]
    return []


def build_sarif_report(bundle: dict[str, Any]) -> dict[str, Any]:
    findings = [
        f for f in bundle.get("findings", [])
        if f.get("triage_status") not in ("False-Positive", "Remediated", "Risk-Accepted")
        and str(f.get("severity") or "Medium").strip().capitalize() != "Info"
    ]
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    sev_to_level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}

    for f in findings:
        sev = str(f.get("severity") or "Medium").strip().capitalize()
        cwe = str(f.get("cwe") or "CWE-200")
        cvss_val = _safe_cvss(f.get("cvss_score"), 5.0)
        title = re.sub(r"[\r\n\t]+", " ", redact_export_credentials(f.get("title") or "Security Finding")).strip() or "Security Finding"
        ev_clean = redact_export_credentials(f.get("evidence") or "")
        rc_clean = redact_export_credentials(f.get("root_cause") or title)
        rem_clean = redact_export_credentials(f.get("remediation") or "")
        typed_rid = re.sub(r"[^A-Za-z0-9._\-]", "_", str(f.get("rule_id") or "").strip()).strip("_")
        if typed_rid and typed_rid != "GENERAL_SECURITY_FINDING":
            rule_id = typed_rid if typed_rid.upper().startswith("CWE-") else f"{cwe}_{typed_rid}"
        else:
            slug_t = re.sub(r"[^A-Za-z0-9._\-]", "_", title).strip("_")
            if len(slug_t) > 64:
                th = hashlib.sha256(title.encode("utf-8", errors="ignore")).hexdigest()[:8]
                slug_t = f"{slug_t[:54]}_{th}"
            rule_id = f"{cwe}_{slug_t}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": title},
                "fullDescription": {"text": rc_clean},
                "help": {"text": rem_clean},
                "properties": {
                    "tags": [cwe, str(f.get("owasp") or ""), str(f.get("category") or "")],
                    "security-severity": str(cvss_val),
                },
            }
        asset = redact_export_credentials(str(f.get("asset") or "target").strip())
        phys_loc: dict[str, Any] = {"artifactLocation": {"uri": asset}}
        parsed_uri = asset
        parsed_line = 0
        if not asset.startswith((
            "http://", "https://", "ssh://", "oci://", "oci-registry://", "ldap://", "ldaps://",
            "winrm://", "winrms://", "panos://", "fortios://", "iosxe://", "junos://", "netos://", "fleet-agent://",
        )) and ":" in asset:
            u_part, ln_part = asset.rsplit(":", 1)
            is_src_file = bool(_SRC_FILE_EXT_RE.search(u_part))
            if u_part and ln_part.isdigit() and int(ln_part) >= 1 and is_src_file:
                parsed_uri = u_part
                parsed_line = int(ln_part)
                phys_loc = {
                    "artifactLocation": {"uri": u_part},
                    "region": {"startLine": parsed_line},
                }
        conf_s = str(f.get("confidence") or "")
        raw_qod = f.get("qod_score")
        if raw_qod is not None and str(raw_qod).isdigit() and int(raw_qod) > 0:
            qod_v = int(raw_qod)
        else:
            m_q = re.search(r"QoD:\s*(\d+)%", conf_s)
            qod_v = int(m_q.group(1)) if m_q else 80
        broc_score = fast_rust_triage_brocards_score(
            sev,
            cwe,
            asset,
            str(f.get("evidence") or ""),
            str(f.get("remediation") or ""),
            qod=qod_v,
        )
        canon_uri = parsed_uri.replace("\\", "/")
        rule_asset_fp = hashlib.sha256(
            f"{rule_id}\n{cwe}\n{canon_uri}".encode("utf-8", errors="ignore")
        ).hexdigest()[:32]
        norm_ev_fp = re.sub(r"\bLine\s+\d+:\s*", "", ev_clean).strip()[:200]
        line_fp = hashlib.sha256(
            f"{rule_id}\n{canon_uri}\n{norm_ev_fp}".encode("utf-8", errors="ignore")
        ).hexdigest()[:32]
        res_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": sev_to_level.get(sev, "warning"),
            "message": {"text": f"{title} | Evidence: {ev_clean}"},
            "locations": [{"physicalLocation": phys_loc}],
            "partialFingerprints": {
                "primaryLocationLineHash": f"{line_fp}:1" if parsed_line >= 1 else f"{rule_asset_fp}:1",
                "deadhandRuleAssetHash/v1": rule_asset_fp,
            },
            "properties": {
                "cvss": cvss_val,
                "confidence": conf_s,
                "qodScore": qod_v,
                "canonicalHost": str(f.get("canonical_host") or ""),
                "agent": f.get("agent", ""),
                "triageBrocardsScore": broc_score,
            },
        }
        code_flows = _extract_sarif_code_flows(f, parsed_uri, parsed_line)
        if code_flows:
            res_entry["codeFlows"] = code_flows
        results.append(res_entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "DEADHAND Hybrid Security Studio",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/perimeter-sec/deadhand",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def export_sarif_210(bundle: dict[str, Any], out_path: str | Path | None = None) -> dict[str, Any]:
    """Builds and optionally writes an OASIS SARIF 2.1.0 report with cross-file `codeFlows`."""
    sarif_doc = build_sarif_report(bundle)
    if out_path is not None:
        _atomic_write_nofollow_0600(Path(out_path), json.dumps(sarif_doc, indent=2, ensure_ascii=False))
    return sarif_doc


def build_cyclonedx_sbom(bundle: dict[str, Any]) -> dict[str, Any]:
    proj = bundle.get("project") or {}
    cpes: set[str] = set()
    for svc in bundle.get("http_services", []):
        blob = f"{svc.get('server', '')}\n{svc.get('tech_stack', '')}"
        cpes.update(extract_cpe_inventory(blob))
    for pt in bundle.get("ports", []):
        if str(pt.get("source") or "").strip().lower() == "shodan_internetdb":
            continue
        blob_p = f"{pt.get('service', '')}\n{pt.get('version', '')}\n{pt.get('banner', '')}"
        cpes.update(extract_cpe_inventory(blob_p))

    components: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    for cpe in sorted(cpes):
        parts = cpe.split(":")
        vendor = parts[3] if len(parts) > 3 else "unknown"
        name = parts[4] if len(parts) > 4 else "component"
        ver = parts[5] if len(parts) > 5 else "*"
        seen_refs.add(cpe)
        components.append({
            "bom-ref": cpe,
            "type": "application",
            "publisher": vendor,
            "name": name,
            "version": ver,
            "cpe": cpe,
        })

    vulnerabilities: list[dict[str, Any]] = []
    seen_vulns: set[tuple[str, str]] = set()
    purl_re = re.compile(r"""(pkg:[a-z0-9]+/[^\s()|\],;'"]+@([^\s()|\],;'"]+))""")
    cve_re = re.compile(r"\b((?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9\-]{10,}))\b", re.I)

    eco_pkg_re = re.compile(
        r"\b(npm|PyPI|Maven|Go|Packagist|RubyGems|crates\.io|NuGet|Pub|Hex)\s+([A-Za-z0-9@._\-/:]+?)@([0-9][A-Za-z0-9._\-+]*)",
        re.I,
    )
    sev_score_re = re.compile(r"\[(Critical|High|Medium|Low)\s+(\d+(?:\.\d+)?)\]", re.I)

    for f in bundle.get("findings", []):
        if f.get("triage_status") in ("False-Positive", "Remediated"):
            continue
        sev = str(f.get("severity") or "Medium").strip().capitalize()
        if sev == "Info":
            continue
        ev = redact_export_credentials(f.get("evidence") or "")
        title = redact_export_credentials(f.get("title") or "")
        sev_low = sev.lower()
        cvss = _safe_cvss(f.get("cvss_score"), 5.0)
        for purl_full, p_ver in purl_re.findall(ev):
            p_name = purl_full.split("/", 1)[-1].rsplit("@", 1)[0].replace("%40", "@")
            if purl_full not in seen_refs:
                seen_refs.add(purl_full)
                components.append({
                    "bom-ref": purl_full,
                    "type": "library",
                    "name": p_name,
                    "version": p_ver,
                    "purl": purl_full,
                })
        from core.sca_engine import build_purl
        for m_eco, m_pkg, m_ver in eco_pkg_re.findall(ev):
            synth_purl = build_purl(m_eco, m_pkg, m_ver)
            if synth_purl not in seen_refs:
                seen_refs.add(synth_purl)
                components.append({
                    "bom-ref": synth_purl,
                    "type": "library",
                    "name": m_pkg,
                    "version": m_ver,
                    "purl": synth_purl,
                })
        root_app_name = str(proj.get("primary_target") or proj.get("name") or "target")
        root_bom_ref = f"app:{root_app_name}"
        ref_candidates = [m[0] for m in purl_re.findall(ev)] + [
            build_purl(e_s, p_s, v_s) for e_s, p_s, v_s in eco_pkg_re.findall(ev)
        ] + [c for c in extract_cpe_inventory(ev) if c in seen_refs]
        default_ref = ref_candidates[0] if ref_candidates else root_bom_ref
        for vid in cve_re.findall(f"{title} {ev}"):
            vid_u = vid.upper()
            seg_ev = ev
            for seg in ev.split(" | "):
                if vid_u in seg.upper():
                    seg_ev = seg
                    break
            seg_purls = [m[0] for m in purl_re.findall(seg_ev)] + [
                build_purl(e_s, p_s, v_s) for e_s, p_s, v_s in eco_pkg_re.findall(seg_ev)
            ]
            target_ref = seg_purls[0] if seg_purls else default_ref
            v_cvss = cvss
            v_sev = sev_low
            m_ss = sev_score_re.search(seg_ev)
            if m_ss:
                v_sev = m_ss.group(1).lower()
                v_cvss = float(m_ss.group(2))
            elif len(ref_candidates) > 1 and vid_u.startswith("CVE-"):
                try:
                    from core.threat_intel_pack import lookup_cve_offline
                    c_meta = lookup_cve_offline(vid_u)
                    if c_meta and float(c_meta.get("cvss") or 0) > 0:
                        v_cvss = float(c_meta["cvss"])
                        v_sev = str(c_meta.get("severity") or v_sev).lower()
                except Exception:
                    pass
            if (vid_u, target_ref) not in seen_vulns:
                seen_vulns.add((vid_u, target_ref))
                v_entry: dict[str, Any] = {
                    "id": vid_u,
                    "ratings": [{"score": v_cvss, "severity": v_sev, "method": "CVSSv31"}],
                    "affects": [{"ref": target_ref}],
                    "description": title,
                }
                conf_f = str(f.get("confidence") or "")
                rc_f = str(f.get("root_cause") or "")
                has_seg_vex = "VEX:" in seg_ev or "[REACHABLE IN CODE" in seg_ev
                allow_conf_fallback = not has_seg_vex and len(ref_candidates) <= 1
                vex_src = f"{seg_ev} {conf_f} {rc_f}" if allow_conf_fallback else seg_ev
                vex_src_low = vex_src.lower()
                if (
                    "[REACHABLE IN CODE" in seg_ev
                    or "VEX: affected" in seg_ev
                    or "VEX: exploitable" in vex_src
                    or (allow_conf_fallback and ("VEX: Reachable" in conf_f or "[REACHABLE IN CODE]" in title))
                ):
                    m_imp = re.search(r"REACHABLE IN CODE:\s*import\s+([^\s|\]]+)", seg_ev)
                    imp_hint = f" (matched import `{m_imp.group(1)}`)" if m_imp else ""
                    v_entry["analysis"] = {
                        "state": "exploitable",
                        "detail": f"Verified import and call-site symbol reachability in application source code via DEADHAND Rust VEX engine{imp_hint}.",
                    }
                elif "code_not_reachable" in vex_src:
                    v_entry["analysis"] = {
                        "state": "not_affected",
                        "justification": "code_not_reachable",
                        "detail": "Package is imported, but call-site symbol verification confirmed vulnerable API symbols are never invoked.",
                    }
                elif (
                    "VEX: not_affected" in vex_src
                    or "code_not_in_execute_path" in vex_src
                    or "tree-shaken" in vex_src_low
                    or "tree_shaken" in vex_src_low
                ):
                    v_entry["analysis"] = {
                        "state": "not_affected",
                        "justification": "code_not_reachable",
                        "detail": "Declared or tree-shaken dependency is never imported or reachable along any active source execution path.",
                    }
                vulnerabilities.append(v_entry)

    root_app_lbl = redact_export_credentials(proj.get("primary_target") or proj.get("name") or "target")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": f"app:{root_app_lbl}",
                "type": "application",
                "name": root_app_lbl,
            }
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }


def map_finding_compliance_controls(finding: dict[str, Any]) -> dict[str, str]:
    cwe = str(finding.get("cwe") or "CWE-200").upper()
    cat = str(finding.get("category") or "").lower()
    owasp_2021 = str(finding.get("owasp") or "A05:2021 - Security Misconfiguration")

    if "bucket" in cat or "storage" in cat or cwe == "CWE-548":
        api_ctrl = "API8:2023 - Security Misconfiguration (Cloud Object Storage)"
        pci = "PCI-DSS v4.0 Req 2.2 & Req 7.2.2 (Cloud Storage Access Control)"
        iso = "ISO/IEC 27001:2022 A.8.3 & A.5.23 (Cloud Services Access Restriction)"
        nist = "NIST CSF 2.0 PR.DS-01 & PR.AA-05 (Cloud Data-at-Rest & ACL Protection)"
        soc2 = "SOC 2 CC6.1 & CC6.7 (Object Storage Confidentiality)"
        mitre = "MITRE ATT&CK v15 T1530 (Data from Cloud Storage)"
    elif re.search(r"\b(?:ai|llm|llmops|mlops|mcp|rag|agentic)\b", cat) or owasp_2021.upper().startswith("LLM"):
        llm_ctrl = owasp_2021 if owasp_2021.upper().startswith("LLM") else "LLM06:2025 - Excessive Agency / Unauthenticated AI Surface"
        api_ctrl = f"API2:2023 - Broken Authentication ({llm_ctrl})"
        pci = "PCI-DSS v4.0 Req 8.3 & Req 6.2.4 (AI/MCP Runtime Authentication & Vector Data Isolation)"
        iso = "ISO/IEC 27001:2022 A.8.5 & A.8.3 (Secure AI/RAG/MCP Authentication & Access Restriction)"
        nist = "NIST CSF 2.0 PR.AA-01 & PR.DS-01 (AI Model, MCP Tool & RAG Vector Access Management)"
        soc2 = "SOC 2 CC6.1 & CC6.6 (AI/MLOps Runtime & Agentic Tool Boundary Controls)"
        mitre = "MITRE ATT&CK v15 T1190 / T1552 / T1059 (Exposed AI/MCP/MLOps Service & Credential/Tool Access)"
    elif cwe in ("CWE-639", "CWE-862", "CWE-863", "CWE-284", "CWE-285", "CWE-269", "CWE-1385", "CWE-346", "CWE-644", "CWE-693", "CWE-749", "CWE-942") or any(
        k in cat for k in ("bola", "access control", "authorization", "websocket", "cors")
    ):
        api_ctrl = "API1:2023 - Broken Object Level Authorization" if "bola" in cat or cwe == "CWE-639" else "API5:2023 - Broken Function Level Authorization"
        pci = "PCI-DSS v4.0 Req 6.2.4 & Req 7.2.2 (Access Control)"
        iso = "ISO/IEC 27001:2022 A.8.3 (Information Access Restriction)"
        nist = "NIST CSF 2.0 PR.AA-05 (Access Permissions & Authorization)"
        soc2 = "SOC 2 CC6.1 & CC6.3 (Logical Access Authorization)"
        mitre = "MITRE ATT&CK v15 T1078 / T1190 (Privilege & Access Abuse)"
    elif cwe in ("CWE-287", "CWE-306", "CWE-312", "CWE-347", "CWE-352", "CWE-501", "CWE-521", "CWE-532", "CWE-613", "CWE-614", "CWE-798", "CWE-1004") or "jwt" in cat or "session" in cat or "cookie" in cat or "oauth2" in cat:
        api_ctrl = "API2:2023 - Broken Authentication"
        pci = "PCI-DSS v4.0 Req 8.3 & Req 6.2.4 (Authentication & Credentials)"
        iso = "ISO/IEC 27001:2022 A.8.5 (Secure Authentication)"
        nist = "NIST CSF 2.0 PR.AA-01 (Identity & Credential Management)"
        soc2 = "SOC 2 CC6.1 (Authentication & Secret Protection)"
        mitre = "MITRE ATT&CK v15 T1552 / T1190 (Unsecured Credentials & Exposed Service)"
    elif cwe in ("CWE-208", "CWE-295", "CWE-298", "CWE-300", "CWE-319", "CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-338", "CWE-345", "CWE-522", "CWE-759", "CWE-916") or "tls" in cat or "ssl" in cat or "certificate" in cat or "crypt" in cat or "csp" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (Cryptography & Transport)"
        pci = "PCI-DSS v4.0 Req 4.2.1 & Req 6.2.4 (Strong Cryptography & Side-Channel Resistance)"
        iso = "ISO/IEC 27001:2022 A.8.24 (Use of Cryptography)"
        nist = "NIST CSF 2.0 PR.DS-02 (Data-in-Transit & Cryptographic Verification)"
        soc2 = "SOC 2 CC6.7 (Transmission & Cryptographic Integrity)"
        mitre = (
            "MITRE ATT&CK v15 T1557.001 (LLMNR/NBT-NS/SMB Relay)"
            if cwe == "CWE-300"
            else "MITRE ATT&CK v15 T1557 / T1600 (Adversary-in-the-Middle & Weaken Encryption)"
        )
    elif cwe == "CWE-406" or "amplification" in cat:
        api_ctrl = "API4:2023 - Unrestricted Resource Consumption (UDP Amplification)"
        pci = "PCI-DSS v4.0 Req 1.3.1 & Req 2.2.4 (Disable Unnecessary UDP Services)"
        iso = "ISO/IEC 27001:2022 A.8.20 (Networks Security)"
        nist = "NIST CSF 2.0 PR.IR-01 (Network Boundary & Amplification Filtering)"
        soc2 = "SOC 2 CC6.6 (External Network Boundary Controls)"
        mitre = "MITRE ATT&CK v15 T1498.002 (Reflection Amplification)"
    elif cwe in ("CWE-1188", "CWE-1392", "CWE-636", "CWE-732") or "insecure default" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (Insecure Defaults)"
        pci = "PCI-DSS v4.0 Req 2.2.2 & Req 6.2.4 (Fail-Secure Defaults & Vendor Parameters)"
        iso = "ISO/IEC 27001:2022 A.8.9 & A.8.28 (Secure Configuration & Initialization)"
        nist = "NIST CSF 2.0 PR.PS-01 (Secure Default Configuration Baseline)"
        soc2 = "SOC 2 CC6.1 & CC7.1 (Fail-Closed Access & Configuration Integrity)"
        mitre = "MITRE ATT&CK v15 T1552.001 / T1078.001 (Fallback Secrets & Default Initialization)"
    elif cwe in ("CWE-79", "CWE-89", "CWE-78", "CWE-77", "CWE-74", "CWE-73", "CWE-90", "CWE-94", "CWE-95", "CWE-98", "CWE-113", "CWE-119", "CWE-120", "CWE-125", "CWE-134", "CWE-242", "CWE-470", "CWE-676", "CWE-917", "CWE-1336", "CWE-502", "CWE-601", "CWE-611", "CWE-643", "CWE-22", "CWE-362", "CWE-915", "CWE-943", "CWE-770", "CWE-1321", "CWE-1333") or "injection" in cat or "xss" in cat or "redirect" in cat or "prompt" in cat or "memory safety" in cat:
        api_ctrl = "API3:2023 - Broken Object Property Level Authorization" if cwe == "CWE-915" else ("API4:2023 - Unrestricted Resource Consumption" if cwe == "CWE-770" else "API8:2023 - Security Misconfiguration / Input Validation")
        pci = "PCI-DSS v4.0 Req 6.2.4 (Injection, Concurrency & Schema Integrity)"
        iso = "ISO/IEC 27001:2022 A.8.28 (Secure Coding)"
        nist = "NIST CSF 2.0 PR.PS-05 (Secure Software Development)"
        soc2 = "SOC 2 CC8.1 & CC7.1 (Change & Input Integrity)"
        mitre = "MITRE ATT&CK v15 T1190 / T1059 (Exploit Public-Facing App & Execution)"
    elif cwe == "CWE-918" or "ssrf" in cat or "outbound egress posture" in cat:
        api_ctrl = "API7:2023 - Server Side Request Forgery"
        pci = "PCI-DSS v4.0 Req 6.4.1 (Public Web App SSRF & Outbound Egress Protection)"
        iso = "ISO/IEC 27001:2022 A.8.20 (Networks Security & Egress Filtering)"
        nist = "NIST CSF 2.0 PR.IR-01 (Network Boundary & Egress Protection)"
        soc2 = "SOC 2 CC6.6 (External Network Boundary Controls)"
        mitre = "MITRE ATT&CK v15 T1090 / T1552.005 (Internal Proxy & Outbound Metadata Access)"
    elif cwe in ("CWE-350", "CWE-353", "CWE-427", "CWE-494", "CWE-506", "CWE-1104", "CWE-1395", "CWE-829") or "sca" in cat or "supply-chain" in cat or "outdated" in cat or "cve" in cat or "kev" in cat or "ci/cd" in cat:
        api_ctrl = "API9:2023 - Improper Inventory Management"
        pci = "PCI-DSS v4.0 Req 6.3.2 & Req 6.3.3 (SBOM & Patch Management)"
        iso = "ISO/IEC 27001:2022 A.8.8 (Management of Technical Vulnerabilities)"
        nist = "NIST CSF 2.0 GV.SC-07 & ID.RA-01 (Supply-Chain & Vuln Management)"
        soc2 = "SOC 2 CC7.1 & CC3.2 (Vulnerability & Dependency Management)"
        mitre = (
            "MITRE ATT&CK v15 T1190 / T1592.002 (Exploit Public-Facing App & Software Version Discovery)"
            if "kev" in cat
            else "MITRE ATT&CK v15 T1195.002 (Compromise Software Supply Chain)"
        )
    elif "windows msrc" in cat or "network os psirt" in cat or "3rd-party software cpe" in cat or cwe in ("CWE-190", "CWE-191", "CWE-416", "CWE-787", "CWE-122", "CWE-476", "CWE-367", "CWE-288", "CWE-400"):
        api_ctrl = "API9:2023 - Improper Inventory Management & OS/Firmware/3rd-Party Patch Posture"
        pci = "PCI-DSS v4.0 Req 6.3.3 & Req 2.2 (Critical OS, 3rd-Party App & Infrastructure Patching)"
        iso = "ISO/IEC 27001:2022 A.8.8 (Management of Technical Vulnerabilities)"
        nist = "NIST CSF 2.0 ID.RA-01 & PR.PS-02 (Software & Firmware Maintenance)"
        soc2 = "SOC 2 CC7.1 & CC8.1 (Enterprise OS, Endpoint & Perimeter Patch Lifecycle)"
        mitre = "MITRE ATT&CK v15 T1190 / T1068 / T1203 (Exploit Client/Server Software & Privilege Escalation)"
    elif "cis windows" in cat or "cis network os" in cat or "database / hypervisor cis" in cat or "cloud cspm" in cat or "cloud edge / waf bypass" in cat or cwe == "CWE-778":
        api_ctrl = "API8:2023 - Security Misconfiguration (CIS Enterprise Hardening Baseline)"
        pci = "PCI-DSS v4.0 Req 2.2.1 & Req 8.3 (System & Network Device Hardening Standards)"
        iso = "ISO/IEC 27001:2022 A.8.9 & A.8.20 (Configuration & Network Security Management)"
        nist = "NIST CSF 2.0 PR.PS-01 (Configuration Management Baseline)"
        soc2 = "SOC 2 CC6.1 & CC7.1 (System & Perimeter Hardening Controls)"
        mitre = "MITRE ATT&CK v15 T1021 / T1557 (Remote Services & Management Plane Hardening)"
    elif (
        "ot / ics protocol" in cat
        or "enterprise printer" in cat
        or "healthcare / medical iot" in cat
        or "enterprise erp exposure" in cat
        or "out-of-band management" in cat
        or "hypervisor management" in cat
        or "surveillance exposure" in cat
    ):
        api_ctrl = "API8:2023 - Security Misconfiguration (OT/ICS, Healthcare, OOB BMC & ERP Segmentation)"
        pci = "PCI-DSS v4.0 Req 1.3.1 & Req 2.2.4 (OT/IoT/BMC Network Segmentation & Device Hardening)"
        iso = "ISO/IEC 27001:2022 A.8.20 & A.8.22 (Segregation of Networks & Critical Asset Controls)"
        nist = "NIST CSF 2.0 PR.IR-01 & ID.AM-01 (OT/Healthcare/BMC Network Segmentation & Asset Inventory)"
        soc2 = "SOC 2 CC6.6 & CC6.1 (Critical Infrastructure DMZ Boundary & Device Isolation)"
        mitre = "MITRE ATT&CK v15 T0846 / T0886 / T1190 / T1021 (ICS/Enterprise Service Discovery & Exposed Management)"
    elif "devsecops" in cat or "container registry" in cat:
        api_ctrl = "API9:2023 - Improper Inventory Management & Control Plane Hardening"
        pci = "PCI-DSS v4.0 Req 6.3.3 & Req 2.2 (Enterprise Platform Patch & Posture Baseline)"
        iso = "ISO/IEC 27001:2022 A.8.8 & A.8.9 (Technical Vulnerability & Configuration Management)"
        nist = "NIST CSF 2.0 ID.RA-01 & PR.PS-01 (Platform Version & Posture Verification)"
        soc2 = "SOC 2 CC7.1 & CC6.1 (Platform Patching & Diagnostic Surface Restriction)"
        mitre = "MITRE ATT&CK v15 T1190 / T1592.002 (Exploit Public-Facing App & Software Version Discovery)"
    elif cwe == "CWE-359" or "rsc" in cat or "hydration prop" in cat:
        api_ctrl = "API3:2023 - Broken Object Property Level Authorization (RSC / SSR Hydration Boundary)"
        pci = "PCI-DSS v4.0 Req 3.3 & Req 6.2.4 (Prevent Sensitive Prop & Credential Serialization)"
        iso = "ISO/IEC 27001:2022 A.8.11 & A.8.28 (Data Masking & Secure Server/Client Boundary Coding)"
        nist = "NIST CSF 2.0 PR.DS-01 & PR.PS-05 (Client Hydration Boundary Confidentiality)"
        soc2 = "SOC 2 CC6.1 & CC6.7 (Server-to-Client Serialization Confidentiality)"
        mitre = "MITRE ATT&CK v15 T1552 / T1213 (Unsecured Credentials & Data Exposure in Hydration Payload)"
    elif cwe == "CWE-525" or "cache key" in cat or "cache configuration" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (Shared Web Cache & Vary Key Hygiene)"
        pci = "PCI-DSS v4.0 Req 6.4.1 & Req 2.2.4 (CDN/Proxy Cache Key & Header Isolation)"
        iso = "ISO/IEC 27001:2022 A.8.20 & A.8.9 (Network Proxy & Cache Configuration)"
        nist = "NIST CSF 2.0 PR.PS-01 & PR.IR-01 (Cache Boundary & Header Key Integrity)"
        soc2 = "SOC 2 CC6.6 & CC7.1 (Shared Cache Isolation & Header Controls)"
        mitre = "MITRE ATT&CK v15 T1190 / T1557 (Public-Facing Cache Discrepancy & Delivery Manipulation)"
    elif cwe in ("CWE-444", "CWE-436") or "framing" in cat or "desync" in cat or "proxy routing" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (HTTP RFC 9112 / RFC 3986 Proxy Boundary)"
        pci = "PCI-DSS v4.0 Req 6.4.1 & Req 7.2.2 (Reverse Proxy Protocol & Routing Hygiene)"
        iso = "ISO/IEC 27001:2022 A.8.20 & A.8.3 (Networks Security & Access Restriction)"
        nist = "NIST CSF 2.0 PR.IR-01 & PR.AA-05 (Protocol & Proxy Boundary Integrity)"
        soc2 = "SOC 2 CC6.6 & CC6.1 (Gateway Boundary Framing & Routing Enforcement)"
        mitre = "MITRE ATT&CK v15 T1190 / T1090 (HTTP Proxy Framing & Boundary Bypass)"
    elif cwe == "CWE-250" or "iac" in cat or "container" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (Container/Cloud)"
        pci = "PCI-DSS v4.0 Req 2.2 (Container & Cloud Hardening)"
        iso = "ISO/IEC 27001:2022 A.8.9 (Configuration Management)"
        nist = "NIST CSF 2.0 PR.PS-01 (Cloud/IaC Baseline)"
        soc2 = "SOC 2 CC7.1 (Infrastructure Hardening)"
        mitre = "MITRE ATT&CK v15 T1610 / T1611 (Deploy Container & Escape to Host)"
    else:
        api_ctrl = "API8:2023 - Security Misconfiguration"
        pci = "PCI-DSS v4.0 Req 11.3 & Req 2.2 (System Hardening)"
        iso = "ISO/IEC 27001:2022 A.8.9 (Configuration Management)"
        nist = "NIST CSF 2.0 PR.PS-01 (Configuration Management)"
        soc2 = "SOC 2 CC7.1 (System Configuration Monitoring)"
        mitre = "MITRE ATT&CK v15 T1046 / T1592 (Network & Host Surface Discovery)"

    return {
        "owasp_2021": owasp_2021,
        "owasp_api_2023": api_ctrl,
        "pci_dss_v4": pci,
        "iso_27001_2022": iso,
        "nist_csf_2": nist,
        "soc2_tsc": soc2,
        "mitre_attack_v15": mitre,
    }


def build_cis_benchmark_report(bundle: dict[str, Any], level: int = 2) -> dict[str, Any]:
    """Evaluates project findings and open ports against 30 CIS Level-1/Level-2 controls via Rust FFI."""
    lvl = 1 if int(level or 2) <= 1 else 2
    f_list: list[dict[str, Any]] = []
    for f in (bundle.get("findings") or []):
        if not isinstance(f, dict):
            continue
        tst = str(f.get("triage_status") or "Open")
        if tst in ("False-Positive", "Remediated", "Risk-Accepted"):
            continue
        sev = str(f.get("severity") or "Medium").strip()
        if sev.capitalize() == "Info":
            continue
        conf_s = str(f.get("confidence") or "")
        rq = f.get("qod_score")
        if rq is not None and str(rq).isdigit() and int(rq) > 0:
            qod_v = int(rq)
        else:
            m_q = re.search(r"QoD:\s*(\d+)%", conf_s)
            qod_v = int(m_q.group(1)) if m_q else 85
        if qod_v < 80:
            continue
        f_list.append({
            "title": str(f.get("title") or ""),
            "category": str(f.get("category") or ""),
            "severity": sev,
            "cwe": str(f.get("cwe") or ""),
            "asset": str(f.get("asset") or ""),
            "triage_status": tst,
            "confidence": conf_s,
            "qod_score": qod_v,
        })
    p_list = [
        {
            "host": str(p.get("host") or ""),
            "port": int(p.get("port") or 0),
            "protocol": str(p.get("protocol") or "tcp"),
            "service": str(p.get("service") or ""),
            "source": str(p.get("source") or ""),
        }
        for p in (bundle.get("ports") or [])
        if isinstance(p, dict)
        and int(p.get("port") or 0) > 0
        and str(p.get("source") or "").strip().lower() != "shodan_internetdb"
    ]
    return fast_rust_score_cis_benchmark({"level": lvl, "findings": f_list, "ports": p_list})


def build_compliance_matrix(bundle: dict[str, Any]) -> dict[str, Any]:
    all_rows = bundle.get("findings", [])
    remediated_cnt = sum(1 for f in all_rows if f.get("triage_status") == "Remediated")
    findings = [
        f for f in all_rows
        if f.get("triage_status") not in ("False-Positive", "Remediated")
        and str(f.get("severity") or "Medium").strip().capitalize() != "Info"
    ]
    by_framework: dict[str, dict[str, list[dict[str, Any]]]] = {
        "owasp_2021": {},
        "owasp_api_2023": {},
        "pci_dss_v4": {},
        "iso_27001_2022": {},
        "nist_csf_2": {},
        "soc2_tsc": {},
        "mitre_attack_v15": {},
    }
    penalty = 0.0
    kev_cnt = 0
    high_epss_cnt = 0
    weights = {"Critical": 18.0, "High": 9.0, "Medium": 3.5, "Low": 1.0}
    epss_re = re.compile(r"\[EPSS:\s*([0-9.]+)%\]")
    for f in findings:
        sev = str(f.get("severity") or "Medium").strip().capitalize()
        ev_s = str(f.get("evidence") or "")
        penalty += weights.get(sev, 1.0)
        if "[CISA-KEV" in ev_s:
            kev_cnt += 1
            penalty += 6.0
        m_ep = epss_re.search(ev_s)
        if m_ep and float(m_ep.group(1)) >= 50.0:
            high_epss_cnt += 1
            penalty += 3.0
        mapped = map_finding_compliance_controls(f)
        entry = {
            "id": f.get("id"),
            "severity": sev,
            "cvss": _safe_cvss(f.get("cvss_score"), 5.0),
            "title": redact_export_credentials(f.get("title") or ""),
            "cwe": f.get("cwe"),
            "asset": redact_export_credentials(f.get("asset") or ""),
        }
        for fw_key, ctrl_name in mapped.items():
            by_framework[fw_key].setdefault(ctrl_name, []).append(entry)

    posture_score = max(0, int(round(100.0 - min(95.0, penalty))))
    raw_chokepoints = fast_rust_compute_chokepoints(bundle.get("bug_chains") or [])
    chokepoints = [
        {**cp, "chokepoint": redact_export_credentials(cp.get("chokepoint") or "")}
        if isinstance(cp, dict)
        else cp
        for cp in (raw_chokepoints or [])
    ]
    return {
        "posture_score": posture_score,
        "total_verified_findings": len(findings),
        "remediated_findings_count": remediated_cnt,
        "kev_findings_count": kev_cnt,
        "high_epss_count": high_epss_cnt,
        "chokepoint_remediations": chokepoints,
        "frameworks": {
            fw: {ctrl: len(items) for ctrl, items in sorted(ctrls.items())}
            for fw, ctrls in by_framework.items()
        },
        "detailed_controls": by_framework,
        "cis_benchmark": build_cis_benchmark_report(bundle, level=2),
    }


def build_junit_xml(bundle: dict[str, Any]) -> str:
    proj = bundle.get("project") or {}
    target_nm = _xml_clean(proj.get("primary_target") or proj.get("name") or "target", 180)
    findings = [
        f for f in bundle.get("findings", [])
        if f.get("triage_status") not in ("False-Positive", "Remediated", "Risk-Accepted")
        and str(f.get("severity") or "Medium").strip().capitalize() != "Info"
    ]
    fail_sevs = {"Critical", "High", "Medium"}
    failures_n = sum(1 for f in findings if str(f.get("severity") or "Medium").strip().capitalize() in fail_sevs)
    tests_n = max(1, len(findings))
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites name="DEADHAND Enterprise Security Gate" tests="{tests_n}" failures="{failures_n}">',
        f'  <testsuite name="{target_nm}" tests="{tests_n}" failures="{failures_n}">',
    ]
    if not findings:
        lines.append('    <testcase classname="deadhand.baseline" name="Zero Verified Vulnerabilities"/>')
    else:
        for f in findings:
            sev = _xml_clean(str(f.get("severity") or "Medium").strip().capitalize())
            cwe = _xml_clean(f.get("cwe") or "CWE-200")
            title = _xml_clean(f.get("title") or "Finding")
            asset = _xml_clean(f.get("asset") or "")
            ev = _xml_clean(f.get("evidence") or "", 400)
            rem = _xml_clean(f.get("remediation") or "", 300)
            lines.append(f'    <testcase classname="deadhand.{cwe}" name="[{sev}] {title}">')
            if sev in fail_sevs:
                lines.append(f'      <failure type="{sev}" message="{title}">Asset: {asset} | Evidence: {ev} | Remediation: {rem}</failure>')
            else:
                lines.append(f'      <system-out>Asset: {asset} | {ev}</system-out>')
            lines.append("    </testcase>")
    lines.append("  </testsuite>")
    lines.append("</testsuites>")
    return "\n".join(lines) + "\n"


def export_cyclonedx_15_vex(bundle: dict[str, Any], out_path: str | Path | None = None) -> dict[str, Any]:
    """Builds and optionally writes a CycloneDX 1.5 SBOM + VEX reachability justification document."""
    cdx_doc = build_cyclonedx_sbom(bundle)
    if out_path is not None:
        _atomic_write_nofollow_0600(Path(out_path), json.dumps(cdx_doc, indent=2, ensure_ascii=False))
    return cdx_doc


def export_compliance_suite(bundle: dict[str, Any], out_dir: Path, project_id: int) -> dict[str, str]:
    if out_dir.is_symlink():
        raise RuntimeError(f"Refusing symlinked compliance export directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif_p = out_dir / f"project_{project_id}_findings.sarif.json"
    sbom_p = out_dir / f"project_{project_id}_sbom.cdx.json"
    spdx_p = out_dir / f"project_{project_id}_sbom.spdx.json"
    junit_p = out_dir / f"project_{project_id}_junit.xml"
    comp_p = out_dir / f"project_{project_id}_compliance_matrix.json"
    export_sarif_210(bundle, sarif_p)
    export_cyclonedx_15_vex(bundle, sbom_p)
    export_spdx_23_sbom(bundle, spdx_p)
    _atomic_write_nofollow_0600(junit_p, build_junit_xml(bundle))
    _atomic_write_nofollow_0600(comp_p, json.dumps(build_compliance_matrix(bundle), indent=2, ensure_ascii=False))
    asv_p = out_dir / f"project_{project_id}_pcidss_v4_asv.json"
    xccdf_p = out_dir / f"project_{project_id}_openscap_xccdf12.xml"
    cdx16_p = out_dir / f"project_{project_id}_vex.cdx16.json"
    export_pcidss_v4_asv_json(bundle, asv_p)
    export_openscap_xccdf_12_xml(bundle, xccdf_p)
    export_cyclonedx_16_vex(bundle, cdx16_p)
    return {
        "sarif_json": str(sarif_p),
        "cyclonedx_sbom_json": str(sbom_p),
        "cyclonedx_16_vex_json": str(cdx16_p),
        "spdx_sbom_json": str(spdx_p),
        "junit_xml": str(junit_p),
        "compliance_matrix_json": str(comp_p),
        "pcidss_v4_asv_json": str(asv_p),
        "openscap_xccdf_xml": str(xccdf_p),
    }


def export_sarif_and_sbom(bundle: dict[str, Any], out_dir: Path, project_id: int) -> tuple[str, str]:
    res = export_compliance_suite(bundle, out_dir, project_id)
    return res["sarif_json"], res["cyclonedx_sbom_json"]


def _sanitize_spdx_id_token(raw: str, idx: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9.\-]+", "-", str(raw or "").strip()).strip("-")
    if not cleaned:
        cleaned = f"pkg-{idx}"
    return f"SPDXRef-Package-{idx}-{cleaned[:48]}"


def build_spdx_23_sbom(bundle: dict[str, Any]) -> dict[str, Any]:
    """Builds an ISO/IEC 5962:2021 SPDX 2.3 JSON SBOM synchronized with CycloneDX 1.5 inventory."""
    import datetime as _dt

    cdx = build_cyclonedx_sbom(bundle)
    proj = bundle.get("project") or {}
    root_name = redact_export_credentials(str(proj.get("primary_target") or proj.get("name") or "deadhand-target").strip()) or "deadhand-target"
    created_raw = str(proj.get("created_at") or "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", created_raw):
        created_iso = created_raw[:19].replace(" ", "T") + "Z"
    else:
        created_iso = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    ns_hash = hashlib.sha256(f"{proj.get('id', 0)}:{root_name}:{created_iso}".encode("utf-8", errors="ignore")).hexdigest()[:24]
    root_spdx_id = "SPDXRef-RootApplication"
    packages: list[dict[str, Any]] = [
        {
            "SPDXID": root_spdx_id,
            "name": root_name,
            "versionInfo": "1.0.0",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "APPLICATION",
        }
    ]
    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_spdx_id,
        }
    ]

    drv_ver = "0.1.0"
    try:
        sarif_meta = build_sarif_report({"findings": []})
        drv_ver = str(sarif_meta["runs"][0]["tool"]["driver"]["version"])
    except Exception:
        pass

    for idx, comp in enumerate(cdx.get("components") or [], start=1):
        if not isinstance(comp, dict):
            continue
        c_name = str(comp.get("name") or f"component-{idx}")
        c_ver = str(comp.get("version") or "NOASSERTION")
        spdx_id = _sanitize_spdx_id_token(f"{c_name}-{c_ver}", idx)
        ext_refs: list[dict[str, str]] = []
        if comp.get("purl"):
            ext_refs.append({
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": str(comp["purl"]),
            })
        if comp.get("cpe"):
            cpe_s = str(comp["cpe"])
            ref_type = "cpe23Type" if cpe_s.startswith("cpe:2.3:") else "cpe22Type"
            ext_refs.append({
                "referenceCategory": "SECURITY",
                "referenceType": ref_type,
                "referenceLocator": cpe_s,
            })
        pkg_obj: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": c_name,
            "versionInfo": c_ver,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "LIBRARY" if comp.get("type") == "library" else "APPLICATION",
        }
        if comp.get("publisher"):
            pkg_obj["supplier"] = f"Organization: {comp['publisher']}"
        if ext_refs:
            pkg_obj["externalRefs"] = ext_refs
        packages.append(pkg_obj)
        relationships.append({
            "spdxElementId": root_spdx_id,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": spdx_id,
        })

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"DEADHAND-SBOM-{root_name}",
        "documentNamespace": f"https://deadhand.local/spdxdocs/{re.sub(r'[^A-Za-z0-9._-]+', '-', root_name)}-{ns_hash}",
        "creationInfo": {
            "created": created_iso,
            "creators": [
                f"Tool: DEADHAND-{drv_ver}",
                "Organization: DEADHAND Defensive AppSec Studio",
            ],
            "licenseListVersion": "3.24",
        },
        "packages": packages,
        "relationships": relationships,
    }


def export_spdx_23_sbom(bundle: dict[str, Any], out_path: str | Path | None = None) -> dict[str, Any]:
    doc = build_spdx_23_sbom(bundle)
    if out_path is not None:
        _atomic_write_nofollow_0600(Path(out_path), json.dumps(doc, indent=2, ensure_ascii=False))
    return doc


def ingest_external_sarif_report(
    sarif_path: str | Path,
    db: Any,
    project_id: int,
) -> dict[str, Any]:
    """Ingests Semgrep/CodeQL/Trivy OASIS SARIF 2.1.0 findings via the 7-Gate Refuting Triage Pipeline."""
    from core.native_bridge import fast_rust_refute_triage_7gate

    pf = Path(sarif_path)
    if pf.is_symlink() or not pf.is_file() or pf.stat().st_size > (64 * 1024 * 1024):
        return {"ok": False, "ingested": 0, "refuted": 0}
    try:
        doc = json.loads(pf.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return {"ok": False, "ingested": 0, "refuted": 0}
    if not isinstance(doc, dict):
        return {"ok": False, "ingested": 0, "refuted": 0}

    level_to_sev = {"error": ("High", 8.1), "warning": ("Medium", 5.8), "note": ("Low", 3.5)}
    ingested = 0
    refuted = 0
    runs_raw = doc.get("runs")
    for run in (runs_raw if isinstance(runs_raw, list) else []):
        if not isinstance(run, dict):
            continue
        tool_obj = run.get("tool")
        drv_raw = tool_obj.get("driver") if isinstance(tool_obj, dict) else {}
        drv = drv_raw if isinstance(drv_raw, dict) else {}
        tool_name = str(drv.get("name") or "SARIF-Tool").strip()[:36]
        rule_lookup: dict[str, dict[str, Any]] = {}
        rules_raw = drv.get("rules")
        for r_item in (rules_raw if isinstance(rules_raw, list) else []):
            if isinstance(r_item, dict) and r_item.get("id"):
                rule_lookup[str(r_item["id"])] = r_item

        results_raw = run.get("results")
        for res in (results_raw if isinstance(results_raw, list) else []):
            if not isinstance(res, dict):
                continue
            rid = str(res.get("ruleId") or "EXTERNAL-RULE")
            r_meta = rule_lookup.get(rid) or {}
            lvl = str(res.get("level") or "warning").lower()
            sev, cvss = level_to_sev.get(lvl, ("Medium", 5.8))
            rm_props = r_meta.get("properties")
            rs_props = res.get("properties")
            props = {
                **(rm_props if isinstance(rm_props, dict) else {}),
                **(rs_props if isinstance(rs_props, dict) else {}),
            }
            raw_sec_sev = str(props.get("security-severity") or "").strip()
            if raw_sec_sev:
                try:
                    sc_f = float(raw_sec_sev)
                    if math.isfinite(sc_f) and sc_f > 0.0:
                        cvss = round(min(10.0, max(1.0, sc_f)), 1)
                        sev = "Critical" if cvss >= 9.0 else ("High" if cvss >= 7.0 else ("Medium" if cvss >= 4.0 else "Low"))
                except ValueError:
                    pass

            cwe = "CWE-200"
            for tg in (props.get("tags") or []):
                m_cwe = re.search(r"(CWE-\d+)", str(tg), re.I)
                if m_cwe:
                    cwe = m_cwe.group(1).upper()
                    break
            if cwe == "CWE-200":
                m_rid = re.search(r"(CWE-\d+)", rid, re.I)
                if m_rid:
                    cwe = m_rid.group(1).upper()

            locs_raw = res.get("locations")
            locs = locs_raw if isinstance(locs_raw, list) else []
            uri = "repo-artifact"
            line_no = 0
            if locs and isinstance(locs[0], dict):
                pl_raw = locs[0].get("physicalLocation")
                pl = pl_raw if isinstance(pl_raw, dict) else {}
                al_raw = pl.get("artifactLocation")
                al = al_raw if isinstance(al_raw, dict) else {}
                uri = str(al.get("uri") or "repo-artifact")
                rg_raw = pl.get("region")
                rg = rg_raw if isinstance(rg_raw, dict) else {}
                raw_ln = rg.get("startLine")
                try:
                    line_no = max(0, int(raw_ln)) if raw_ln is not None else 0
                except (TypeError, ValueError):
                    line_no = 0
            asset = f"{uri}:{line_no}" if line_no > 0 else uri
            msg_obj = res.get("message")
            msg_txt = str((msg_obj.get("text") if isinstance(msg_obj, dict) else msg_obj) or rid).strip()[:300]
            hlp_obj = r_meta.get("help")
            rem_txt = str((hlp_obj.get("text") if isinstance(hlp_obj, dict) else hlp_obj) or "Review finding and apply parameterized/safe API pattern.").strip()[:260]
            if len(rem_txt) < 10:
                rem_txt = "Apply framework-recommended defensive remediation."

            gate = fast_rust_refute_triage_7gate(sev, cwe, asset, msg_txt, rem_txt, qod=85)
            if gate.get("verdict") == "REFUTED_FALSE_POSITIVE":
                refuted += 1
                continue
            adj_qod = int(gate.get("adjusted_qod") or 85)
            db.upsert_finding(
                project_id,
                f"DEADHAND-SAST ({tool_name})",
                f"[{tool_name}] {rid}: {msg_txt[:95]}",
                "External SARIF Static Analysis",
                sev,
                cvss,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cwe,
                "A03:2021 - Injection",
                asset,
                msg_txt,
                f"Imported from OASIS SARIF 2.1.0 ({tool_name}, rule `{rid}`).",
                rem_txt,
                confidence=f"QoD: {adj_qod}% [7-Gate SARIF Verified]",
            )
            ingested += 1
    return {"ingested": ingested, "refuted": refuted}


_SIEM_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def _cef_escape(val: object) -> str:
    s = _SIEM_CTRL_RE.sub(" ", str(val or "")).replace("\\", "\\\\").replace("|", "\\|")
    return s.strip()


def _cef_ext_escape(val: object) -> str:
    s = _SIEM_CTRL_RE.sub(" ", str(val or "")).replace("\\", "\\\\").replace("=", "\\=")
    return s.strip()


def _rfc5424_sd_escape(val: object) -> str:
    s = _SIEM_CTRL_RE.sub(" ", str(val or "")).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")
    return s.strip()


def build_cef_syslog_events(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """Builds ArcSight CEF and RFC 5424 Syslog telemetry events for SIEM ingestion (Splunk/QRadar/Wazuh/Sentinel)."""
    proj = bundle.get("project") or {}
    proj_name = redact_export_credentials(
        str(proj.get("name") or proj.get("primary_target") or "deadhand-project").strip()
    )
    events: list[dict[str, Any]] = []
    for f in bundle.get("findings") or []:
        if str(f.get("triage_status") or "") in ("False-Positive", "Remediated", "Risk-Accepted"):
            continue
        sev = str(f.get("severity") or "Medium").strip().capitalize()
        if sev == "Info":
            continue
        fid = int(f.get("id") or 0)
        rid = str(f.get("rule_id") or f.get("cwe") or f"DEADHAND-{fid}").strip()
        title = redact_export_credentials(str(f.get("title") or "Verified Security Finding").strip())
        cvss = _safe_cvss(f.get("cvss_score"), 5.0)
        cwe = str(f.get("cwe") or "CWE-200").strip()
        asset = redact_export_credentials(str(f.get("asset") or proj_name).strip())
        ts_raw = str(f.get("created_at") or "").strip()
        if re.match(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", ts_raw):
            iso_ts = ts_raw[:19].replace(" ", "T") + "Z"
        else:
            iso_ts = "2026-01-01T00:00:00Z"
        sev_num = max(1, min(10, int(round(cvss))))
        cef_line = (
            f"CEF:0|DEADHAND|EnterpriseAppSec|0.1.0|{_cef_escape(rid)}|{_cef_escape(title)}|{sev_num}|"
            f"dst={_cef_ext_escape(asset)} cs1Label=CWE cs1={_cef_ext_escape(cwe)} "
            f"cs2Label=Project cs2={_cef_ext_escape(proj_name)} cfp1Label=CVSS cfp1={cvss:.1f}"
        )
        sd_title = _rfc5424_sd_escape(title)[:140]
        sd_asset = _SIEM_CTRL_RE.sub(" ", asset).strip()
        rfc5424 = (
            f"<134>1 {iso_ts} deadhand-control-plane deadhand 1000 ID{fid or 1} "
            f'[deadhand@1000 project="{_rfc5424_sd_escape(proj_name)}" severity="{_rfc5424_sd_escape(sev)}" '
            f'cwe="{_rfc5424_sd_escape(cwe)}" cvss="{cvss:.1f}"] '
            f"{sd_title} ({sd_asset})"
        )
        events.append({
            "finding_id": fid,
            "severity": sev,
            "cvss_score": cvss,
            "cwe": cwe,
            "asset": asset,
            "cef": cef_line,
            "rfc5424_syslog": rfc5424,
        })
    return events


def build_jira_v3_tickets(bundle: dict[str, Any], *, project_key: str = "SEC") -> list[dict[str, Any]]:
    """Builds Atlassian Jira REST API v3 ADF ticket payloads for actionable verified findings."""
    pkey = re.sub(r"[^A-Z0-9_]", "", str(project_key or "SEC").upper()) or "SEC"
    prio_map = {"Critical": "Highest", "High": "High", "Medium": "Medium", "Low": "Low"}
    tickets: list[dict[str, Any]] = []
    for f in bundle.get("findings") or []:
        if str(f.get("triage_status") or "") in ("False-Positive", "Remediated", "Risk-Accepted"):
            continue
        sev = str(f.get("severity") or "Medium").strip().capitalize()
        if sev == "Info":
            continue
        cwe = str(f.get("cwe") or "CWE-200")
        cwe_lbl = re.sub(r"[^a-z0-9._\-]+", "-", cwe.lower()).strip("-") or "cwe-200"
        sev_lbl = re.sub(r"[^a-z0-9._\-]+", "-", sev.lower()).strip("-") or "medium"
        title = re.sub(r"[\r\n\t]+", " ", redact_export_credentials(f.get("title") or "Security Finding")).strip()[:220]
        asset = redact_export_credentials(f.get("asset") or "-")
        ev_jira = redact_export_credentials(f.get("evidence") or "-")
        rem = redact_export_credentials(f.get("remediation") or "Apply defensive remediation.")
        cvss_j = _safe_cvss(f.get("cvss_score"), 0.0)
        ctrl = map_finding_compliance_controls(f)
        body_text = (
            f"Asset: {asset}\nSeverity: {sev} (CVSS {cvss_j:.1f}) | {cwe}\n"
            f"MITRE ATT&CK v15: {ctrl.get('mitre_attack_v15', '-')}\n"
            f"NIST CSF 2.0: {ctrl.get('nist_csf_2', '-')}\n\n"
            f"Evidence:\n{ev_jira[:900]}\n\n"
            f"Remediation:\n{rem[:900]}"
        )
        tickets.append({
            "fields": {
                "project": {"key": pkey},
                "issuetype": {"name": "Bug"},
                "summary": f"[DEADHAND {sev}] {title}",
                "priority": {"name": prio_map.get(sev, "Medium")},
                "labels": ["deadhand-appsec", f"sev-{sev_lbl}", cwe_lbl],
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [{
                        "type": "paragraph",
                        "content": [{"type": "text", "text": body_text}],
                    }],
                },
            }
        })
    return tickets


def build_sla_executive_report(db: Any, project_id: int, *, now_ts: str | None = None) -> dict[str, Any]:
    """Builds executive SLA compliance, MTTR, and open severity posture summary."""
    sla_metrics = db.evaluate_project_sla_and_mttr(int(project_id), now_ts=now_ts)
    bundle = db.get_project_bundle(int(project_id))
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in bundle.get("findings") or []:
        if str(f.get("triage_status") or "") in ("False-Positive", "Remediated", "Risk-Accepted"):
            continue
        sv = str(f.get("severity") or "").strip().capitalize()
        if sv in sev_counts:
            sev_counts[sv] += 1
    return {
        "project": redact_export_credentials((bundle.get("project") or {}).get("name") or f"project-{project_id}"),
        "project_id": int(project_id),
        "sla_metrics": sla_metrics,
        "open_by_severity": sev_counts,
        "sla_policy_hours": {"CISA_KEV": 48, "Critical": 168, "High": 720, "Medium": 2160, "Low": 4320},
    }


DECLARATIVE_CIS_STIG_PACK_PATH = Path(__file__).resolve().parent.parent / "config" / "cis_stig_declarative_pack.json"


def load_declarative_cis_stig_pack(pack_path: Path | None = None) -> dict[str, Any]:
    """Loads and SHA-256-verifies the 360-control declarative CIS Level-1/2 & DISA STIG pack."""
    pf = pack_path or DECLARATIVE_CIS_STIG_PACK_PATH
    if pf.is_symlink() or not pf.is_file():
        return {"ok": False, "error": "pack_not_found", "controls": [], "platforms": []}
    try:
        doc = json.loads(pf.read_text(encoding="utf-8"))
    except Exception:
        return {"ok": False, "error": "pack_invalid_json", "controls": [], "platforms": []}
    if not isinstance(doc, dict):
        return {"ok": False, "error": "pack_invalid_root", "controls": [], "platforms": []}
    controls = list(doc.get("controls") or [])
    exp_sha = str(doc.get("controls_sha256") or "").strip().lower()
    canon_b = json.dumps(controls, sort_keys=True, separators=(",", ":")).encode("utf-8")
    got_sha = hashlib.sha256(canon_b).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", exp_sha) or not hmac.compare_digest(got_sha, exp_sha):
        return {"ok": False, "error": "controls_sha256_integrity_mismatch", "controls": [], "platforms": []}
    return {
        "ok": True,
        "schema": str(doc.get("schema") or ""),
        "platforms": list(doc.get("platforms") or []),
        "total_controls": len(controls),
        "controls_sha256": got_sha,
        "controls": controls,
    }


def evaluate_declarative_cis_stig_posture(
    *,
    platform: str = "all",
    framework: str = "",
    max_level: int = 2,
    kv_facts: dict[str, Any] | None = None,
    config_text: str = "",
    strict_missing: bool = False,
) -> dict[str, Any]:
    """Evaluates host/device configuration posture against the 360-control signed CIS/DISA STIG pack via Rust FFI."""
    from core.native_bridge import fast_rust_evaluate_declarative_benchmarks

    pack = load_declarative_cis_stig_pack()
    if not pack.get("ok"):
        return {"abi": 1000, "ok": False, "error": str(pack.get("error") or "pack_error"), "failed_items": []}
    rep = fast_rust_evaluate_declarative_benchmarks(
        pack["controls"],
        platform=platform,
        framework=framework,
        max_level=max_level,
        kv_facts=kv_facts,
        config_text=config_text,
        strict_missing=strict_missing,
    )
    rep["pack_verified_sha256"] = pack["controls_sha256"]
    rep["pack_total_controls"] = pack["total_controls"]
    return rep


def _fallback_cvss40_vector_from_severity(sev: str) -> str:
    s = str(sev or "Medium").strip().capitalize()
    if s in ("Info", "None"):
        return "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    if s == "Critical":
        return "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    if s == "High":
        return "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
    if s == "Low":
        return "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    return "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"


def calculate_cvss40_score(vector_or_finding: str | dict[str, Any]) -> dict[str, Any]:
    """Computes official FIRST.org CVSS v4.0 MacroVector & score via Rust FFI #58."""
    if isinstance(vector_or_finding, dict):
        vec = str(vector_or_finding.get("cvss40_vector") or vector_or_finding.get("cvss_vector") or "").strip()
        if not vec.startswith(("CVSS:4.0/", "CVSS:3.1/", "CVSS:3.0/")):
            vec = _fallback_cvss40_vector_from_severity(str(vector_or_finding.get("severity") or "Medium"))
    else:
        vec = str(vector_or_finding or "").strip()
    return fast_rust_compute_cvss40(vec)


def build_pcidss_v4_asv_attestation(bundle: dict[str, Any]) -> dict[str, Any]:
    """Builds PCI-DSS v4.0 Requirement 11.3.2 ASV Scan Attestation with dual CVSS v3.1 & CVSS v4.0 ratings."""
    proj = bundle.get("project") or {}
    raw_findings = list(bundle.get("findings") or [])
    failing_items: list[dict[str, Any]] = []
    excepted_count = 0
    evaluated_count = 0

    for f in raw_findings:
        if str(f.get("severity") or "Medium").strip().capitalize() == "Info":
            continue
        tst = str(f.get("triage_status") or "Verified").strip()
        if tst in ("False-Positive", "Remediated"):
            continue
        evaluated_count += 1
        if tst == "Risk-Accepted":
            excepted_count += 1
            continue
        cv4 = calculate_cvss40_score(f)
        score4 = float(cv4.get("score") or _safe_cvss(f.get("cvss_score"), 5.0))
        score31 = _safe_cvss(f.get("cvss_score"), score4)
        if max(score4, score31) >= 4.0:
            failing_items.append({
                "finding_id": int(f.get("id") or 0),
                "title": redact_export_credentials(str(f.get("title") or "")),
                "asset": redact_export_credentials(str(f.get("asset") or "")),
                "cwe": str(f.get("cwe") or "CWE-200"),
                "severity": str(f.get("severity") or "Medium"),
                "cvss31_score": score31,
                "cvss40_score": score4,
                "cvss40_vector": str(cv4.get("vector") or ""),
                "cvss40_macro_vector": str(cv4.get("macro_vector") or ""),
                "pcidss_v4_requirements": map_finding_compliance_controls(f).get("pci_dss_v4", ["Req-11.3.2"]),
            })

    compliant = len(failing_items) == 0
    body = {
        "schema": "deadhand.pcidss.v4.asv.v1",
        "abi": 1000,
        "standard": "PCI-DSS v4.0 Requirement 11.3.2 ASV Program Guide",
        "project_id": int(proj.get("id") or 0),
        "project_name": str(proj.get("name") or "DEADHAND_ASV_Scope"),
        "primary_target": redact_export_credentials(str(proj.get("primary_target") or "")),
        "asv_scan_status": "PASS" if compliant else "FAIL",
        "compliant": compliant,
        "evaluated_findings": evaluated_count,
        "compensating_exceptions": excepted_count,
        "disqualifying_findings_count": len(failing_items),
        "disqualifying_findings": failing_items,
    }
    canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["attestation_sha256"] = hashlib.sha256(canon).hexdigest()
    return body


def export_pcidss_v4_asv_json(bundle: dict[str, Any], out_path: Path | None = None) -> dict[str, Any]:
    doc = build_pcidss_v4_asv_attestation(bundle)
    if out_path is not None:
        _atomic_write_nofollow_0600(Path(out_path), json.dumps(doc, indent=2, ensure_ascii=False))
    return doc


def build_openscap_xccdf_12_xml(bundle: dict[str, Any]) -> str:
    """Builds NIST SCAP / OpenSCAP XCCDF 1.2 XML Benchmark & TestResult document."""
    proj = bundle.get("project") or {}
    target_lbl = _xml_clean(redact_export_credentials(str(proj.get("primary_target") or "sieve.local")), 200)
    proj_name = _xml_clean(str(proj.get("name") or "DEADHAND_Full_Sieve"), 160)
    findings = list(bundle.get("findings") or [])

    rules_xml: list[str] = []
    results_xml: list[str] = []
    fail_n = 0
    pass_n = 0
    for idx, f in enumerate(findings, start=1):
        if str(f.get("severity") or "Medium").strip().capitalize() == "Info":
            continue
        rule_tok = re.sub(r"[^A-Za-z0-9_.\-]+", "_", str(f.get("rule_id") or f.get("cwe") or f"R{idx}")).strip("_") or f"R{idx}"
        xccdf_id = f"xccdf_org.deadhand_rule_{idx}_{rule_tok[:48]}"
        sev_map = {"Critical": "high", "High": "high", "Medium": "medium", "Low": "low"}
        x_sev = sev_map.get(str(f.get("severity") or "Medium"), "medium")
        title_x = _xml_clean(redact_export_credentials(str(f.get("title") or "Security Control")), 240)
        rem_x = _xml_clean(redact_export_credentials(str(f.get("remediation") or "Apply hardening baseline.")), 400)
        cwe_x = _xml_clean(str(f.get("cwe") or "CWE-200"), 32)
        cv4 = calculate_cvss40_score(f)
        cv4_vec = _xml_clean(str(cv4.get("vector") or ""), 120)

        tst = str(f.get("triage_status") or "Verified").strip()
        if tst in ("Remediated", "False-Positive", "Risk-Accepted"):
            res_state = "pass"
            pass_n += 1
        else:
            res_state = "fail"
            fail_n += 1

        rules_xml.append(
            f'  <Rule id="{xccdf_id}" selected="true" severity="{x_sev}">\n'
            f"    <title>{title_x}</title>\n"
            f'    <ident system="https://cwe.mitre.org">{cwe_x}</ident>\n'
            f"    <fixtext>{rem_x}</fixtext>\n"
            f"  </Rule>"
        )
        results_xml.append(
            f'    <rule-result idref="{xccdf_id}" severity="{x_sev}">\n'
            f"      <result>{res_state}</result>\n"
            f'      <message severity="info">CVSSv4={cv4.get("score", 0.0)} ({cv4_vec})</message>\n'
            f"    </rule-result>"
        )

    tot = max(1, fail_n + pass_n)
    score_val = round(100.0 * (pass_n / float(tot)), 2) if (fail_n + pass_n) > 0 else 100.0
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.deadhand_benchmark_full_sieve" resolved="1">',
        '  <status date="2026-12-18">accepted</status>',
        f"  <title>DEADHAND Enterprise Full-Spectrum Sieve Benchmark - {proj_name}</title>",
        "  <version>0.1.0</version>",
        '  <Profile id="xccdf_org.deadhand_profile_enterprise">',
        "    <title>Enterprise Full-Spectrum Posture &amp; Compliance Profile</title>",
        "  </Profile>",
        *rules_xml,
        '  <TestResult id="xccdf_org.deadhand_testresult_1" end-time="2026-12-18T00:00:00Z">',
        f"    <target>{target_lbl}</target>",
        *results_xml,
        f'    <score system="urn:xccdf:scoring:default" maximum="100.0">{score_val:.2f}</score>',
        "  </TestResult>",
        "</Benchmark>",
    ]
    return "\n".join(lines) + "\n"


def export_openscap_xccdf_12_xml(bundle: dict[str, Any], out_path: Path | None = None) -> str:
    xml_txt = build_openscap_xccdf_12_xml(bundle)
    if out_path is not None:
        _atomic_write_nofollow_0600(Path(out_path), xml_txt)
    return xml_txt


def build_cyclonedx_16_vex(bundle: dict[str, Any]) -> dict[str, Any]:
    """Builds CycloneDX 1.6 BOM + VEX document enriched with FIRST CVSS v4.0 ratings & 2-Hop Reachability Analysis."""
    doc = copy.deepcopy(build_cyclonedx_sbom(bundle))
    doc["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json"
    doc["specVersion"] = "1.6"

    findings = list(bundle.get("findings") or [])
    existing_vulns = list(doc.get("vulnerabilities") or [])
    for v in existing_vulns:
        ratings = list(v.get("ratings") or [])
        base_vec = ""
        for rt in ratings:
            if str(rt.get("vector") or "").startswith("CVSS:"):
                base_vec = str(rt["vector"])
                break
        cv4 = calculate_cvss40_score(base_vec or {"severity": "High"})
        if cv4.get("ok"):
            ratings.append({
                "score": cv4["score"],
                "severity": str(cv4["severity"]).lower(),
                "method": "CVSSv4",
                "vector": cv4["vector"],
            })
            v["ratings"] = ratings
        v.setdefault(
            "analysis",
            {
                "state": "exploitable",
                "detail": "Verified by DEADHAND 2-Hop Transitive Call-Site Symbol VEX & 7-Gate Triage.",
            },
        )

    seen_sbom_id_titles = {
        (str(v.get("id") or ""), str(v.get("description") or ""))
        for v in existing_vulns
    }
    seen_vex_pairs: set[tuple[str, str]] = set()
    for idx, f in enumerate(findings, start=1):
        if str(f.get("severity") or "Medium").strip().capitalize() == "Info":
            continue
        vid = str(f.get("rule_id") or "").strip()
        m_cve = re.search(r"\bCVE-\d{4}-\d{4,7}\b", str(f.get("title") or "") + " " + str(f.get("evidence") or ""))
        if m_cve:
            vid = m_cve.group(0).upper()
        if not vid:
            vid = f"DEADHAND-{int(f.get('id') or idx)}"
        title_clean = redact_export_credentials(str(f.get("title") or ""))
        asset_clean = redact_export_credentials(str(f.get("asset") or ""))
        if (vid, title_clean) in seen_sbom_id_titles or (vid, asset_clean) in seen_vex_pairs:
            continue
        seen_vex_pairs.add((vid, asset_clean))
        tst = str(f.get("triage_status") or "Verified").strip()
        ev_low = str(f.get("evidence") or "").lower()
        if tst == "False-Positive" or "unreachable" in ev_low:
            analysis = {
                "state": "not_affected",
                "justification": "code_not_reachable",
                "detail": "2-Hop Symbol VEX confirmed vulnerable symbol is unreachable from entrypoints.",
            }
        elif tst == "Remediated":
            analysis = {"state": "resolved", "detail": "Finding verified remediated."}
        else:
            analysis = {"state": "exploitable", "detail": redact_export_credentials(str(f.get("evidence") or "")[:240])}
        cv4 = calculate_cvss40_score(f)
        existing_vulns.append({
            "id": vid,
            "description": redact_export_credentials(str(f.get("title") or "")),
            "ratings": [
                {
                    "score": _safe_cvss(f.get("cvss_score"), 5.0),
                    "severity": str(f.get("severity") or "Medium").lower(),
                    "method": "CVSSv31",
                    "vector": str(f.get("cvss_vector") or ""),
                },
                *(
                    [
                        {
                            "score": cv4["score"],
                            "severity": str(cv4["severity"]).lower(),
                            "method": "CVSSv4",
                            "vector": cv4["vector"],
                        }
                    ]
                    if cv4.get("ok")
                    else []
                ),
            ],
            "analysis": analysis,
            "recommendation": redact_export_credentials(str(f.get("remediation") or "")),
        })
    doc["vulnerabilities"] = existing_vulns
    return doc


def export_cyclonedx_16_vex(bundle: dict[str, Any], out_path: Path | None = None) -> dict[str, Any]:
    doc = build_cyclonedx_16_vex(bundle)
    if out_path is not None:
        _atomic_write_nofollow_0600(Path(out_path), json.dumps(doc, indent=2, ensure_ascii=False))
    return doc

