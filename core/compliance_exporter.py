"""SPECTRE Enterprise Compliance Exporter (OASIS SARIF 2.1.0 & CycloneDX 1.5 SBOM)."""
from __future__ import annotations

import hashlib
import html
import json
import math
import re
from pathlib import Path
from typing import Any

from core.advisory_kb import extract_cpe_inventory
from core.native_bridge import (
    fast_cvss31_score,
    fast_rust_compute_chokepoints,
    fast_rust_score_cis_benchmark,
    fast_rust_triage_brocards_score,
)

_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _xml_clean(val: object, max_len: int = 0) -> str:
    s = _XML_CTRL_RE.sub("", str(val or ""))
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
    raw_blob = f"{finding.get('evidence') or ''}\n{finding.get('root_cause') or ''}"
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
        if f.get("triage_status") not in ("False-Positive", "Remediated")
        and str(f.get("severity") or "Medium").strip().capitalize() != "Info"
    ]
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    sev_to_level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}

    for f in findings:
        sev = str(f.get("severity") or "Medium").strip().capitalize()
        cwe = str(f.get("cwe") or "CWE-200")
        title = str(f.get("title") or "Security Finding")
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
                "fullDescription": {"text": str(f.get("root_cause") or title)},
                "help": {"text": str(f.get("remediation") or "")},
                "properties": {
                    "tags": [cwe, str(f.get("owasp") or ""), str(f.get("category") or "")],
                    "security-severity": str(f.get("cvss_score") or 5.0),
                },
            }
        asset = str(f.get("asset") or "target").strip()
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
        norm_ev_fp = re.sub(r"\bLine\s+\d+:\s*", "", str(f.get("evidence") or "")).strip()[:200]
        line_fp = hashlib.sha256(
            f"{rule_id}\n{canon_uri}\n{norm_ev_fp}".encode("utf-8", errors="ignore")
        ).hexdigest()[:32]
        res_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": sev_to_level.get(sev, "warning"),
            "message": {"text": f"{title} | Evidence: {f.get('evidence', '')}"},
            "locations": [{"physicalLocation": phys_loc}],
            "partialFingerprints": {
                "primaryLocationLineHash": f"{line_fp}:1" if parsed_line >= 1 else f"{rule_asset_fp}:1",
                "spectreRuleAssetHash/v1": rule_asset_fp,
            },
            "properties": {
                "cvss": f.get("cvss_score"),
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
                    "name": "SPECTRE Hybrid Security Studio",
                    "version": "23.0.0",
                    "informationUri": "https://github.com/AmaQi701/spectre-recon",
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
        pf = Path(out_path)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding="utf-8")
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
        ev = str(f.get("evidence") or "")
        title = str(f.get("title") or "")
        sev_low = sev.lower()
        cvss = float(f.get("cvss_score") or 5.0)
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
                        "detail": f"Verified import and call-site symbol reachability in application source code via SPECTRE Rust VEX engine{imp_hint}.",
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

    root_app_lbl = str(proj.get("primary_target") or proj.get("name") or "target")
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
    elif cwe in ("CWE-639", "CWE-862", "CWE-863", "CWE-284", "CWE-285", "CWE-269", "CWE-1385", "CWE-346", "CWE-644", "CWE-693", "CWE-749", "CWE-942") or any(
        k in cat for k in ("bola", "access control", "authorization", "websocket", "cors")
    ):
        api_ctrl = "API1:2023 - Broken Object Level Authorization" if "bola" in cat or cwe == "CWE-639" else "API5:2023 - Broken Function Level Authorization"
        pci = "PCI-DSS v4.0 Req 6.2.4 & Req 7.2.2 (Access Control)"
        iso = "ISO/IEC 27001:2022 A.8.3 (Information Access Restriction)"
        nist = "NIST CSF 2.0 PR.AA-05 (Access Permissions & Authorization)"
        soc2 = "SOC 2 CC6.1 & CC6.3 (Logical Access Authorization)"
        mitre = "MITRE ATT&CK v15 T1078 / T1190 (Privilege & Access Abuse)"
    elif cwe in ("CWE-287", "CWE-306", "CWE-312", "CWE-347", "CWE-352", "CWE-521", "CWE-613", "CWE-614", "CWE-798") or "jwt" in cat or "session" in cat or "cookie" in cat or "oauth2" in cat or re.search(r"\b(?:ai|llm|mcp|rag)\b", cat):
        api_ctrl = "API2:2023 - Broken Authentication"
        pci = "PCI-DSS v4.0 Req 8.3 & Req 6.2.4 (Authentication & Credentials)"
        iso = "ISO/IEC 27001:2022 A.8.5 (Secure Authentication)"
        nist = "NIST CSF 2.0 PR.AA-01 (Identity & Credential Management)"
        soc2 = "SOC 2 CC6.1 (Authentication & Secret Protection)"
        mitre = "MITRE ATT&CK v15 T1552 / T1190 (Unsecured Credentials & Exposed Service)"
    elif cwe in ("CWE-208", "CWE-295", "CWE-298", "CWE-300", "CWE-319", "CWE-326", "CWE-327", "CWE-330", "CWE-345", "CWE-522") or "tls" in cat or "ssl" in cat or "certificate" in cat or "crypt" in cat or "csp" in cat:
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
    elif cwe in ("CWE-79", "CWE-89", "CWE-78", "CWE-77", "CWE-74", "CWE-94", "CWE-1336", "CWE-502", "CWE-601", "CWE-22", "CWE-362", "CWE-915", "CWE-770") or "injection" in cat or "xss" in cat or "redirect" in cat or "prompt" in cat:
        api_ctrl = "API3:2023 - Broken Object Property Level Authorization" if cwe == "CWE-915" else ("API4:2023 - Unrestricted Resource Consumption" if cwe == "CWE-770" else "API8:2023 - Security Misconfiguration / Input Validation")
        pci = "PCI-DSS v4.0 Req 6.2.4 (Injection, Concurrency & Schema Integrity)"
        iso = "ISO/IEC 27001:2022 A.8.28 (Secure Coding)"
        nist = "NIST CSF 2.0 PR.PS-05 (Secure Software Development)"
        soc2 = "SOC 2 CC8.1 & CC7.1 (Change & Input Integrity)"
        mitre = "MITRE ATT&CK v15 T1190 / T1059 (Exploit Public-Facing App & Execution)"
    elif cwe == "CWE-918" or "ssrf" in cat:
        api_ctrl = "API7:2023 - Server Side Request Forgery"
        pci = "PCI-DSS v4.0 Req 6.4.1 (Public Web App SSRF Protection)"
        iso = "ISO/IEC 27001:2022 A.8.20 (Networks Security)"
        nist = "NIST CSF 2.0 PR.IR-01 (Network Boundary Protection)"
        soc2 = "SOC 2 CC6.6 (External Network Boundary Controls)"
        mitre = "MITRE ATT&CK v15 T1090 / T1552.005 (Cloud Instance Metadata & Proxy)"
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
    elif "windows msrc" in cat or "network os psirt" in cat or cwe in ("CWE-190", "CWE-416", "CWE-787", "CWE-122"):
        api_ctrl = "API9:2023 - Improper Inventory Management & OS/Firmware Patch Posture"
        pci = "PCI-DSS v4.0 Req 6.3.3 & Req 2.2 (Critical OS & Network Infrastructure Patching)"
        iso = "ISO/IEC 27001:2022 A.8.8 (Management of Technical Vulnerabilities)"
        nist = "NIST CSF 2.0 ID.RA-01 & PR.PS-02 (Software & Firmware Maintenance)"
        soc2 = "SOC 2 CC7.1 & CC8.1 (Enterprise OS & Perimeter Patch Lifecycle)"
        mitre = "MITRE ATT&CK v15 T1190 / T1068 (Exploit Public-Facing Perimeter & Privilege Escalation)"
    elif "cis windows" in cat or "cis network os" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (CIS Enterprise Hardening Baseline)"
        pci = "PCI-DSS v4.0 Req 2.2.1 & Req 8.3 (System & Network Device Hardening Standards)"
        iso = "ISO/IEC 27001:2022 A.8.9 & A.8.20 (Configuration & Network Security Management)"
        nist = "NIST CSF 2.0 PR.PS-01 (Configuration Management Baseline)"
        soc2 = "SOC 2 CC6.1 & CC7.1 (System & Perimeter Hardening Controls)"
        mitre = "MITRE ATT&CK v15 T1021 / T1557 (Remote Services & Management Plane Hardening)"
    elif "ot / ics protocol" in cat or "enterprise printer" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (OT/ICS & Enterprise IoT Segmentation)"
        pci = "PCI-DSS v4.0 Req 1.3.1 & Req 2.2.4 (OT/IoT Network Segmentation & Device Hardening)"
        iso = "ISO/IEC 27001:2022 A.8.20 & A.8.22 (Segregation of Networks & OT Asset Controls)"
        nist = "NIST CSF 2.0 PR.IR-01 & ID.AM-01 (OT/IoT Network Segmentation & Asset Inventory)"
        soc2 = "SOC 2 CC6.6 & CC6.1 (OT DMZ Boundary & Unauthenticated Device Isolation)"
        mitre = "MITRE ATT&CK v15 T0846 / T0886 / T1190 (ICS/OT Remote System Discovery & Perimeter Service)"
    elif "devsecops" in cat or "container registry" in cat:
        api_ctrl = "API9:2023 - Improper Inventory Management & Control Plane Hardening"
        pci = "PCI-DSS v4.0 Req 6.3.3 & Req 2.2 (Enterprise Platform Patch & Posture Baseline)"
        iso = "ISO/IEC 27001:2022 A.8.8 & A.8.9 (Technical Vulnerability & Configuration Management)"
        nist = "NIST CSF 2.0 ID.RA-01 & PR.PS-01 (Platform Version & Posture Verification)"
        soc2 = "SOC 2 CC7.1 & CC6.1 (Platform Patching & Diagnostic Surface Restriction)"
        mitre = "MITRE ATT&CK v15 T1190 / T1592.002 (Exploit Public-Facing App & Software Version Discovery)"
    elif cwe == "CWE-525" or "cache key" in cat or "cache configuration" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (Shared Web Cache & Vary Key Hygiene)"
        pci = "PCI-DSS v4.0 Req 6.4.1 & Req 2.2.4 (CDN/Proxy Cache Key & Header Isolation)"
        iso = "ISO/IEC 27001:2022 A.8.20 & A.8.9 (Network Proxy & Cache Configuration)"
        nist = "NIST CSF 2.0 PR.PS-01 & PR.IR-01 (Cache Boundary & Header Key Integrity)"
        soc2 = "SOC 2 CC6.6 & CC7.1 (Shared Cache Isolation & Header Controls)"
        mitre = "MITRE ATT&CK v15 T1190 / T1557 (Public-Facing Cache Discrepancy & Delivery Manipulation)"
    elif cwe == "CWE-444" or "framing" in cat or "desync" in cat:
        api_ctrl = "API8:2023 - Security Misconfiguration (HTTP RFC 9112 Framing)"
        pci = "PCI-DSS v4.0 Req 6.4.1 & Req 2.2 (Reverse Proxy Protocol Hygiene)"
        iso = "ISO/IEC 27001:2022 A.8.20 (Networks Security)"
        nist = "NIST CSF 2.0 PR.IR-01 (Protocol & Proxy Boundary Integrity)"
        soc2 = "SOC 2 CC6.6 (Gateway Boundary Framing Enforcement)"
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
    f_list = [
        {
            "title": str(f.get("title") or ""),
            "category": str(f.get("category") or ""),
            "severity": str(f.get("severity") or "Medium"),
            "cwe": str(f.get("cwe") or ""),
            "asset": str(f.get("asset") or ""),
            "triage_status": str(f.get("triage_status") or "Open"),
        }
        for f in (bundle.get("findings") or [])
        if isinstance(f, dict)
    ]
    p_list = [
        {
            "host": str(p.get("host") or ""),
            "port": int(p.get("port") or 0),
            "protocol": str(p.get("protocol") or "tcp"),
            "service": str(p.get("service") or ""),
        }
        for p in (bundle.get("ports") or [])
        if isinstance(p, dict) and int(p.get("port") or 0) > 0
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
            "cvss": f.get("cvss_score"),
            "title": f.get("title"),
            "cwe": f.get("cwe"),
            "asset": f.get("asset"),
        }
        for fw_key, ctrl_name in mapped.items():
            by_framework[fw_key].setdefault(ctrl_name, []).append(entry)

    posture_score = max(0, int(round(100.0 - min(95.0, penalty))))
    chokepoints = fast_rust_compute_chokepoints(bundle.get("bug_chains") or [])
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
    target_nm = html.escape(str(proj.get("primary_target") or proj.get("name") or "target"), quote=True)
    findings = [
        f for f in bundle.get("findings", [])
        if f.get("triage_status") not in ("False-Positive", "Remediated")
        and str(f.get("severity") or "Medium").strip().capitalize() != "Info"
    ]
    fail_sevs = {"Critical", "High", "Medium"}
    failures_n = sum(1 for f in findings if str(f.get("severity") or "Medium").strip().capitalize() in fail_sevs)
    tests_n = max(1, len(findings))
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites name="SPECTRE Enterprise Security Gate" tests="{tests_n}" failures="{failures_n}">',
        f'  <testsuite name="{target_nm}" tests="{tests_n}" failures="{failures_n}">',
    ]
    if not findings:
        lines.append('    <testcase classname="spectre.baseline" name="Zero Verified Vulnerabilities"/>')
    else:
        for f in findings:
            sev = _xml_clean(str(f.get("severity") or "Medium").strip().capitalize())
            cwe = _xml_clean(f.get("cwe") or "CWE-200")
            title = _xml_clean(f.get("title") or "Finding")
            asset = _xml_clean(f.get("asset") or "")
            ev = _xml_clean(f.get("evidence") or "", 400)
            rem = _xml_clean(f.get("remediation") or "", 300)
            lines.append(f'    <testcase classname="spectre.{cwe}" name="[{sev}] {title}">')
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
        pf = Path(out_path)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text(json.dumps(cdx_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return cdx_doc


def export_compliance_suite(bundle: dict[str, Any], out_dir: Path, project_id: int) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif_p = out_dir / f"project_{project_id}_findings.sarif.json"
    sbom_p = out_dir / f"project_{project_id}_sbom.cdx.json"
    spdx_p = out_dir / f"project_{project_id}_sbom.spdx.json"
    junit_p = out_dir / f"project_{project_id}_junit.xml"
    comp_p = out_dir / f"project_{project_id}_compliance_matrix.json"
    export_sarif_210(bundle, sarif_p)
    export_cyclonedx_15_vex(bundle, sbom_p)
    export_spdx_23_sbom(bundle, spdx_p)
    junit_p.write_text(build_junit_xml(bundle), encoding="utf-8")
    comp_p.write_text(json.dumps(build_compliance_matrix(bundle), indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "sarif_json": str(sarif_p),
        "cyclonedx_sbom_json": str(sbom_p),
        "spdx_sbom_json": str(spdx_p),
        "junit_xml": str(junit_p),
        "compliance_matrix_json": str(comp_p),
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
    root_name = str(proj.get("primary_target") or proj.get("name") or "spectre-target").strip() or "spectre-target"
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

    drv_ver = "23.0.0"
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
        "name": f"SPECTRE-SBOM-{root_name}",
        "documentNamespace": f"https://spectre.local/spdxdocs/{re.sub(r'[^A-Za-z0-9._-]+', '-', root_name)}-{ns_hash}",
        "creationInfo": {
            "created": created_iso,
            "creators": [
                f"Tool: SPECTRE-{drv_ver}",
                "Organization: SPECTRE Defensive AppSec Studio",
            ],
            "licenseListVersion": "3.24",
        },
        "packages": packages,
        "relationships": relationships,
    }


def export_spdx_23_sbom(bundle: dict[str, Any], out_path: str | Path | None = None) -> dict[str, Any]:
    doc = build_spdx_23_sbom(bundle)
    if out_path is not None:
        pf = Path(out_path)
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return doc


def ingest_external_sarif_report(
    sarif_path: str | Path,
    db: Any,
    project_id: int,
) -> dict[str, int]:
    """Ingests Semgrep/CodeQL/Trivy OASIS SARIF 2.1.0 findings via the 7-Gate Refuting Triage Pipeline."""
    from core.native_bridge import fast_rust_refute_triage_7gate

    pf = Path(sarif_path)
    if not pf.is_file() or pf.stat().st_size > (64 * 1024 * 1024):
        return {"ingested": 0, "refuted": 0}
    try:
        doc = json.loads(pf.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return {"ingested": 0, "refuted": 0}

    level_to_sev = {"error": ("High", 8.1), "warning": ("Medium", 5.8), "note": ("Low", 3.5)}
    ingested = 0
    refuted = 0
    for run in (doc.get("runs") or []):
        if not isinstance(run, dict):
            continue
        drv = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(drv.get("name") or "SARIF-Tool").strip()[:36]
        rule_lookup: dict[str, dict[str, Any]] = {}
        for r_item in (drv.get("rules") or []):
            if isinstance(r_item, dict) and r_item.get("id"):
                rule_lookup[str(r_item["id"])] = r_item

        for res in (run.get("results") or []):
            if not isinstance(res, dict):
                continue
            rid = str(res.get("ruleId") or "EXTERNAL-RULE")
            r_meta = rule_lookup.get(rid) or {}
            lvl = str(res.get("level") or "warning").lower()
            sev, cvss = level_to_sev.get(lvl, ("Medium", 5.8))
            props = {**(r_meta.get("properties") or {}), **(res.get("properties") or {})}
            if str(props.get("security-severity") or "").replace(".", "", 1).isdigit():
                sc_f = float(props["security-severity"])
                cvss = round(min(10.0, max(1.0, sc_f)), 1)
                sev = "Critical" if cvss >= 9.0 else ("High" if cvss >= 7.0 else ("Medium" if cvss >= 4.0 else "Low"))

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

            locs = res.get("locations") or []
            uri = "repo-artifact"
            line_no = 0
            if locs and isinstance(locs[0], dict):
                pl = locs[0].get("physicalLocation") or {}
                uri = str((pl.get("artifactLocation") or {}).get("uri") or "repo-artifact")
                line_no = int((pl.get("region") or {}).get("startLine") or 0)
            asset = f"{uri}:{line_no}" if line_no > 0 else uri
            msg_txt = str((res.get("message") or {}).get("text") or rid).strip()[:300]
            rem_txt = str((r_meta.get("help") or {}).get("text") or "Review finding and apply parameterized/safe API pattern.").strip()[:260]
            if len(rem_txt) < 10:
                rem_txt = "Apply framework-recommended defensive remediation."

            gate = fast_rust_refute_triage_7gate(sev, cwe, asset, msg_txt, rem_txt, qod=85)
            if gate.get("verdict") == "REFUTED_FALSE_POSITIVE":
                refuted += 1
                continue
            adj_qod = int(gate.get("adjusted_qod") or 85)
            db.upsert_finding(
                project_id,
                f"SPECTRE-SAST ({tool_name})",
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


def _cef_escape(val: object) -> str:
    s = str(val or "").replace("\\", "\\\\").replace("|", "\\|")
    return s.replace("\r", " ").replace("\n", " ").strip()


def build_cef_syslog_events(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """Builds ArcSight CEF and RFC 5424 Syslog telemetry events for SIEM ingestion (Splunk/QRadar/Wazuh/Sentinel)."""
    proj = bundle.get("project") or {}
    proj_name = str(proj.get("name") or proj.get("primary_target") or "spectre-project").strip()
    events: list[dict[str, Any]] = []
    for f in bundle.get("findings") or []:
        if str(f.get("triage_status") or "") in ("False-Positive", "Remediated", "Risk-Accepted"):
            continue
        if str(f.get("severity") or "") == "Info":
            continue
        fid = int(f.get("id") or 0)
        rid = str(f.get("rule_id") or f.get("cwe") or f"SPECTRE-{fid}").strip()
        title = str(f.get("title") or "Verified Security Finding").strip()
        sev = str(f.get("severity") or "Medium").strip()
        cvss = float(f.get("cvss_score") or 5.0)
        cwe = str(f.get("cwe") or "CWE-200").strip()
        asset = str(f.get("asset") or proj_name).strip()
        ts_raw = str(f.get("created_at") or "2026-01-01 00:00:00").strip().replace(" ", "T")
        iso_ts = ts_raw if ts_raw.endswith("Z") else (ts_raw + "Z")
        sev_num = max(1, min(10, int(round(cvss))))
        cef_line = (
            f"CEF:0|SPECTRE|EnterpriseAppSec|23.0.0|{_cef_escape(rid)}|{_cef_escape(title)}|{sev_num}|"
            f"dst={_cef_escape(asset)} cs1Label=CWE cs1={_cef_escape(cwe)} "
            f"cs2Label=Project cs2={_cef_escape(proj_name)} cfp1Label=CVSS cfp1={cvss:.1f}"
        )
        sd_title = title.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")[:140]
        rfc5424 = (
            f"<134>1 {iso_ts} spectre-control-plane spectre 1000 ID{fid or 1} "
            f'[spectre@1000 project="{_cef_escape(proj_name)}" severity="{sev}" cwe="{cwe}" cvss="{cvss:.1f}"] '
            f"{sd_title} ({asset})"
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
        if str(f.get("severity") or "") == "Info":
            continue
        sev = str(f.get("severity") or "Medium")
        cwe = str(f.get("cwe") or "CWE-200")
        title = str(f.get("title") or "Security Finding")[:220]
        asset = str(f.get("asset") or "-")
        rem = str(f.get("remediation") or "Apply defensive remediation.")
        ctrl = map_finding_compliance_controls(f)
        body_text = (
            f"Asset: {asset}\nSeverity: {sev} (CVSS {float(f.get('cvss_score') or 0.0):.1f}) | {cwe}\n"
            f"MITRE ATT&CK v15: {ctrl.get('mitre_attack_v15', '-')}\n"
            f"NIST CSF 2.0: {ctrl.get('nist_csf_2', '-')}\n\n"
            f"Evidence:\n{str(f.get('evidence') or '-')[:900]}\n\n"
            f"Remediation:\n{rem[:900]}"
        )
        tickets.append({
            "fields": {
                "project": {"key": pkey},
                "issuetype": {"name": "Bug"},
                "summary": f"[SPECTRE {sev}] {title}",
                "priority": {"name": prio_map.get(sev, "Medium")},
                "labels": ["spectre-appsec", f"sev-{sev.lower()}", cwe.lower()],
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
        sv = str(f.get("severity") or "")
        if sv in sev_counts:
            sev_counts[sv] += 1
    return {
        "project": (bundle.get("project") or {}).get("name") or f"project-{project_id}",
        "project_id": int(project_id),
        "sla_metrics": sla_metrics,
        "open_by_severity": sev_counts,
        "sla_policy_hours": {"CISA_KEV": 48, "Critical": 168, "High": 720, "Medium": 2160, "Low": 4320},
    }


DECLARATIVE_CIS_STIG_PACK_PATH = Path(__file__).resolve().parent.parent / "config" / "cis_stig_declarative_pack.json"


def load_declarative_cis_stig_pack(pack_path: Path | None = None) -> dict[str, Any]:
    """Loads and SHA-256-verifies the 360-control declarative CIS Level-1/2 & DISA STIG pack."""
    pf = pack_path or DECLARATIVE_CIS_STIG_PACK_PATH
    if not pf.is_file():
        return {"ok": False, "error": "pack_not_found", "controls": [], "platforms": []}
    doc = json.loads(pf.read_text(encoding="utf-8"))
    controls = list(doc.get("controls") or [])
    exp_sha = str(doc.get("controls_sha256") or "").strip().lower()
    canon_b = json.dumps(controls, sort_keys=True, separators=(",", ":")).encode("utf-8")
    got_sha = hashlib.sha256(canon_b).hexdigest()
    if exp_sha and got_sha != exp_sha:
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

