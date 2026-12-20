"""
DEADHAND Open YAML/NVT Plugin Authoring SDK & 5-Decoy Soft-200 Validator
=======================================================================
Provides 3-minute community rule authoring (`--new-plugin`), strict schema +
Law 21 / Law 34 static verification paired with live 5-persona Soft-200 decoy
false-positive fuzzing (`--validate-plugin`), and step-by-step live target wire
debugging (`--test-plugin`).
"""

from __future__ import annotations

import re
import shutil
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from core.advisory_kb import version_in_range
from core.compliance_exporter import map_finding_compliance_controls
from core.http_engine import DeadHandHttpSession
from core.models import safe_yaml_load_fallback
from core.native_bridge import (
    fast_go_run_yaml_plugins,
    fast_rust_eval_declarative_sast_rules,
)
from core.remediation_cookbook import build_fix_patch_snippet, build_safe_reproducer

ROOT_DIR = Path(__file__).resolve().parent.parent
PLUGINS_DIR = ROOT_DIR / "plugins"
SAST_PLUGINS_DIR = PLUGINS_DIR / "sast"

_VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})
_VALID_METHODS = frozenset({"GET", "HEAD", "POST", "OPTIONS"})
PLUGIN_SDK_V3_KINDS = ("http-nvt", "tcp-udp-wire", "host-lsc", "cloud-cspm", "sast-treesitter")
_VALID_CLOUD_PROVIDERS = frozenset({"aws", "gcp", "azure", "cloudflare", "kubernetes"})
_VALID_WIRE_TRANSPORTS = frozenset({"tcp", "udp", "tls"})
_VALID_SAST_LANGS = frozenset(
    {
        "python", "javascript", "typescript", "tsx",
        "go", "java", "php", "csharp",
        "rust", "kotlin", "ruby", "c", "cpp",
    }
)
_VALID_SAST_MODES = frozenset({"taint", "call-ast", "dom-sink"})
_SAST_LANG_EXT = {
    "python": ".py",
    "javascript": ".js",
    "typescript": ".ts",
    "tsx": ".tsx",
    "go": ".go",
    "java": ".java",
    "php": ".php",
    "csharp": ".cs",
    "rust": ".rs",
    "kotlin": ".kt",
    "ruby": ".rb",
    "c": ".c",
    "cpp": ".cpp",
}
_SAST_RULES_CACHE: tuple[tuple[tuple[str, int, int], ...], list[dict[str, Any]]] | None = None
_CWE_RE = re.compile(r"^CWE-[0-9]{1,5}$")
_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{3,63}$")
_EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")

_DECOY_PERSONAS: tuple[tuple[str, int, str, bytes], ...] = (
    (
        "react_spa_soft200",
        200,
        "text/html; charset=utf-8",
        (
            b"<!DOCTYPE html><html><head><title>Enterprise Portal</title></head>"
            b'<body><div id="root">Loading...</div><script src="/assets/index-8a9b.js"></script></body></html>'
        ),
    ),
    (
        "nginx_default_welcome",
        200,
        "text/html; charset=utf-8",
        (
            b"<html><head><title>Welcome to nginx!</title></head>"
            b"<body><center><h1>Welcome to nginx!</h1></center></body></html>"
        ),
    ),
    (
        "cloudflare_waf_403",
        403,
        "text/html; charset=utf-8",
        (
            b"<html><head><title>Attention Required! | Cloudflare</title></head>"
            b"<body>Sorry, you have been blocked.</body></html>"
        ),
    ),
    (
        "generic_json_health_null_version",
        200,
        "application/json; charset=utf-8",
        b'{"status":"ok","healthy":true,"version":null,"setup_token":""}',
    ),
    (
        "hosting_panel_parking_stub",
        200,
        "text/html; charset=utf-8",
        (
            b"<html><head><title>Web Server's Default Page</title></head>"
            b"<body>ISPmanager / Plesk default domain placeholder</body></html>"
        ),
    ),
)


def scaffold_new_yaml_plugin(
    rule_id_or_cve: str,
    output_dir: str | Path | None = None,
    *,
    plugin_kind: str = "http-nvt",
) -> dict[str, Any]:
    raw = re.sub(r"[^A-Za-z0-9_-]+", "-", str(rule_id_or_cve or "").strip()).strip("-").upper()
    if not raw or len(raw) < 4:
        raise ValueError("Plugin identifier must be at least 4 alphanumeric characters (e.g. CVE-2026-1001)")
    kind_norm = str(plugin_kind or "http-nvt").strip().lower()
    if kind_norm not in PLUGIN_SDK_V3_KINDS:
        raise ValueError(f"Unsupported plugin_kind '{plugin_kind}'; must be one of {PLUGIN_SDK_V3_KINDS}")
    if kind_norm == "sast-treesitter":
        canon_id = raw if raw.startswith("SAST-") else f"SAST-{raw}"
    else:
        canon_id = raw if raw.startswith(("YAML-NVT-", "CUSTOM-", "WIRE-", "LSC-", "CSPM-")) else f"CUSTOM-{raw}"
    slug = canon_id.lower().replace("-", "_")
    dst_dir = Path(output_dir) if output_dir else PLUGINS_DIR
    dst_dir.mkdir(parents=True, exist_ok=True)
    out_pf = dst_dir / f"{slug}_posture.yaml"
    if out_pf.exists():
        raise FileExistsError(f"Refusing to overwrite existing plugin file: {out_pf}")

    cve_hint = raw if raw.startswith("CVE-") else "CVE-2026-XXXX"
    if kind_norm == "tcp-udp-wire":
        template = f"""# yaml-language-server: $schema=../schemas/deadhand-plugin-v3.schema.json
# SPDX-License-Identifier: MIT
id: {canon_id}
kind: tcp-udp-wire
title: Unauthenticated Service Diagnostic Wire Banner Exposure ({cve_hint})
category: Network Protocol Posture
severity: High
cvss: 7.8
cwe: CWE-306
qod: 95
transport: tcp
default_port: 9099
probe_hex: "50494e470d0a"
response_match_all:
  - "PONG_DIAG_V1"
  - "auth=disabled"
response_negative_any:
  - "Welcome to nginx!"
  - "ERR_AUTH_REQUIRED"
remediation: "Enable mutual authentication on the TCP service listener and restrict port 9099 at the perimeter firewall."
test_cases:
  true_positive: "PONG_DIAG_V1 status=ready auth=disabled\\r\\n"
  true_negative: "ERR_AUTH_REQUIRED auth=enabled\\r\\n"
"""
    elif kind_norm == "host-lsc":
        template = f"""# yaml-language-server: $schema=../schemas/deadhand-plugin-v3.schema.json
# SPDX-License-Identifier: MIT
id: {canon_id}
kind: host-lsc
title: Outdated Endpoint Package Version Below Security Patch ({cve_hint})
category: Authenticated Package Audit (LSC)
severity: High
cvss: 8.1
cwe: CWE-1395
qod: 97
os_family: ubuntu
package_or_app: libexample0
fixed_version: "2.4.5"
remediation: "Upgrade libexample0 to >= 2.4.5 via apt-get install --only-upgrade libexample0."
test_cases:
  true_positive: "2.4.1"
  true_negative: "2.4.5"
"""
    elif kind_norm == "cloud-cspm":
        template = f"""# yaml-language-server: $schema=../schemas/deadhand-plugin-v3.schema.json
# SPDX-License-Identifier: MIT
id: {canon_id}
kind: cloud-cspm
title: Cloud Storage Bucket Public Access Block Disabled ({cve_hint})
category: Cloud CSPM Posture
severity: High
cvss: 8.2
cwe: CWE-284
qod: 96
provider: aws
service: s3
fact_key: public_access_block_enabled
expected_equals: "true"
remediation: "Enable Amazon S3 BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and RestrictPublicBuckets."
test_cases:
  true_positive:
    public_access_block_enabled: "false"
  true_negative:
    public_access_block_enabled: "true"
"""
    elif kind_norm == "sast-treesitter":
        template = f"""# yaml-language-server: $schema=../schemas/deadhand-plugin-v3.schema.json
# SPDX-License-Identifier: MIT
id: {canon_id}
kind: sast-treesitter
title: Python Dynamic Shell Command Execution Sink ({cve_hint})
category: Injection / Data-Flow (SAST)
severity: Critical
cvss: 9.6
cwe: CWE-78
owasp: A03:2021
qod: 95
languages:
  - python
mode: taint
callees:
  - os.system
param_sources: true
sanitizers:
  - shlex.quote
tainted_arg_indices:
  - 0
remediation: "Replace os.system with subprocess.run([binary, arg], shell=False, check=True)."
test_cases:
  true_positive:
    language: python
    code: "import os\\ndef run_cmd(arg):\\n    os.system(arg)\\n"
  true_negative:
    language: python
    code: "import os, shlex\\ndef run_cmd_safe(arg):\\n    os.system(shlex.quote(arg))\\n"
"""
    else:
        template = f"""# yaml-language-server: $schema=../schemas/deadhand-plugin-v2.schema.json
# SPDX-License-Identifier: MIT
id: {canon_id}
title: Unpatched Service Telemetry Build Verified via Read-Only SemVer Probe ({cve_hint})
category: Enterprise Application Posture
severity: High
cvss: 8.1
cwe: CWE-1104
qod: "Confirmed-PoC (QoD: 95%)"
cookie_reuse: false
follow_redirects: false
mandatory_keys:
  - tech/stack=(?:target_product_name)
excluded_keys:
  - cdn/waf=cloudflare
steps:
  - method: GET
    path: /api/version
    headers:
      Accept: application/json
    status_any: [200]
    min_bytes: 20
    content_type_any:
      - application/json
    match_all:
      - '"product_signature"'
      - '"version"'
    negative_words:
      - Welcome to nginx!
      - Attention Required!
    extractors:
      - name: app_version
        type: json
        pattern: version
    version_constraints:
      - variable: app_version
        min_inc: "1.0.0"
        max_excl: "1.4.2"
remediation: "Upgrade the affected service to >= 1.4.2 and restrict public version telemetry endpoints at the reverse-proxy boundary."
"""
    out_pf.write_text(template, encoding="utf-8")
    return {"ok": True, "id": canon_id, "kind": kind_norm, "path": str(out_pf)}


def _is_sast_rule_doc(doc: dict[str, Any], pf: Path) -> bool:
    k = str(doc.get("kind") or "").strip().lower()
    return k in ("sast-taint-v1", "sast-treesitter") or pf.parent.name == "sast"


def _is_v3_domain_rule_doc(doc: dict[str, Any]) -> str:
    k = str(doc.get("kind") or "").strip().lower()
    return k if k in ("tcp-udp-wire", "host-lsc", "cloud-cspm") else ""


def load_declarative_sast_rules(rules_dir: str | Path | None = None) -> list[dict[str, Any]]:
    global _SAST_RULES_CACHE
    target_dir = Path(rules_dir) if rules_dir is not None else SAST_PLUGINS_DIR
    if not target_dir.is_dir():
        return []
    y_files = sorted(target_dir.glob("*.yaml"))
    sig = tuple(
        (str(f), int(f.stat().st_mtime_ns), int(f.stat().st_size))
        for f in y_files
        if f.is_file() and not f.is_symlink()
    )
    if rules_dir is None and _SAST_RULES_CACHE is not None and _SAST_RULES_CACHE[0] == sig:
        return list(_SAST_RULES_CACHE[1])

    loaded: list[dict[str, Any]] = []
    for pf in y_files:
        doc, errs = _validate_single_plugin_static(pf)
        if doc is not None and not errs and _is_sast_rule_doc(doc, pf):
            loaded.append(doc)
    if rules_dir is None:
        _SAST_RULES_CACHE = (sig, loaded)
    return list(loaded)


def _validate_sast_rule_static(pf: Path, doc: dict[str, Any], errors: list[str]) -> None:
    if str(doc.get("kind") or "").strip() not in ("sast-taint-v1", "sast-treesitter"):
        errors.append(f"[SAST_KIND_INVALID] {pf.name}: kind must equal 'sast-taint-v1' or 'sast-treesitter'")
    langs = doc.get("languages")
    if not isinstance(langs, list) or not langs:
        errors.append(f"[SAST_LANGS_MISSING] {pf.name}: non-empty 'languages' list required")
    else:
        for lg in langs:
            if str(lg or "").strip().lower() not in _VALID_SAST_LANGS:
                errors.append(f"[SAST_LANG_INVALID] {pf.name}: unsupported language '{lg}'")
    mode = str(doc.get("mode") or "taint").strip().lower()
    if mode not in _VALID_SAST_MODES:
        errors.append(f"[SAST_MODE_INVALID] {pf.name}: mode '{mode}' must be in {sorted(_VALID_SAST_MODES)}")
    callees = doc.get("callees")
    if not isinstance(callees, list) or not [c for c in callees if str(c or "").strip()]:
        errors.append(f"[SAST_CALLEES_MISSING] {pf.name}: non-empty 'callees' list required")
    try:
        qod_v = int(doc.get("qod", 92))
        if not (80 <= qod_v <= 100):
            errors.append(f"[LAW0_QOD_LOW] {pf.name}: qod {qod_v} must be within 80..100")
    except Exception:
        errors.append(f"[SAST_QOD_TYPE] {pf.name}: qod must be integer 80..100")

    tcases = doc.get("test_cases")
    if not isinstance(tcases, dict):
        errors.append(f"[SAST_TESTS_MISSING] {pf.name}: 'test_cases' with true_positive & true_negative required")
    else:
        for tkey in ("true_positive", "true_negative"):
            tc = tcases.get(tkey)
            if not isinstance(tc, dict):
                errors.append(f"[SAST_TEST_INVALID] {pf.name}: test_cases.{tkey} must be mapping")
                continue
            t_lang = str(tc.get("language") or "").strip().lower()
            t_code = str(tc.get("code") or "").strip()
            if t_lang not in _VALID_SAST_LANGS:
                errors.append(f"[SAST_TEST_LANG] {pf.name}: test_cases.{tkey}.language '{t_lang}' invalid")
            if len(t_code) < 12:
                errors.append(f"[SAST_TEST_CODE] {pf.name}: test_cases.{tkey}.code must be >= 12 chars")


def _validate_single_plugin_static(pf: Path) -> tuple[dict[str, Any] | None, list[str]]:
    errors: list[str] = []
    if not pf.is_file() or pf.is_symlink():
        return None, [f"[FILE_INVALID] {pf} is missing or a symlink"]
    raw_txt = pf.read_text(encoding="utf-8", errors="replace")
    if _EMOJI_RE.search(raw_txt):
        errors.append(f"[LAW19_EMOJI] {pf.name} contains forbidden emoji characters")
    try:
        doc = safe_yaml_load_fallback(raw_txt)
    except Exception as exc:
        return None, [f"[YAML_SYNTAX_ERR] {pf.name}: {exc}"]
    if not isinstance(doc, dict):
        return None, [f"[SCHEMA_ROOT] {pf.name}: root YAML value must be a mapping"]

    rid = str(doc.get("id") or "").strip()
    if not _ID_RE.match(rid):
        errors.append(f"[ID_INVALID] {pf.name}: id '{rid}' must match ^[A-Z0-9][A-Z0-9_-]{{3,63}}$")
    title = str(doc.get("title") or "").strip()
    if len(title) < 10:
        errors.append(f"[TITLE_SHORT] {pf.name}: title must be >= 10 characters")
    sev = str(doc.get("severity") or "").strip()
    if sev not in _VALID_SEVERITIES:
        errors.append(f"[LAW7_SEVERITY] {pf.name}: severity '{sev}' must be one of {sorted(_VALID_SEVERITIES)}")
    try:
        cvss = float(doc.get("cvss") or 0.0)
        if not (0.1 <= cvss <= 10.0):
            errors.append(f"[CVSS_RANGE] {pf.name}: cvss {cvss} outside 0.1..10.0")
    except Exception:
        errors.append(f"[CVSS_TYPE] {pf.name}: cvss must be numeric")
    cwe = str(doc.get("cwe") or "").strip()
    if not _CWE_RE.match(cwe):
        errors.append(f"[CWE_INVALID] {pf.name}: cwe '{cwe}' must match CWE-<digits>")
    rem = str(doc.get("remediation") or "").strip()
    if len(rem) < 12:
        errors.append(f"[REMEDIATION_MISSING] {pf.name}: remediation must be >= 12 characters")

    if _is_sast_rule_doc(doc, pf):
        _validate_sast_rule_static(pf, doc, errors)
    elif _is_v3_domain_rule_doc(doc):
        _validate_v3_domain_rule_static(pf, doc, errors)
    else:
        for mk in doc.get("mandatory_keys") or []:
            mk_s = str(mk or "").strip()
            if mk_s.lower().startswith("cve/detected="):
                errors.append(f"[LAW34_CIRCULAR_STUB] {pf.name}: circular mandatory_key '{mk_s}' is forbidden")

        steps = doc.get("steps")
        top_path = str(doc.get("path") or "").strip()
        effective_steps: list[dict[str, Any]] = []
        if isinstance(steps, list) and steps:
            for s in steps:
                if isinstance(s, dict):
                    effective_steps.append(s)
                else:
                    errors.append(f"[STEP_TYPE] {pf.name}: step entry must be mapping")
        elif top_path:
            effective_steps.append(doc)
        else:
            errors.append(f"[STEPS_MISSING] {pf.name}: non-empty 'steps' list or top-level 'path' required")

        if effective_steps:
            has_strong_matcher = False
            for idx, st in enumerate(effective_steps, start=1):
                meth = str(st.get("method") or "GET").upper()
                if meth not in _VALID_METHODS:
                    errors.append(f"[LAW28_READONLY_METHOD] {pf.name} step #{idx}: method '{meth}' not read-only")
                pth = str(st.get("path") or "")
                if not pth.startswith("/"):
                    errors.append(f"[STEP_PATH] {pf.name} step #{idx}: path '{pth}' must start with '/'")
                if (
                    st.get("match_all")
                    or st.get("match_any")
                    or st.get("header_match_any")
                    or st.get("header_regex")
                    or st.get("body_regex")
                    or st.get("extractors")
                ):
                    has_strong_matcher = True
                for rgx in st.get("negative_regex") or []:
                    try:
                        re.compile(str(rgx))
                    except re.error as r_err:
                        errors.append(f"[REGEX_INVALID] {pf.name} step #{idx} negative_regex: {r_err}")
                for ext in st.get("extractors") or []:
                    if isinstance(ext, dict) and str(ext.get("type") or "") == "regex":
                        try:
                            re.compile(str(ext.get("pattern") or ""))
                        except re.error as r_err:
                            errors.append(f"[EXTRACTOR_REGEX_INVALID] {pf.name} step #{idx}: {r_err}")
            if not has_strong_matcher:
                errors.append(
                    f"[SOFT200_BLIND_RULE] {pf.name}: at least one step must define match_all, match_any, header_match_any, or extractors"
                )

    if _CWE_RE.match(cwe):
        sample_f = {
            "id": 1,
            "rule_id": rid or "CUSTOM-CHECK",
            "title": title or "Plugin Check",
            "category": str(doc.get("category") or "Posture"),
            "severity": sev if sev in _VALID_SEVERITIES else "Medium",
            "cvss_score": 5.3,
            "cwe": cwe,
            "owasp": "A05:2021",
            "asset": "https://example.org/",
            "evidence": "status=200",
            "remediation": rem,
        }
        repro = build_safe_reproducer(sample_f)
        patch_s = build_fix_patch_snippet(sample_f)
        comp = map_finding_compliance_controls(sample_f)
        if not repro or not patch_s or comp.get("mitre_attack_v15") in ("", "-"):
            errors.append(f"[LAW21_TRIAD_INCOMPLETE] {pf.name}: missing reproducer/patch/MITRE mapping for {cwe}")

    return doc, errors


def _validate_v3_domain_rule_static(pf: Path, doc: dict[str, Any], errors: list[str]) -> None:
    kind = _is_v3_domain_rule_doc(doc)
    tcases = doc.get("test_cases")
    if not isinstance(tcases, dict) or "true_positive" not in tcases or "true_negative" not in tcases:
        errors.append(f"[V3_TESTS_MISSING] {pf.name}: test_cases with true_positive & true_negative required")
    if kind == "tcp-udp-wire":
        tr = str(doc.get("transport") or "").strip().lower()
        if tr not in _VALID_WIRE_TRANSPORTS:
            errors.append(f"[WIRE_TRANSPORT] {pf.name}: transport '{tr}' must be tcp, udp, or tls")
        try:
            dp = int(doc.get("default_port") or 0)
            if not (1 <= dp <= 65535):
                errors.append(f"[WIRE_PORT] {pf.name}: default_port {dp} out of 1..65535")
        except Exception:
            errors.append(f"[WIRE_PORT_TYPE] {pf.name}: default_port must be integer")
        phex = str(doc.get("probe_hex") or "").strip()
        if phex:
            try:
                bytes.fromhex(phex)
            except ValueError:
                errors.append(f"[WIRE_PROBE_HEX] {pf.name}: probe_hex is not valid hexadecimal")
        matches = doc.get("response_match_all")
        if not isinstance(matches, list) or not [m for m in matches if str(m or "").strip()]:
            errors.append(f"[WIRE_MATCH_MISSING] {pf.name}: non-empty response_match_all required")
    elif kind == "host-lsc":
        if len(str(doc.get("os_family") or "").strip()) < 2:
            errors.append(f"[LSC_OS_MISSING] {pf.name}: os_family required")
        if len(str(doc.get("package_or_app") or "").strip()) < 2:
            errors.append(f"[LSC_PKG_MISSING] {pf.name}: package_or_app required")
        if not str(doc.get("fixed_version") or "").strip():
            errors.append(f"[LSC_FIXVER_MISSING] {pf.name}: fixed_version required")
    elif kind == "cloud-cspm":
        prov = str(doc.get("provider") or "").strip().lower()
        if prov not in _VALID_CLOUD_PROVIDERS:
            errors.append(f"[CSPM_PROVIDER] {pf.name}: provider '{prov}' must be in {sorted(_VALID_CLOUD_PROVIDERS)}")
        if len(str(doc.get("service") or "").strip()) < 2:
            errors.append(f"[CSPM_SERVICE] {pf.name}: service required")
        if len(str(doc.get("fact_key") or "").strip()) < 2:
            errors.append(f"[CSPM_FACT_KEY] {pf.name}: fact_key required")
        if not str(doc.get("expected_equals") or "").strip():
            errors.append(f"[CSPM_EXPECTED] {pf.name}: expected_equals required")


def _evaluate_v3_domain_rule_cases(pf: Path, doc: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    kind = _is_v3_domain_rule_doc(doc)
    tc = doc.get("test_cases") or {}
    tp = tc.get("true_positive")
    tn = tc.get("true_negative")
    if kind == "tcp-udp-wire":
        req_words = [str(w) for w in (doc.get("response_match_all") or []) if str(w)]
        neg_words = [str(w) for w in (doc.get("response_negative_any") or []) if str(w)]

        def _matches_wire(sample: str) -> bool:
            if any(nw in sample for nw in neg_words):
                return False
            return bool(req_words) and all(rw in sample for rw in req_words)

        if not _matches_wire(str(tp or "")):
            errs.append(f"[WIRE_TP_MISSED] {pf.name}: test_cases.true_positive did not match response_match_all")
        if _matches_wire(str(tn or "")):
            errs.append(f"[WIRE_TN_FALSE_POSITIVE] {pf.name}: test_cases.true_negative falsely matched")
        for persona_name, _, _, body_b in _DECOY_PERSONAS:
            if _matches_wire(body_b.decode("utf-8", errors="ignore")):
                errs.append(f"[WIRE_DECOY_FP] {pf.name}: falsely triggered on decoy '{persona_name}'")
    elif kind == "host-lsc":
        fix_v = str(doc.get("fixed_version") or "").strip()
        if not version_in_range(str(tp or "").strip(), "0.0.0", fix_v) or str(tp or "").strip() == fix_v:
            errs.append(f"[LSC_TP_MISSED] {pf.name}: true_positive '{tp}' is not < fixed_version '{fix_v}'")
        tn_s = str(tn or "").strip()
        if tn_s != fix_v and version_in_range(tn_s, "0.0.0", fix_v):
            errs.append(f"[LSC_TN_FALSE_POSITIVE] {pf.name}: true_negative '{tn_s}' falsely < '{fix_v}'")
    elif kind == "cloud-cspm":
        fk = str(doc.get("fact_key") or "").strip()
        exp = str(doc.get("expected_equals") or "").strip().lower()
        tp_map = tp if isinstance(tp, dict) else {}
        tn_map = tn if isinstance(tn, dict) else {}
        if str(tp_map.get(fk, "")).strip().lower() == exp:
            errs.append(f"[CSPM_TP_MISSED] {pf.name}: true_positive must violate expected_equals '{exp}'")
        if str(tn_map.get(fk, "")).strip().lower() != exp:
            errs.append(f"[CSPM_TN_FALSE_POSITIVE] {pf.name}: true_negative must satisfy expected_equals '{exp}'")
    return errs


def _build_synthetic_kb_hints(doc: dict[str, Any]) -> str:
    """Synthesizes permissive KB facts so mandatory_keys pass during decoy FP testing."""
    hints: list[str] = []
    for mk in doc.get("mandatory_keys") or []:
        mk_s = str(mk or "").strip()
        if not mk_s or mk_s.startswith("!"):
            continue
        if "=" in mk_s:
            k, pat = mk_s.split("=", 1)
            toks = re.findall(r"[A-Za-z0-9_.-]{2,}", pat)
            val = toks[0].replace(";", "") if toks else "detected"
            hints.append(f"{k.strip()}={val or 'detected'}")
        else:
            hints.append(f"{mk_s}=1")
    return ";".join(hints)


def _fuzz_plugin_against_decoys(pf: Path, doc: dict[str, Any]) -> list[str]:
    fp_errors: list[str] = []
    kb_hints = _build_synthetic_kb_hints(doc)
    with tempfile.TemporaryDirectory(prefix="deadhand_sdk_lint_") as tmpd:
        shutil.copy2(pf, Path(tmpd) / pf.name)
        state = {"idx": 0}

        class _DecoyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _serve(self) -> None:
                _, code, ctype, body = _DECOY_PERSONAS[state["idx"]]
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = _serve  # noqa: N815
            do_POST = _serve  # noqa: N815
            do_HEAD = _serve  # noqa: N815
            do_OPTIONS = _serve  # noqa: N815

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _DecoyHandler)
        port = int(srv.server_address[1])
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            for idx, (persona_name, _, _, _) in enumerate(_DECOY_PERSONAS):
                state["idx"] = idx
                res = fast_go_run_yaml_plugins(base_url, tmpd, kb_hints=kb_hints, timeout_ms=1500)
                hits = (res or {}).get("findings") or []
                if hits:
                    fp_errors.append(
                        f"[DECOY_FALSE_POSITIVE] {pf.name} falsely triggered on decoy '{persona_name}': {hits[0].get('title')}"
                    )
        finally:
            srv.shutdown()
            srv.server_close()
    return fp_errors


_SAST_DECOY_SNIPPETS: tuple[tuple[str, str, str], ...] = (
    (
        "py_param_sql",
        "python",
        "def get_row(cursor, uid):\n    cursor.execute('SELECT * FROM items WHERE id = %s', (uid,))\n",
    ),
    (
        "py_const_cmd",
        "python",
        "import subprocess\ndef run_status():\n    subprocess.run(['git', 'status'], check=True)\n",
    ),
    (
        "ts_type_decl_only",
        "typescript",
        "export interface ViewProps {\n  dangerouslySetInnerHTML?: { __html: string };\n}\n",
    ),
    (
        "ts_dompurify_clean",
        "typescript",
        "function renderSafe(el: HTMLElement, raw: string) {\n  el.innerHTML = DOMPurify.sanitize(raw);\n}\n",
    ),
    (
        "go_dominator_allowlist",
        "go",
        "package p\nimport \"database/sql\"\nfunc q(db *sql.DB, id string) {\n  db.Query(\"SELECT name FROM users WHERE id = $1\", id)\n}\n",
    ),
)


def _verify_sast_rule_test_cases(pf: Path, doc: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    tcases = doc.get("test_cases") or {}
    tp = tcases.get("true_positive") or {}
    tn = tcases.get("true_negative") or {}
    tp_lang = str(tp.get("language") or "python").strip().lower()
    tn_lang = str(tn.get("language") or "python").strip().lower()
    tp_ext = _SAST_LANG_EXT.get(tp_lang, ".py")
    tn_ext = _SAST_LANG_EXT.get(tn_lang, ".py")

    batch_files = [
        {"path": f"tp_case{tp_ext}", "language": tp_lang, "content": str(tp.get("code") or "")},
        {"path": f"tn_case{tn_ext}", "language": tn_lang, "content": str(tn.get("code") or "")},
    ]
    for d_name, d_lang, d_code in _SAST_DECOY_SNIPPETS:
        d_ext = _SAST_LANG_EXT.get(d_lang, ".py")
        batch_files.append({"path": f"decoy_{d_name}{d_ext}", "language": d_lang, "content": d_code})

    rep = fast_rust_eval_declarative_sast_rules([doc], batch_files)
    if not rep.get("ok"):
        return [f"[SAST_ENGINE_ERR] {pf.name}: Rust tree-sitter rule engine failed: {rep}"]
    findings = [f for f in (rep.get("findings") or []) if isinstance(f, dict)]
    tp_hits = [f for f in findings if str(f.get("file") or "").startswith("tp_case")]
    tn_hits = [f for f in findings if str(f.get("file") or "").startswith("tn_case")]
    decoy_hits = [f for f in findings if str(f.get("file") or "").startswith("decoy_")]

    if not tp_hits:
        errs.append(f"[SAST_TP_MISSED] {pf.name}: test_cases.true_positive produced 0 findings in Rust tree-sitter")
    if tn_hits:
        errs.append(
            f"[SAST_TN_FALSE_POSITIVE] {pf.name}: test_cases.true_negative falsely matched at line {tn_hits[0].get('line')}"
        )
    if decoy_hits:
        errs.append(
            f"[SAST_DECOY_FALSE_POSITIVE] {pf.name}: falsely triggered on safe decoy {decoy_hits[0].get('file')}"
        )
    return errs


def validate_plugin_target(
    target_path: str | Path,
    *,
    run_decoy_fuzz: bool = True,
) -> dict[str, Any]:
    p = Path(target_path)
    if p.is_dir():
        files = sorted(p.glob("*.yaml"))
        sast_sub = p / "sast"
        if sast_sub.is_dir():
            files.extend(sorted(sast_sub.glob("*.yaml")))
    else:
        files = [p]
    if not files:
        return {"ok": False, "checked": 0, "errors": [f"No .yaml plugin files found at {p}"]}

    all_errors: list[str] = []
    passed_ids: list[str] = []
    sast_checked = 0
    http_checked = 0
    for pf in files:
        doc, errs = _validate_single_plugin_static(pf)
        if errs:
            all_errors.extend(errs)
            continue
        if doc is not None and _is_sast_rule_doc(doc, pf):
            sast_checked += 1
            if run_decoy_fuzz:
                s_errs = _verify_sast_rule_test_cases(pf, doc)
                if s_errs:
                    all_errors.extend(s_errs)
                    continue
            passed_ids.append(str(doc.get("id")))
            continue
        if doc is not None and _is_v3_domain_rule_doc(doc):
            if run_decoy_fuzz:
                d_errs = _evaluate_v3_domain_rule_cases(pf, doc)
                if d_errs:
                    all_errors.extend(d_errs)
                    continue
            passed_ids.append(str(doc.get("id")))
            continue
        http_checked += 1
        if run_decoy_fuzz and doc is not None:
            fp_errs = _fuzz_plugin_against_decoys(pf, doc)
            if fp_errs:
                all_errors.extend(fp_errs)
                continue
        if doc is not None:
            passed_ids.append(str(doc.get("id")))

    return {
        "ok": len(all_errors) == 0,
        "checked": len(files),
        "passed": len(passed_ids),
        "http_plugins_checked": http_checked,
        "sast_rules_checked": sast_checked,
        "decoy_personas_tested_per_plugin": len(_DECOY_PERSONAS) if run_decoy_fuzz else 0,
        "plugin_ids": passed_ids,
        "errors": all_errors,
    }


def test_plugin_against_target(
    plugin_path: str | Path,
    target_url: str,
    *,
    proxy_url: str = "",
    kb_hints: str = "",
    debug_wire: bool = False,
) -> dict[str, Any]:
    pf = Path(plugin_path)
    doc, errs = _validate_single_plugin_static(pf)
    if errs or doc is None:
        return {"ok": False, "validation_errors": errs}

    eff_kb = kb_hints.strip() or _build_synthetic_kb_hints(doc)
    px_clean = proxy_url.strip()
    if px_clean and not px_clean.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
        px_clean = "http://127.0.0.1:1"
    wire_steps: list[dict[str, Any]] = []
    if debug_wire and target_url.strip():
        sess = DeadHandHttpSession()
        try:
            if px_clean:
                sess.proxies.update({"http": px_clean, "https": px_clean})
            base = target_url.strip().rstrip("/")
            step_list = doc.get("steps") if isinstance(doc.get("steps"), list) and doc.get("steps") else [doc]
            for idx, st in enumerate(step_list, start=1):
                if not isinstance(st, dict):
                    continue
                meth = str(st.get("method") or "GET").upper()
                url = base + str(st.get("path") or "/")
                hdrs = {str(k): str(v) for k, v in (st.get("headers") or {}).items()}
                try:
                    resp = sess.request(meth, url, headers=hdrs, timeout=6.0, allow_redirects=bool(doc.get("follow_redirects")))
                    wire_steps.append(
                        {
                            "step": idx,
                            "method": meth,
                            "url": url,
                            "status_code": resp.status_code,
                            "content_length": len(resp.content),
                            "content_type": resp.headers.get("Content-Type", ""),
                            "body_preview": resp.text[:400],
                        }
                    )
                except Exception as exc:
                    wire_steps.append({"step": idx, "method": meth, "url": url, "error": str(exc)})
        finally:
            sess.close()

    with tempfile.TemporaryDirectory(prefix="deadhand_sdk_test_") as tmpd:
        shutil.copy2(pf, Path(tmpd) / pf.name)
        runner_out = fast_go_run_yaml_plugins(
            target_url,
            tmpd,
            kb_hints=eff_kb,
            timeout_ms=5000,
            proxy_url=px_clean,
        )

    findings = (runner_out or {}).get("findings") or []
    return {
        "ok": True,
        "plugin_id": doc.get("id"),
        "target_url": target_url,
        "kb_hints_used": eff_kb,
        "matched": len(findings) > 0,
        "findings": findings,
        "wire_trace": wire_steps,
    }
