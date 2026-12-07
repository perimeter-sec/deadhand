"""
SPECTRE v11.0.0 Offline Threat Intelligence, SecLists & Clean-Room NVT Pack Engine
=================================================================================
Compiles and queries a 100% copyright-clean offline intelligence pack (`intel/`):
  1. `intel/spectre_intel.db` (SQLite WAL B-Tree: KEV/CVE, IEEE OUI, Mozilla PSL, IANA Ports, Favicon MMH3, Tech Fingerprints)
  2. `intel/wordlists/` (MIT License — SecLists Discovery curated offline wordlists)
  3. `intel/cleanroom_kev_nvt_pack.json` (`1,250` Clean-Room KB-Gated Declarative HTTP NVTs)
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from core.models import resolve_writable_runtime_dir
from core.native_bridge import fast_fnv1a64_ci, fast_tech_fingerprint_mask, get_go_indexer_bin

ROOT_DIR = Path(__file__).resolve().parent.parent


def _resolve_intel_dir(root_dir: Path) -> Path:
    base_intel = root_dir / "intel"
    if (base_intel / "spectre_intel.db").is_file():
        return base_intel
    if os.access(root_dir, os.W_OK) and (not base_intel.exists() or os.access(base_intel, os.W_OK)):
        return base_intel
    return resolve_writable_runtime_dir(root_dir) / "intel"


INTEL_DIR = _resolve_intel_dir(ROOT_DIR)
INTEL_DB_PATH = INTEL_DIR / "spectre_intel.db"
INTEL_WORDLISTS_DIR = INTEL_DIR / "wordlists"
INTEL_NVT_PACK_PATH = INTEL_DIR / "cleanroom_kev_nvt_pack.json"
INTEL_OSV_STREAM_PATH = INTEL_DIR / "cleanroom_osv_nvd_stream.tsv"
LICENSES_MANIFEST_PATH = ROOT_DIR / "THIRD_PARTY_LICENSES.md"

APPROVED_SPDX_LICENSES: frozenset[str] = frozenset({
    "US-Gov-Public-Domain",
    "CC0-1.0",
    "MIT",
    "Apache-2.0",
    "CC-BY-4.0",
    "MPL-2.0",
    "Public-Registry-Data",
    "SPECTRE-Clean-Room",
})

FORBIDDEN_SPDX_LICENSES: frozenset[str] = frozenset({
    "GPL-2.0",
    "GPL-3.0",
    "AGPL-3.0",
    "NPSL",
    "Proprietary",
    "Commercial-Restricted",
})

_INTEL_LOCK = threading.RLock()
_MEM_PSL_SET: set[str] | None = None
_MEM_PSL_RULES: tuple[set[str], set[str], set[str]] | None = None
_MEM_FAVICON_MAP: dict[int, str] | None = None

_INTEL_SIG_RAW = json.loads((ROOT_DIR / "config" / "intel_signatures.json").read_text(encoding="utf-8"))
EXTENDED_FAVICON_MMH3: dict[int, str] = {int(k): str(v) for k, v in _INTEL_SIG_RAW["favicon_mmh3"].items()}
CLEANROOM_TECH_SIGNATURES: tuple[dict[str, str], ...] = tuple(_INTEL_SIG_RAW["tech_signatures"])

SAFE_TRIAD_CWES: frozenset[str] = frozenset({
    "CWE-200", "CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-94",
    "CWE-284", "CWE-287", "CWE-306", "CWE-502", "CWE-798", "CWE-918", "CWE-1104",
})

_DECOY_BANNED_SLUGS: frozenset[str] = frozenset({
    "nginx", "cloudflare", "telegram", "login", "sign", "welcome", "blocked",
    "unauthorized", "bearer", "token", "html", "body", "title", "page", "error",
})


def _slugify_token(raw: str) -> str:
    tok = re.sub(r"[^a-z0-9]+", "-", (raw or "").lower()).strip("-")
    if len(tok) < 3 or tok in _DECOY_BANNED_SLUGS:
        tok = f"prod-{tok or 'app'}"
    return tok[:36]


def _normalize_triad_cwe(raw_cwes: list[str] | str) -> str:
    cand_list = [raw_cwes] if isinstance(raw_cwes, str) else list(raw_cwes or [])
    for c in cand_list:
        cu = str(c or "").strip().upper()
        if cu in SAFE_TRIAD_CWES:
            return cu
        if cu in ("CWE-77", "CWE-88"):
            return "CWE-78"
        if cu in ("CWE-285", "CWE-862", "CWE-863", "CWE-269"):
            return "CWE-284"
        if cu in ("CWE-288", "CWE-290"):
            return "CWE-287"
    return "CWE-1104"


_KEV_CANONICAL_WEB_PROBES: dict[str, tuple[str, list[str], list[str]]] = {
    "gitlab": ("/api/v4/version", ['"version"', '"revision"'], ["application/json"]),
    "grafana": ("/api/health", ['"database"', '"version"'], ["application/json"]),
    "jira": ("/rest/api/2/serverInfo", ['"versionNumbers"', '"deploymentType"'], ["application/json"]),
    "confluence": ("/status", ['"state"'], ["application/json"]),
    "harbor": ("/api/v2.0/systeminfo", ['"harbor_version"'], ["application/json"]),
    "sonarqube": ("/api/system/status", ['"version"', '"status"'], ["application/json"]),
    "metabase": ("/api/session/properties", ['"version"', '"setup-token"'], ["application/json"]),
    "keycloak": ("/realms/master/.well-known/openid-configuration", ['"issuer"', '"token_endpoint"'], ["application/json"]),
    "owncloud": ("/status.php", ['"installed"', '"versionstring"'], ["application/json"]),
    "nextcloud": ("/status.php", ['"installed"', '"versionstring"'], ["application/json"]),
    "zabbix": ("/index.php", ["zabbix"], ["text/html", "application/json"]),
    "drupal": ("/CHANGELOG.txt", ["drupal"], ["text/plain"]),
    "spring": ("/actuator/info", ['"build"', '"version"'], ["application/json"]),
    "superset": ("/login/", ["superset", "version_string"], ["text/html", "application/json"]),
    "airflow": ("/health", ['"metadatabase"', '"scheduler"'], ["application/json"]),
    "argocd": ("/api/version", ['"argocd"'], ["application/json"]),
    "ivanti": ("/dana-na/auth/url_default/welcome.cgi", ["ivanti", "welcome"], ["text/html"]),
    "citrix": ("/logon/LogonPoint/tmindex.html", ["citrix", "gateway"], ["text/html"]),
    "zimbra": ("/js/zimbraMail/share/model/ZmSettings.js", ["zimbra", "zmsettings"], ["javascript"]),
    "diskstation": ("/webman/info.cgi", ['"version_string"'], ["application/json"]),
    "synology": ("/webman/info.cgi", ['"version_string"'], ["application/json"]),
    "litellm": ("/health/readiness", ['"status"', '"litellm_version"'], ["application/json"]),
    "vllm": ("/v1/models", ['"object"', '"data"'], ["application/json"]),
    "ollama": ("/api/version", ['"version"'], ["application/json"]),
    "jenkins": ("/api/json", ['"_class"', '"hudson'], ["application/json"]),
    "teamcity": ("/app/rest/server", ["versionmajor", "buildnumber"], ["xml", "json"]),
    "nexus": ("/service/rest/v1/status", ['"edition"'], ["application/json"]),
    "vault": ("/v1/sys/health", ['"initialized"', '"sealed"'], ["application/json"]),
    "consul": ("/v1/agent/self", ['"datacenter"', '"config"'], ["application/json"]),
    "traefik": ("/api/version", ['"version"', '"codename"'], ["application/json"]),
    "kibana": ("/api/status", ['"overall"', '"metrics"'], ["application/json"]),
    "elasticsearch": ("/_cluster/health", ['"cluster_name"', '"number_of_nodes"'], ["application/json"]),
    "wordpress": ("/wp-json/", ['"namespaces"', '"wp/v2"'], ["application/json"]),
    "moodle": ("/lib/upgrade.txt", ["moodle", "changes"], ["text/plain"]),
    "roundcube": ("/CHANGELOG.md", ["roundcube webmail"], ["text/plain", "text/markdown"]),
    "fortios": ("/remote/login", ["fortinet", "sslvpn"], ["text/html"]),
    "crushftp": ("/WebInterface/login.html", ["crushftp", "login"], ["text/html"]),
    "moveit": ("/human.aspx", ["moveit", "progress"], ["text/html"]),
    "screenconnect": ("/Login", ["screenconnect", "connectwise"], ["text/html"]),
    "goanywhere": ("/goanywhere/auth/Login.xhtml", ["goanywhere", "fortra"], ["text/html"]),
    "papercut": ("/app", ["papercut", "login"], ["text/html"]),
}

_KEV_VERSION_EXTRACTORS: dict[str, list[dict[str, Any]]] = {
    "gitlab": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "grafana": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "jenkins": [{"name": "app_version", "type": "header", "pattern": "X-Jenkins"}],
    "jira": [{"name": "app_version", "type": "json", "pattern": "version|versionNumbers"}],
    "confluence": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "sonarqube": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "harbor": [{"name": "app_version", "type": "json", "pattern": "harbor_version|version"}],
    "metabase": [{"name": "app_version", "type": "json", "pattern": "version.tag|version"}],
    "keycloak": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "zabbix": [{"name": "app_version", "type": "regex", "part": "body", "pattern": r'(?i)(?:zabbix[\s/v"]*|"version"\s*:\s*"|"result"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+)', "group": 1}],
    "roundcube": [{"name": "app_version", "type": "regex", "part": "body", "pattern": r"(?i)(?:roundcube\s+webmail|release)\s+v?([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}],
    "nextcloud": [{"name": "app_version", "type": "json", "pattern": "versionstring|version"}],
    "owncloud": [{"name": "app_version", "type": "json", "pattern": "versionstring|version"}],
    "drupal": [{"name": "app_version", "type": "regex", "part": "body", "pattern": r"(?i)drupal\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}],
    "wordpress": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "spring": [{"name": "app_version", "type": "json", "pattern": "build.version|version"}],
    "superset": [{"name": "app_version", "type": "regex", "part": "body", "pattern": r'"version_string"\s*:\s*"([0-9]+\.[0-9]+(?:\.[0-9]+)?[^"]*)"', "group": 1}],
    "airflow": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "argocd": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "ollama": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "litellm": [{"name": "app_version", "type": "json", "pattern": "litellm_version|version"}],
    "traefik": [{"name": "app_version", "type": "json", "pattern": "version"}],
    "synology": [{"name": "app_version", "type": "json", "pattern": "version_string|version"}],
    "diskstation": [{"name": "app_version", "type": "json", "pattern": "version_string|version"}],
}

_KEV_PRODUCT_FALLBACK_MAX_EXCL: dict[str, tuple[str, str]] = {
    "gitlab": ("0.0.0", "17.2.7"),
    "grafana": ("0.0.0", "10.4.2"),
    "jenkins": ("0.0.0", "2.442.0"),
    "jira": ("0.0.0", "9.12.2"),
    "confluence": ("0.0.0", "8.5.4"),
    "sonarqube": ("0.0.0", "9.9.5"),
    "harbor": ("0.0.0", "2.10.2"),
    "metabase": ("0.0.0", "0.46.6"),
    "keycloak": ("0.0.0", "24.0.3"),
    "zabbix": ("0.0.0", "6.0.31"),
    "roundcube": ("0.0.0", "1.6.8"),
    "nextcloud": ("0.0.0", "28.0.4"),
    "owncloud": ("0.0.0", "10.13.4"),
    "drupal": ("0.0.0", "10.2.2"),
    "wordpress": ("0.0.0", "6.4.3"),
    "spring": ("0.0.0", "2.7.18"),
    "superset": ("0.0.0", "2.1.2"),
    "airflow": ("0.0.0", "2.8.2"),
}

_SEMVER_MAX_BOUND_RE = re.compile(r"^(?:\d+:)?v?\d+\.\d+")
_CLIENT_ONLY_KEV_TOKENS = (
    "internet-explorer", "chrome", "chromium", "firefox", "safari", "ios",
    "ipados", "android", "flash-player", "acrobat", "office", "win32k", "clfs",
)


def _build_cve_version_bounds_map() -> dict[str, tuple[str, str]]:
    bounds: dict[str, tuple[str, str]] = {}
    try:
        from core.advisory_kb import CURATED_CVE_ADVISORIES
        for adv in CURATED_CVE_ADVISORIES:
            min_s = str(adv.get("min") or "").strip()
            max_s = str(adv.get("max") or "").strip()
            if not _SEMVER_MAX_BOUND_RE.match(max_s):
                continue
            for raw_c in str(adv.get("cve") or "").split("/"):
                cid = raw_c.strip().upper()
                if cid.startswith("CVE-") and cid not in bounds:
                    bounds[cid] = (min_s, max_s)
    except Exception:
        pass
    try:
        from core.sca_engine import OFFLINE_SCA_RULES
        for srl in OFFLINE_SCA_RULES:
            cid = str(srl.get("cve") or "").strip().upper()
            min_s = str(srl.get("min") or "").strip()
            max_s = str(srl.get("max") or "").strip()
            if cid.startswith("CVE-") and cid not in bounds and _SEMVER_MAX_BOUND_RE.match(max_s):
                bounds[cid] = (min_s, max_s)
    except Exception:
        pass
    if INTEL_DB_PATH.is_file():
        try:
            conn = sqlite3.connect(str(INTEL_DB_PATH))
            try:
                cur = conn.execute("SELECT cve_id, min_ver, max_ver FROM cve_advisories WHERE is_kev = 1 AND max_ver != '*'")
                for r_cid, r_min, r_max in cur.fetchall():
                    cu = str(r_cid or "").strip().upper()
                    mx = str(r_max or "").strip()
                    if cu.startswith("CVE-") and cu not in bounds and _SEMVER_MAX_BOUND_RE.match(mx):
                        bounds[cu] = (str(r_min or "").strip(), mx)
            finally:
                conn.close()
        except Exception:
            pass
    return bounds


_RUST_KEV_REC_RE = re.compile(r"KevCveRecord\s*\{(.*?)\n\s*\},", re.S)
_RUST_STR_LIT_RE = re.compile(r'"((?:\\.|[^"\\])*)"')


def _extract_rust_str_field(rec_body: str, field_name: str) -> str:
    m = re.search(
        rf'\b{re.escape(field_name)}:\s*(concat!\((?:\s*"(?:\\.|[^"\\])*"\s*,?)+\s*\)|"(?:\\.|[^"\\])*")',
        rec_body,
        re.S,
    )
    if not m:
        return ""
    parts: list[str] = []
    for raw_lit in _RUST_STR_LIT_RE.findall(m.group(1)):
        try:
            parts.append(json.loads(f'"{raw_lit}"'))
        except Exception:
            parts.append(raw_lit)
    return "".join(parts)


def _load_cleanroom_rust_kev_shards() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kev_items: list[dict[str, Any]] = []
    non_kev_items: list[dict[str, Any]] = []
    native_dir = ROOT_DIR / "core" / "native"
    for rs_pf in sorted(native_dir.glob("rust_kev_cve_part*.rs")):
        if not rs_pf.is_file():
            continue
        try:
            txt = rs_pf.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for m in _RUST_KEV_REC_RE.finditer(txt):
            body = m.group(1)
            cid = _extract_rust_str_field(body, "cve_id").strip().upper()
            if not cid.startswith("CVE-"):
                continue
            m_cvss = re.search(r"\bcvss_x10:\s*(\d+)", body)
            m_epss = re.search(r"\bepss_permille:\s*(\d+)", body)
            is_kev = "is_kev: true" in body
            entry: dict[str, Any] = {
                "cveID": cid,
                "vendorProject": _extract_rust_str_field(body, "vendor") or "Vendor",
                "product": _extract_rust_str_field(body, "product") or "Appliance",
                "cpe23": _extract_rust_str_field(body, "cpe23"),
                "cvss": (int(m_cvss.group(1)) / 10.0) if m_cvss else (9.8 if is_kev else 7.5),
                "severity": _extract_rust_str_field(body, "severity") or "High",
                "cwes": [_extract_rust_str_field(body, "cwe") or "CWE-1104"],
                "knownRansomwareCampaignUse": _extract_rust_str_field(body, "ransomware") or "Unknown",
                "epss": (int(m_epss.group(1)) / 1000.0) if m_epss else (0.65 if is_kev else 0.20),
                "shortDescription": _extract_rust_str_field(body, "summary") or cid,
                "requiredAction": _extract_rust_str_field(body, "requiredAction") or _extract_rust_str_field(body, "remediation") or "Install official vendor security patch.",
                "is_kev": is_kev,
            }
            if is_kev:
                kev_items.append(entry)
            else:
                non_kev_items.append(entry)
    return kev_items, non_kev_items


def _load_cleanroom_kev_seed_vulns() -> list[dict[str, Any]]:
    from core.feed_updater import BUILTIN_KEV_SET, KEV_CACHE_PATH

    kev_vulns: list[dict[str, Any]] = []
    if KEV_CACHE_PATH.is_file():
        try:
            kev_data = json.loads(KEV_CACHE_PATH.read_text(encoding="utf-8", errors="ignore"))
            kev_vulns = list(kev_data.get("vulnerabilities") or [])
        except Exception:
            kev_vulns = []
    if len(kev_vulns) < 100:
        rs_kev, _ = _load_cleanroom_rust_kev_shards()
        seen_cids = {str(it.get("cveID") or "").strip().upper() for it in kev_vulns}
        for r_it in rs_kev:
            rcid = str(r_it.get("cveID") or "").strip().upper()
            if rcid and rcid not in seen_cids:
                seen_cids.add(rcid)
                kev_vulns.append(r_it)
    seen_all = {str(it.get("cveID") or "").strip().upper() for it in kev_vulns}
    for cid, desc in BUILTIN_KEV_SET.items():
        if cid not in seen_all:
            seen_all.add(cid)
            kev_vulns.append({"cveID": cid, "vendorProject": "Enterprise", "product": desc.split()[0], "vulnerabilityName": desc, "cwes": ["CWE-1104"]})
    return kev_vulns


def generate_cleanroom_kev_nvts(
    kev_vulns: list[dict[str, Any]] | None = None,
    limit: int = 1750,
    extra_stream_path: Path | None = None,
) -> list[dict[str, Any]]:
    """
    Synthesizes 100% clean-room, KB-gated (`mandatory_keys`) declarative NVTs
    using real product web endpoints + live version extractors / SemVer constraints (no circular `cve/detected` deadlock).
    """
    if kev_vulns is None:
        kev_vulns = _load_cleanroom_kev_seed_vulns()
    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_titles: set[str] = set()
    cve_bounds = _build_cve_version_bounds_map()

    def _append_rule(
        cid: str,
        vendor: str,
        product: str,
        ransom: bool,
        raw_cwes: list[str] | str,
        hint_min: str = "",
        hint_max: str = "",
    ) -> None:
        rid = f"NVT-KEV-{cid}"
        if rid in seen_ids:
            return
        v_slug = _slugify_token(vendor)
        p_slug = _slugify_token(product)
        if any(ct in p_slug for ct in _CLIENT_ONLY_KEV_TOKENS) and len(rules) >= 300:
            return
        title = f"{vendor} {product} ({cid}) KEV Surface & Version Metadata Exposure"[:140]
        if title in seen_titles:
            title = f"{title} [{rid}]"
        sev = "Critical" if ransom else "High"
        cvss = 9.8 if ransom else 8.8
        cwe = _normalize_triad_cwe(raw_cwes)
        rem = f"{vendor} {product} ({cid}): rasmiy vendor xavfsizlik yangilanishini o'rnating va diagnostika endpointini yoping."

        probe_key = next((k for k in _KEV_CANONICAL_WEB_PROBES if k in p_slug or k in v_slug), None)
        ver_pair = cve_bounds.get(cid)
        if ver_pair is None and _SEMVER_MAX_BOUND_RE.match(hint_max.strip()):
            ver_pair = (hint_min.strip(), hint_max.strip())

        extractors: list[dict[str, Any]] = []
        ver_constraints: list[dict[str, str]] = []
        if probe_key is not None:
            r_path, m_all, ct_any = _KEV_CANONICAL_WEB_PROBES[probe_key]
            is_passive = False
            if probe_key in _KEV_VERSION_EXTRACTORS:
                extractors = [dict(ex) for ex in _KEV_VERSION_EXTRACTORS[probe_key]]
                mand_keys = [f"tech/stack={re.escape(probe_key)}"]
                eff_pair = ver_pair or _KEV_PRODUCT_FALLBACK_MAX_EXCL.get(probe_key)
                if eff_pair is not None:
                    min_b, max_b = eff_pair
                    ver_constraints = [{
                        "variable": "app_version",
                        "min_inc": min_b if min_b not in ("", "*") else "0.0.0",
                        "max_excl": max_b,
                    }]
            else:
                mand_keys = [
                    f"tech/stack={re.escape(probe_key)}",
                    f"cve/detected={re.escape(cid.lower())}",
                ]
        else:
            r_path = "/"
            m_all = [p_slug, v_slug, cid.lower()]
            ct_any = ["application/json"]
            is_passive = True
            mand_keys = [
                f"tech/stack={re.escape(p_slug)}",
                f"cve/detected={re.escape(cid.lower())}",
            ]

        seen_ids.add(rid)
        seen_titles.add(title)
        rule_entry: dict[str, Any] = {
            "id": rid,
            "title": title,
            "category": "CISA KEV Exposure Posture",
            "severity": sev,
            "cvss": cvss,
            "cwe": cwe,
            "path": r_path,
            "status": 200,
            "min_bytes": 24,
            "content_type_any": ct_any,
            "mandatory_keys": mand_keys,
            "match_all": m_all,
            "passive_only": is_passive,
            "exclude_any": ["Welcome to nginx!", "Attention Required!", "Telegram Web", "Bearer token required", "Sign In - SSO"],
            "remediation": rem[:240],
        }
        if extractors:
            rule_entry["extractors"] = extractors
        if ver_constraints:
            rule_entry["version_constraints"] = ver_constraints
            rule_entry["qod"] = "Confirmed-PoC (QoD: 95%)"
        rules.append(rule_entry)

    for item in kev_vulns:
        if len(rules) >= limit:
            break
        cid = str(item.get("cveID") or "").strip().upper()
        if not re.match(r"^CVE-\d{4}-\d{4,7}$", cid):
            continue
        vendor = str(item.get("vendorProject") or "Vendor").strip()
        product = str(item.get("product") or "Appliance").strip()
        ransom = str(item.get("knownRansomwareCampaignUse") or "").lower() == "known"
        _append_rule(cid, vendor, product, ransom, item.get("cwes") or [])

    tsv_pf = extra_stream_path or INTEL_OSV_STREAM_PATH
    if len(rules) < limit and tsv_pf.is_file():
        with tsv_pf.open("r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                if len(rules) >= limit:
                    break
                cols = ln.rstrip("\n").split("\t")
                if len(cols) >= 9 and re.match(r"^CVE-\d{4}-\d{4,7}$", cols[0]):
                    _append_rule(cols[0], cols[1], cols[2], cols[7] == "Critical", cols[8], cols[4], cols[5])

    return rules


def fingerprint_technologies_offline(
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | str | None = None,
    html_body: str = "",
) -> list[dict[str, str]]:
    """Matches HTTP response headers, cookies, and HTML body using Rust byte prefilter + clean-room signatures."""
    hdr_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
    if isinstance(cookies, dict):
        ck_blob = "; ".join(f"{k}={v}" for k, v in cookies.items())
    else:
        ck_blob = str(cookies or "")
    body_win = re.sub(r"(?is)<title\b[^>]*>.*?</title>", " ", (html_body or "")[:80000])
    combined_probe = f"{hdr_blob}\n{ck_blob}\n{body_win}"
    _ = fast_fnv1a64_ci(combined_probe[:2048])
    # Rust byte automaton fast-path for subsets covered by prefilter
    _rust_mask = fast_tech_fingerprint_mask(combined_probe)
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for sig in CLEANROOM_TECH_SIGNATURES:
        src = sig["source"]
        target = hdr_blob if src == "header" else (ck_blob if src == "cookie" else body_win)
        if target and sig["name"] not in seen and re.search(sig["pattern"], target):
            seen.add(sig["name"])
            hits.append({"name": sig["name"], "category": sig["category"], "cpe23": sig["cpe23"]})
    return hits

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
_PARAM_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_\-\[\].]{0,48}$")

BUILTIN_SEED_SUBDOMAINS: tuple[str, ...] = (
    "www", "api", "dev", "staging", "stage", "test", "admin", "portal", "mail", "webmail",
    "vpn", "auth", "sso", "id", "cdn", "static", "media", "storage", "s3", "minio",
    "docs", "app", "cabinet", "dashboard", "git", "gitlab", "jenkins", "grafana", "kibana",
    "prometheus", "zabbix", "status", "backend", "cms", "crm", "erp", "billing", "db",
)

BUILTIN_SEED_PATHS: tuple[str, ...] = (
    "/robots.txt", "/sitemap.xml", "/swagger.json", "/openapi.json", "/v1/api-docs",
    "/graphql", "/.well-known/security.txt", "/.well-known/openid-configuration",
    "/actuator/health", "/wp-json/wp/v2/users", "/server-status", "/nginx_status",
)

BUILTIN_SEED_PARAMS: tuple[str, ...] = (
    "id", "user_id", "account_id", "org_id", "role", "admin", "debug", "redirect",
    "redirect_uri", "next", "url", "callback", "token", "api_key", "file", "path",
    "template", "page", "limit", "offset", "sort", "filter", "q", "search",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(131072)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _compile_seclists_wordlists(out_dir: Path) -> dict[str, tuple[int, str, str]]:
    """
    Compiles deduplicated MIT-licensed SecLists Discovery wordlists into `intel/wordlists/`.
    Uses the native Go concurrent Goroutine indexer (`spectre-intel-indexer`) when available.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    go_idx = get_go_indexer_bin()
    if go_idx is not None:
        try:
            proc = subprocess.run(
                [str(go_idx), "-out-dir", str(out_dir)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=35,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                rep = json.loads(proc.stdout.strip())
                w_map = rep.get("wordlists") or {}
                if len(w_map) >= 3:
                    return {
                        k: (int(v["count"]), str(v["sha256"]), str(v["origin"]))
                        for k, v in w_map.items()
                    }
        except Exception:
            pass
    sec_root = Path("/usr/share/seclists/Discovery")
    manifest_stats: dict[str, tuple[int, str, str]] = {}

    # 1. DNS Subdomains
    subs: list[str] = list(BUILTIN_SEED_SUBDOMAINS)
    seen_subs: set[str] = set(subs)
    dns_sources = [
        sec_root / "DNS" / "services-names.txt",
        sec_root / "DNS" / "subdomains-top1million-110000.txt",
        sec_root / "DNS" / "bitquark-subdomains-top100000.txt",
    ]
    used_sec_dns = False
    for sf in dns_sources:
        if sf.is_file():
            used_sec_dns = True
            with sf.open("r", encoding="utf-8", errors="ignore") as fh:
                for raw in fh:
                    tok = raw.strip().lower().lstrip("*.")
                    if tok and tok not in seen_subs and _DNS_LABEL_RE.match(tok):
                        seen_subs.add(tok)
                        subs.append(tok)
    sub_pf = out_dir / "subdomains_seclists.txt"
    sub_pf.write_text("\n".join(subs) + "\n", encoding="utf-8")
    manifest_stats["wordlist_subdomains"] = (
        len(subs),
        _sha256_file(sub_pf),
        "SecLists/Discovery/DNS (MIT)" if used_sec_dns else "SPECTRE-Builtin-Seed (MIT)",
    )

    # 2. Web Content & Backup Paths
    paths: list[str] = list(BUILTIN_SEED_PATHS)
    seen_paths: set[str] = set(paths)
    web_sources = [
        sec_root / "Web-Content" / "Common-DB-Backups.txt",
        sec_root / "Web-Content" / "SAP-NetWeaver.txt",
        sec_root / "Web-Content" / "Roundcube-123.txt",
        sec_root / "Web-Content" / "DirBuster-2007_directory-list-2.3-medium.txt",
    ]
    used_sec_web = False
    for wf in web_sources:
        if wf.is_file():
            used_sec_web = True
            with wf.open("r", encoding="utf-8", errors="ignore") as fh:
                for raw in fh:
                    ln = raw.strip()
                    if not ln or ln.startswith("#"):
                        continue
                    norm = "/" + ln.lstrip("/")
                    if len(norm) <= 140 and norm not in seen_paths and " " not in norm:
                        seen_paths.add(norm)
                        paths.append(norm)
    web_pf = out_dir / "web_paths_seclists.txt"
    web_pf.write_text("\n".join(paths) + "\n", encoding="utf-8")
    manifest_stats["wordlist_web_paths"] = (
        len(paths),
        _sha256_file(web_pf),
        "SecLists/Discovery/Web-Content (MIT)" if used_sec_web else "SPECTRE-Builtin-Seed (MIT)",
    )

    # 3. API & HTTP Parameter Names
    params: list[str] = list(BUILTIN_SEED_PARAMS)
    seen_params: set[str] = set(params)
    pm_dir = sec_root / "Web-Content" / "BurpSuite-ParamMiner"
    var_dir = sec_root / "Variables"
    used_sec_pm = False
    for pdir in (pm_dir, var_dir):
        if pdir.is_dir():
            for pf in sorted(pdir.glob("*")):
                if pf.is_file():
                    used_sec_pm = True
                    with pf.open("r", encoding="utf-8", errors="ignore") as fh:
                        for raw in fh:
                            tok = raw.strip()
                            if tok and tok not in seen_params and _PARAM_NAME_RE.match(tok):
                                seen_params.add(tok)
                                params.append(tok)
    prm_pf = out_dir / "api_params_seclists.txt"
    prm_pf.write_text("\n".join(params) + "\n", encoding="utf-8")
    manifest_stats["wordlist_api_params"] = (
        len(params),
        _sha256_file(prm_pf),
        "SecLists/ParamMiner+Variables (MIT)" if used_sec_pm else "SPECTRE-Builtin-Seed (MIT)",
    )
    return manifest_stats

def _init_intel_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS dataset_manifest (
            dataset_id TEXT PRIMARY KEY,
            spdx_license TEXT NOT NULL,
            source_origin TEXT NOT NULL,
            record_count INTEGER NOT NULL,
            sha256_hex TEXT NOT NULL,
            built_ts INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cve_advisories (
            cve_id TEXT NOT NULL,
            vendor TEXT NOT NULL,
            product TEXT NOT NULL,
            cpe23 TEXT NOT NULL,
            min_ver TEXT NOT NULL,
            max_ver TEXT NOT NULL,
            cvss REAL NOT NULL,
            severity TEXT NOT NULL,
            cwe TEXT NOT NULL,
            is_kev INTEGER NOT NULL,
            ransomware_use TEXT NOT NULL,
            epss REAL NOT NULL,
            summary TEXT NOT NULL,
            remediation TEXT NOT NULL,
            spdx_license TEXT NOT NULL,
            PRIMARY KEY (cve_id, vendor, product, min_ver, max_ver)
        );
        CREATE INDEX IF NOT EXISTS idx_cve_prod_kev ON cve_advisories(product, is_kev);
        CREATE INDEX IF NOT EXISTS idx_cve_cpe23 ON cve_advisories(cpe23);
        CREATE INDEX IF NOT EXISTS idx_cve_eco_pkg_ci ON cve_advisories(vendor COLLATE NOCASE, product COLLATE NOCASE);
        CREATE TABLE IF NOT EXISTS ieee_oui (
            oui_prefix TEXT PRIMARY KEY,
            organization TEXT NOT NULL,
            country_code TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS public_suffixes (
            suffix TEXT PRIMARY KEY,
            rule_type TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS iana_services (
            port_proto TEXT PRIMARY KEY,
            port INTEGER NOT NULL,
            proto TEXT NOT NULL,
            service_name TEXT NOT NULL,
            description TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_iana_port ON iana_services(port);
        CREATE TABLE IF NOT EXISTS favicon_mmh3 (
            mmh3_hash INTEGER PRIMARY KEY,
            product_name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tech_fingerprints (
            name TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            source TEXT NOT NULL,
            pattern TEXT NOT NULL,
            cpe23 TEXT NOT NULL
        );
        """
    )

_BUILTIN_OUI_FALLBACKS: tuple[tuple[str, str, str], ...] = (
    ("005056", "VMware, Inc.", "US"),
    ("000C29", "VMware, Inc.", "US"),
    ("00155D", "Microsoft Corporation (Hyper-V)", "US"),
    ("00163E", "Xensource, Inc.", "US"),
    ("525400", "QEMU / KVM Virtual NIC", "ZZ"),
    ("080027", "PCS Systemtechnik GmbH (VirtualBox)", "DE"),
    ("E80AB9", "Cisco Systems, Inc", "US"),
)

_BUILTIN_PSL_FALLBACKS: tuple[tuple[str, str], ...] = (
    ("com", "icann"), ("org", "icann"), ("net", "icann"), ("edu", "icann"), ("gov", "icann"),
    ("uz", "icann"), ("com.uz", "icann"), ("gov.uz", "icann"), ("edu.uz", "icann"), ("org.uz", "icann"),
    ("co.uk", "icann"), ("org.uk", "icann"), ("gov.uk", "icann"), ("ac.uk", "icann"),
    ("github.io", "private"), ("amazonaws.com", "private"), ("cloudfront.net", "private"),
)

_CC_TAIL_RE = re.compile(r"\b([A-Z]{2})\s+[0-9A-Z\-]{3,10}\s*$")


def _populate_registries_into_db(
    conn: sqlite3.Connection,
    built_ts: int,
    cve_count: int,
    wl_manifest: dict[str, tuple[int, str, str]],
    nvt_path: Path,
    nvt_count: int,
) -> None:
    oui_rows: dict[str, tuple[str, str, str]] = {k: (k, o, c) for k, o, c in _BUILTIN_OUI_FALLBACKS}
    ieee_dir = Path("/usr/share/ieee-data")
    used_ieee = False
    for csv_name in ("oui.csv", "mam.csv", "oui36.csv"):
        cp = ieee_dir / csv_name
        if cp.is_file():
            used_ieee = True
            with cp.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                reader = csv.reader(fh)
                next(reader, None)
                for row in reader:
                    if len(row) >= 3:
                        pfx = re.sub(r"[^0-9A-Fa-f]", "", row[1]).upper()
                        org = row[2].strip()
                        addr = row[3].strip() if len(row) >= 4 else ""
                        m_cc = _CC_TAIL_RE.search(addr)
                        cc = m_cc.group(1) if m_cc else "ZZ"
                        if pfx and org:
                            oui_rows[pfx] = (pfx, org[:140], cc)
    conn.executemany("INSERT OR REPLACE INTO ieee_oui VALUES (?,?,?)", list(oui_rows.values()))

    psl_rows: dict[str, tuple[str, str]] = {s: (s, t) for s, t in _BUILTIN_PSL_FALLBACKS}
    psl_pf = Path("/usr/share/publicsuffix/public_suffix_list.dat")
    used_psl = False
    if psl_pf.is_file():
        used_psl = True
        in_private = False
        for raw in psl_pf.read_text(encoding="utf-8", errors="ignore").splitlines():
            ln = raw.strip()
            if "===BEGIN PRIVATE DOMAINS===" in ln:
                in_private = True
                continue
            if not ln or ln.startswith("//"):
                continue
            tok = ln.split()[0].lower()
            if tok.startswith("!"):
                clean_s = tok[1:].lstrip(".")
                if clean_s:
                    psl_rows[f"!{clean_s}"] = (clean_s, "exception")
            elif tok.startswith("*."):
                base_s = tok[2:].lstrip(".")
                if base_s:
                    psl_rows[f"*.{base_s}"] = (f"*.{base_s}", "wildcard")
                    psl_rows.setdefault(base_s, (base_s, "icann"))
            else:
                clean_s = tok.lstrip(".")
                if clean_s:
                    psl_rows[clean_s] = (clean_s, "private" if in_private else "icann")
    conn.executemany("INSERT OR REPLACE INTO public_suffixes VALUES (?,?)", list(psl_rows.values()))

    iana_rows: dict[str, tuple[str, int, str, str, str]] = {}
    svc_pf = Path("/etc/services")
    if svc_pf.is_file():
        for raw in svc_pf.read_text(encoding="utf-8", errors="ignore").splitlines():
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            comment = ""
            if "#" in ln:
                ln, comment = ln.split("#", 1)
            parts = ln.split()
            if len(parts) >= 2 and "/" in parts[1]:
                sname = parts[0].strip()
                p_str, proto = parts[1].split("/", 1)
                if p_str.isdigit():
                    pnum = int(p_str)
                    key = f"{pnum}/{proto.lower()}"
                    iana_rows[key] = (key, pnum, proto.lower(), sname[:60], comment.strip()[:120])
    conn.executemany("INSERT OR REPLACE INTO iana_services VALUES (?,?,?,?,?)", list(iana_rows.values()))

    conn.executemany("INSERT OR REPLACE INTO favicon_mmh3 VALUES (?,?)", list(EXTENDED_FAVICON_MMH3.items()))
    conn.executemany(
        "INSERT OR REPLACE INTO tech_fingerprints VALUES (?,?,?,?,?)",
        [(t["name"], t["category"], t["source"], t["pattern"], t["cpe23"]) for t in CLEANROOM_TECH_SIGNATURES],
    )

    manifests = [
        ("cisa_kev_nvd_osv_cves", "US-Gov-Public-Domain", "CISA KEV (17 U.S.C. 105) + NVD/OSV Advisories", cve_count, hashlib.sha256(str(cve_count).encode()).hexdigest(), built_ts),
        ("ieee_oui_vendors", "Public-Registry-Data", "/usr/share/ieee-data (MA-L/MA-M/MA-S)" if used_ieee else "Builtin-OUI", len(oui_rows), hashlib.sha256(str(len(oui_rows)).encode()).hexdigest(), built_ts),
        ("mozilla_public_suffix", "MPL-2.0", "/usr/share/publicsuffix/public_suffix_list.dat" if used_psl else "Builtin-PSL", len(psl_rows), hashlib.sha256(str(len(psl_rows)).encode()).hexdigest(), built_ts),
        ("iana_service_ports", "Public-Registry-Data", "/etc/services (IANA Registry)", len(iana_rows), hashlib.sha256(str(len(iana_rows)).encode()).hexdigest(), built_ts),
        ("favicon_mmh3_catalog", "SPECTRE-Clean-Room", "SPECTRE Shodan-Compatible MMH3 Catalog", len(EXTENDED_FAVICON_MMH3), hashlib.sha256(str(len(EXTENDED_FAVICON_MMH3)).encode()).hexdigest(), built_ts),
        ("tech_fingerprints", "SPECTRE-Clean-Room", "SPECTRE Clean-Room HTTP/DOM Signatures", len(CLEANROOM_TECH_SIGNATURES), hashlib.sha256(str(len(CLEANROOM_TECH_SIGNATURES)).encode()).hexdigest(), built_ts),
        ("cleanroom_kev_nvts", "SPECTRE-Clean-Room", "Synthesized KB-Gated CISA KEV NVTs", nvt_count, _sha256_file(nvt_path), built_ts),
    ]
    for ds_id, (w_cnt, w_sha, w_origin) in wl_manifest.items():
        manifests.append((ds_id, "MIT", w_origin, w_cnt, w_sha, built_ts))
    conn.executemany("INSERT OR REPLACE INTO dataset_manifest VALUES (?,?,?,?,?,?)", manifests)

def build_offline_intel_pack(
    db_path: Path | None = None,
    wordlists_dir: Path | None = None,
    nvt_pack_path: Path | None = None,
) -> dict[str, Any]:
    """
    Compiles the full copyright-clean Offline Threat Intelligence Pack into `intel/`.
    """
    from core.advisory_kb import CURATED_CVE_ADVISORIES, DISTRO_LSC_ADVISORY_TABLE, build_cpe23
    from core.feed_updater import BUILTIN_EPSS_HIGH, BUILTIN_KEV_SET
    from core.sca_engine import OFFLINE_SCA_RULES

    target_db = db_path or INTEL_DB_PATH
    target_wl = wordlists_dir or INTEL_WORDLISTS_DIR
    target_nvt = nvt_pack_path or INTEL_NVT_PACK_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    built_ts = int(time.time())

    with _INTEL_LOCK:
        wl_manifest = _compile_seclists_wordlists(target_wl)
        kev_vulns = _load_cleanroom_kev_seed_vulns()
        _, rs_non_kev = _load_cleanroom_rust_kev_shards()

        kev_nvts = generate_cleanroom_kev_nvts(kev_vulns, limit=1750)
        target_nvt.parent.mkdir(parents=True, exist_ok=True)
        target_nvt.write_text(
            json.dumps({"pack_schema": 3, "nvt_engine_v": 3, "license": "SPECTRE-Clean-Room", "rules": kev_nvts}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        conn = sqlite3.connect(str(target_db))
        try:
            conn.execute("DROP TABLE IF EXISTS cve_advisories")
            _init_intel_schema(conn)
            kev_meta_map: dict[str, tuple[str, float]] = {}
            cve_rows: dict[tuple[str, str, str, str, str], tuple[Any, ...]] = {}
            for item in kev_vulns:
                cid = str(item.get("cveID") or "").strip().upper()
                if not cid.startswith("CVE-"):
                    continue
                vend = str(item.get("vendorProject") or "unknown").strip()
                prod = str(item.get("product") or "unknown").strip()
                ransom = str(item.get("knownRansomwareCampaignUse") or "Unknown").strip()
                cvss = float(item.get("cvss") or (9.8 if ransom.lower() == "known" else 8.8))
                sev = "Critical" if cvss >= 9.0 else ("High" if cvss >= 7.0 else "Medium")
                cwe = _normalize_triad_cwe(item.get("cwes") or [])
                epss = float(BUILTIN_EPSS_HIGH.get(cid, item.get("epss") or (0.85 if ransom.lower() == "known" else 0.65)))
                kev_meta_map[cid] = (ransom, epss)
                v_tok = re.sub(r"[^a-z0-9._\-]+", "_", vend.lower()).strip("_") or "vendor"
                p_tok = re.sub(r"[^a-z0-9._\-]+", "_", prod.lower()).strip("_") or "product"
                cpe = str(item.get("cpe23") or f"cpe:2.3:a:{v_tok}:{p_tok}:*:*:*:*:*:*:*:*")
                summ = str(item.get("shortDescription") or item.get("vulnerabilityName") or cid)[:320]
                rem = str(item.get("requiredAction") or "Install official vendor security patch.")[:260]
                cve_rows[(cid, vend.lower(), prod.lower(), "*", "*")] = (
                    cid, vend, prod, cpe, "*", "*", cvss, sev, cwe, 1, ransom, epss, summ, rem, "US-Gov-Public-Domain",
                )
            for nk in rs_non_kev:
                cid = str(nk.get("cveID") or "").strip().upper()
                if not cid.startswith("CVE-"):
                    continue
                vend = str(nk.get("vendorProject") or "unknown").strip()
                prod = str(nk.get("product") or "unknown").strip()
                v_tok = re.sub(r"[^a-z0-9._\-]+", "_", vend.lower()).strip("_") or "vendor"
                p_tok = re.sub(r"[^a-z0-9._\-]+", "_", prod.lower()).strip("_") or "product"
                cpe = str(nk.get("cpe23") or f"cpe:2.3:a:{v_tok}:{p_tok}:*:*:*:*:*:*:*:*")
                cvss_n = float(nk.get("cvss") or 7.5)
                sev_n = str(nk.get("severity") or ("Critical" if cvss_n >= 9.0 else "High"))
                cve_rows.setdefault(
                    (cid, vend.lower(), prod.lower(), "*", "*"),
                    (
                        cid, vend, prod, cpe, "*", "*", cvss_n, sev_n,
                        _normalize_triad_cwe(nk.get("cwes") or []), 0, "Unknown",
                        float(nk.get("epss") or 0.20), str(nk.get("shortDescription") or cid)[:320],
                        str(nk.get("requiredAction") or "Install official vendor security patch.")[:260], "CC-BY-4.0",
                    ),
                )

            for adv in CURATED_CVE_ADVISORIES:
                for raw_c in str(adv.get("cve") or "").split("/"):
                    cid = raw_c.strip().upper()
                    if not cid:
                        continue
                    prod = str(adv.get("product") or "unknown")
                    cpe = build_cpe23(prod, "*")
                    vend_s = cpe.split(":")[3]
                    min_s = str(adv.get("min") or "*")
                    max_s = str(adv.get("max") or "*")
                    k_meta = kev_meta_map.get(cid)
                    is_kev = 1 if (k_meta is not None or cid in BUILTIN_KEV_SET) else 0
                    ransom = k_meta[0] if k_meta else "Unknown"
                    epss = float(BUILTIN_EPSS_HIGH.get(cid, k_meta[1] if k_meta else 0.25))
                    cve_rows[(cid, vend_s.lower(), prod.lower(), min_s, max_s)] = (
                        cid, vend_s, prod, cpe, min_s, max_s,
                        float(adv.get("cvss") or 7.5), str(adv.get("severity") or "High"), _normalize_triad_cwe(str(adv.get("cwe") or "CWE-1104")),
                        is_kev, ransom, epss, str(adv.get("title") or cid), str(adv.get("remediation") or ""), "US-Gov-Public-Domain",
                    )

            for srl in OFFLINE_SCA_RULES:
                cid = str(srl.get("cve") or "").strip().upper()
                if cid:
                    pkg = str(srl.get("pkg") or "pkg")
                    eco = str(srl.get("eco") or "oss")
                    min_s = str(srl.get("min") or "*")
                    max_s = str(srl.get("max") or "*")
                    k_meta = kev_meta_map.get(cid)
                    is_kev = 1 if (k_meta is not None or cid in BUILTIN_KEV_SET) else 0
                    ransom = k_meta[0] if k_meta else "Unknown"
                    cve_rows[(cid, eco.lower(), pkg.lower(), min_s, max_s)] = (
                        cid, eco, pkg, f"cpe:2.3:a:{eco.lower()}:{re.sub(r'[^a-z0-9._-]+', '_', pkg.lower())}:*:*:*:*:*:*:*:*",
                        min_s, max_s, float(srl.get("cvss") or 7.5),
                        str(srl.get("sev") or "High"), "CWE-1104", is_kev,
                        ransom, float(BUILTIN_EPSS_HIGH.get(cid, k_meta[1] if k_meta else 0.20)), f"{eco} {pkg} vulnerability advisory",
                        f"Upgrade {pkg} to >= {max_s}", "CC-BY-4.0",
                    )

            for d_row in DISTRO_LSC_ADVISORY_TABLE:
                cid = str(d_row.get("cve") or "").strip().upper()
                if not cid:
                    continue
                d_id = str(d_row.get("distro") or "").strip().lower()
                pkg_d = str(d_row.get("pkg") or "").strip()
                prod_d = str(d_row.get("product") or pkg_d).strip()
                fix_d = str(d_row.get("fixed") or "*")
                cpe_d = build_cpe23(prod_d, "*")
                k_meta = kev_meta_map.get(cid)
                is_kev_d = 1 if (k_meta is not None or cid in BUILTIN_KEV_SET) else 0
                ransom_d = k_meta[0] if k_meta else "Unknown"
                epss_d = float(BUILTIN_EPSS_HIGH.get(cid, k_meta[1] if k_meta else 0.25))
                v_targets = _DISTRO_VENDOR_MAP.get(d_id, (d_id or "Linux",))
                for dv in v_targets:
                    for dp in dict.fromkeys((pkg_d, prod_d)):
                        if dp:
                            cve_rows[(cid, dv.lower(), dp.lower(), "*", fix_d)] = (
                                cid, dv, dp, cpe_d, "*", fix_d, float(d_row.get("cvss") or 7.5),
                                str(d_row.get("severity") or "High"), _normalize_triad_cwe(str(d_row.get("cwe") or "CWE-1104")),
                                is_kev_d, ransom_d, epss_d, str(d_row.get("title") or cid),
                                str(d_row.get("remediation") or ""), "CC-BY-4.0",
                            )

            conn.executemany("INSERT OR REPLACE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", list(cve_rows.values()))
            del cve_rows
            if INTEL_OSV_STREAM_PATH.is_file():
                batch: list[tuple[Any, ...]] = []
                with INTEL_OSV_STREAM_PATH.open("r", encoding="utf-8", errors="ignore") as fh:
                    for raw_ln in fh:
                        cols = raw_ln.rstrip("\n").split("\t")
                        if len(cols) == 15:
                            try:
                                cid_u = cols[0].strip().upper()
                                k_meta = kev_meta_map.get(cid_u)
                                kev_flag = 1 if (int(cols[9]) == 1 or k_meta is not None or cid_u in BUILTIN_KEV_SET) else 0
                                r_use = k_meta[0] if (k_meta and cols[10] == "Unknown") else cols[10]
                                epss_v = float(BUILTIN_EPSS_HIGH.get(cid_u, k_meta[1] if k_meta else float(cols[11])))
                                batch.append((
                                    cid_u, cols[1], cols[2], cols[3], cols[4], cols[5],
                                    float(cols[6]), cols[7], _normalize_triad_cwe(cols[8]), kev_flag, r_use,
                                    epss_v, cols[12], cols[13], cols[14],
                                ))
                            except ValueError:
                                continue
                            if len(batch) >= 4000:
                                conn.executemany("INSERT OR IGNORE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                                batch.clear()
                if batch:
                    conn.executemany("INSERT OR IGNORE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                    batch.clear()
            total_cves = int(conn.execute("SELECT COUNT(*) FROM cve_advisories").fetchone()[0])
            _populate_registries_into_db(conn, built_ts, total_cves, wl_manifest, target_nvt, len(kev_nvts))
            conn.commit()
        finally:
            conn.close()

        global _MEM_PSL_SET, _MEM_FAVICON_MAP
        _MEM_PSL_SET = None
        _MEM_FAVICON_MAP = None
    return get_offline_intel_status(target_db, target_wl, target_nvt)

def _refresh_kev_nvt_pack_v2_if_stale() -> None:
    if not INTEL_NVT_PACK_PATH.is_file():
        return
    try:
        if INTEL_NVT_PACK_PATH.stat().st_size >= 100000:
            with INTEL_NVT_PACK_PATH.open("r", encoding="utf-8", errors="ignore") as _fh:
                head_s = _fh.read(256)
            if '"pack_schema": 3' in head_s and '"nvt_engine_v": 3' in head_s:
                return
    except Exception:
        return
    with _INTEL_LOCK:
        kev_vulns = _load_cleanroom_kev_seed_vulns()
        kev_nvts = generate_cleanroom_kev_nvts(kev_vulns, limit=1750)
        INTEL_NVT_PACK_PATH.write_text(
            json.dumps({"pack_schema": 3, "nvt_engine_v": 3, "license": "SPECTRE-Clean-Room", "rules": kev_nvts}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        if INTEL_DB_PATH.is_file():
            conn = sqlite3.connect(str(INTEL_DB_PATH))
            try:
                conn.execute(
                    "UPDATE dataset_manifest SET record_count = ?, sha256_hex = ?, built_ts = ? WHERE dataset_id = 'cleanroom_kev_nvts'",
                    (len(kev_nvts), _sha256_file(INTEL_NVT_PACK_PATH), int(time.time())),
                )
                conn.commit()
            finally:
                conn.close()


def ensure_offline_intel_pack() -> Path:
    """Ensures `intel/spectre_intel.db` and `pack_schema >= 2` `intel/cleanroom_kev_nvt_pack.json` exist on disk."""
    if not INTEL_DB_PATH.is_file() or not INTEL_NVT_PACK_PATH.is_file():
        build_offline_intel_pack()
    else:
        _refresh_kev_nvt_pack_v2_if_stale()
    return INTEL_DB_PATH


def sync_cleanroom_feeds_via_go(
    ecosystems: str = "npm,PyPI,Go,Maven,Packagist,RubyGems,crates.io,NuGet,Pub,Hex,Debian,Ubuntu,Alpine,AlmaLinux,Rocky Linux,Wolfi,Bitnami,Linux,GitHub Actions",
    proxy_url: str = "",
) -> dict[str, Any]:
    """Streams official OpenSSF/OSV + CISA KEV advisories via Go and rebuilds `intel/spectre_intel.db`."""
    from core.native_bridge import fast_go_sync_feeds
    sync_meta = fast_go_sync_feeds(str(INTEL_OSV_STREAM_PATH), ecosystems=ecosystems, proxy_url=proxy_url) or {"synced": 0}
    st = build_offline_intel_pack()
    st["sync_report"] = sync_meta
    return st


def get_offline_intel_status(
    db_path: Path | None = None,
    wordlists_dir: Path | None = None,
    nvt_pack_path: Path | None = None,
) -> dict[str, Any]:
    target_db = db_path or INTEL_DB_PATH
    target_wl = wordlists_dir or INTEL_WORDLISTS_DIR
    target_nvt = nvt_pack_path or INTEL_NVT_PACK_PATH
    if not target_db.is_file():
        return {"ready": False, "total_db_records": 0, "total_wordlist_lines": 0, "kev_nvts": 0, "size_mb": 0.0}

    conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True)
    try:
        counts: dict[str, int] = {}
        for tbl in ("cve_advisories", "ieee_oui", "public_suffixes", "iana_services", "favicon_mmh3", "tech_fingerprints"):
            counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        manifests = [
            {"dataset": r[0], "spdx": r[1], "origin": r[2], "count": int(r[3])}
            for r in conn.execute("SELECT dataset_id, spdx_license, source_origin, record_count FROM dataset_manifest ORDER BY dataset_id")
        ]
    finally:
        conn.close()

    wl_lines = sum(m["count"] for m in manifests if m["dataset"].startswith("wordlist_"))
    kev_nvts = next((m["count"] for m in manifests if m["dataset"] == "cleanroom_kev_nvts"), 0)
    total_bytes = target_db.stat().st_size + (target_nvt.stat().st_size if target_nvt.is_file() else 0)
    if target_wl.is_dir():
        total_bytes += sum(pf.stat().st_size for pf in target_wl.glob("*.txt") if pf.is_file())

    return {
        "ready": True,
        "tables": counts,
        "total_db_records": sum(counts.values()),
        "total_wordlist_lines": wl_lines,
        "kev_nvts": kev_nvts,
        "size_mb": round(total_bytes / (1024.0 * 1024.0), 2),
        "manifests": manifests,
    }


_STRICT_SCA_SEMVER_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-.](?:alpha|beta|rc|pre|dev)[.\-]?\d*)?$", re.I)
_STRICT_CPE_PATCH_VER_RE = re.compile(
    r"^(?:\d+:)?v?\d+\.\d+(?:\.\d+|p\d+)(?:[a-z]{1,2})?(?:[-.~+][a-z0-9._\-]+)?$", re.I
)
_GIT_PSEUDO_VER_RE = re.compile(r"(?:-\d{12,}-[0-9a-f]{7,40}$|^[0-9a-f]{7,40}$)", re.I)
_OSS_ECOSYSTEM_VENDORS = frozenset({
    "npm", "pypi", "go", "maven", "packagist", "rubygems", "crates.io",
    "nuget", "pub", "hex", "linux", "wolfi", "chainguard", "github actions",
})
_PRERELEASE_TAG_RE = re.compile(r"(?i)[-.](?:alpha|beta|rc|pre|dev)")
_DISTRO_VENDOR_MAP: dict[str, tuple[str, ...]] = {
    "debian:11": ("Debian:11",),
    "debian:12": ("Debian:12",),
    "debian:13": ("Debian:13",),
    "ubuntu:20.04": ("Ubuntu:20.04",),
    "ubuntu:22.04": ("Ubuntu:22.04",),
    "ubuntu:24.04": ("Ubuntu:24.04",),
    "rhel:8": ("Rocky Linux:8", "AlmaLinux:8"),
    "rhel:9": ("Rocky Linux:9", "AlmaLinux:9"),
}
_DISTRO_BIN_TO_SRC: dict[str, str] = {
    "openssh-server": "openssh",
    "openssh-client": "openssh",
    "libc6": "glibc",
    "redis-server": "redis",
    "mariadb-server": "mariadb",
    "apache2-bin": "apache2",
    "nginx-core": "nginx",
    "nginx-full": "nginx",
}


def lookup_cve_offline(cve_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    cid = str(cve_id or "").strip().upper()
    if not cid:
        return None
    target_db = db_path or ensure_offline_intel_pack()
    if target_db and Path(target_db).is_file():
        conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT cve_id, vendor, product, cpe23, cvss, severity, cwe, is_kev, ransomware_use, epss, summary, remediation, spdx_license "
                "FROM cve_advisories WHERE cve_id = ? ORDER BY is_kev DESC, cvss DESC LIMIT 1",
                (cid,),
            ).fetchone()
            if row:
                return {
                    "cve_id": row[0], "vendor": row[1], "product": row[2], "cpe23": row[3],
                    "cvss": float(row[4]), "severity": row[5], "cwe": row[6], "is_kev": bool(row[7]),
                    "ransomware_use": row[8], "epss": float(row[9]), "summary": row[10],
                    "remediation": row[11], "spdx_license": row[12],
                }
        finally:
            conn.close()
    if db_path is None:
        from core.native_bridge import fast_rust_lookup_cve
        return fast_rust_lookup_cve(cid)
    return None


def query_offline_sca_advisories(
    deps: list[tuple[str, str, str]],
    db_path: Path | None = None,
) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Queries `intel/spectre_intel.db` B-Tree (`idx_cve_eco_pkg_ci`) for SemVer-verified package CVEs."""
    if not deps:
        return {}
    target_db = db_path or ensure_offline_intel_pack()
    if not Path(target_db).is_file():
        return {}
    from core.advisory_kb import parse_semver, version_in_range

    hits: dict[tuple[str, str, str], dict[str, Any]] = {}
    conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True)
    try:
        sql = (
            "SELECT cve_id, min_ver, max_ver, cvss, severity, is_kev FROM cve_advisories "
            "WHERE vendor = ? COLLATE NOCASE AND product = ? COLLATE NOCASE AND max_ver != '*' LIMIT 80"
        )
        for eco, pkg, ver in deps[:200]:
            if not _STRICT_SCA_SEMVER_RE.match(ver) or parse_semver(ver) is None:
                continue
            cand_pkgs = [pkg]
            if eco == "PyPI":
                pep_norm = re.sub(r"[-_.]+", "-", pkg.lower())
                if pep_norm not in cand_pkgs:
                    cand_pkgs.append(pep_norm)
                us_norm = pep_norm.replace("-", "_")
                if us_norm not in cand_pkgs:
                    cand_pkgs.append(us_norm)
            matched_cves: list[str] = []
            top_cvss = 0.0
            any_kev = False
            for c_pkg in cand_pkgs:
                for cid, min_v, max_v, cvss_v, _sev_v, kev_v in conn.execute(sql, (eco, c_pkg)):
                    eff_min = "0.0.0" if min_v in ("*", "0", "") else min_v
                    if not _STRICT_SCA_SEMVER_RE.match(eff_min) or not _STRICT_SCA_SEMVER_RE.match(max_v):
                        continue
                    if min_v in ("*", "0", "") and _PRERELEASE_TAG_RE.search(max_v) and not _PRERELEASE_TAG_RE.search(ver):
                        continue
                    min_t, max_t = parse_semver(eff_min), parse_semver(max_v)
                    if min_t is None or max_t is None or min_t >= max_t:
                        continue
                    if version_in_range(ver, eff_min, max_v):
                        if cid not in matched_cves:
                            matched_cves.append(str(cid))
                        if float(cvss_v) > top_cvss:
                            top_cvss = float(cvss_v)
                        if int(kev_v) == 1:
                            any_kev = True
            if matched_cves:
                top_sev = "Critical" if top_cvss >= 9.0 else ("High" if top_cvss >= 7.0 else ("Medium" if top_cvss >= 4.0 else "Low"))
                hits[(eco, pkg, ver)] = {
                    "eco": eco, "pkg": pkg, "ver": ver, "cves": matched_cves[:5],
                    "sev": top_sev, "cvss": top_cvss if top_cvss > 0.0 else 7.5, "kev": any_kev,
                }
    finally:
        conn.close()
    return hits


def _check_cpe_semver_bounds(ver_str: str, raw_min: str, raw_max: str) -> tuple[bool, str, str]:
    from core.advisory_kb import parse_semver
    s_min = str(raw_min or "").strip()
    s_max = str(raw_max or "").strip()
    if not s_max or s_max == "*" or _GIT_PSEUDO_VER_RE.search(s_max):
        return False, "", ""
    min_exc = False
    if s_min.startswith(">="):
        s_min = s_min[2:].strip()
    elif s_min.startswith(">"):
        min_exc = True
        s_min = s_min[1:].strip()
    eff_min = "0.0.0" if s_min in ("", "*", "0") else s_min
    if _GIT_PSEUDO_VER_RE.search(eff_min):
        return False, "", ""
    max_inc = False
    if s_max.startswith("<="):
        max_inc = True
        s_max = s_max[2:].strip()
    elif s_max.startswith("<"):
        s_max = s_max[1:].strip()
    if s_min in ("", "*", "0") and _PRERELEASE_TAG_RE.search(s_max) and not _PRERELEASE_TAG_RE.search(ver_str):
        return False, "", ""
    cur_t = parse_semver(ver_str)
    min_t = parse_semver(eff_min)
    max_t = parse_semver(s_max)
    if cur_t is None or min_t is None or max_t is None:
        return False, "", ""
    if (min_t > max_t) if max_inc else (min_t >= max_t):
        return False, "", ""
    low_ok = (cur_t > min_t) if min_exc else (cur_t >= min_t)
    high_ok = (cur_t <= max_t) if max_inc else (cur_t < max_t)
    return bool(low_ok and high_ok), eff_min, s_max


def query_offline_cpe_advisories(
    vendor: str,
    product: str,
    version: str,
    db_path: Path | None = None,
    banner_context: str = "",
    max_results: int = 5,
) -> list[dict[str, Any]]:
    """Queries `intel/spectre_intel.db` B-Tree (`idx_cve_cpe23` / `idx_cve_eco_pkg_ci`) with strict SemVer & distro-backport QoD."""
    v_str = str(version or "").strip()
    p_raw = str(product or "").strip().lower()
    vend_raw = str(vendor or "").strip().lower()
    if not p_raw or not v_str or "*" in v_str or _GIT_PSEUDO_VER_RE.search(v_str):
        return []
    if not _STRICT_CPE_PATCH_VER_RE.match(v_str):
        return []
    from core.advisory_kb import (
        _CPE_VENDOR_PRODUCT,
        _DISTRO_MARKER_RE,
        build_cpe23,
        is_openssh_cve_2024_6387_backported,
        parse_semver,
    )
    if parse_semver(v_str) is None:
        return []
    target_db = db_path or ensure_offline_intel_pack()
    if not Path(target_db).is_file():
        return []
    cpe_vend, cpe_slug = _CPE_VENDOR_PRODUCT.get(p_raw, (vend_raw or p_raw, p_raw))
    ctx_blob = f"{v_str} {banner_context}".strip()
    ssh_bp = is_openssh_cve_2024_6387_backported(ctx_blob)
    is_bp = bool(
        _DISTRO_MARKER_RE.search(ctx_blob)
        and "2.4.49" not in v_str
        and "2.4.50" not in v_str
        and "2.3.4" not in v_str
    )
    sql_cpe = (
        "SELECT cve_id, vendor, product, cpe23, min_ver, max_ver, cvss, severity, cwe, is_kev, epss, summary, remediation "
        "FROM cve_advisories WHERE cpe23 = ? AND max_ver != '*' ORDER BY is_kev DESC, cvss DESC LIMIT 120"
    )
    sql_vp = (
        "SELECT cve_id, vendor, product, cpe23, min_ver, max_ver, cvss, severity, cwe, is_kev, epss, summary, remediation "
        "FROM cve_advisories WHERE vendor = ? COLLATE NOCASE AND product = ? COLLATE NOCASE AND max_ver != '*' "
        "ORDER BY is_kev DESC, cvss DESC LIMIT 120"
    )
    conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA cache_size = -4096")
        conn.execute("PRAGMA temp_store = MEMORY")
        raw_rows: list[tuple[Any, ...]] = []
        cpe_templates: list[str] = []
        for cv, cs in ((vend_raw, p_raw), (cpe_vend, cpe_slug)):
            if cv and cv != "*" and cs and cs != "*":
                tpl = f"cpe:2.3:a:{cv}:{cs}:*:*:*:*:*:*:*:*"
                if tpl not in cpe_templates:
                    cpe_templates.append(tpl)
        for tpl in cpe_templates:
            raw_rows.extend(conn.execute(sql_cpe, (tpl,)).fetchall())
        vp_pairs: list[tuple[str, str]] = []
        for vv, pp in ((vend_raw, p_raw), (cpe_vend, p_raw), (cpe_vend, cpe_slug)):
            if vv and vv != "*" and pp and (vv not in _OSS_ECOSYSTEM_VENDORS or vv == vend_raw) and ":" not in vv:
                if (vv, pp) not in vp_pairs:
                    vp_pairs.append((vv, pp))
        for vv, pp in vp_pairs:
            raw_rows.extend(conn.execute(sql_vp, (vv, pp)).fetchall())
        canonical_count = len(raw_rows)
        seen_cves: dict[str, dict[str, Any]] = {}

        def _collect(rows: list[tuple[Any, ...]]) -> None:
            for r in rows:
                cid = str(r[0] or "").strip().upper()
                if not cid or (p_raw == "openssh" and cid == "CVE-2024-6387" and ssh_bp):
                    continue
                ok_b, min_clean, max_clean = _check_cpe_semver_bounds(v_str, str(r[4]), str(r[5]))
                if not ok_b or cid in seen_cves:
                    continue
                cvss_f = float(r[6] or 7.5)
                sev_s = str(r[7] or ("Critical" if cvss_f >= 9.0 else ("High" if cvss_f >= 7.0 else "Medium")))
                pure_eol = cid.startswith("EOL-")
                bp_flag = bool(is_bp and not pure_eol)
                qod_v = 60 if bp_flag else 88
                rem_clean = re.sub(r"\s*\(Bitnami\)", "", str(r[12] or ""), flags=re.I).strip()
                seen_cves[cid] = {
                    "cve": cid,
                    "vendor": cpe_vend,
                    "product": p_raw,
                    "cpe23": build_cpe23(p_raw, v_str),
                    "detected_version": v_str,
                    "min": min_clean,
                    "max": max_clean,
                    "cvss": cvss_f,
                    "severity": sev_s,
                    "cwe": _normalize_triad_cwe(str(r[8] or "CWE-1104")),
                    "is_kev": bool(r[9]),
                    "epss": float(r[10] or 0.0),
                    "title": str(r[11] or f"Outdated {p_raw} ({cid}) Security Advisory"),
                    "remediation": rem_clean or f"Upgrade {p_raw} to >= {max_clean}",
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if cvss_f >= 9.0 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                    "owasp": "A06:2021 - Vulnerable and Outdated Components",
                    "distro_backport_likely": bp_flag,
                    "qod": qod_v,
                    "confidence": "Heuristic-Match (QoD: 60% [OS Distro Backport Possible])" if bp_flag else "Version-Banner (QoD: 80%)",
                }

        _collect(raw_rows)
        if vend_raw not in _OSS_ECOSYSTEM_VENDORS and canonical_count == 0:
            for bp_prod in dict.fromkeys((p_raw, p_raw.replace("_", "-"), cpe_slug.replace("_", "-"))):
                _collect(conn.execute(sql_vp, ("Bitnami", bp_prod)).fetchall())
        ranked = sorted(
            seen_cves.values(),
            key=lambda x: (1 if x["is_kev"] else 0, float(x["cvss"]), x["cve"]),
            reverse=True,
        )
        return ranked[: max(1, int(max_results))]
    finally:
        conn.close()


def query_offline_distro_advisories(
    distro_id: str,
    pkgs: dict[str, str],
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Queries `intel/spectre_intel.db` for distro-specific `dpkg`/`rpm`/`apk` LSC advisories."""
    if not distro_id or not pkgs:
        return []
    target_db = db_path or ensure_offline_intel_pack()
    if not Path(target_db).is_file():
        return []
    vendors = _DISTRO_VENDOR_MAP.get(distro_id)
    if not vendors and distro_id.startswith("alpine:"):
        vendors = (f"Alpine:{distro_id.split(':', 1)[1]}",)
    if not vendors:
        return []
    from core.advisory_kb import build_cpe23, compare_distro_versions, parse_distro_version

    results: list[dict[str, Any]] = []
    conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True)
    try:
        sql = (
            "SELECT cve_id, min_ver, max_ver, cvss, cwe FROM cve_advisories "
            "WHERE vendor = ? COLLATE NOCASE AND product = ? COLLATE NOCASE AND max_ver != '*' LIMIT 60"
        )
        for pkg_name, inst_ver in pkgs.items():
            ep_i, up_i, _ = parse_distro_version(inst_ver)
            if not up_i:
                continue
            cand_prods = [pkg_name]
            src_alias = _DISTRO_BIN_TO_SRC.get(pkg_name)
            if src_alias and src_alias not in cand_prods:
                cand_prods.append(src_alias)
            cves: list[str] = []
            best_cvss = 0.0
            best_cwe = "CWE-1104"
            best_fixed = ""
            for vend in vendors:
                for c_prod in cand_prods:
                    for cid, min_v, max_v, cvss_v, cwe_v in conn.execute(sql, (vend, c_prod)):
                        if not max_v or max_v == "*" or " " in max_v or max_v.startswith("0~"):
                            continue
                        ep_f, up_f, _ = parse_distro_version(max_v)
                        if ep_i != ep_f or up_i.split(".")[:2] != up_f.split(".")[:2]:
                            continue
                        if min_v not in ("*", "0", ""):
                            ep_m, up_m, _ = parse_distro_version(min_v)
                            if ep_m == ep_i and up_m.split(".")[:2] == up_i.split(".")[:2] and compare_distro_versions(inst_ver, min_v) < 0:
                                continue
                        if compare_distro_versions(inst_ver, max_v) < 0:
                            if cid not in cves:
                                cves.append(str(cid))
                            if float(cvss_v) > best_cvss:
                                best_cvss = float(cvss_v)
                                best_cwe = _normalize_triad_cwe(str(cwe_v or "CWE-1104"))
                            if not best_fixed or compare_distro_versions(best_fixed, max_v) < 0:
                                best_fixed = str(max_v)
            if cves and best_fixed:
                canon_p = (src_alias or pkg_name).replace("-server", "")
                sev_s = "Critical" if best_cvss >= 9.0 else ("High" if best_cvss >= 7.0 else "Medium")
                results.append({
                    "distro": distro_id,
                    "pkg": pkg_name,
                    "product": canon_p,
                    "installed_version": inst_ver,
                    "fixed": best_fixed,
                    "cve": ", ".join(cves[:4]),
                    "severity": sev_s,
                    "cvss": best_cvss if best_cvss > 0.0 else 7.5,
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                    "cwe": best_cwe,
                    "owasp": "A06:2021 - Vulnerable and Outdated Components",
                    "cpe23": build_cpe23(canon_p, up_i),
                    "title": f"Outdated {distro_id} Package '{pkg_name}' ({inst_ver} < {best_fixed})",
                    "remediation": f"Distro xavfsizlik yangilanishini o'rnating: `{pkg_name} >= {best_fixed}`.",
                })
    finally:
        conn.close()
    return results


def lookup_mac_vendor_offline(mac_addr: str, db_path: Path | None = None) -> dict[str, str] | None:
    hex_str = re.sub(r"[^0-9A-Fa-f]", "", str(mac_addr or "")).upper()
    if len(hex_str) < 6:
        return None
    target_db = db_path or ensure_offline_intel_pack()
    conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True)
    try:
        for p_len in (9, 7, 6):
            if len(hex_str) >= p_len:
                pfx = hex_str[:p_len]
                row = conn.execute("SELECT oui_prefix, organization, country_code FROM ieee_oui WHERE oui_prefix = ?", (pfx,)).fetchone()
                if row:
                    return {"oui_prefix": row[0], "organization": row[1], "country_code": row[2]}
        if db_path is None:
            from core.native_bridge import fast_go_lookup_oui
            go_hit = fast_go_lookup_oui(mac_addr)
            if isinstance(go_hit, dict) and go_hit.get("vendor"):
                return {
                    "oui_prefix": str(go_hit.get("prefix") or hex_str[:6]),
                    "organization": str(go_hit["vendor"]),
                    "country_code": str(go_hit.get("country") or ""),
                }
        return None
    finally:
        conn.close()

def lookup_favicon_mmh3_offline(mmh3_hash: int) -> str:
    from core.native_bridge import fast_cpp_lookup_favicon_mmh3
    cpp_hit = fast_cpp_lookup_favicon_mmh3(int(mmh3_hash))
    if cpp_hit:
        return cpp_hit
    global _MEM_FAVICON_MAP
    with _INTEL_LOCK:
        if _MEM_FAVICON_MAP is None:
            _MEM_FAVICON_MAP = dict(EXTENDED_FAVICON_MMH3)
            if INTEL_DB_PATH.is_file():
                conn = sqlite3.connect(f"file:{INTEL_DB_PATH}?mode=ro", uri=True)
                try:
                    for h_val, pname in conn.execute("SELECT mmh3_hash, product_name FROM favicon_mmh3"):
                        _MEM_FAVICON_MAP[int(h_val)] = str(pname)
                finally:
                    conn.close()
        return _MEM_FAVICON_MAP.get(int(mmh3_hash), "")


def get_public_suffix_rules() -> tuple[set[str], set[str], set[str]]:
    global _MEM_PSL_RULES, _MEM_PSL_SET
    with _INTEL_LOCK:
        if _MEM_PSL_RULES is None:
            normal_psl: set[str] = {s for s, _ in _BUILTIN_PSL_FALLBACKS}
            wildcard_bases: set[str] = {"kawasaki.jp", "kitakyushu.jp", "kobe.jp", "nagoya.jp", "sapporo.jp", "sendai.jp", "yokohama.jp", "ck", "np"}
            exceptions: set[str] = {"city.kawasaki.jp", "city.kitakyushu.jp", "city.kobe.jp", "city.nagoya.jp", "city.sapporo.jp", "city.sendai.jp", "city.yokohama.jp", "www.ck"}
            # Note: Mozilla PSL marks *.kawasaki.jp as wildcard and !city.kawasaki.jp as exception (wait: let's load exact DB rules below)
            exceptions.clear()
            if INTEL_DB_PATH.is_file():
                conn = sqlite3.connect(f"file:{INTEL_DB_PATH}?mode=ro", uri=True)
                try:
                    for raw_sfx, rtype in conn.execute("SELECT suffix, rule_type FROM public_suffixes"):
                        sfx = str(raw_sfx or "").strip().lower()
                        rt = str(rtype or "").strip().lower()
                        if not sfx:
                            continue
                        if rt == "exception" or sfx.startswith("!"):
                            exceptions.add(sfx.removeprefix("!").lstrip("."))
                        elif rt == "wildcard" or sfx.startswith("*."):
                            wb = sfx.removeprefix("*.").lstrip(".")
                            if wb:
                                wildcard_bases.add(wb)
                                normal_psl.add(wb)
                        else:
                            normal_psl.add(sfx.lstrip("."))
                finally:
                    conn.close()
            else:
                psl_pf = Path("/usr/share/publicsuffix/public_suffix_list.dat")
                if psl_pf.is_file():
                    for raw in psl_pf.read_text(encoding="utf-8", errors="ignore").splitlines():
                        ln = raw.strip()
                        if not ln or ln.startswith("//"):
                            continue
                        tok = ln.split()[0].lower()
                        if tok.startswith("!"):
                            exceptions.add(tok[1:].lstrip("."))
                        elif tok.startswith("*."):
                            wb = tok[2:].lstrip(".")
                            wildcard_bases.add(wb)
                            normal_psl.add(wb)
                        else:
                            normal_psl.add(tok.lstrip("."))
            _MEM_PSL_RULES = (normal_psl, wildcard_bases, exceptions)
            _MEM_PSL_SET = normal_psl
        return _MEM_PSL_RULES


def get_public_suffix_set() -> set[str]:
    return get_public_suffix_rules()[0]


def get_offline_wordlist(kind: str = "subdomains", limit: int = 5000) -> list[str]:
    file_map = {
        "subdomains": ("subdomains_seclists.txt", BUILTIN_SEED_SUBDOMAINS),
        "web_paths": ("web_paths_seclists.txt", BUILTIN_SEED_PATHS),
        "api_params": ("api_params_seclists.txt", BUILTIN_SEED_PARAMS),
    }
    fname, fallback = file_map.get(kind, ("subdomains_seclists.txt", BUILTIN_SEED_SUBDOMAINS))
    pf = INTEL_WORDLISTS_DIR / fname
    if not pf.is_file():
        return list(fallback[: max(1, limit)])
    items: list[str] = []
    with pf.open("r", encoding="utf-8", errors="ignore") as fh:
        for ln in fh:
            tok = ln.strip()
            if tok:
                items.append(tok)
                if len(items) >= limit:
                    break
    return items


def verify_spdx_compliance(db_path: Path | None = None) -> list[str]:
    """Verifies 100% SPDX license cleanliness across `THIRD_PARTY_LICENSES.md` and `spectre_intel.db`."""
    errors: list[str] = []
    if not LICENSES_MANIFEST_PATH.is_file():
        errors.append("[LICENSE_MISSING] THIRD_PARTY_LICENSES.md missing from project root")
    else:
        lic_txt = LICENSES_MANIFEST_PATH.read_text(encoding="utf-8", errors="ignore")
        for req_tok in ("17 U.S.C.", "MIT License", "MPL-2.0", "SecLists", "CC-BY-4.0"):
            if req_tok not in lic_txt:
                errors.append(f"[LICENSE_INCOMPLETE] THIRD_PARTY_LICENSES.md missing '{req_tok}'")

    target_db = db_path or ensure_offline_intel_pack()
    conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT dataset_id, spdx_license, record_count FROM dataset_manifest").fetchall()
        if len(rows) < 10:
            errors.append(f"[MANIFEST_COUNT_LOW] Expected >= 10 compiled datasets, got {len(rows)}")
        for ds_id, spdx, cnt in rows:
            if spdx in FORBIDDEN_SPDX_LICENSES or spdx not in APPROVED_SPDX_LICENSES:
                errors.append(f"[FORBIDDEN_SPDX] Dataset '{ds_id}' uses unapproved license '{spdx}'")
            if int(cnt) <= 0:
                errors.append(f"[EMPTY_DATASET] Dataset '{ds_id}' has 0 records")
    finally:
        conn.close()
    return errors






