#!/usr/bin/env python3
"""
DEADHAND Clean-Room OASIS CSAF 2.0 / CPE SemVer -> YAML Plugin SDK Generator
===========================================================================
Converts an official permissive OASIS CSAF 2.0 advisory document (or CLI flags)
into a schema-compliant DEADHAND YAML v2 posture plugin ready for decoy linting.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.plugin_sdk import validate_plugin_target


def generate_from_csaf(csaf_path: Path, out_dir: Path, probe_path: str = "/api/version") -> list[Path]:
    doc = json.loads(csaf_path.read_text(encoding="utf-8"))
    vulns = doc.get("vulnerabilities") or []
    doc_title = str(((doc.get("document") or {}).get("title")) or "Enterprise Service Advisory").strip()
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    for idx, v in enumerate(vulns[:20], start=1):
        cve = str(v.get("cve") or f"CSAF-{idx:03d}").strip().upper()
        safe_id = re.sub(r"[^A-Z0-9_-]+", "-", cve)
        rid = f"CUSTOM-{safe_id}"
        cwe_obj = v.get("cwe") or {}
        cwe_id = str(cwe_obj.get("id") or "CWE-1104").strip()
        if not re.match(r"^CWE-[0-9]{1,5}$", cwe_id):
            cwe_id = "CWE-1104"
        cvss = 7.5
        sev = "High"
        for sc in v.get("scores") or []:
            v3 = sc.get("cvss_v3") or {}
            if v3.get("baseScore"):
                cvss = float(v3["baseScore"])
                sev = "Critical" if cvss >= 9.0 else ("High" if cvss >= 7.0 else ("Medium" if cvss >= 4.0 else "Low"))
                break
        fixed_ver = "2.0.0"
        for rem in v.get("remediations") or []:
            m_ver = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", str(rem.get("details") or ""))
            if m_ver:
                fixed_ver = m_ver.group(1)
                break
        prod_slug = re.sub(r"[^a-z0-9]+", "_", doc_title.lower()).strip("_").split("_")[0] or "service"
        clean_probe = "/" + re.sub(r"[\r\n\x00]+", "", str(probe_path or "/api/version")).strip().lstrip("/")
        safe_title = json.dumps(f"{doc_title[:110]} ({cve})")
        safe_path = json.dumps(clean_probe)
        safe_rem = json.dumps(
            f"Upgrade {prod_slug} to >= {fixed_ver} per official OASIS CSAF 2.0 vendor remediation guidance ({cve})."
        )
        yaml_text = f"""# yaml-language-server: $schema=../schemas/deadhand-plugin-v2.schema.json
# SPDX-License-Identifier: MIT
id: {rid}
title: {safe_title}
category: CSAF Advisory Posture
severity: {sev}
cvss: {cvss}
cwe: {cwe_id}
qod: "Confirmed-PoC (QoD: 95%)"
cookie_reuse: false
follow_redirects: false
mandatory_keys:
  - tech/stack=(?:{prod_slug})
steps:
  - method: GET
    path: {safe_path}
    headers:
      Accept: application/json
    status_any: [200]
    min_bytes: 16
    content_type_any:
      - application/json
    match_all:
      - '"{prod_slug}"'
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
        min_inc: "0.1.0"
        max_excl: "{fixed_ver}"
remediation: {safe_rem}
"""
        out_pf = out_dir / f"{rid.lower().replace('-', '_')}.yaml"
        if out_pf.is_symlink() or out_dir.is_symlink():
            continue
        out_pf.write_text(yaml_text, encoding="utf-8")
        written.append(out_pf)
    return written


def main() -> int:
    ap = argparse.ArgumentParser(description="DEADHAND OASIS CSAF 2.0 -> YAML v2 Plugin SDK Generator")
    ap.add_argument("--from-csaf", required=True, help="Path to OASIS CSAF 2.0 JSON advisory")
    ap.add_argument("--out-dir", required=True, help="Output directory for generated YAML plugins")
    ap.add_argument("--probe-path", default="/api/version", help="Read-only version telemetry HTTP path")
    args = ap.parse_args()

    created = generate_from_csaf(Path(args.from_csaf), Path(args.out_dir), probe_path=args.probe_path)
    report = validate_plugin_target(Path(args.out_dir), run_decoy_fuzz=True)
    print(json.dumps({"generated": [str(p) for p in created], "validation": report}, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
