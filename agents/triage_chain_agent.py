import json
import re
import urllib.parse
from pathlib import Path

from core.database import DatabaseManager


class TriageAndChainSuperAgent:
    """
    Phase 3 Engine: Asset-Bound Attack Graph Correlation, Triage & Report Studio.
    Correlates findings, cookies, ports, JS sinks, and API routes per exact host/origin.
    """

    def __init__(self, db: DatabaseManager, reports_dir: str | Path | None = None):
        self.db = db
        default_rep = Path(__file__).resolve().parent.parent / "reports"
        self.reports_dir = Path(reports_dir) if reports_dir else default_rep
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _extract_asset_host(asset_str: str, known_hosts: set[str], ip_to_host: dict[str, str]) -> str:
        s = (asset_str or "").strip()
        if not s:
            return ""
        if s.startswith(("http://", "https://")):
            h = (urllib.parse.urlparse(s).hostname or "").lower()
            return ip_to_host.get(h, h)
        first = s.split()[0].split(":")[0].strip("()").lower()
        if first in ip_to_host:
            return ip_to_host[first]
        if first in known_hosts:
            return first
        low_s = s.lower()
        for kh in sorted(known_hosts, key=lambda x: (-len(x), x)):
            if re.search(r"(?<![a-z0-9.\-])" + re.escape(kh) + r"(?![a-z0-9\-])", low_s):
                return kh
        return ""

    def run_triage_and_chaining(self, project_id: int, log_fn):
        if hasattr(self.db, "evaluate_project_sla_and_mttr"):
            self.db.evaluate_project_sla_and_mttr(project_id)
        bundle = self.db.get_project_bundle(project_id)
        proj = bundle.get("project", {})
        if not proj:
            log_fn("[ERR] Loyiha topilmadi.")
            return
        if hasattr(self.db, "clear_project_bug_chains"):
            self.db.clear_project_bug_chains(project_id)

        log_fn(f"--- [PHASE 3] ASSET-BOUND GRAPH CORRELATION & CHAINING ({proj.get('name', '')}) ---")

        from core.native_bridge import (
            fast_rust_compute_chokepoints,
            fast_rust_correlate_and_build_chains,
        )

        active_accepted_ids = {
            int(f.get("id") or 0)
            for f in (bundle.get("findings") or [])
            if str(f.get("triage_status") or "") == "Risk-Accepted"
        }
        corr = fast_rust_correlate_and_build_chains(bundle)
        verified_count = int(corr.get("verified_count") or 0)
        manual_count = int(corr.get("manual_count") or 0)

        for tu in corr.get("triage_updates") or []:
            fid = int(tu.get("id") or 0)
            st = str(tu.get("triage_status") or "")
            if fid <= 0 or not st or fid in active_accepted_ids:
                continue
            conf_new = tu.get("confidence")
            qod_new = tu.get("qod_score")
            if (conf_new or qod_new is not None) and hasattr(self.db, "update_finding_triage_and_confidence"):
                self.db.update_finding_triage_and_confidence(
                    fid,
                    st,
                    str(conf_new) if conf_new else None,
                    qod_score=int(qod_new) if qod_new is not None else None,
                )
            else:
                self.db.update_finding_triage(fid, st)

        log_fn(f"  [+] Triage (Rust 7-Gate): {verified_count} ta Verified, {manual_count} ta Manual-Review topilma saralandi.")

        for ch in corr.get("chains") or []:
            self.db.upsert_bug_chain(
                project_id,
                str(ch.get("chain_title") or ""),
                str(ch.get("severity") or "High"),
                float(ch.get("cvss_score") or 8.0),
                list(ch.get("nodes") or []),
                str(ch.get("attack_scenario") or ""),
                str(ch.get("impact") or ""),
                str(ch.get("remediation") or ""),
            )
            log_msg = str(ch.get("log_msg") or "")
            if log_msg:
                log_fn(log_msg)

        try:
            cur_chains = self.db.get_project_bundle(project_id).get("bug_chains") or []
            if len(cur_chains) >= 2:
                chokepoints = fast_rust_compute_chokepoints(cur_chains)
                for cp_row in chokepoints[:3]:
                    log_fn(
                        f"  [CHOKEPOINT #{cp_row.get('rank')}] Fix '{cp_row.get('chokepoint')}' -> breaks "
                        f"{cp_row.get('chains_broken')} attack chain(s) (risk -{cp_row.get('risk_weight_reduced')})"
                    )
        except Exception:
            pass

        self.db.update_project_status(project_id, "AUDIT_READY_FOR_REPORT")
        log_fn("--- [PHASE 3] ASSET-BOUND GRAPH CHAINING YAKUNLANDI ---")

    def generate_reports(self, project_id: int) -> dict:
        bundle = self.db.get_project_bundle(project_id)
        proj = bundle.get("project", {})
        domains = bundle.get("domains", [])
        ports = bundle.get("ports", [])
        http_svcs = bundle.get("http_services", [])
        endpoints = bundle.get("endpoints", [])
        findings = [
            f for f in bundle.get("findings", [])
            if f.get("triage_status") not in ("False-Positive", "Remediated") and f.get("severity") != "Info"
        ]
        intel_entries = []
        seen_intel: set[str] = set()
        for lg in bundle.get("task_logs", []):
            if lg.get("agent") == "SPECTRE-Intel":
                s_key = f"{lg.get('tool')}:{lg.get('summary')}"
                if s_key not in seen_intel:
                    seen_intel.add(s_key)
                    intel_entries.append(lg)
        chains = bundle.get("bug_chains", [])

        safe_name = f"project_{project_id}_audit_report"
        md_path = self.reports_dir / f"{safe_name}.md"
        html_path = self.reports_dir / f"{safe_name}.html"

        # Markdown Report
        md_lines = [
            f"# SPECTRE v18.0.0 Security & Attack Surface Audit Report: {proj.get('name', '')}",
            f"- **Asosiy Nishon (Primary Target):** `{proj.get('primary_target', '')}`",
            f"- **In-Scope:** `{proj.get('in_scope', '')}`",
            f"- **Sana:** `{proj.get('created_at', '')}`",
            "",
            "---",
            "## 1. Executive Summary (Umumiy Xulosa)",
            f"- **Aniqlangan Subdomenlar:** {len(domains)} ta",
            f"- **Ochiq Portlar va Servislar:** {len(ports)} ta",
            f"- **Faol HTTP/HTTPS Servislar va Panellar:** {len(http_svcs)} ta",
            f"- **Topilgan API va Web Endpointlar:** {len(endpoints)} ta",
            f"- **Aniqlangan Zaifliklar va Tekshiruv Nuqtalari:** {len(findings)} ta",
            f"- **Zaifliklar Zanjiri (Bug Chains):** {len(chains)} ta",
            "",
            "### Topilgan Asosiy Subdomenlar va IP Serverlar",
        ]
        for d in domains[:35]:
            md_lines.append(f"- `{d['domain']}` -> IP: `{d.get('ip') or 'N/A'}` (Manba: `{d.get('source')}`)")
        md_lines.extend([
            "",
            "---",
            "## 2. Bug Chaining Scenarios (Zaifliklar Zanjiri)",
        ])
        if not chains:
            md_lines.append("_Zanjirlangan ssenariylar aniqlanmadi._")
        for ch in chains:
            nodes = json.loads(ch.get("nodes_json") or "[]")
            md_lines.extend([
                f"### {ch['chain_title']} [{ch['severity']} | CVSS: {ch['cvss_score']}]",
                f"- **Zanjir Bosqichlari:** `{' -> '.join(nodes)}`",
                f"- **Ssenariy:** {ch['attack_scenario']}",
                f"- **Ta'siri (Impact):** {ch['impact']}",
                f"- **Remediation (Yechim):** {ch['remediation']}",
                "",
            ])

        md_lines.extend(["---", "## 3. Batafsil Zaifliklar va Audit Topilmalari (Findings)"])
        for idx, f in enumerate(findings, start=1):
            md_lines.extend([
                f"### 3.{idx}. [{f['severity']}] {f['title']} (CVSS {f['cvss_score']})",
                f"- **Kategoriya:** {f['category']} | **CWE:** `{f['cwe']}` | **OWASP:** `{f['owasp']}`",
                f"- **Nishon (Asset):** `{f['asset']}`",
                f"- **Holati:** `{f['confidence']}` ({f['agent']})",
                f"- **Texnik Dalil (Evidence):** `{f['evidence']}`",
                f"- **Root Cause:** {f['root_cause']}",
                f"- **Remediation (Yopish yo'li):** {f['remediation']}",
                "",
            ])

        if intel_entries:
            md_lines.extend(["---", "## 4. Arxitektura va OSINT Razvedka Xulosasi (Consolidated Recon Intel)"])
            for ilg in intel_entries[:25]:
                md_lines.append(f"- **`[{ilg.get('tool')}]`** (`{ilg.get('command')}`): {ilg.get('summary')}")
            md_lines.append("")

        from core.compliance_exporter import build_compliance_matrix
        comp_mat = build_compliance_matrix(bundle)
        posture_score = comp_mat.get("posture_score", 100)
        fw_map = comp_mat.get("frameworks", {})
        chokepoints = comp_mat.get("chokepoint_remediations") or []
        if chokepoints:
            md_lines.extend(["---", "## 4B. Prioritet Chokepoint Yechimlar (Minimum Hitting-Set Remediation)"])
            for cp_it in chokepoints:
                md_lines.append(
                    f"- **#{cp_it.get('rank')} `{cp_it.get('chokepoint')}`**: "
                    f"**{cp_it.get('chains_broken')}** ta zanjirni uzadi "
                    f"(Risk kamayishi: `-{cp_it.get('risk_weight_reduced')}`)"
                )
            md_lines.append("")
        md_lines.extend([
            "---",
            f"## 5. Xalqaro Standartlar Muvofiqlik Matritsasi (Security Posture Score: {posture_score}/100)",
        ])
        for fw_label, fw_key in (
            ("OWASP Top 10:2021", "owasp_2021"),
            ("OWASP API Security Top 10:2023", "owasp_api_2023"),
            ("PCI-DSS v4.0", "pci_dss_v4"),
            ("ISO/IEC 27001:2022", "iso_27001_2022"),
            ("NIST CSF 2.0", "nist_csf_2"),
            ("AICPA SOC 2 TSC", "soc2_tsc"),
            ("MITRE ATT&CK Enterprise v15", "mitre_attack_v15"),
        ):
            ctrls = fw_map.get(fw_key) or {}
            if ctrls:
                md_lines.append(f"### {fw_label}")
                for c_name, c_cnt in ctrls.items():
                    md_lines.append(f"- `{c_name}`: **{c_cnt}** ta topilma")
                md_lines.append("")

        md_content = "\n".join(md_lines)
        md_path.write_text(md_content, encoding="utf-8")

        # HTML Printable & Interactive CISO Report Portal v8.0 (100% offline, CSP-clean, escaped)
        import html as _html
        from core.remediation_cookbook import build_fix_patch_snippet, build_safe_reproducer

        svg_items = []
        for idx_c, ch in enumerate(chains[:6]):
            nodes_l = (json.loads(ch.get("nodes_json") or "[]") + ["Target Impact"])[:3]
            while len(nodes_l) < 3:
                nodes_l.append("Impact")
            y0 = 22 + idx_c * 52
            stroke_c = "#ef4444" if ch.get("severity") == "Critical" else "#f97316"
            for col_i, nd_txt in enumerate(nodes_l):
                x0 = 18 + col_i * 310
                lbl = _html.escape(str(nd_txt)[:34])
                svg_items.append(
                    f"<rect x='{x0}' y='{y0}' width='265' height='36' rx='6' fill='#111c16' stroke='{stroke_c}' stroke-width='1.4'/>"
                    f"<text x='{x0 + 12}' y='{y0 + 22}' fill='#e2e8f0' font-size='11.5' font-family='monospace'>{lbl}</text>"
                )
                if col_i < 2:
                    svg_items.append(
                        f"<line x1='{x0 + 265}' y1='{y0 + 18}' x2='{x0 + 308}' y2='{y0 + 18}' stroke='#4ade80' stroke-width='1.6'/>"
                        f"<polygon points='{x0 + 308},{y0 + 18} {x0 + 300},{y0 + 14} {x0 + 300},{y0 + 22}' fill='#4ade80'/>"
                    )
        svg_h = max(76, len(chains[:6]) * 52 + 28)
        attack_svg_html = (
            f"<svg viewBox='0 0 930 {svg_h}' style='width:100%;max-width:980px;background:#0b110e;border:1px solid #1b2a21;border-radius:8px;margin:10px 0;'>"
            + "".join(svg_items)
            + "</svg>"
        ) if svg_items else ""

        rows_html = "".join(
            f"<tr class='f-row' data-sev='{_html.escape(str(f['severity']), quote=True)}' data-kev='{'1' if '[CISA-KEV' in str(f.get('evidence', '')) else '0'}'>"
            f"<td><b>{_html.escape(str(f['severity']))}</b> ({_html.escape(str(f['cvss_score']))})"
            + ("<br><span style='background:#7f1d1d;color:#fecaca;padding:1px 5px;border-radius:3px;font-size:11px;font-weight:700;'>CISA KEV</span>" if "[CISA-KEV" in str(f.get("evidence", "")) else "")
            + f"<br><small>{_html.escape(str(f.get('confidence', '')))}</small></td>"
            f"<td>{_html.escape(str(f['title']))}<br><small>{_html.escape(str(f['cwe']))} | {_html.escape(str(f['owasp']))}</small></td>"
            f"<td><code>{_html.escape(str(f['asset']))}</code></td>"
            f"<td><code>{_html.escape(str(f['evidence']))}</code>"
            f"<div style='margin-top:6px;display:flex;gap:6px;flex-wrap:wrap;'>"
            f"<button class='flt-btn' style='padding:3px 8px;font-size:11px;' data-cmd='{_html.escape(build_safe_reproducer(f), quote=True)}' onclick='spCopyAttr(this,\"data-cmd\")'>Copy Reproducer</button>"
            f"<button class='flt-btn' style='padding:3px 8px;font-size:11px;' data-fix='{_html.escape(build_fix_patch_snippet(f), quote=True)}' onclick='spCopyAttr(this,\"data-fix\")'>Copy Fix Patch</button>"
            f"</div></td>"
            f"<td>{_html.escape(str(f['remediation']))}</td></tr>"
            for f in findings
        )
        chains_html = "".join(
            f"<tr><td><b>{_html.escape(str(ch['severity']))}</b> ({_html.escape(str(ch['cvss_score']))})</td>"
            f"<td><b>{_html.escape(str(ch['chain_title']))}</b><br><small><code>{_html.escape(' -> '.join(json.loads(ch.get('nodes_json') or '[]')))}</code></small></td>"
            f"<td>{_html.escape(str(ch['attack_scenario']))}</td>"
            f"<td>{_html.escape(str(ch['remediation']))}</td></tr>"
            for ch in chains
        )
        crit_c = sum(1 for f in findings if f.get("severity") == "Critical")
        high_c = sum(1 for f in findings if f.get("severity") == "High")
        med_c = sum(1 for f in findings if f.get("severity") == "Medium")
        low_c = sum(1 for f in findings if f.get("severity") == "Low")
        kev_c = sum(1 for f in findings if "[CISA-KEV" in str(f.get("evidence", "")))
        comp_rows_html = ""
        for fw_lbl, fw_k in (
            ("OWASP Top 10:2021", "owasp_2021"),
            ("OWASP API:2023", "owasp_api_2023"),
            ("PCI-DSS v4.0", "pci_dss_v4"),
            ("ISO/IEC 27001:2022", "iso_27001_2022"),
            ("NIST CSF 2.0", "nist_csf_2"),
            ("AICPA SOC 2 TSC", "soc2_tsc"),
            ("MITRE ATT&CK v15", "mitre_attack_v15"),
        ):
            for ctrl_n, cnt_n in (fw_map.get(fw_k) or {}).items():
                comp_rows_html += (
                    f"<tr><td><b>{_html.escape(fw_lbl)}</b></td>"
                    f"<td><code>{_html.escape(ctrl_n)}</code></td>"
                    f"<td><b>{cnt_n}</b></td></tr>"
                )
        kpi_bar = (
            f"<div style='display:flex;gap:12px;flex-wrap:wrap;margin:16px 0;'>"
            f"<div style='background:#0d2116;border:1px solid #22c55e;padding:10px 16px;border-radius:8px;'><b>Posture Score:</b> {posture_score}/100</div>"
            f"<div style='background:#1a1114;border:1px solid #7f1d1d;padding:10px 16px;border-radius:8px;'><b>Critical:</b> {crit_c}</div>"
            f"<div style='background:#1c1410;border:1px solid #9a3412;padding:10px 16px;border-radius:8px;'><b>High:</b> {high_c}</div>"
            f"<div style='background:#1a180f;border:1px solid #854d0e;padding:10px 16px;border-radius:8px;'><b>Medium:</b> {med_c}</div>"
            f"<div style='background:#0f1914;border:1px solid #166534;padding:10px 16px;border-radius:8px;'><b>Low:</b> {low_c}</div>"
            f"<div style='background:#17121e;border:1px solid #581c87;padding:10px 16px;border-radius:8px;'><b>CISA KEV:</b> {kev_c}</div>"
            f"<div style='background:#0f172a;border:1px solid #1e3a8a;padding:10px 16px;border-radius:8px;'><b>Attack Chains:</b> {len(chains)}</div>"
            f"</div>"
        )
        html_content = f"""<!DOCTYPE html>
<html lang="uz"><head><meta charset="utf-8"><title>SPECTRE v18.0.0 Audit Report - {_html.escape(str(proj.get('name', '')))}</title>
<style>
body {{ font-family: "Inter", system-ui, sans-serif; background: #090c0a; color: #e2e8f0; padding: 32px; }}
h1, h2 {{ color: #4ade80; border-bottom: 1px solid #1b2a21; padding-bottom: 8px; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 16px; background: #0f1512; border-radius: 8px; overflow: hidden; }}
th, td {{ border: 1px solid #1b2a21; padding: 10px 12px; text-align: left; font-size: 13px; vertical-align: top; }}
th {{ background: #13281c; color: #4ade80; font-weight: 700; }}
code {{ color: #86efac; background: #080b09; padding: 2px 6px; border-radius: 4px; word-break: break-all; }}
.flt-bar {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 12px 0; }}
.flt-btn {{ background: #121b16; color: #e2e8f0; border: 1px solid #24362b; border-radius: 6px; padding: 6px 12px; cursor: pointer; font-weight: 600; font-size: 12px; }}
.flt-btn.active, .flt-btn:hover {{ background: #143321; color: #4ade80; border-color: #22c55e; }}
.flt-inp {{ background: #090c0a; color: #f1f5f9; border: 1px solid #24362b; border-radius: 6px; padding: 6px 12px; min-width: 280px; font-size: 12.5px; }}
@media print {{ body {{ background: #ffffff; color: #111827; padding: 12px; }} table, th, td {{ border-color: #d1d5db; background: #ffffff; color: #111827; }} code {{ background: #f3f4f6; color: #065f46; }} .flt-bar {{ display: none; }} }}
</style></head><body>
<h1>SPECTRE v18.0.0 — Enterprise Security &amp; Attack Surface Report: {_html.escape(str(proj.get('name', '')))}</h1>
<p><b>Primary Target:</b> <code>{_html.escape(str(proj.get('primary_target', '')))}</code> | <b>In-Scope:</b> <code>{_html.escape(str(proj.get('in_scope', '')))}</code></p>
{kpi_bar}
<h2>Zaifliklar Zanjiri va Kill-Chain Grafikasi (Bug Chaining Scenarios — {len(chains)})</h2>
{attack_svg_html}
<table><thead><tr><th>Severity / CVSS</th><th>Zanjir Nomi va Bosqichlari</th><th>Hujum Ssenariysi</th><th>Remediation</th></tr></thead>
<tbody>{chains_html or '<tr><td colspan="4">Zanjirlangan ssenariylar aniqlanmadi.</td></tr>'}</tbody></table>
<h2>Aniqlangan Zaifliklar va Tekshiruv Nuqtalari ({len(findings)})</h2>
<div class="flt-bar">
  <button class="flt-btn active" onclick="spSetSev('ALL', this)">All ({len(findings)})</button>
  <button class="flt-btn" onclick="spSetSev('Critical', this)">Critical ({crit_c})</button>
  <button class="flt-btn" onclick="spSetSev('High', this)">High ({high_c})</button>
  <button class="flt-btn" onclick="spSetSev('Medium', this)">Medium ({med_c})</button>
  <button class="flt-btn" onclick="spSetSev('Low', this)">Low ({low_c})</button>
  <button class="flt-btn" onclick="spSetSev('KEV', this)">CISA KEV ({kev_c})</button>
  <input id="sp-q" class="flt-inp" type="search" placeholder="Filter by host, CVE, CWE, title..." oninput="spFilter()"/>
</div>
<table id="sp-ftbl"><thead><tr><th>Severity / CVSS</th><th>Zaiflik Nomi</th><th>Asset</th><th>Dalil (Evidence)</th><th>Remediation</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<h2>Xalqaro Standartlar Muvofiqlik Matritsasi (OWASP / API:2023 / PCI-DSS v4.0 / ISO 27001 / NIST CSF 2.0 / SOC 2 / MITRE ATT&amp;CK v15)</h2>
<table><thead><tr><th>Standart (Framework)</th><th>Nazorat Bandi (Control)</th><th>Ta'sirlangan Topilmalar</th></tr></thead>
<tbody>{comp_rows_html or '<tr><td colspan="3">Nazorat buzilishlari aniqlanmadi (100% Muvofiq).</td></tr>'}</tbody></table>
<script>
var _spSev = 'ALL';
function spSetSev(s, btn) {{
  _spSev = s;
  document.querySelectorAll('.flt-btn').forEach(function(b){{ b.classList.remove('active'); }});
  if (btn) btn.classList.add('active');
  spFilter();
}}
function spFilter() {{
  var q = (document.getElementById('sp-q').value || '').toLowerCase();
  document.querySelectorAll('#sp-ftbl tr.f-row').forEach(function(tr) {{
    var sv = tr.getAttribute('data-sev') || '';
    var kv = tr.getAttribute('data-kev') || '0';
    var okSev = (_spSev === 'ALL') || (_spSev === 'KEV' ? kv === '1' : sv === _spSev);
    var okQ = !q || tr.textContent.toLowerCase().indexOf(q) !== -1;
    tr.style.display = (okSev && okQ) ? '' : 'none';
  }});
}}
function spCopyAttr(btn, attrName) {{
  var v = btn.getAttribute(attrName) || '';
  if (navigator.clipboard && v) {{
    navigator.clipboard.writeText(v);
    var old = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(function(){{ btn.textContent = old; }}, 1200);
  }}
}}
</script>
</body></html>"""
        html_path.write_text(html_content, encoding="utf-8")

        return {
            "markdown_path": str(md_path),
            "html_path": str(html_path),
            "markdown_preview": md_content,
        }
