import ipaddress
import json
import re
import urllib.parse
from pathlib import Path

from core.database import DatabaseManager
from core.i18n_catalog import (
    localize_finding_category,
    localize_severity,
    localize_triage_status,
    normalize_lang_code,
    text_direction,
    tr,
)


class DeadHandTriageEngine:
    """
    Phase 3 Engine: Asset-Bound Attack Graph Correlation, Triage & Report Studio.
    Correlates findings, cookies, ports, JS sinks, and API routes per exact host/origin.
    """

    def __init__(self, db: DatabaseManager, reports_dir: str | Path | None = None, *, lang: str = "en"):
        from core.models import resolve_writable_runtime_dir
        self.db = db
        self.lang = normalize_lang_code(lang)
        default_rep = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent) / "reports"
        self.reports_dir = Path(reports_dir) if reports_dir else default_rep
        if self.reports_dir.is_symlink():
            raise RuntimeError(f"Refusing symlinked reports directory: {self.reports_dir}")
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _atomic_write_report_nofollow(target_pf: Path, text_data: str) -> None:
        import os
        import threading

        if target_pf.is_symlink() or (target_pf.parent.exists() and target_pf.parent.is_symlink()):
            raise RuntimeError(f"Refusing to overwrite symlinked report: {target_pf}")
        target_pf.parent.mkdir(parents=True, exist_ok=True)
        tmp_pf = target_pf.with_name(f".{target_pf.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(tmp_pf), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(text_data.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_pf, target_pf)

    @staticmethod
    def _parse_chain_nodes(raw_nodes: object) -> list[str]:
        if isinstance(raw_nodes, list):
            return [str(x) for x in raw_nodes if x is not None]
        try:
            arr = json.loads(str(raw_nodes or "[]"))
            return [str(x) for x in arr if x is not None] if isinstance(arr, list) else []
        except Exception:
            return []

    @staticmethod
    def _is_info_severity(sev_val: object) -> bool:
        return str(sev_val or "").strip().lower() == "info"

    @staticmethod
    def _is_ip_literal(val: str) -> bool:
        cand = (val or "").strip().strip("[]")
        if not cand:
            return False
        try:
            ipaddress.ip_address(cand)
            return True
        except ValueError:
            return False

    @staticmethod
    def _extract_asset_host(asset_str: str, known_hosts: set[str], ip_to_host: dict[str, str]) -> str:
        s = (asset_str or "").strip()
        if not s:
            return ""
        if "://" in s and not s.startswith("/"):
            h = (urllib.parse.urlparse(s).hostname or "").strip().lower()
            if h:
                return ip_to_host.get(h, h)
        tok0 = re.sub(r"/(?:tcp|udp)$", "", s.split()[0], flags=re.I).strip("()")
        if tok0.startswith("[") and "]" in tok0:
            first = tok0[1 : tok0.index("]")].lower()
        elif tok0.count(":") >= 2:
            first = tok0.lower()
        else:
            first = tok0.split(":", 1)[0].lower()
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

        self._sync_project_asset_cmdb(project_id, log_fn)
        self.db.update_project_status(project_id, "AUDIT_READY_FOR_REPORT")
        log_fn("--- [PHASE 3] ASSET-BOUND GRAPH CHAINING YAKUNLANDI ---")

    def _sync_project_asset_cmdb(self, project_id: int, log_fn) -> None:
        if not hasattr(self.db, "correlate_and_upsert_assets") or not hasattr(self.db, "sync_asset_finding_scan"):
            return
        try:
            b_cur = self.db.get_project_bundle(project_id)
            proj_c = b_cur.get("project") or {}
            doms_c = b_cur.get("domains") or []
            ports_c = b_cur.get("ports") or []
            svcs_c = b_cur.get("http_services") or []
            fnds_c = [
                f for f in (b_cur.get("findings") or [])
                if f.get("triage_status") not in ("False-Positive", "Remediated") and not self._is_info_severity(f.get("severity"))
            ]
            obs_by_key: dict[str, dict] = {}
            ip_to_host: dict[str, str] = {}
            known_hosts: set[str] = set()
            for d_row in doms_c:
                hn = str(d_row.get("domain") or "").strip().lower()
                ip_v = str(d_row.get("ip") or "").strip()
                if hn:
                    known_hosts.add(hn)
                if ip_v and hn:
                    ip_to_host[ip_v.lower()] = hn
                key = hn or ip_v
                if key:
                    obs_by_key.setdefault(key, {"fqdn": hn, "ip": ip_v, "open_ports": []})
            for p_row in ports_c:
                p_host = str(p_row.get("host") or "").strip().lower()
                p_num = int(p_row.get("port") or 0)
                if p_host:
                    known_hosts.add(p_host)
                    h_mapped = ip_to_host.get(p_host, p_host)
                    is_ip = self._is_ip_literal(p_host)
                    fqdn_v = "" if self._is_ip_literal(h_mapped) else h_mapped
                    rec = obs_by_key.setdefault(
                        h_mapped,
                        {"fqdn": fqdn_v, "ip": p_host.strip("[]") if is_ip else "", "open_ports": []},
                    )
                    if not rec.get("ip") and is_ip:
                        rec["ip"] = p_host.strip("[]")
                    if p_num > 0 and p_num not in rec["open_ports"]:
                        rec["open_ports"].append(p_num)
            for s_row in svcs_c:
                u_s = str(s_row.get("url") or "").strip()
                h_s = (urllib.parse.urlparse(u_s).hostname or "").strip().lower()
                if h_s:
                    known_hosts.add(h_s)
                    h_mapped = ip_to_host.get(h_s, h_s)
                    is_ip = self._is_ip_literal(h_s)
                    obs_by_key.setdefault(
                        h_mapped,
                        {"fqdn": "" if self._is_ip_literal(h_mapped) else h_mapped, "ip": h_s if is_ip else "", "open_ports": []},
                    )
            prim_t = str(proj_c.get("primary_target") or "").strip().lower().strip("[]")
            if not obs_by_key and prim_t and not prim_t.startswith("/"):
                known_hosts.add(prim_t)
                is_ip = self._is_ip_literal(prim_t)
                obs_by_key[prim_t] = {"fqdn": "" if is_ip else prim_t, "ip": prim_t if is_ip else "", "open_ports": []}
            if not obs_by_key:
                return
            corr_res = self.db.correlate_and_upsert_assets(project_id, list(obs_by_key.values()))
            assets_out = corr_res.get("resolved_assets") or []
            if not assets_out:
                return
            aid_by_host: dict[str, tuple[str, str]] = {}
            default_aid = str(assets_out[0].get("asset_uid") or "")
            default_ip = str(assets_out[0].get("ip") or "")
            for a_row in assets_out:
                aid = str(a_row.get("asset_uid") or "")
                a_hn = str(a_row.get("fqdn") or "").strip().lower()
                a_ip = str(a_row.get("ip") or "").strip().lower()
                if aid and a_hn:
                    aid_by_host[a_hn] = (aid, a_ip)
                if aid and a_ip:
                    aid_by_host[a_ip] = (aid, a_ip)
            fnds_by_aid: dict[str, list[dict]] = {
                str(a.get("asset_uid") or ""): [] for a in assets_out if a.get("asset_uid")
            }
            ip_by_aid: dict[str, str] = {
                str(a.get("asset_uid") or ""): str(a.get("ip") or "") for a in assets_out if a.get("asset_uid")
            }
            for f_row in fnds_c:
                raw_as = str(f_row.get("asset") or "").strip()
                ag_nm = str(f_row.get("agent") or "").strip()
                ch_raw = str(f_row.get("canonical_host") or "").strip().lower().strip("[]")
                f_host = ""
                if ch_raw and ch_raw != "project_global":
                    f_host = ip_to_host.get(ch_raw, ch_raw)
                if not f_host:
                    f_host = self._extract_asset_host(raw_as, known_hosts, ip_to_host)
                if not f_host and ag_nm in ("DEADHAND-SAST", "DEADHAND-IaC", "DEADHAND-CICD", "DEADHAND-SCA") and "://" not in raw_as:
                    continue
                aid_t, ip_t = aid_by_host.get(f_host, (default_aid, default_ip))
                if aid_t:
                    if ip_t and not ip_by_aid.get(aid_t):
                        ip_by_aid[aid_t] = ip_t
                    fnds_by_aid.setdefault(aid_t, []).append({
                        "rule_id": f"{f_row.get('cwe') or 'CWE-200'}:{str(f_row.get('title') or '')[:64]}",
                        "cwe": str(f_row.get("cwe") or "CWE-200"),
                        "title": str(f_row.get("title") or ""),
                        "severity": str(f_row.get("severity") or "Medium"),
                        "port_proto": "0/tcp",
                    })
            for aid_k, f_list in fnds_by_aid.items():
                self.db.sync_asset_finding_scan(aid_k, project_id, f_list, observed_ip=ip_by_aid.get(aid_k, ""))
        except Exception:
            pass

    def generate_reports(self, project_id: int, *, lang: str | None = None) -> dict:
        eff_lang = normalize_lang_code(lang or self.lang)
        eff_dir = text_direction(eff_lang)
        bundle = self.db.get_project_bundle(project_id)
        proj = bundle.get("project", {})
        domains = bundle.get("domains", [])
        ports = bundle.get("ports", [])
        http_svcs = bundle.get("http_services", [])
        endpoints = bundle.get("endpoints", [])
        findings = [
            f for f in bundle.get("findings", [])
            if f.get("triage_status") not in ("False-Positive", "Remediated") and not self._is_info_severity(f.get("severity"))
        ]
        intel_entries = []
        seen_intel: set[str] = set()
        for lg in bundle.get("task_logs", []):
            if lg.get("agent") == "DEADHAND-Intel":
                s_key = f"{lg.get('tool')}:{lg.get('summary')}"
                if s_key not in seen_intel:
                    seen_intel.add(s_key)
                    intel_entries.append(lg)
        chains = bundle.get("bug_chains", [])

        safe_name = f"project_{project_id}_audit_report"
        md_path = self.reports_dir / f"{safe_name}.md"
        html_path = self.reports_dir / f"{safe_name}.html"

        from core.compliance_exporter import build_compliance_matrix, redact_export_credentials
        safe_prim_tgt = redact_export_credentials(proj.get("primary_target", ""))

        # Localized Markdown Audit Report (9 Languages: en, ru, fr, de, pt, ar, zh, ko, uz)
        md_lines = [
            f"# DEADHAND v0.1.0 — {tr('rep_title', eff_lang)}: {redact_export_credentials(proj.get('name', ''))}",
            f"- **{tr('rep_primary_target', eff_lang)}:** `{safe_prim_tgt}`",
            f"- **{tr('rep_in_scope', eff_lang)}:** `{proj.get('in_scope', '')}`",
            f"- **{tr('rep_date', eff_lang)}:** `{proj.get('created_at', '')}`",
            "",
            "---",
            f"## {tr('rep_exec_summary', eff_lang)}",
            f"- **{tr('rep_subdomains', eff_lang)}:** {len(domains)}",
            f"- **{tr('rep_open_ports', eff_lang)}:** {len(ports)}",
            f"- **{tr('rep_http_services', eff_lang)}:** {len(http_svcs)}",
            f"- **{tr('rep_api_endpoints', eff_lang)}:** {len(endpoints)}",
            f"- **{tr('rep_verified_findings', eff_lang)}:** {len(findings)}",
            f"- **{tr('rep_attack_chains', eff_lang)}:** {len(chains)}",
            "",
            f"### {tr('rep_top_hosts', eff_lang)}",
        ]
        for d in domains[:35]:
            md_lines.append(f"- `{d['domain']}` -> IP: `{d.get('ip') or 'N/A'}` (`{d.get('source')}`)")
        md_lines.extend([
            "",
            "---",
            f"## {tr('rep_sec_chains', eff_lang)}",
        ])
        if not chains:
            md_lines.append(f"_{tr('rep_no_chains', eff_lang)}_")
        for ch in chains:
            nodes = [redact_export_credentials(str(n)) for n in self._parse_chain_nodes(ch.get("nodes_json"))]
            ch_sev_lbl = localize_severity(ch.get("severity"), eff_lang)
            md_lines.extend([
                f"### {redact_export_credentials(ch.get('chain_title', ''))} [{ch_sev_lbl} | CVSS: {ch.get('cvss_score', '')}]",
                f"- **{tr('rep_chain_steps', eff_lang)}:** `{' -> '.join(nodes)}`",
                f"- **{tr('lbl_scenario', eff_lang)}:** {redact_export_credentials(ch.get('attack_scenario', ''))}",
                f"- **{tr('lbl_impact', eff_lang)}:** {redact_export_credentials(ch.get('impact', ''))}",
                f"- **{tr('rep_th_remediation', eff_lang)}:** {redact_export_credentials(ch.get('remediation', ''))}",
                "",
            ])

        md_lines.extend(["---", f"## {tr('rep_sec_findings', eff_lang)}"])
        for idx, f in enumerate(findings, start=1):
            sev_lbl = localize_severity(f.get("severity"), eff_lang)
            cat_lbl = localize_finding_category(f.get("category"), eff_lang)
            tst_lbl = localize_triage_status(f.get("triage_status") or "Verified", eff_lang)
            md_lines.extend([
                f"### 3.{idx}. [{sev_lbl}] {redact_export_credentials(f.get('title', ''))} (CVSS {f.get('cvss_score', '')})",
                f"- **{tr('th_category', eff_lang)}:** {cat_lbl} | **CWE:** `{f.get('cwe', '')}` | **OWASP:** `{f.get('owasp', '')}`",
                f"- **{tr('th_asset', eff_lang)}:** `{redact_export_credentials(f.get('asset', ''))}`",
                f"- **{tr('th_status', eff_lang)}:** {tst_lbl} — `{f.get('confidence', '')}` ({f.get('agent', '')})",
                f"- **{tr('sec_evidence', eff_lang)}:** `{redact_export_credentials(f.get('evidence', ''))}`",
                f"- **{tr('rep_root_cause', eff_lang)}:** {redact_export_credentials(f.get('root_cause', ''))}",
                f"- **{tr('rep_th_remediation', eff_lang)}:** {redact_export_credentials(f.get('remediation', ''))}",
                "",
            ])

        if intel_entries:
            md_lines.extend(["---", f"## {tr('rep_sec_intel', eff_lang)}"])
            for ilg in intel_entries[:25]:
                ilg_cmd = redact_export_credentials(ilg.get("command") or "")
                ilg_sum = redact_export_credentials(ilg.get("summary") or "")
                md_lines.append(f"- **`[{ilg.get('tool')}]`** (`{ilg_cmd}`): {ilg_sum}")
            md_lines.append("")

        from core.compliance_exporter import build_compliance_matrix
        comp_mat = build_compliance_matrix(bundle)
        posture_score = comp_mat.get("posture_score", 100)
        fw_map = comp_mat.get("frameworks", {})
        chokepoints = comp_mat.get("chokepoint_remediations") or []
        if chokepoints:
            md_lines.extend(["---", f"## {tr('rep_sec_chokepoints', eff_lang)}"])
            for cp_it in chokepoints:
                cp_lbl = redact_export_credentials(cp_it.get("chokepoint") or "")
                md_lines.append(
                    f"- **#{cp_it.get('rank')} `{cp_lbl}`**: "
                    f"**{cp_it.get('chains_broken')}** (`-{cp_it.get('risk_weight_reduced')}`)"
                )
            md_lines.append("")
        md_lines.extend([
            "---",
            f"## {tr('rep_sec_compliance', eff_lang)} ({tr('rep_posture_score', eff_lang)}: {posture_score}/100)",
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
                    md_lines.append(f"- `{c_name}`: **{c_cnt}**")
                md_lines.append("")

        md_content = "\n".join(md_lines)
        self._atomic_write_report_nofollow(md_path, md_content)

        # HTML Printable & Interactive CISO Report Portal v8.0 (100% offline, CSP-clean, escaped)
        import html as _html
        from core.remediation_cookbook import build_fix_patch_snippet, build_safe_reproducer

        svg_items = []
        for idx_c, ch in enumerate(chains[:6]):
            nodes_l = (self._parse_chain_nodes(ch.get("nodes_json")) + ["Target Impact"])[:3]
            while len(nodes_l) < 3:
                nodes_l.append("Impact")
            y0 = 22 + idx_c * 52
            stroke_c = "#ef4444" if ch.get("severity") == "Critical" else "#f97316"
            for col_i, nd_txt in enumerate(nodes_l):
                x0 = 18 + col_i * 310
                lbl = _html.escape(redact_export_credentials(str(nd_txt))[:34])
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
            f"<td><b>{_html.escape(localize_severity(f.get('severity'), eff_lang))}</b> ({_html.escape(str(f['cvss_score']))})"
            + ("<br><span style='background:#7f1d1d;color:#fecaca;padding:1px 5px;border-radius:3px;font-size:11px;font-weight:700;'>CISA KEV</span>" if "[CISA-KEV" in str(f.get("evidence", "")) else "")
            + f"<br><small>{_html.escape(localize_triage_status(f.get('triage_status') or 'Verified', eff_lang))} · {_html.escape(str(f.get('confidence', '')))}</small></td>"
            f"<td>{_html.escape(redact_export_credentials(f['title']))}<br><small>{_html.escape(localize_finding_category(f.get('category'), eff_lang))} | {_html.escape(str(f['cwe']))} | {_html.escape(str(f['owasp']))}</small></td>"
            f"<td><code>{_html.escape(redact_export_credentials(f['asset']))}</code></td>"
            f"<td><code>{_html.escape(redact_export_credentials(f['evidence']))}</code>"
            f"<div style='margin-top:6px;display:flex;gap:6px;flex-wrap:wrap;'>"
            f"<button class='flt-btn' style='padding:3px 8px;font-size:11px;' aria-label='Copy Reproducer' data-cmd='{_html.escape(build_safe_reproducer(f), quote=True)}' onclick='spCopyAttr(this,\"data-cmd\")'>{_html.escape(tr('rep_btn_copy_repro', eff_lang))}</button>"
            f"<button class='flt-btn' style='padding:3px 8px;font-size:11px;' aria-label='Copy Fix Patch' data-fix='{_html.escape(build_fix_patch_snippet(f), quote=True)}' onclick='spCopyAttr(this,\"data-fix\")'>{_html.escape(tr('rep_btn_copy_patch', eff_lang))}</button>"
            f"</div></td>"
            f"<td>{_html.escape(redact_export_credentials(f['remediation']))}</td></tr>"
            for f in findings
        )
        chains_html = "".join(
            f"<tr><td><b>{_html.escape(localize_severity(ch.get('severity'), eff_lang))}</b> ({_html.escape(str(ch.get('cvss_score', '')))})</td>"
            f"<td><b>{_html.escape(redact_export_credentials(str(ch.get('chain_title', ''))))}</b><br><small><code>{_html.escape(' -> '.join(redact_export_credentials(str(n)) for n in self._parse_chain_nodes(ch.get('nodes_json'))))}</code></small></td>"
            f"<td>{_html.escape(redact_export_credentials(str(ch.get('attack_scenario', ''))))}</td>"
            f"<td>{_html.escape(redact_export_credentials(str(ch.get('remediation', ''))))}</td></tr>"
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
        lbl_crit = _html.escape(localize_severity("Critical", eff_lang))
        lbl_high = _html.escape(localize_severity("High", eff_lang))
        lbl_med = _html.escape(localize_severity("Medium", eff_lang))
        lbl_low = _html.escape(localize_severity("Low", eff_lang))
        kpi_bar = (
            f"<div style='display:flex;gap:12px;flex-wrap:wrap;margin:16px 0;'>"
            f"<div style='background:#0d2116;border:1px solid #22c55e;padding:10px 16px;border-radius:8px;'><b>{_html.escape(tr('rep_posture_score', eff_lang))}:</b> {posture_score}/100</div>"
            f"<div style='background:#1a1114;border:1px solid #7f1d1d;padding:10px 16px;border-radius:8px;'><b>{lbl_crit}:</b> {crit_c}</div>"
            f"<div style='background:#1c1410;border:1px solid #9a3412;padding:10px 16px;border-radius:8px;'><b>{lbl_high}:</b> {high_c}</div>"
            f"<div style='background:#1a180f;border:1px solid #854d0e;padding:10px 16px;border-radius:8px;'><b>{lbl_med}:</b> {med_c}</div>"
            f"<div style='background:#0f1914;border:1px solid #166534;padding:10px 16px;border-radius:8px;'><b>{lbl_low}:</b> {low_c}</div>"
            f"<div style='background:#17121e;border:1px solid #581c87;padding:10px 16px;border-radius:8px;'><b>CISA KEV:</b> {kev_c}</div>"
            f"<div style='background:#0f172a;border:1px solid #1e3a8a;padding:10px 16px;border-radius:8px;'><b>{_html.escape(tr('nav_chains', eff_lang))}:</b> {len(chains)}</div>"
            f"</div>"
        )
        align_css = "right" if eff_dir == "rtl" else "left"
        copied_js = (
            json.dumps(tr("rep_copied", eff_lang), ensure_ascii=False)
            .replace("</", "<\\/")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )
        no_chains_tr = f"<tr><td colspan=\"4\">{_html.escape(tr('rep_no_chains', eff_lang))}</td></tr>"
        no_viol_tr = f"<tr><td colspan=\"3\">{_html.escape(tr('rep_no_violations', eff_lang))}</td></tr>"
        safe_proj_name = redact_export_credentials(str(proj.get("name", "")))
        safe_in_scope = redact_export_credentials(str(proj.get("in_scope", "")))
        html_content = f"""<!DOCTYPE html>
<html lang="{eff_lang}" dir="{eff_dir}"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;"><title>DEADHAND v0.1.0 — {_html.escape(tr('rep_title', eff_lang))} - {_html.escape(safe_proj_name)}</title>
<style>
body {{ font-family: "Inter", system-ui, sans-serif; background: #090c0a; color: #e2e8f0; padding: 32px; direction: {eff_dir}; }}
h1, h2 {{ color: #4ade80; border-bottom: 1px solid #1b2a21; padding-bottom: 8px; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 16px; background: #0f1512; border-radius: 8px; overflow: hidden; }}
th, td {{ border: 1px solid #1b2a21; padding: 10px 12px; text-align: {align_css}; font-size: 13px; vertical-align: top; }}
th {{ background: #13281c; color: #4ade80; font-weight: 700; }}
code {{ color: #86efac; background: #080b09; padding: 2px 6px; border-radius: 4px; word-break: break-all; direction: ltr; display: inline-block; }}
.flt-bar {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 12px 0; }}
.flt-btn {{ background: #121b16; color: #e2e8f0; border: 1px solid #24362b; border-radius: 6px; padding: 6px 12px; cursor: pointer; font-weight: 600; font-size: 12px; }}
.flt-btn.active, .flt-btn:hover {{ background: #143321; color: #4ade80; border-color: #22c55e; }}
.flt-inp {{ background: #090c0a; color: #f1f5f9; border: 1px solid #24362b; border-radius: 6px; padding: 6px 12px; min-width: 280px; font-size: 12.5px; }}
@media print {{ body {{ background: #ffffff; color: #111827; padding: 12px; }} table, th, td {{ border-color: #d1d5db; background: #ffffff; color: #111827; }} code {{ background: #f3f4f6; color: #065f46; }} .flt-bar {{ display: none; }} }}
</style></head><body>
<h1>DEADHAND v0.1.0 — {_html.escape(tr('rep_title', eff_lang))}: {_html.escape(safe_proj_name)}</h1>
<p><b>{_html.escape(tr('rep_primary_target', eff_lang))}:</b> <code>{_html.escape(safe_prim_tgt)}</code> | <b>{_html.escape(tr('rep_in_scope', eff_lang))}:</b> <code>{_html.escape(safe_in_scope)}</code></p>
{kpi_bar}
<h2>{_html.escape(tr('rep_sec_chains', eff_lang))} ({len(chains)})</h2>
{attack_svg_html}
<table><thead><tr><th>{_html.escape(tr('th_severity', eff_lang))} / CVSS</th><th>{_html.escape(tr('rep_th_chain_name', eff_lang))}</th><th>{_html.escape(tr('rep_th_scenario', eff_lang))}</th><th>{_html.escape(tr('rep_th_remediation', eff_lang))}</th></tr></thead>
<tbody>{chains_html or no_chains_tr}</tbody></table>
<h2>{_html.escape(tr('rep_sec_findings', eff_lang))} ({len(findings)})</h2>
<div class="flt-bar">
  <button class="flt-btn active" onclick="spSetSev('ALL', this)">{_html.escape(tr('flt_all', eff_lang))} ({len(findings)})</button>
  <button class="flt-btn" onclick="spSetSev('Critical', this)">{lbl_crit} ({crit_c})</button>
  <button class="flt-btn" onclick="spSetSev('High', this)">{lbl_high} ({high_c})</button>
  <button class="flt-btn" onclick="spSetSev('Medium', this)">{lbl_med} ({med_c})</button>
  <button class="flt-btn" onclick="spSetSev('Low', this)">{lbl_low} ({low_c})</button>
  <button class="flt-btn" onclick="spSetSev('KEV', this)">CISA KEV ({kev_c})</button>
  <input id="sp-q" class="flt-inp" type="search" placeholder="{_html.escape(tr('rep_filter_ph', eff_lang), quote=True)}" oninput="spFilter()"/>
</div>
<table id="sp-ftbl"><thead><tr><th>{_html.escape(tr('th_severity', eff_lang))} / CVSS</th><th>{_html.escape(tr('rep_th_finding', eff_lang))}</th><th>{_html.escape(tr('th_asset', eff_lang))}</th><th>{_html.escape(tr('rep_th_evidence', eff_lang))}</th><th>{_html.escape(tr('rep_th_remediation', eff_lang))}</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<h2>{_html.escape(tr('rep_sec_compliance', eff_lang))} (OWASP / API:2023 / PCI-DSS v4.0 / ISO 27001 / NIST CSF 2.0 / SOC 2 / MITRE ATT&amp;CK v15)</h2>
<table><thead><tr><th>{_html.escape(tr('rep_th_framework', eff_lang))}</th><th>{_html.escape(tr('rep_th_control', eff_lang))}</th><th>{_html.escape(tr('rep_th_affected', eff_lang))}</th></tr></thead>
<tbody>{comp_rows_html or no_viol_tr}</tbody></table>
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
    btn.textContent = {copied_js};
    setTimeout(function(){{ btn.textContent = old; }}, 1200);
  }}
}}
</script>
</body></html>"""
        self._atomic_write_report_nofollow(html_path, html_content)

        return {
            "markdown_path": str(md_path),
            "html_path": str(html_path),
            "markdown_preview": md_content,
            "lang": eff_lang,
            "dir": eff_dir,
        }


TriageAndChainSuperAgent = DeadHandTriageEngine
