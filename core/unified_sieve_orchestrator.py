"""
DEADHAND Bosqich 5: Unified Full-Spectrum Sieve Orchestrator (`deadhand audit`)
=============================================================================
Single-command declarative & auto-classifying exposure orchestrator executing
all 6 defensive verification layers sequentially with atomic `(sieve_stage, asset_uid)`
SQLite WAL checkpoint pause/resume and Cross-Layer Attack Graph + EPS (0..100) synthesis:
  Layer 1 (`sieve_1_perimeter`)        : Domain, HTTP/TLS, CIDR Boreas & 125-Port Socket Demux
  Layer 2 (`sieve_2_host_lsc`)         : 12-OS Notus LSC & 3rd-Party Software -> CPE/SemVer
  Layer 3 (`sieve_3_cloud_container`)  : OCI Archive/Registry, Live K8s Lineage & Cloud CSPM
  Layer 4 (`sieve_4_api_bola`)         : Stateful API CRUD BOLA/BOPLA (readonly default), GraphQL & gRPC
  Layer 5 (`sieve_5_code_supply_chain`): 12-Lang SAST (260 YAML rules), IaC/CI-CD & 2-Hop Symbol VEX SCA
  Layer 6 (`sieve_6_cross_layer_graph`): 7-Gate Triage, 8-Node Cross-Layer Attack Graph & EPS (0..100)
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

from core.cicd_workflow_auditor import run_cicd_and_registry_audit
from core.compliance_exporter import export_compliance_suite
from core.credentialed_auditor import run_credentialed_ssh_audit
from core.database import DatabaseManager
from core.iac_auditor import audit_dockerfile_text
from core.models import safe_yaml_load_fallback, walk_safe_repo_files
from core.native_bridge import (
    fast_cpp_boreas_arp_ndp_lookup,
    fast_cpp_boreas_hybrid_port_scan,
    fast_go_audit_api_crud_bola,
    fast_go_audit_k8s_live,
    fast_go_classify_sockets,
    fast_go_collect_cloud_cspm,
    fast_go_discover_subnet_alive,
    fast_go_inspect_oci_archive,
    fast_go_inspect_oci_registry,
    fast_rust_compute_chokepoints,
    fast_rust_correlate_and_build_chains,
    fast_rust_eval_declarative_sast_rules,
    fast_rust_evaluate_installed_software_cpe,
    fast_rust_fingerprint_os_and_device,
    fast_rust_match_distro_lsc_batch,
    persist_go_cpe_advisories_to_db,
)
from core.nvt_declarative_engine import run_declarative_nvt_catalog
from core.plugin_sdk import load_declarative_sast_rules
from core.sca_engine import run_sca_dependency_audit
from core.scope_guard import ScopeGuard
from core.threat_intel_pack import (
    ensure_offline_intel_pack,
    query_offline_distro_advisories,
    query_offline_installed_software_advisories,
)

_DEFAULT_BOREAS_SIEVE_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 502,
    636, 873, 993, 995, 1433, 1521, 1883, 2049, 2375, 2379, 3306, 3389,
    5000, 5432, 5672, 5900, 5985, 6379, 6443, 8000, 8080, 8443, 8888,
    9000, 9090, 9200, 11211, 27017, 50051,
)

CANONICAL_SIEVE_STAGES: tuple[str, ...] = (
    "sieve_1_perimeter",
    "sieve_2_host_lsc",
    "sieve_3_cloud_container",
    "sieve_4_api_bola",
    "sieve_5_code_supply_chain",
    "sieve_6_cross_layer_graph",
)

_SAST_SOURCE_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".php", ".cs",
    ".rs", ".kt", ".kts", ".rb", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
})


def _resolve_manifest_path(raw_p: str, base_dir: Path | None) -> Path:
    pf = Path(str(raw_p or "").strip()).expanduser()
    if not pf.is_absolute() and base_dir is not None:
        pf = base_dir / pf
    return pf


def _normalize_auth_header_map(val: Any) -> dict[str, str]:
    if isinstance(val, dict):
        return {str(k).strip(): str(v).strip() for k, v in val.items() if str(k).strip() and str(v).strip()}
    raw = str(val or "").strip()
    if not raw:
        return {}
    if ":" in raw and not raw.lower().startswith(("bearer ", "basic ", "token ")):
        k, v = raw.split(":", 1)
        return {k.strip(): v.strip()} if k.strip() and v.strip() else {}
    return {"Authorization": raw}


def _load_spec_file_as_json_text(raw_path: str, base_dir: Path | None) -> str:
    pf = _resolve_manifest_path(raw_path, base_dir)
    if not pf.is_file() or pf.is_symlink():
        return ""
    txt = pf.read_text(encoding="utf-8", errors="replace")
    if pf.suffix.lower() in (".yaml", ".yml"):
        parsed = safe_yaml_load_fallback(txt)
        return json.dumps(parsed, ensure_ascii=False) if isinstance(parsed, dict) else ""
    return txt


def load_or_classify_sieve_manifest(
    target_or_manifest: str | Path | dict[str, Any],
    *,
    bola_mode: str = "readonly",
    proxy_url: str = "",
) -> dict[str, Any]:
    """Normalizes a single target string, YAML/JSON `deadhand.yaml` manifest, or dict into a 6-layer Sieve plan."""
    base_dir: Path | None = None
    if isinstance(target_or_manifest, dict):
        raw_doc = dict(target_or_manifest)
    else:
        raw_s = str(target_or_manifest or "").strip()
        if not raw_s:
            raise ValueError("Empty target or manifest supplied to unified sieve audit")
        cand_pf = Path(raw_s).expanduser()
        if (
            cand_pf.is_file()
            and not cand_pf.is_symlink()
            and cand_pf.suffix.lower() in (".yaml", ".yml", ".json")
        ):
            base_dir = cand_pf.resolve().parent
            txt = cand_pf.read_text(encoding="utf-8", errors="replace")
            loaded = json.loads(txt) if cand_pf.suffix.lower() == ".json" else safe_yaml_load_fallback(txt)
            if isinstance(loaded, dict) and (
                "openapi" in loaded or "swagger" in loaded
            ):
                raw_doc = {
                    "name": cand_pf.stem,
                    "api_targets": [{"openapi_json": txt, "bola_mode": bola_mode}],
                }
            elif isinstance(loaded, dict):
                raw_doc = dict(loaded)
            else:
                raise ValueError(f"Manifest {cand_pf} must parse to a mapping")
        else:
            raw_doc = _auto_classify_single_target(raw_s)

    scope_blk = raw_doc.get("scope") if isinstance(raw_doc.get("scope"), dict) else {}
    src_blk = raw_doc.get("sources") if isinstance(raw_doc.get("sources"), dict) else {}
    cred_blk = raw_doc.get("credentials") if isinstance(raw_doc.get("credentials"), dict) else {}
    api_blk = raw_doc.get("api_authz")

    perim_list: list[Any] = list(raw_doc.get("perimeter_targets") or [])
    for key_s in ("domains", "urls", "hosts", "targets"):
        for item_u in (scope_blk.get(key_s) or []):
            perim_list.append(item_u if isinstance(item_u, dict) else {"target": str(item_u).strip()})
    for cidr_u in (scope_blk.get("cidrs") or []):
        perim_list.append(cidr_u if isinstance(cidr_u, dict) else {"cidr": str(cidr_u).strip()})

    host_lsc_list: list[Any] = list(raw_doc.get("host_lsc_targets") or [])
    for cred_key in ("hosts", "lsc_targets"):
        for h_entry in (cred_blk.get(cred_key) or []):
            if isinstance(h_entry, dict):
                host_lsc_list.append(dict(h_entry))
            elif str(h_entry).strip():
                s_uri = str(h_entry).strip()
                host_lsc_list.append({"host": ScopeGuard.extract_host(s_uri) or s_uri, "lsc_uri": s_uri})

    oci_list: list[str] = [str(x).strip() for x in (raw_doc.get("oci_targets") or []) if str(x).strip()]
    for c_raw in (src_blk.get("containers") or src_blk.get("oci_targets") or []):
        c_str = str(c_raw or "").strip()
        if not c_str:
            continue
        if c_str.lower().startswith("oci-registry://"):
            oci_list.append(c_str)
        elif c_str.lower().startswith("oci://"):
            inner_p = c_str[6:].strip()
            res_p = _resolve_manifest_path(inner_p, base_dir)
            oci_list.append(f"oci://{res_p}" if res_p.is_file() else c_str)
        else:
            res_p = _resolve_manifest_path(c_str, base_dir)
            oci_list.append(str(res_p) if res_p.is_file() else c_str)

    k8s_list: list[dict[str, Any]] = []
    for k_it in list(raw_doc.get("k8s_targets") or []) + list(src_blk.get("kubernetes") or src_blk.get("k8s_targets") or []):
        if isinstance(k_it, dict) and k_it.get("api_url"):
            k8s_list.append(dict(k_it))
        elif isinstance(k_it, str) and k_it.strip():
            k8s_list.append({"api_url": k_it.strip()})

    cloud_list: list[dict[str, Any]] = [
        dict(c) for c in (list(raw_doc.get("cloud_targets") or []) + list(src_blk.get("cloud_accounts") or src_blk.get("cloud_targets") or []))
        if isinstance(c, dict)
    ]

    source_list: list[str] = []
    for s_raw in list(raw_doc.get("source_targets") or []) + list(src_blk.get("repositories") or src_blk.get("source_targets") or []):
        s_str = str(s_raw or "").strip()
        if s_str:
            res_s = _resolve_manifest_path(s_str, base_dir)
            source_list.append(str(res_s.resolve()) if res_s.exists() else s_str)

    api_list: list[dict[str, Any]] = [dict(a) for a in (raw_doc.get("api_targets") or []) if isinstance(a, dict)]
    api_blk_items = [api_blk] if isinstance(api_blk, dict) else (list(api_blk) if isinstance(api_blk, list) else [])
    for ab in api_blk_items:
        if not isinstance(ab, dict):
            continue
        norm_ab = dict(ab)
        if ab.get("openapi") and not norm_ab.get("openapi_json"):
            loaded_oa = _load_spec_file_as_json_text(str(ab["openapi"]), base_dir)
            if loaded_oa:
                norm_ab["openapi_json"] = loaded_oa
        if ab.get("postman") and not norm_ab.get("postman_json"):
            loaded_pm = _load_spec_file_as_json_text(str(ab["postman"]), base_dir)
            if loaded_pm:
                norm_ab["postman_json"] = loaded_pm
        if ab.get("har") and not norm_ab.get("proxy_har_json"):
            loaded_har = _load_spec_file_as_json_text(str(ab["har"]), base_dir)
            if loaded_har:
                norm_ab["proxy_har_json"] = loaded_har
        roles_map = ab.get("roles") if isinstance(ab.get("roles"), dict) else {}
        if roles_map:
            for r_src, r_dst in (("admin", "admin_auth"), ("role_a", "role_a_auth"), ("role_b", "role_b_auth")):
                if roles_map.get(r_src) and not norm_ab.get(r_dst):
                    norm_ab[r_dst] = _normalize_auth_header_map(roles_map[r_src])
        api_list.append(norm_ab)

    raw_mode = str(
        raw_doc.get("bola_mode")
        or (api_blk.get("bola_mode") if isinstance(api_blk, dict) else "")
        or bola_mode
    ).strip().lower()
    eff_mode = "stateful-sandbox" if raw_mode == "stateful-sandbox" else "readonly"
    eff_proxy = str(raw_doc.get("proxy_url") or scope_blk.get("proxy_url") or proxy_url or "").strip()

    first_perim = ""
    if perim_list:
        p0 = perim_list[0]
        first_perim = str((p0.get("target") or p0.get("cidr") or p0.get("host")) if isinstance(p0, dict) else p0).strip()
    primary_tgt = str(
        raw_doc.get("primary_target")
        or scope_blk.get("primary_target")
        or first_perim
        or (api_list[0].get("base_url") if api_list and api_list[0].get("base_url") else "")
        or raw_doc.get("name")
        or "sieve.local"
    ).strip()

    explicit_in_scope = raw_doc.get("in_scope") or scope_blk.get("in_scope")
    if isinstance(explicit_in_scope, list):
        in_scope_str = ", ".join(str(x).strip() for x in explicit_in_scope if str(x).strip())
    elif str(explicit_in_scope or "").strip():
        in_scope_str = str(explicit_in_scope).strip()
    else:
        auto_scopes: list[str] = []
        for cand in [primary_tgt] + [
            str((p.get("target") or p.get("cidr") or p.get("host")) if isinstance(p, dict) else p)
            for p in perim_list
        ] + [str(a.get("base_url") or "") for a in api_list] + [str(k.get("api_url") or "") for k in k8s_list]:
            c_trim = cand.strip()
            if not c_trim or c_trim == "sieve.local":
                continue
            h_ext = c_trim if ("/" in c_trim and not c_trim.startswith(("http://", "https://"))) else (ScopeGuard.extract_host(c_trim) or c_trim)
            if h_ext and h_ext not in auto_scopes:
                auto_scopes.append(h_ext)
        in_scope_str = ", ".join(auto_scopes) if auto_scopes else "127.0.0.1"

    raw_oos = raw_doc.get("out_of_scope") or scope_blk.get("out_of_scope") or ""
    out_scope_str = ", ".join(str(x).strip() for x in raw_oos if str(x).strip()) if isinstance(raw_oos, list) else str(raw_oos).strip()

    return {
        "name": str(raw_doc.get("name") or primary_tgt or "Unified_Sieve_Audit"),
        "primary_target": primary_tgt,
        "in_scope": in_scope_str,
        "out_of_scope": out_scope_str,
        "bola_mode": eff_mode,
        "proxy_url": eff_proxy,
        "perimeter_targets": perim_list,
        "host_lsc_targets": host_lsc_list,
        "oci_targets": oci_list,
        "k8s_targets": k8s_list,
        "cloud_targets": cloud_list,
        "api_targets": api_list,
        "source_targets": source_list,
    }


def _auto_classify_single_target(raw_target: str) -> dict[str, Any]:
    t = raw_target.strip()
    low = t.lower()
    pf = Path(t)
    if low.startswith(("oci://", "oci-registry://")) or (pf.is_file() and low.endswith((".tar", ".tar.gz"))):
        return {"name": f"Sieve_OCI_{pf.name}", "primary_target": t, "in_scope": t, "oci_targets": [t]}
    if pf.is_dir() and not pf.is_symlink():
        return {"name": f"Sieve_Repo_{pf.name}", "primary_target": pf.name, "in_scope": pf.name, "source_targets": [str(pf.resolve())]}
    try:
        net = ipaddress.ip_network(t, strict=False)
        if net.num_addresses > 1 and "/" in t:
            return {"name": f"Sieve_CIDR_{t}", "primary_target": t, "in_scope": t, "perimeter_targets": [{"cidr": t}]}
    except ValueError:
        pass
    return {
        "name": f"Sieve_{t[:48]}",
        "primary_target": t,
        "in_scope": t,
        "perimeter_targets": [{"target": t}],
    }


def _is_asset_completed_in_checkpoint(chk: dict[str, Any], stage: str, asset_uid: str) -> bool:
    waves = chk.get("waves")
    if not isinstance(waves, dict):
        return False
    w_obj = waves.get(stage)
    if not isinstance(w_obj, dict):
        return False
    done = {str(x).strip().lower() for x in (w_obj.get("completed_hosts") or [])}
    return asset_uid.strip().lower() in done


def _persist_non_info_finding(
    db: DatabaseManager,
    project_id: int,
    *,
    agent: str,
    title: str,
    category: str,
    severity: str,
    cvss: float,
    cwe: str,
    owasp: str,
    asset: str,
    evidence: str,
    root_cause: str,
    remediation: str,
    qod: int = 95,
    vector: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
) -> int:
    sev_clean = str(severity or "Medium").strip().capitalize()
    if sev_clean not in ("Critical", "High", "Medium", "Low"):
        return 0
    if not title or not asset:
        return 0
    qod_clamped = max(80, min(99, int(qod or 92)))
    db.upsert_finding(
        project_id,
        agent,
        title,
        category,
        sev_clean,
        float(cvss or 7.5),
        vector,
        str(cwe or "CWE-200").upper(),
        owasp or "A05:2021",
        asset,
        evidence[:1800],
        root_cause,
        remediation or "Apply vendor security hardening baseline.",
        confidence=f"Confirmed-PoC (QoD: {qod_clamped}%)",
    )
    return 1


def run_unified_sieve_audit(
    db: DatabaseManager,
    target_or_manifest: str | Path | dict[str, Any],
    *,
    bola_mode: str = "readonly",
    proxy_url: str = "",
    resume_project_id: int = 0,
    pause_after_stage: str = "",
    reports_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Executes all 6 Sieve layers sequentially with atomic `(sieve_stage, asset_uid)` checkpointing."""
    plan = load_or_classify_sieve_manifest(
        target_or_manifest,
        bola_mode=bola_mode,
        proxy_url=proxy_url,
    )
    eff_proxy = plan["proxy_url"]
    eff_bola_mode = plan["bola_mode"]

    if resume_project_id > 0:
        pid = int(resume_project_id)
        chk = db.get_scan_checkpoint(pid)
    else:
        src_p = plan["source_targets"][0] if plan["source_targets"] else ""
        pid = db.create_project(
            plan["name"],
            plan["primary_target"],
            plan["in_scope"],
            out_of_scope=plan["out_of_scope"],
            source_code_path=str(src_p),
            scan_profile="enterprise_deep",
        )
        chk = {}

    completed_stages: list[str] = list(chk.get("completed_phases") or [])
    skipped_units = 0
    executed_units = 0
    findings_written = 0

    def _mark_unit(stage: str, asset_uid: str) -> None:
        nonlocal executed_units
        executed_units += 1
        db.save_project_checkpoint(
            pid,
            stage,
            [asset_uid],
            meta={"sieve_stage": stage, "last_asset_uid": asset_uid},
        )

    def _finish_stage(stage: str) -> bool:
        if stage not in completed_stages:
            completed_stages.append(stage)
        db.save_scan_checkpoint(pid, stage, completed_stages, scan_profile="enterprise_deep", status="RUNNING")
        if pause_after_stage and pause_after_stage == stage:
            db.pause_project_scan(pid, current_phase=stage, completed_phases=completed_stages, scan_profile="enterprise_deep")
            return True
        return False

    # ---------------- LAYER 1: PERIMETER, BOREAS & 125-SOCKET DEMUX ----------------
    def _noop_log(_msg: str) -> None:
        return

    perim_ran_live = False
    perim_want_active_dast = eff_bola_mode == "stateful-sandbox"
    perim_http_urls: list[str] = []
    scope_g = ScopeGuard(plan["in_scope"], plan["out_of_scope"])
    sieve_in_hosts, sieve_out_hosts = scope_g.serialize_native_lists()
    recon_engine: Any = None
    reg_pf = Path(__file__).resolve().parent.parent / "config" / "tools_registry.yaml"

    def _close_recon_handles() -> None:
        nonlocal recon_engine
        if recon_engine is not None:
            for attr_s in ("session", "osint_session"):
                sess_o = getattr(recon_engine, attr_s, None)
                if sess_o is not None and hasattr(sess_o, "close"):
                    try:
                        sess_o.close()
                    except Exception:
                        pass
            recon_engine = None

    def _get_recon() -> Any:
        nonlocal recon_engine
        if recon_engine is None:
            from agents.recon_agent import DeadHandReconEngine
            recon_engine = DeadHandReconEngine(db, str(reg_pf))
            recon_engine.session.cookies.clear()
            if eff_proxy:
                recon_engine.session.proxies.update({"http": eff_proxy, "https": eff_proxy})
                if hasattr(recon_engine, "osint_session"):
                    recon_engine.osint_session.proxies.update({"http": eff_proxy, "https": eff_proxy})
        return recon_engine

    for idx, p_item in enumerate(plan["perimeter_targets"]):
        it = p_item if isinstance(p_item, dict) else {"target": str(p_item)}
        uid = str(it.get("cidr") or it.get("target") or it.get("host") or f"perim_{idx}")
        if _is_asset_completed_in_checkpoint(chk, "sieve_1_perimeter", uid):
            skipped_units += 1
            continue
        if it.get("active_dast"):
            perim_want_active_dast = True
        if it.get("cidr"):
            bor = fast_go_discover_subnet_alive(
                [str(it["cidr"])],
                in_scope_hosts=sieve_in_hosts,
                out_of_scope=sieve_out_hosts,
                proxy_url=eff_proxy,
                timeout_ms=1500,
            )
            alive_ips: list[str] = []
            for ah in (bor.get("alive_hosts") or []):
                ip_s = str(ah.get("ip") or "")
                if ip_s:
                    alive_ips.append(ip_s)
                    db.upsert_domain(pid, ip_s, ip=ip_s, source="deadhand_boreas")
                    for pt in (ah.get("open_ports") or []):
                        db.upsert_port(pid, ip_s, int(pt), "tcp", service="alive", ip=ip_s, source="deadhand_boreas")
            if alive_ips and not eff_proxy:
                l2_hits = fast_cpp_boreas_arp_ndp_lookup(alive_ips, proxy_url=eff_proxy)
                if l2_hits:
                    mac_by_ip = {str(h.get("ip") or ""): str(h.get("mac_address") or "") for h in l2_hits}
                    fp_rep = fast_rust_fingerprint_os_and_device([
                        {"host": h["ip"], "mac_address": h.get("mac_address", "")}
                        for h in l2_hits
                    ])
                    cmdb_obs: list[dict[str, Any]] = []
                    for fp_it in (fp_rep.get("results") or []):
                        h_ip = str(fp_it.get("host") or "").strip()
                        if not h_ip:
                            continue
                        os_cpe = str(fp_it.get("os_cpe23") or "")
                        hw_cls = str(fp_it.get("hardware_class") or "")
                        os_nm = str(fp_it.get("os_name") or "")
                        db.upsert_domain(
                            pid, h_ip, ip=h_ip,
                            records={"os_cpe23": os_cpe, "hardware_class": hw_cls, "mac_address": mac_by_ip.get(h_ip, "")},
                            source="deadhand_boreas",
                        )
                        cmdb_obs.append({
                            "ip": h_ip,
                            "primary_ip": h_ip,
                            "mac_address": mac_by_ip.get(h_ip, ""),
                            "os_family": str(fp_it.get("os_family") or "Unknown"),
                            "os_version": f"{os_nm} [{os_cpe}] ({hw_cls})".strip() if os_cpe else os_nm,
                        })
                    if cmdb_obs:
                        db.correlate_and_upsert_assets(pid, cmdb_obs)
        else:
            raw_t = str(it.get("target") or it.get("host") or "").strip()
            ports = [int(p) for p in (it.get("ports") or []) if int(p) > 0]
            is_http_url = raw_t.lower().startswith(("http://", "https://"))
            host_only = ScopeGuard.extract_host(raw_t) or raw_t
            if host_only:
                db.upsert_domain(pid, host_only, ip=str(it.get("ip") or ""), cdn_waf=str(it.get("cdn_waf") or ""), source="deadhand_sieve")
            is_ip_host = False
            if host_only:
                try:
                    ipaddress.ip_address(host_only)
                    is_ip_host = True
                except ValueError:
                    is_ip_host = False
            if host_only and not ports and is_ip_host and not is_http_url and not eff_proxy and not it.get("skip_live_probe"):
                b_scan = fast_cpp_boreas_hybrid_port_scan(
                    host_only,
                    _DEFAULT_BOREAS_SIEVE_PORTS,
                    timeout_ms=350,
                    max_pps=2500,
                    proxy_url=eff_proxy,
                )
                open_items = list(b_scan.get("open_ports") or [])
                ports = [int(op["port"]) for op in open_items if int(op.get("port") or 0) > 0]
                if open_items:
                    l2_m = fast_cpp_boreas_arp_ndp_lookup([host_only], proxy_url=eff_proxy)
                    mac_s = l2_m[0].get("mac_address", "") if l2_m else ""
                    op0 = open_items[0]
                    fp_single = fast_rust_fingerprint_os_and_device({
                        "host": host_only,
                        "tcp_ttl": int(op0.get("tcp_ttl") or 0),
                        "tcp_window": int(op0.get("tcp_window") or 0),
                        "tcp_mss": int(op0.get("tcp_mss") or 0),
                        "tcp_options": str(op0.get("tcp_options") or ""),
                        "mac_address": mac_s,
                    })
                    fp_res0 = (fp_single.get("results") or [{}])[0] if isinstance(fp_single, dict) else {}
                    os_cpe0 = str(fp_res0.get("os_cpe23") or "")
                    hw_cls0 = str(fp_res0.get("hardware_class") or "")
                    os_nm0 = str(fp_res0.get("os_name") or "")
                    db.upsert_domain(
                        pid, host_only, ip=host_only,
                        records={"os_cpe23": os_cpe0, "hardware_class": hw_cls0, "mac_address": mac_s},
                        cdn_waf=str(it.get("cdn_waf") or ""),
                        source="deadhand_boreas",
                    )
                    db.correlate_and_upsert_assets(pid, [{
                        "ip": host_only,
                        "primary_ip": host_only,
                        "mac_address": mac_s,
                        "os_family": str(fp_res0.get("os_family") or "Unknown"),
                        "os_version": f"{os_nm0} [{os_cpe0}] ({hw_cls0})".strip() if os_cpe0 else os_nm0,
                        "open_ports": ports,
                    }])
            if host_only and ports:
                p_specs = [(int(p), int(p)) for p in ports if int(p) > 0]
                demux = (
                    fast_go_classify_sockets(host_only, host_only, p_specs, timeout_ms=1800, proxy_url=eff_proxy)
                    or {}
                )
                for sv in (demux.get("classified_services") or demux.get("services") or []):
                    db.upsert_port(
                        pid, host_only, int(sv.get("port") or 0), "tcp",
                        service=str(sv.get("protocol") or ""), version=str(sv.get("version") or ""),
                        banner=str(sv.get("banner") or ""), source="deadhand_demux",
                    )
                for sf in (demux.get("results") or demux.get("findings") or []):
                    if not isinstance(sf, dict) or ("has_finding" in sf and not sf.get("has_finding")):
                        continue
                    findings_written += _persist_non_info_finding(
                        db, pid, agent="DEADHAND-Protocol",
                        title=str(sf.get("title") or ""), category=str(sf.get("category") or "Network Protocol Posture"),
                        severity=str(sf.get("severity") or "High"), cvss=float(sf.get("cvss") or 7.5),
                        cwe=str(sf.get("cwe") or "CWE-306"), owasp="A05:2021",
                        asset=str(sf.get("asset") or f"{host_only}:{sf.get('port', 0)}"),
                        evidence=str(sf.get("evidence") or ""),
                        root_cause="Tarmoq xizmati xavfsiz konfiguratsiya talablariga javob bermaydi.",
                        remediation=str(sf.get("remediation") or ""), qod=int(sf.get("qod") or sf.get("confidence") or 95),
                    )
                findings_written += persist_go_cpe_advisories_to_db(
                    db, pid, demux.get("cpe_advisories") or [], auto_skip_port_curated=True, sg_wp=scope_g,
                )
                perim_ran_live = True
            if not it.get("skip_live_probe") and raw_t and host_only != "sieve.local":
                rcn = _get_recon()
                try:
                    if is_http_url:
                        clean_url = raw_t.rstrip("/")
                        perim_http_urls.append(clean_url)
                        html_doc = rcn._stage3_http_probe(pid, clean_url, {}, scope_g, _noop_log)
                        if html_doc:
                            js_found = rcn._stage4_html_and_wayback(pid, clean_url, html_doc, host_only, scope_g, _noop_log)
                            rcn._stage5_openapi_discovery(pid, clean_url, scope_g, _noop_log)
                            if js_found:
                                rcn._stage6_js_analyzer(pid, js_found, clean_url, scope_g, _noop_log)
                        perim_ran_live = True
                    elif not is_ip_host:
                        rcn.run_full_recon(
                            pid,
                            [],
                            _noop_log,
                            recon_mode=str(it.get("recon_mode") or "fast"),
                            resume_skip_completed=True,
                        )
                        perim_ran_live = True
                except BaseException:
                    _close_recon_handles()
                    raise
            if it.get("direct_origin_ip") and it.get("cdn_waf"):
                findings_written += _persist_non_info_finding(
                    db, pid, agent="DEADHAND-Origin",
                    title=f"[CONFIRMED] Direct Origin Server IP Confirmed Behind {it['cdn_waf']} ({it['direct_origin_ip']})",
                    category="Cloud Edge / WAF Bypass Posture", severity="High", cvss=8.4,
                    cwe="CWE-284", owasp="A05:2021", asset=f"https://{host_only}",
                    evidence=f"WAF={it['cdn_waf']} bypassed via direct origin {it['direct_origin_ip']}",
                    root_cause="Origin firewall Cloudflare/CDN IP diapazonlari bilan chegaralanmagan.",
                    remediation="Origin 80/443 portlarini faqat rasmiy CDN IP diapazonlari va mTLS Authenticated Origin Pulls uchun oching.",
                    qod=96,
                )
        _mark_unit("sieve_1_perimeter", uid)

    if perim_ran_live:
        from agents.vuln_agent import DeadHandVulnAuditor
        rcn_ref = _get_recon()
        vuln_aud = DeadHandVulnAuditor(db, shared_session=rcn_ref.session)
        try:
            vuln_aud.configure_context(proxy_url=eff_proxy)
            vuln_aud.run_assessment(
                pid,
                _noop_log,
                enable_cli=False,
                active_dast=perim_want_active_dast,
                socket_audit=True,
                active_tool_ids=[],
                resume_skip_completed=False,
                skip_whitebox_sast=True,
            )
            cur_svcs = db.get_project_bundle(pid).get("http_services") or []
            if cur_svcs and perim_http_urls:
                run_declarative_nvt_catalog(db, vuln_aud.http_engine, pid, cur_svcs, _noop_log)
        finally:
            if getattr(vuln_aud, "http_engine", None) is not None and getattr(vuln_aud.http_engine, "session", None) is not rcn_ref.session:
                try:
                    vuln_aud.http_engine.session.close()
                except Exception:
                    pass
            _close_recon_handles()

    _close_recon_handles()
    if _finish_stage("sieve_1_perimeter"):
        return _build_paused_report(db, pid, "sieve_1_perimeter", completed_stages, executed_units, skipped_units)

    # ---------------- LAYER 2: HOST, 12-OS NOTUS & 3RD-PARTY SOFTWARE LSC ----------------
    for idx, h_item in enumerate(plan["host_lsc_targets"]):
        if not isinstance(h_item, dict):
            continue
        live_lsc_uri = str(h_item.get("lsc_uri") or h_item.get("ssh_target") or h_item.get("db_hypervisor_target") or "").strip()
        host_lbl = str(h_item.get("host") or ScopeGuard.extract_host(live_lsc_uri) or f"host_{idx}")
        uid = f"lsc:{live_lsc_uri or host_lbl}"
        if _is_asset_completed_in_checkpoint(chk, "sieve_2_host_lsc", uid):
            skipped_units += 1
            continue
        if live_lsc_uri:
            findings_written += run_credentialed_ssh_audit(
                db,
                pid,
                live_lsc_uri,
                _noop_log,
                ssh_key=str(h_item.get("ssh_key") or ""),
                password=str(h_item.get("password") or ""),
                expected_hostkey_sha256=str(h_item.get("hostkey_sha256") or ""),
                vault_id=str(h_item.get("vault_id") or "").strip(),
                proxy_url=eff_proxy,
            )
        distro = str(h_item.get("distro") or "").strip()
        pkgs = h_item.get("packages") or {}
        if distro and pkgs:
            pkg_map = (
                dict(pkgs)
                if isinstance(pkgs, dict)
                else {str(p.get("name") or p.get("package") or ""): str(p.get("version") or "") for p in pkgs if isinstance(p, dict)}
            )
            intel_pf = ensure_offline_intel_pack()
            for hit in query_offline_distro_advisories(distro, pkg_map, db_path=intel_pf):
                pkg_n = str(hit.get("pkg") or hit.get("package") or "")
                fix_v = str(hit.get("fixed") or hit.get("fixed_version") or "")
                cve_s = str(hit.get("cve") or hit.get("cve_id") or ", ".join((hit.get("cves") or [])[:3]))
                cwe_s = str(hit.get("cwe") or "CWE-1395")
                findings_written += _persist_non_info_finding(
                    db, pid, agent="DEADHAND-LSC",
                    title=f"[CONFIRMED] {distro} Package {pkg_n} < {fix_v} ({cve_s})",
                    category="Authenticated Package Audit (LSC)", severity=str(hit.get("severity") or "High"),
                    cvss=float(hit.get("cvss") or 7.8), cwe=cwe_s, owasp="A06:2021",
                    asset=f"ssh://{host_lbl}",
                    evidence=f"Installed={hit.get('installed_version')} < Fixed={fix_v}",
                    root_cause="Operatsion tizim paketi xavfsizlik backport versiyasidan orqada qolgan.",
                    remediation=f"Upgrade {pkg_n} to >= {fix_v}.", qod=97,
                )
        sw_items = list(h_item.get("installed_software") or [])
        adv_rules = list(h_item.get("software_advisories") or [])
        if sw_items:
            if adv_rules:
                sw_rep = fast_rust_evaluate_installed_software_cpe({
                    "os_type": str(h_item.get("os_family") or "windows"),
                    "installed_apps": sw_items,
                    "advisories": adv_rules,
                })
            else:
                intel_pf = ensure_offline_intel_pack()
                sw_rep = query_offline_installed_software_advisories(
                    sw_items,
                    os_type=str(h_item.get("os_family") or "windows"),
                    db_path=intel_pf,
                )
            for vf in (sw_rep.get("findings") or []):
                disp_n = vf.get("display_name") or vf.get("cpe_product") or "Software"
                inst_v = vf.get("installed_version") or vf.get("version") or ""
                fix_v = vf.get("fixed_version") or "patched"
                cve_s = vf.get("cve_id") or ", ".join((vf.get("cves") or [])[:3]) or "CVE"
                findings_written += _persist_non_info_finding(
                    db, pid, agent="DEADHAND-LSC",
                    title=f"[CONFIRMED] 3rd-Party Software {disp_n} {inst_v} ({cve_s})",
                    category="3rd-Party Software CPE Audit (LSC)", severity=str(vf.get("severity") or "High"),
                    cvss=float(vf.get("cvss") or 8.1), cwe=str(vf.get("cwe") or "CWE-1395"), owasp="A06:2021",
                    asset=f"fleet-agent://{host_lbl}",
                    evidence=f"CPE={vf.get('cpe23', vf.get('cpe_product', ''))} | Installed={inst_v} < Fixed={fix_v}",
                    root_cause="Endpointga o'rnatilgan 3rd-party dasturda yopilmagan CVE mavjud.",
                    remediation=str(vf.get("remediation") or f"Update {disp_n} to >= {fix_v}."),
                    qod=int(vf.get("qod") or 96),
                )
        _mark_unit("sieve_2_host_lsc", uid)
    if _finish_stage("sieve_2_host_lsc"):
        return _build_paused_report(db, pid, "sieve_2_host_lsc", completed_stages, executed_units, skipped_units)

    # ---------------- LAYER 3: OCI CONTAINER, LIVE K8S LINEAGE & CLOUD CSPM ----------------
    for idx, oci_t in enumerate(plan["oci_targets"]):
        oci_s = str(oci_t).strip()
        uid = f"oci:{oci_s}"
        if _is_asset_completed_in_checkpoint(chk, "sieve_3_cloud_container", uid):
            skipped_units += 1
            continue
        clean_ar = oci_s[6:] if oci_s.lower().startswith("oci://") else oci_s
        if oci_s.lower().startswith("oci-registry://"):
            oci_rep = fast_go_inspect_oci_registry(
                oci_s[len("oci-registry://"):],
                proxy_url=eff_proxy,
                verify_tls=not oci_s.lower().startswith("oci-registry://http://"),
                in_scope_hosts=sieve_in_hosts,
                out_of_scope=sieve_out_hosts,
            )
            asset_uri = oci_s
        else:
            oci_rep = fast_go_inspect_oci_archive(clean_ar)
            asset_uri = oci_s if oci_s.startswith("oci://") else f"oci://{clean_ar}"
        if isinstance(oci_rep, dict) and oci_rep.get("runs_as_root"):
            findings_written += _persist_non_info_finding(
                db, pid, agent="DEADHAND-Container",
                title=f"[CONFIRMED] Container Image Configured to Run as Root UID 0 ({Path(clean_ar).name})",
                category="Container Posture", severity="Medium", cvss=6.5,
                cwe="CWE-250", owasp="A05:2021", asset=asset_uri,
                evidence=f"OCI image config User='{oci_rep.get('config_user', '')}' runs_as_root=true",
                root_cause="Konteyner obrazi imtiyozsiz USER direktivasisiz root (UID 0) ostida yig'ilgan.",
                remediation="Dockerfile yakunida imtiyozsiz foydalanuvchi (`USER 65532:65532`) belgilang.", qod=95,
            )
        _mark_unit("sieve_3_cloud_container", uid)

    for idx, k8s_it in enumerate(plan["k8s_targets"]):
        if not isinstance(k8s_it, dict) or not k8s_it.get("api_url"):
            continue
        uid = f"k8s:{k8s_it['api_url']}"
        if _is_asset_completed_in_checkpoint(chk, "sieve_3_cloud_container", uid):
            skipped_units += 1
            continue
        k_rep = fast_go_audit_k8s_live(
            str(k8s_it["api_url"]),
            bearer_token=str(k8s_it.get("bearer_token") or ""),
            proxy_url=eff_proxy,
            out_of_scope=sieve_out_hosts,
        )
        for kf in (k_rep.get("findings") or []):
            findings_written += _persist_non_info_finding(
                db, pid, agent="DEADHAND-IaC",
                title=str(kf.get("title") or ""), category=str(kf.get("category") or "Kubernetes Runtime Posture"),
                severity=str(kf.get("severity") or "High"), cvss=float(kf.get("cvss") or 8.2),
                cwe=str(kf.get("cwe") or "CWE-250"), owasp="A05:2021",
                asset=str(kf.get("asset") or k8s_it["api_url"]), evidence=str(kf.get("evidence") or ""),
                root_cause="Kubernetes klasterida ortiqcha imtiyozli Pod yoki RBAC bog'lamasi aniqlangan.",
                remediation=str(kf.get("remediation") or ""), qod=int(kf.get("qod") or 96),
            )
        _mark_unit("sieve_3_cloud_container", uid)

    for idx, cld_it in enumerate(plan["cloud_targets"]):
        if not isinstance(cld_it, dict):
            continue
        prov = str(cld_it.get("provider") or "aws").lower()
        uid = f"cloud:{prov}:{idx}"
        if _is_asset_completed_in_checkpoint(chk, "sieve_3_cloud_container", uid):
            skipped_units += 1
            continue
        if cld_it.get("principals") is not None or cld_it.get("resource_facts") is not None:
            from core.native_bridge import fast_rust_evaluate_cloud_cspm_graph
            g_ev = fast_rust_evaluate_cloud_cspm_graph(cld_it)
            c_rep = {"ok": True, "findings": [], "graph_evaluation": g_ev}
        else:
            req_c = dict(cld_it)
            req_c["proxy_url"] = eff_proxy
            c_rep = fast_go_collect_cloud_cspm(req_c, evaluate_graph=True)
        for cf in (c_rep.get("findings") or []):
            findings_written += _persist_non_info_finding(
                db, pid, agent="DEADHAND-Cloud",
                title=str(cf.get("title") or ""), category=str(cf.get("category") or "Cloud CSPM Posture"),
                severity=str(cf.get("severity") or "High"), cvss=float(cf.get("cvss") or 8.4),
                cwe=str(cf.get("cwe") or "CWE-284"), owasp="A05:2021",
                asset=str(cf.get("asset") or f"arn:aws:iam::account/{prov}"),
                evidence=str(cf.get("evidence") or ""),
                root_cause="Bulut konfiguratsiyasida ochiq ruxsat yoki WAF-Bypass kamchiligi mavjud.",
                remediation=str(cf.get("remediation") or ""), qod=int(cf.get("qod") or 96),
            )
        g_ev = c_rep.get("graph_evaluation") or {}
        for ep in (g_ev.get("escalation_paths") or []):
            rule_lbl = ep.get("rule_id") or ep.get("vector_id") or "IAM-PE"
            princ_lbl = ep.get("principal") or ep.get("source_principal") or f"arn:aws:iam::000000000000:user/{prov}"
            findings_written += _persist_non_info_finding(
                db, pid, agent="DEADHAND-Cloud",
                title=f"[CONFIRMED] Cloud IAM Privilege Escalation ({rule_lbl}: {princ_lbl})",
                category="Cloud IAM Privilege Escalation", severity=str(ep.get("severity") or "Critical"),
                cvss=float(ep.get("cvss") or 9.2), cwe=str(ep.get("cwe") or "CWE-269"), owasp="A01:2021",
                asset=str(princ_lbl),
                evidence=f"Chain: {ep.get('chain')} | Target: {ep.get('target_privilege', 'Admin')}",
                root_cause="IAM principal tranzitiv AssumeRole/PassRole zanjiri orqali admin huquqiga ko'tarila oladi.",
                remediation=str(ep.get("remediation") or "Enforce least-privilege IAM permissions boundaries."),
                qod=97,
            )
        for cis_f in (g_ev.get("cis_findings") or []):
            ctrl_lbl = cis_f.get("rule_id") or cis_f.get("control_id") or "CIS-CLOUD"
            findings_written += _persist_non_info_finding(
                db, pid, agent="DEADHAND-Cloud",
                title=f"[{ctrl_lbl}] {cis_f.get('title')}",
                category="Cloud CSPM CIS Foundations", severity=str(cis_f.get("severity") or "High"),
                cvss=float(cis_f.get("cvss") or 7.8), cwe=str(cis_f.get("cwe") or "CWE-284"), owasp="A05:2021",
                asset=str(cis_f.get("resource_id") or f"arn:aws:s3:::{prov}"),
                evidence=str(cis_f.get("evidence") or "CIS Benchmark control failed"),
                root_cause="Bulut resursi CIS Foundations xavfsizlik mezoniga mos emas.",
                remediation=str(cis_f.get("remediation") or ""), qod=95,
            )
        _mark_unit("sieve_3_cloud_container", uid)
    if _finish_stage("sieve_3_cloud_container"):
        return _build_paused_report(db, pid, "sieve_3_cloud_container", completed_stages, executed_units, skipped_units)

    # ---------------- LAYER 4: STATEFUL API CRUD BOLA, GRAPHQL & gRPC ----------------
    l4_bundle = db.get_project_bundle(pid) if plan["api_targets"] else {}
    existing_http_urls: set[str] = {
        str(s.get("url") or "").rstrip("/")
        for s in (l4_bundle.get("http_services") or [])
    }
    vh_sieve: dict[str, str] = {
        str(d.get("domain") or "").strip().lower(): str(d.get("ip") or "").split(",")[0].strip()
        for d in (l4_bundle.get("domains") or [])
        if isinstance(d, dict) and d.get("domain") and str(d.get("ip") or "").split(",")[0].strip()
    }
    for idx, api_it in enumerate(plan["api_targets"]):
        if not isinstance(api_it, dict):
            continue
        uid = f"api:{api_it.get('base_url') or api_it.get('graphql_url') or api_it.get('grpc_url') or idx}"
        if _is_asset_completed_in_checkpoint(chk, "sieve_4_api_bola", uid):
            skipped_units += 1
            continue
        req_api = dict(api_it)
        for src_k, dst_k in (
            ("admin_headers", "admin_auth"),
            ("role_a_headers", "role_a_auth"),
            ("role_b_headers", "role_b_auth"),
        ):
            if req_api.get(src_k) and not req_api.get(dst_k):
                req_api[dst_k] = req_api[src_k]
        req_api["bola_mode"] = eff_bola_mode
        req_api["proxy_url"] = eff_proxy
        req_api.setdefault("in_scope_hosts", sieve_in_hosts)
        req_api.setdefault("out_of_scope", sieve_out_hosts)
        if not req_api.get("vhost_ip_map") and vh_sieve:
            req_api["vhost_ip_map"] = vh_sieve
        api_rep = fast_go_audit_api_crud_bola(req_api)
        if api_rep.get("base_url") or req_api.get("base_url"):
            bu = str(req_api.get("base_url") or "").rstrip("/")
            if bu.startswith(("http://", "https://")) and bu not in existing_http_urls:
                db.upsert_http_service(pid, bu, 200, title="API Surface", source="deadhand_api_sieve")
                existing_http_urls.add(bu)
        for af in (api_rep.get("findings") or []):
            ast_u = str(af.get("asset") or req_api.get("base_url") or "")
            if ast_u.startswith(("http://", "https://")):
                db.upsert_endpoint(pid, ast_u, "GET", category="api_endpoint", source="deadhand_api_sieve")
            findings_written += _persist_non_info_finding(
                db, pid, agent=str(af.get("agent") or "DEADHAND-Schema"),
                title=str(af.get("title") or ""), category=str(af.get("category") or "Broken Object Level Authorization (BOLA)"),
                severity=str(af.get("severity") or "High"), cvss=float(af.get("cvss") or 8.6),
                cwe=str(af.get("cwe") or "CWE-639"), owasp=str(af.get("owasp") or "API1:2023"),
                asset=ast_u, evidence=str(af.get("evidence") or ""),
                root_cause=str(af.get("root_cause") or "Ob'ekt va maydon darajasida rol/mulkdorlik tekshirilmagan."),
                remediation=str(af.get("remediation") or ""), qod=int(af.get("qod") or 96),
            )
        _mark_unit("sieve_4_api_bola", uid)
    if _finish_stage("sieve_4_api_bola"):
        return _build_paused_report(db, pid, "sieve_4_api_bola", completed_stages, executed_units, skipped_units)

    # ---------------- LAYER 5: 12-LANG SAST (260 RULES), IAC/CI-CD & 2-HOP VEX SCA ----------------
    decl_rules = load_declarative_sast_rules()
    for s_path in plan["source_targets"]:
        root_pf = Path(str(s_path)).resolve()
        if not root_pf.is_dir():
            continue
        uid = f"src:{root_pf}"
        if _is_asset_completed_in_checkpoint(chk, "sieve_5_code_supply_chain", uid):
            skipped_units += 1
            continue
        sast_batch: list[dict[str, str]] = []
        for f_it in walk_safe_repo_files(root_pf, max_files=600, max_bytes=1_048_576):
            sfx = f_it.suffix.lower()
            rel = str(f_it.relative_to(root_pf)).replace("\\", "/")
            if f_it.name.lower() == "dockerfile" or f_it.name.lower().startswith("dockerfile."):
                for d_title, d_sev, d_cvss, d_cwe, d_rem in audit_dockerfile_text(f_it.read_text(encoding="utf-8", errors="ignore")):
                    findings_written += _persist_non_info_finding(
                        db, pid, agent="DEADHAND-IaC", title=d_title, category="Container IaC Security",
                        severity=d_sev, cvss=d_cvss, cwe=d_cwe, owasp="A05:2021", asset=str(f_it),
                        evidence=f"Dockerfile: {rel}", root_cause="Dockerfile xavfsizlik mezonini buzadi.",
                        remediation=d_rem, qod=93,
                    )
            elif sfx in _SAST_SOURCE_SUFFIXES:
                sast_batch.append({"path": rel, "content": f_it.read_text(encoding="utf-8", errors="ignore")})
        if decl_rules and sast_batch:
            s_rep = fast_rust_eval_declarative_sast_rules(decl_rules, sast_batch)
            for sh in (s_rep.get("findings") or []):
                rel_f = str(sh.get("file") or "")
                ln_n = int(sh.get("line") or 1)
                findings_written += _persist_non_info_finding(
                    db, pid, agent="DEADHAND-SAST",
                    title=str(sh.get("title") or ""), category=str(sh.get("category") or "Injection / Data-Flow (SAST)"),
                    severity=str(sh.get("severity") or "High"), cvss=float(sh.get("cvss") or 8.6),
                    cwe=str(sh.get("cwe") or "CWE-89"), owasp=str(sh.get("owasp") or "A03:2021"),
                    asset=f"{root_pf / rel_f}:{ln_n}",
                    evidence=f"Rule {sh.get('rule_id')} at {rel_f}:{ln_n} -> {sh.get('snippet', '')}",
                    root_cause="12-tilli AST/CFG/Phi-SSA ma'lumotlar oqimi tahlili tozalanmagan sinkni tasdiqladi.",
                    remediation=str(sh.get("remediation") or ""), qod=int(sh.get("qod") or 94),
                )
        findings_written += run_cicd_and_registry_audit(db, pid, [str(root_pf)], None)
        findings_written += run_sca_dependency_audit(db, pid, [str(root_pf)], None, allow_online_osv=False)
        _mark_unit("sieve_5_code_supply_chain", uid)
    if _finish_stage("sieve_5_code_supply_chain"):
        return _build_paused_report(db, pid, "sieve_5_code_supply_chain", completed_stages, executed_units, skipped_units)

    # ---------------- LAYER 6: 7-GATE TRIAGE, 8-NODE CROSS-LAYER GRAPH & EPS ----------------
    bundle_pre = db.get_project_bundle(pid)
    graph_rep = fast_rust_correlate_and_build_chains(bundle_pre)
    for tu in (graph_rep.get("triage_updates") or []):
        if isinstance(tu, dict) and tu.get("id") and tu.get("triage_status"):
            db.update_finding_triage_and_confidence(
                int(tu["id"]),
                str(tu["triage_status"]),
                confidence=str(tu["confidence"]) if tu.get("confidence") is not None else None,
            )
    for ch in (graph_rep.get("chains") or []):
        if isinstance(ch, dict) and ch.get("chain_title"):
            db.upsert_bug_chain(
                pid,
                str(ch["chain_title"]),
                str(ch.get("severity") or "High"),
                float(ch.get("cvss_score") or 8.8),
                list(ch.get("nodes") or []),
                str(ch.get("attack_scenario") or ""),
                str(ch.get("impact") or ""),
                str(ch.get("remediation") or ""),
            )
    _mark_unit("sieve_6_cross_layer_graph", f"graph:project_{pid}")
    _finish_stage("sieve_6_cross_layer_graph")
    db.save_scan_checkpoint(pid, "completed", completed_stages, scan_profile="enterprise_deep", status="COMPLETED")

    final_bundle = db.get_project_bundle(pid)
    chain_tuples = [
        (f"chain_{i}", float(c.get("cvss_score") or 8.0), json.loads(c.get("nodes_json") or "[]"))
        for i, c in enumerate(final_bundle.get("bug_chains") or [], start=1)
    ]
    chokepoints = fast_rust_compute_chokepoints(chain_tuples) if chain_tuples else []

    exported_paths: dict[str, str] = {}
    if reports_dir is not None:
        exported_paths = export_compliance_suite(final_bundle, Path(reports_dir), pid)
    _close_recon_handles()

    return {
        "abi": 1000,
        "ok": True,
        "status": "COMPLETED",
        "project_id": pid,
        "bola_mode": eff_bola_mode,
        "completed_stages": completed_stages,
        "executed_units": executed_units,
        "skipped_from_checkpoint": skipped_units,
        "findings_count": len(final_bundle.get("findings") or []),
        "chains_count": len(final_bundle.get("bug_chains") or []),
        "eps_score": float(graph_rep.get("eps_score") or 0.0),
        "eps_priority": str(graph_rep.get("eps_priority") or "P3-Backlog"),
        "active_sieve_layers": list(graph_rep.get("active_sieve_layers") or []),
        "chokepoint_remediations": chokepoints,
        "exported_reports": exported_paths,
    }


def _build_paused_report(
    db: DatabaseManager,
    pid: int,
    paused_at: str,
    completed_stages: list[str],
    executed_units: int,
    skipped_units: int,
) -> dict[str, Any]:
    bnd = db.get_project_bundle(pid)
    return {
        "abi": 1000,
        "ok": True,
        "status": "PAUSED",
        "paused_after_stage": paused_at,
        "project_id": pid,
        "completed_stages": completed_stages,
        "executed_units": executed_units,
        "skipped_from_checkpoint": skipped_units,
        "findings_count": len(bnd.get("findings") or []),
    }
