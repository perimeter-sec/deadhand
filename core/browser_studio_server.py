"""
DEADHAND Cross-Platform Loopback Browser Studio Server (`deadhand_cli.py --ui`)
=============================================================================
Serves the offline SHA-256 CSP-hardened `ui/studio_app.html` workstation over
authenticated local loopback (`127.0.0.1`) so macOS, Windows, headless Linux,
Docker, and SSH port-forwarded environments get the full interactive DEADHAND
Studio UI in any modern browser without requiring GTK3 or WebKit2.
"""

from __future__ import annotations

import collections
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import shlex
import threading
import time
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agents import active_web_auditor, cli_orchestrator, protocol_and_client, runtime_and_network, surface_prober
from agents.recon_agent import DeadHandReconEngine, clear_virtual_host_ip_map
from agents.triage_chain_agent import DeadHandTriageEngine
from agents.vuln_agent import DeadHandVulnAuditor
from core.compliance_exporter import (
    build_compliance_matrix,
    map_finding_compliance_controls,
)
from core.database import DatabaseManager
from core.feed_updater import sync_cisa_kev_feed
from core.http_engine import DeadHandHttpSession, is_unsafe_redirect_target
from core.i18n_catalog import normalize_lang_code
from core.nvt_declarative_engine import _is_safe_readonly_step_py
from core.models import (
    SCAN_PROFILES,
    get_scan_profile,
    resolve_default_state_db_path,
    resolve_writable_runtime_dir,
)
from core.native_bridge import (
    fast_go_daemon_ping,
    fast_go_live_proxy_poll,
    fast_go_live_proxy_start,
    fast_go_live_proxy_stop,
    fast_go_verify_bola_live,
)
from core.remediation_cookbook import build_fix_patch_snippet, build_safe_reproducer
from core.scope_guard import ScopeGuard
from core.surface_diff_engine import compute_project_diff, format_diff_report_text

ROOT_DIR = Path(__file__).resolve().parent.parent
STUDIO_HTML_PATH = ROOT_DIR / "ui" / "studio_app.html"


def _is_loopback_bind_host(host: str) -> bool:
    clean = host.strip().strip("[]").lower()
    if clean == "localhost":
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _is_valid_proxy_url(raw_proxy: str) -> bool:
    s = str(raw_proxy or "").strip()
    if not s:
        return True
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return False
    try:
        u = urllib.parse.urlparse(s)
        pt = u.port
        if u.scheme.lower() not in ("http", "https", "socks5", "socks5h") or not (u.hostname or "").strip():
            return False
        return pt is None or (1 <= int(pt) <= 65535)
    except Exception:
        return False


def _sanitize_auth_header(raw_auth: str) -> tuple[str, str] | None:
    clean = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw_auth or "")).strip()
    if not clean:
        return None
    if clean.lower().startswith(("bearer ", "basic ")):
        return ("Authorization", clean)
    if ":" in clean:
        k, v = clean.split(":", 1)
        k_cl, v_cl = k.strip(), v.strip()
        if (
            k_cl
            and v_cl
            and re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", k_cl)
            and k_cl.lower() not in ("host", "content-length", "transfer-encoding", "connection", "proxy-authorization")
        ):
            return (k_cl, v_cl)
        return None
    if "=" in clean:
        return ("Cookie", clean)
    return ("Authorization", f"Bearer {clean}")


class BrowserStudioBackend:
    """Thread-safe Studio session controller backing `/api/v1/studio/*`."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        reports_dir: str | Path | None = None,
        lang: str = "en",
    ) -> None:
        self.runtime_dir = resolve_writable_runtime_dir(ROOT_DIR)
        eff_db = str(db_path) if db_path else str(resolve_default_state_db_path(self.runtime_dir))
        self.reports_dir = Path(reports_dir) if reports_dir else (self.runtime_dir / "reports")
        self.db = DatabaseManager(eff_db)
        self.db.reset_stale_running_projects()
        reg_pf = self.runtime_dir / "config" / "tools_registry.yaml"
        if not reg_pf.is_file():
            reg_pf = ROOT_DIR / "config" / "tools_registry.yaml"
        self.recon_agent = DeadHandReconEngine(self.db, str(reg_pf))
        self.vuln_agent = DeadHandVulnAuditor(self.db, shared_session=self.recon_agent.session)
        self.triage_agent = DeadHandTriageEngine(self.db, reports_dir=str(self.reports_dir))

        self.boot_token = secrets.token_urlsafe(32)
        self.session_cookie = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(32)

        self._lock = threading.RLock()
        self._event_seq = 0
        self._events: collections.deque[tuple[int, str, Any]] = collections.deque(maxlen=512)
        self.lang = normalize_lang_code(lang)
        projs = self.db.get_projects()
        self.current_project_id: int | None = int(projs[0]["id"]) if projs else None
        self.is_running_job = False
        self._pause_requested = False
        self._active_cancel_event: threading.Event | None = None
        self._live_proxy_active = False
        self._live_proxy_stop_ev: threading.Event | None = None
        self._profile_id = "external_easm"
        self._recon_mode = "full"
        self._auth_a = ""
        self._auth_b = ""
        self._proxy_url = ""
        self._since_git_ref = ""
        self._lsc_target = ""

    def stop_live_proxy(self, emit_ui: bool = True) -> None:
        was_on = self._live_proxy_active
        self._live_proxy_active = False
        ev_lp = self._live_proxy_stop_ev
        self._live_proxy_stop_ev = None
        if ev_lp is not None:
            ev_lp.set()
        if was_on:
            try:
                fast_go_live_proxy_stop()
            except Exception:
                pass
        if emit_ui:
            self.emit("proxy_state", {"running": False, "addr": "", "mitm": False, "ca_cert": ""})

    def close(self) -> None:
        self.stop_live_proxy(emit_ui=False)
        ev = self._active_cancel_event
        if ev is not None:
            ev.set()
        for attr_s in ("session", "osint_session"):
            sess_o = getattr(self.recon_agent, attr_s, None)
            if sess_o is not None and hasattr(sess_o, "close"):
                try:
                    sess_o.close()
                except Exception:
                    pass
        self.db.close()

    def emit(self, ev_name: str, data: Any) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self._event_seq += 1
            seq = self._event_seq
            self._events.append((seq, ev_name, data))
        return seq, {"ev": ev_name, "data": data}

    def events_since(self, cursor: int) -> tuple[int, list[dict[str, Any]]]:
        with self._lock:
            latest = self._event_seq
            items = [{"seq": sq, "ev": ev, "data": dt} for (sq, ev, dt) in self._events if sq > cursor]
        return latest, items

    def log_msg(self, msg: str) -> None:
        no_ansi = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", str(msg or ""))
        clean_m = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", no_ansi).strip()
        if not clean_m:
            return
        ts_p = "" if (clean_m.startswith("[") and ":" in clean_m[:10]) else f"[{time.strftime('%H:%M:%S')}] "
        self.emit("logs", {"lines": [f"{ts_p}{clean_m}"[:320]]})

    def _build_daemon_payload(self) -> dict[str, Any]:
        ping = fast_go_daemon_ping()
        ipc_val = str((ping or {}).get("ipc") or "")
        ok = (
            isinstance(ping, dict)
            and ipc_val in ("AF_UNIX_SO_PEERCRED", "AF_UNIX_LOCAL_PEERCRED", "TCP_LOOPBACK_TOKEN")
            and int(ping.get("abi") or 0) >= 1000
        )
        return {
            "active": ok,
            "abi": int((ping or {}).get("abi") or 1000),
            "ipc": ipc_val if ok else "STANDBY",
            "peercred": "OK" if ok else "STANDBY",
            "socket_addr": str((ping or {}).get("socket_addr") or ""),
            "rpc_count": int((ping or {}).get("rpc_count") or 0),
            "active_hosts": int((ping or {}).get("active_hosts") or 0),
        }

    def _build_bundle_payload(self, pid: int | None) -> dict[str, Any]:
        if not pid:
            return {
                "domains": [],
                "ports": [],
                "http_services": [],
                "endpoints": [],
                "js_assets": [],
                "findings": [],
                "bug_chains": [],
            }
        b = self.db.get_project_bundle(int(pid))
        doms = b.get("domains", [])
        ports = b.get("ports", [])
        https = b.get("http_services", [])
        eps = b.get("endpoints", [])
        js_list = b.get("js_assets", [])
        finds = b.get("findings", [])
        chains = b.get("bug_chains", [])
        rem_cnt = sum(1 for f in finds if f.get("triage_status") == "Remediated")
        posture_sc = build_compliance_matrix(b).get("posture_score", 100)
        slim_https = [
            {
                "id": s.get("id"),
                "url": s.get("url"),
                "status_code": s.get("status_code"),
                "title": s.get("title"),
                "server": s.get("server"),
                "tech_stack": s.get("tech_stack"),
                "content_length": s.get("content_length"),
                "waf": s.get("waf"),
                "priority_score": s.get("priority_score"),
            }
            for s in https[:500]
        ]
        slim_js = [
            {
                "id": j.get("id"),
                "js_url": j.get("js_url"),
                "endpoints_json": j.get("endpoints_json") or "[]",
                "sinks_json": j.get("sinks_json") or "[]",
                "secrets_hints_json": j.get("secrets_hints_json") or "[]",
            }
            for j in js_list[:400]
        ]
        for f in finds[:350]:
            try:
                cc = map_finding_compliance_controls(f)
                f["reproducer"] = build_safe_reproducer(f)
                f["patch_snippet"] = build_fix_patch_snippet(f)
                f["compliance_line"] = (
                    f"{cc.get('mitre_attack_v15', '-')} | {cc.get('nist_csf_2', '-')} | {cc.get('soc2_tsc', '-')}"
                )
            except Exception:
                pass
        return {
            "project": b.get("project"),
            "domains": doms[:600],
            "ports": ports[:500],
            "http_services": slim_https,
            "endpoints": eps[:1200],
            "js_assets": slim_js,
            "findings": finds[:350],
            "bug_chains": chains[:100],
            "posture_score": posture_sc,
            "remediated_count": rem_cnt,
        }

    def _reset_sessions(self) -> None:
        clear_virtual_host_ip_map()
        self.recon_agent.session.headers.clear()
        self.recon_agent.session.cookies.clear()
        self.recon_agent.session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                )
            }
        )
        self.recon_agent.session.proxies.clear()
        if hasattr(self.recon_agent, "osint_session"):
            self.recon_agent.osint_session.proxies.clear()
        self.vuln_agent.configure_context(primary_auth="", secondary_auth="", proxy_url="")

    def _start_scan_worker(self, phase: str, *, resume: bool = False) -> None:
        with self._lock:
            if not self.current_project_id or self.is_running_job:
                return
            pid = int(self.current_project_id)
            run_proxy = str(self._proxy_url or "").strip()
            if run_proxy and not _is_valid_proxy_url(run_proxy):
                self.log_msg("[PROXY-FAIL-CLOSED] Invalid outbound proxy URL rejected.")
                return
            run_auth_a = self._auth_a
            run_auth_b = self._auth_b
            run_git_ref = self._since_git_ref
            run_lsc = self._lsc_target
            ckpt = self.db.get_scan_checkpoint(pid) if resume else {}
            done_phases: list[str] = list(ckpt.get("completed_phases") or []) if resume else []
            prof_id = str(ckpt.get("scan_profile") or self._profile_id or "external_easm") if resume else self._profile_id
            prof_spec = get_scan_profile(prof_id)
            rec_mode = self._recon_mode or str(prof_spec.get("recon_mode") or "full")
            self._reset_sessions()
            cancel_ev = threading.Event()
            self._active_cancel_event = cancel_ev
            self._pause_requested = False
            self.recon_agent.cancel_events[pid] = cancel_ev
            self.vuln_agent.cancel_events[pid] = cancel_ev
            parsed_a = _sanitize_auth_header(run_auth_a)
            if parsed_a is not None:
                self.recon_agent.session.headers[parsed_a[0]] = parsed_a[1]
            if run_proxy:
                self.recon_agent.session.proxies.update({"http": run_proxy, "https": run_proxy})
                if hasattr(self.recon_agent, "osint_session"):
                    self.recon_agent.osint_session.proxies.update({"http": run_proxy, "https": run_proxy})
            self.vuln_agent.configure_context(
                primary_auth=run_auth_a,
                secondary_auth=run_auth_b,
                proxy_url=run_proxy,
                since_git_ref=run_git_ref,
            )
            self.is_running_job = True

        def _prog(frac: float, text: str) -> None:
            clamped = max(0.0, min(1.0, float(frac)))
            self.emit("progress", {"frac": clamped, "text": text, "running": 0.0 < clamped < 1.0})

        def _worker() -> None:
            cur_phase = "init"
            try:
                proj_row = self.db.get_project(pid) or {}
                eff_enable_cli = bool(prof_spec.get("enable_cli", True))
                active_tool_ids = self.recon_agent.resolve_active_tool_ids(enable_cli=eff_enable_cli)
                notes_obj: dict[str, Any] = {}
                try:
                    raw_n = str(proj_row.get("notes") or "").strip()
                    if raw_n.startswith("{"):
                        notes_obj = json.loads(raw_n) or {}
                except Exception:
                    notes_obj = {}
                eff_lsc = str(run_lsc or notes_obj.get("lsc_target") or "").strip()
                eff_git_ref = str(run_git_ref or notes_obj.get("since_git_ref") or "").strip()
                proj_tgt = str(proj_row.get("primary_target") or "").strip().lower()
                skip_net_recon = proj_tgt in ("repo-audit.local", "oci-audit.local", "netos-audit.local") or eff_lsc.lower().startswith(("oci://", "oci-registry://"))
                _prog(0.05, f"DEADHAND {phase.upper()} scan running...")
                if (not skip_net_recon) and phase in ("all", "recon") and not cancel_ev.is_set() and "recon" not in done_phases:
                    cur_phase = "recon"
                    self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="RUNNING_RECON")
                    self.recon_agent.run_full_recon(
                        pid,
                        active_tool_ids,
                        self.log_msg,
                        recon_mode=rec_mode or "full",
                        progress_fn=_prog,
                        cancel_event=cancel_ev,
                        resume_skip_completed=bool(resume),
                    )
                    post_rec_st = str((self.db.get_project(pid) or {}).get("status") or "").strip().upper()
                    if post_rec_st == "SCOPE_BLOCKED" or (post_rec_st == "ABORTED" and not cancel_ev.is_set()):
                        self.log_msg(f"[HALT] Scan stopped by pre-flight guard ({post_rec_st}).")
                        _prog(0.0, f"Stopped: {post_rec_st}")
                        return
                    if not cancel_ev.is_set():
                        done_phases.append("recon")
                        self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="RECON_COMPLETED")
                if eff_lsc and phase in ("all", "vuln") and not cancel_ev.is_set() and "ssh_lsc" not in done_phases:
                    cur_phase = "ssh_lsc"
                    from core.credentialed_auditor import run_credentialed_ssh_audit

                    run_credentialed_ssh_audit(self.db, pid, eff_lsc, self.log_msg, proxy_url=run_proxy)
                    if not cancel_ev.is_set():
                        done_phases.append("ssh_lsc")
                if phase in ("all", "vuln") and not cancel_ev.is_set() and "vuln" not in done_phases:
                    cur_phase = "vuln"
                    self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="RUNNING_VULN_AUDIT")
                    self.vuln_agent.run_assessment(
                        pid,
                        self.log_msg,
                        enable_cli=eff_enable_cli,
                        progress_fn=_prog,
                        cancel_event=cancel_ev,
                        active_dast=(not skip_net_recon) and bool(prof_spec.get("active_dast", True)),
                        socket_audit=(not skip_net_recon) and bool(prof_spec.get("socket_audit", True)),
                        active_tool_ids=active_tool_ids,
                        resume_skip_completed=bool(resume),
                        since_git_ref=eff_git_ref,
                    )
                    if not cancel_ev.is_set():
                        done_phases.append("vuln")
                        self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="VULN_AUDIT_COMPLETED")
                if phase in ("all", "triage") and not cancel_ev.is_set():
                    cur_phase = "triage"
                    self.triage_agent.run_triage_and_chaining(pid, self.log_msg)
                    if "triage" not in done_phases:
                        done_phases.append("triage")
                    self.db.save_scan_checkpoint(pid, "completed", done_phases, scan_profile=str(prof_spec["id"]), status="AUDIT_READY_FOR_REPORT")
                if cancel_ev.is_set():
                    if self._pause_requested:
                        self.db.pause_project_scan(pid, current_phase=cur_phase, completed_phases=done_phases, scan_profile=str(prof_spec["id"]))
                        _prog(0.0, "Scan paused (checkpoint saved).")
                    else:
                        self.db.update_project_status(pid, "ABORTED")
                        _prog(0.0, "Scan stopped.")
                else:
                    _prog(1.0, "Scan completed.")
            except Exception as exc:
                self.log_msg(f"[ERR] Scan worker exception: {exc}")
                _prog(0.0, "Scan interrupted.")
            finally:
                with self._lock:
                    self.is_running_job = False
                projs = self.db.get_projects()
                self.emit("projects", {"projects": projs, "current_id": self.current_project_id})
                self.emit("bundle", self._build_bundle_payload(self.current_project_id))
                self.emit("daemon_telemetry", self._build_daemon_payload())

        threading.Thread(target=_worker, daemon=True).start()

    def handle_ipc(self, msg: dict[str, Any]) -> dict[str, Any]:
        act = str(msg.get("action") or "").strip()
        immediate: list[dict[str, Any]] = []

        def _push(ev_name: str, payload: Any) -> None:
            _, obj = self.emit(ev_name, payload)
            immediate.append(obj)

        if act == "ready":
            if msg.get("lang"):
                self.lang = normalize_lang_code(str(msg.get("lang")))
            projs = self.db.get_projects()
            if projs and not self.current_project_id:
                self.current_project_id = int(projs[0]["id"])
            _push("lang_sync", {"lang": self.lang})
            _push("projects", {"projects": projs, "current_id": self.current_project_id})
            _push("tools", self.recon_agent.get_tools_status())
            _push("daemon_telemetry", self._build_daemon_payload())
            _push("bundle", self._build_bundle_payload(self.current_project_id))
        elif act == "set_lang":
            self.lang = normalize_lang_code(str(msg.get("lang") or "en"))
            _push("lang_sync", {"lang": self.lang})
        elif act == "ping_daemon":
            _push("daemon_telemetry", self._build_daemon_payload())
        elif act == "select_project":
            if not self.is_running_job:
                pid = int(msg.get("project_id") or 0)
                proj = self.db.get_project(pid) if pid > 0 else None
                if proj:
                    self.current_project_id = pid
                    sel_prof = str(proj.get("scan_profile") or "external_easm").strip().lower()
                    self._profile_id = sel_prof if sel_prof in SCAN_PROFILES else "external_easm"
                    self._recon_mode = str(get_scan_profile(self._profile_id).get("recon_mode") or "full")
                    _push("profile_sync", {"profile": self._profile_id, "recon_mode": self._recon_mode, "clear_proxy": True})
                    _push("projects", {"projects": self.db.get_projects(), "current_id": self.current_project_id})
                    _push("bundle", self._build_bundle_payload(self.current_project_id))
        elif act == "create_project":
            if not self.is_running_job:
                raw_t = str(msg.get("target") or "").strip()
                code_p = str(msg.get("code_path") or "").strip()
                git_ref = str(msg.get("since_git_ref") or "").strip()
                exp_lsc = str(msg.get("lsc_target") or "").strip()
                norm_t, derived_lsc = ScopeGuard.classify_studio_target_and_lsc(raw_t or exp_lsc, code_p)
                eff_lsc = exp_lsc or derived_lsc
                target, def_in = ScopeGuard.normalize_project_target(norm_t)
                if target:
                    seed_u = ScopeGuard.extract_seed_url(norm_t)
                    seed_pq = ScopeGuard.extract_seed_path_query(norm_t)
                    self._since_git_ref = git_ref
                    self._lsc_target = eff_lsc
                    eff_prof = self._profile_id or "external_easm"
                    if target in ("repo-audit.local", "oci-audit.local", "netos-audit.local") and eff_prof == "external_easm":
                        eff_prof = "credentialed_compliance"
                        self._profile_id = eff_prof
                    def_disp = f"{target}{seed_pq.split('?', 1)[0][:48]}" if seed_pq else target
                    nm = str(msg.get("name") or "").strip() or (
                        Path(code_p).name if (target == "repo-audit.local" and code_p) else def_disp
                    )
                    in_sc = str(msg.get("in_scope") or "").strip() or def_in
                    out_sc = str(msg.get("out_scope") or "").strip()
                    notes_meta = {k: v for k, v in (("lsc_target", eff_lsc), ("since_git_ref", git_ref), ("seed_url", seed_u)) if v}
                    notes_s = json.dumps(notes_meta, ensure_ascii=False) if notes_meta else ""
                    pid = self.db.create_project(nm, target, in_sc, out_sc, code_p, notes=notes_s, scan_profile=eff_prof)
                    self.current_project_id = pid
                    _push("projects", {"projects": self.db.get_projects(), "current_id": pid})
                    _push("bundle", self._build_bundle_payload(pid))
                    self.log_msg(f"[INIT] Created project #{pid}: {nm} ({target})")
                    auto_p = str(msg.get("auto_phase") or "").strip().lower()
                    if auto_p in ("all", "recon", "vuln", "triage"):
                        self._start_scan_worker(auto_p)
        elif act == "delete_project":
            if self.current_project_id and not self.is_running_job:
                old_id = int(self.current_project_id)
                self.db.delete_project(old_id)
                active_web_auditor.clear_project_dedup_state(old_id)
                protocol_and_client.clear_project_dedup_state(old_id)
                runtime_and_network.clear_project_dedup_state(old_id)
                projs = self.db.get_projects()
                self.current_project_id = int(projs[0]["id"]) if projs else None
                _push("projects", {"projects": projs, "current_id": self.current_project_id})
                _push("bundle", self._build_bundle_payload(self.current_project_id))
        elif act == "set_profile":
            if not self.is_running_job:
                p_id = str(msg.get("profile") or "external_easm")
                self._profile_id = p_id if p_id in SCAN_PROFILES else "external_easm"
                self._recon_mode = str(get_scan_profile(self._profile_id).get("recon_mode") or "full")
                _push("profile_sync", {"profile": self._profile_id, "recon_mode": self._recon_mode})
        elif act == "save_config":
            if not self.is_running_job:
                cand_px = str(msg.get("proxy") or "").strip()
                if not cand_px or _is_valid_proxy_url(cand_px):
                    rm = str(msg.get("recon_mode") or "full").strip().lower()
                    self._recon_mode = rm if rm in ("full", "subdomains", "ports", "web_js") else "full"
                    self._auth_a = str(msg.get("auth_a") or "").strip()
                    self._auth_b = str(msg.get("auth_b") or "").strip()
                    self._proxy_url = cand_px
                    self._since_git_ref = str(msg.get("since_git_ref") or "").strip()
                    self._lsc_target = str(msg.get("lsc_target") or "").strip()
        elif act == "run_phase":
            req_phase = str(msg.get("phase") or "all").strip().lower()
            if req_phase in ("all", "recon", "vuln", "triage"):
                self._start_scan_worker(req_phase)
        elif act == "pause_resume":
            if self.is_running_job and self.current_project_id:
                self._pause_requested = True
                ev = self._active_cancel_event
                if ev is not None:
                    ev.set()
                self.recon_agent.abort_project(self.current_project_id, self.log_msg)
                self.vuln_agent.abort_project(self.current_project_id)
                self.log_msg("[PAUSE] Active job pause requested; saving SQLite WAL checkpoint...")
            elif self.current_project_id and not self.is_running_job:
                proj_pr = self.db.get_project(int(self.current_project_id)) or {}
                if "PAUSED" in str(proj_pr.get("status") or "").upper():
                    self.log_msg(f"[RESUME] Resuming paused project #{self.current_project_id}...")
                    self._start_scan_worker("all", resume=True)
        elif act == "abort":
            self._pause_requested = False
            if self.is_running_job and self.current_project_id:
                ev = self._active_cancel_event
                if ev is not None:
                    ev.set()
                self.recon_agent.abort_project(self.current_project_id, self.log_msg)
                self.vuln_agent.abort_project(self.current_project_id)
                self.log_msg("[ABORT] Active job cancellation requested.")
            elif self.current_project_id:
                proj_ab = self.db.get_project(int(self.current_project_id)) or {}
                st_ab = str(proj_ab.get("status") or "").upper()
                if "PAUSED" in st_ab or st_ab.startswith("RUNNING_"):
                    self.db.update_project_status(int(self.current_project_id), "ABORTED")
                    _push("projects", {"projects": self.db.get_projects(), "current_id": self.current_project_id})
                    _push("bundle", self._build_bundle_payload(self.current_project_id))
        elif act == "set_triage":
            try:
                fid = int(msg.get("finding_id") or 0)
            except (TypeError, ValueError):
                fid = 0
            st = str(msg.get("status") or "Verified").strip()
            if st == "Accepted-Risk":
                st = "Risk-Accepted"
            if fid > 0 and st in ("Verified", "Manual-Review", "False-Positive", "Remediated", "Risk-Accepted"):
                self.db.update_finding_triage(fid, st)
                _push("bundle", self._build_bundle_payload(self.current_project_id))
        elif act == "retriage_project":
            if self.current_project_id and not self.is_running_job:
                pid = int(self.current_project_id)
                self.db.retriage_and_clean_project(pid)
                self.triage_agent.run_triage_and_chaining(pid, self.log_msg)
                _push("bundle", self._build_bundle_payload(pid))
        elif act == "generate_report":
            if self.current_project_id:
                rep = self.triage_agent.generate_reports(int(self.current_project_id), lang=self.lang)
                _push("report_text", {"text": str(rep.get("markdown_preview") or "")})
        elif act == "export_artifacts":
            if self.current_project_id:
                paths = cli_orchestrator.export_project_artifacts(
                    self.db,
                    int(self.current_project_id),
                    reports_dir=str(self.reports_dir),
                )
                _push("report_text", {"text": json.dumps(paths, indent=2, ensure_ascii=False)})
        elif act == "compare_drift":
            if self.current_project_id:
                base_id = int(msg.get("base_id") or 0)
                if base_id > 0:
                    b_cur = self.db.get_project_bundle(int(self.current_project_id))
                    b_old = self.db.get_project_bundle(base_id)
                    diff = compute_project_diff(b_old, b_cur)
                    _push("report_text", {"text": format_diff_report_text(diff)})
        elif act == "toggle_tool":
            tid = str(msg.get("id") or "").strip()
            if tid:
                cur = next((bool(t.get("enabled")) for t in self.recon_agent.get_tools_status() if t.get("id") == tid), False)
                self.recon_agent.toggle_tool(tid, not cur)
                _push("tools", self.recon_agent.get_tools_status())
        elif act == "surface_brief":
            if self.current_project_id:
                host = str(msg.get("host") or "").strip()
                ai_txt = cli_orchestrator.generate_ai_tactical_analysis(self.db, int(self.current_project_id), host)
                dos_txt = surface_prober.build_target_dossier(self.db, int(self.current_project_id), host)
                _push("brief", {"text": f"{ai_txt}\n\n{dos_txt}"})
        elif act == "send_repeater":
            url = str(msg.get("url") or "").strip()
            method = str(msg.get("method") or "GET").strip().upper()
            px = str(msg.get("proxy") or self._proxy_url or "").strip()
            req_body_s = str(msg.get("body") or "")
            if url and self.current_project_id:
                proj = self.db.get_project(int(self.current_project_id)) or {}
                sg = ScopeGuard(str(proj.get("in_scope") or ""), str(proj.get("out_of_scope") or ""))
                in_sc, reason = sg.is_in_scope(url, proxy_active=bool(px))
                if not in_sc:
                    _push("repeater", {"output": f"[SCOPE-BLOCKED] {url} rejected: {reason}"})
                elif px and not _is_valid_proxy_url(px):
                    _push("repeater", {"output": "[PROXY-FAIL-CLOSED] Invalid proxy URL"})
                elif method not in ("GET", "HEAD", "OPTIONS", "POST") or (
                    method == "POST" and req_body_s and not _is_safe_readonly_step_py("POST", "/", req_body_s)
                ):
                    _push("repeater", {"output": f"[READ-ONLY-BLOCKED] Mutating HTTP verb or payload ({method}) disallowed by defensive charter."})
                elif is_unsafe_redirect_target(url, sg, proxy_active=bool(px)):
                    _push("repeater", {"output": f"[SSRF-BLOCKED] {url} rejected by loopback/IMDS/rebinding guard."})
                else:
                    sess = DeadHandHttpSession(scope=sg)
                    try:
                        if px:
                            sess.proxies.update({"http": px, "https": px})
                        auth_h = _sanitize_auth_header(str(msg.get("auth") or self._auth_a or ""))
                        hdrs: dict[str, str] = {}
                        if auth_h:
                            hdrs[auth_h[0]] = auth_h[1]
                        for ln in str(msg.get("headers") or "").splitlines():
                            if ":" in ln:
                                hk, hv = ln.split(":", 1)
                                hk_c = hk.strip()
                                if hk_c and hk_c.lower() not in ("host", "content-length", "transfer-encoding", "connection", "proxy-authorization"):
                                    hdrs[hk_c] = hv.strip()
                        resp = sess.request(
                            method,
                            url,
                            headers=hdrs,
                            data=req_body_s.encode("utf-8") if req_body_s else None,
                            timeout=8.0,
                            allow_redirects=False,
                        )
                        hdr_dump = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                        _push("repeater", {"output": f"HTTP {resp.status_code}\n{hdr_dump}\n\n{resp.text[:16384]}"})
                    except Exception as exc:
                        _push("repeater", {"output": f"[TRANSPORT-ERR] {exc}"})
                    finally:
                        sess.close()
        elif act == "verify_bola_live":
            url = str(msg.get("url") or "").strip()
            method_b = str(msg.get("method") or "GET").strip().upper()
            px = str(msg.get("proxy") or self._proxy_url or "").strip()
            body_b = str(msg.get("body") or "")
            try:
                fid_b = int(msg.get("finding_id") or 0)
            except (TypeError, ValueError):
                fid_b = 0

            def _push_bola_err(err_msg: str) -> None:
                self.log_msg(err_msg)
                _push("repeater", {"output": err_msg})
                _push("role_diff", {
                    "finding_id": fid_b,
                    "method": method_b,
                    "url": url,
                    "error": err_msg,
                    "report_text": err_msg,
                    "role_a_status": 0,
                    "role_b_status": 0,
                    "anon_status": 0,
                    "role_a_body": err_msg,
                    "role_b_body": err_msg,
                    "anon_body": err_msg,
                })

            if url and self.current_project_id:
                if px and not _is_valid_proxy_url(px):
                    _push_bola_err("[PROXY-FAIL-CLOSED] Invalid proxy URL rejected in BOLA replay.")
                elif method_b not in ("GET", "HEAD", "OPTIONS", "POST") or (
                    method_b == "POST" and body_b and not _is_safe_readonly_step_py("POST", "/", body_b)
                ):
                    _push_bola_err(f"[READ-ONLY-BLOCKED] Mutating verb or payload ({method_b}) rejected in BOLA replay.")
                else:
                    proj = self.db.get_project(int(self.current_project_id)) or {}
                    sg = ScopeGuard(str(proj.get("in_scope") or ""), str(proj.get("out_of_scope") or ""))
                    in_sc_b, rsn_b = sg.is_in_scope(url, proxy_active=bool(px))
                    if not in_sc_b:
                        _push_bola_err(f"[SCOPE-BLOCKED] {url} rejected: {rsn_b}")
                    elif is_unsafe_redirect_target(url, sg, proxy_active=bool(px)):
                        _push_bola_err(f"[SSRF-BLOCKED] {url} rejected by loopback/IMDS/rebinding guard.")
                    else:
                        res = fast_go_verify_bola_live(
                            method=method_b,
                            url=url,
                            headers_raw=str(msg.get("headers") or ""),
                            body=body_b,
                            auth_a=str(msg.get("auth_a") or self._auth_a or ""),
                            auth_b=str(msg.get("auth_b") or self._auth_b or ""),
                            proxy_url=px,
                        )
                        if isinstance(res, dict):
                            res["finding_id"] = fid_b
                            _push("role_diff", res)
        elif act == "add_manual":
            if self.current_project_id:
                title_m = str(msg.get("title") or "").strip()
                asset_m = str(msg.get("asset") or "").strip()
                if title_m and asset_m:
                    sev_m = str(msg.get("severity") or "High").strip().capitalize()
                    if sev_m not in ("Critical", "High", "Medium", "Low"):
                        sev_m = "High"
                    try:
                        cvss_m = max(0.1, min(10.0, float(msg.get("cvss") or 8.2)))
                    except (TypeError, ValueError):
                        cvss_m = 8.2
                    self.db.upsert_finding(
                        int(self.current_project_id),
                        "DEADHAND-Manual",
                        title_m,
                        "Manual Verified Finding",
                        sev_m,
                        cvss_m,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        "CWE-200",
                        "A01:2021",
                        asset_m,
                        str(msg.get("evidence") or "Manual verification telemetry")[:1800],
                        "Manually verified finding recorded in Studio.",
                        str(msg.get("remediation") or "Apply defensive remediation controls."),
                        confidence="Confirmed-PoC (QoD: 98%)",
                    )
                    _push("bundle", self._build_bundle_payload(self.current_project_id))
        elif act == "audit_jwt":
            tok_j = str(msg.get("token") or "").strip()
            if tok_j:
                rep_j = self.vuln_agent.audit_jwt_token(tok_j)
                self.log_msg(f"[JWT AUDIT] {json.dumps(rep_j, ensure_ascii=False)}")
        elif act == "copy_reproducer":
            fid_cr = int(msg.get("finding_id") or 0)
            if fid_cr > 0 and self.current_project_id:
                bnd_cr = self.db.get_project_bundle(int(self.current_project_id))
                f_cr = next((x for x in (bnd_cr.get("findings") or []) if int(x.get("id") or 0) == fid_cr), None)
                if f_cr:
                    repro_s = build_safe_reproducer(f_cr)
                    _push("studio_toast", {"text": "Safe reproducer copied", "kind": "ok"})
                    self.log_msg(f"[REPRODUCER #{fid_cr}] {repro_s}")
        elif act == "copy_curl":
            raw_m = str(msg.get("method") or "GET").strip().upper()
            m_cl = raw_m if raw_m in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD") else "GET"
            u_cl = re.sub(r"[\x00-\x1f\x7f]+", "", str(msg.get("url") or "").strip())
            if u_cl and u_cl.lower().startswith(("http://", "https://")):
                parsed_ca = _sanitize_auth_header(str(msg.get("auth") or self._auth_a or ""))
                log_h = " -H '<REDACTED>'" if parsed_ca is not None else ""
                _ = shlex.quote(m_cl)
                self.log_msg(f"[CLIPBOARD] cURL prepared: curl -i -s -k -X {m_cl}{log_h} -- {u_cl}")
        elif act == "reverify_finding":
            try:
                fid_rv = int(msg.get("finding_id") or 0)
            except (TypeError, ValueError):
                fid_rv = 0
            bnd_rv = self.db.get_project_bundle(int(self.current_project_id)) if self.current_project_id else {}
            owned_rv = next((x for x in (bnd_rv.get("findings") or []) if int(x.get("id") or 0) == fid_rv), None)
            if not owned_rv:
                _push("reverify_result", {"ok": False, "finding_id": fid_rv, "summary": "Finding not found in current project.", "unreachable": True})
            else:
                eff_a_rv = str(msg.get("auth_a") or self._auth_a or "").strip()
                eff_b_rv = str(msg.get("auth_b") or self._auth_b or "").strip()
                eff_px_rv = str(msg.get("proxy") or self._proxy_url or "").strip()
                if eff_px_rv and not _is_valid_proxy_url(eff_px_rv):
                    err_rv = "[PROXY-FAIL-CLOSED] Invalid proxy URL rejected during finding re-verification."
                    _push("reverify_result", {"ok": False, "finding_id": fid_rv, "summary": err_rv, "unreachable": True})
                    self.log_msg(err_rv)
                else:
                    def _rv_worker() -> None:
                        res_rv = cli_orchestrator.reverify_single_finding(
                            self.db, fid_rv, auth_a=eff_a_rv, auth_b=eff_b_rv, proxy_url=eff_px_rv
                        )
                        if isinstance(res_rv.get("diff"), dict):
                            self.emit("role_diff", res_rv["diff"])
                        self.emit("reverify_result", res_rv)
                        self.emit("bundle", self._build_bundle_payload(self.current_project_id))

                    threading.Thread(target=_rv_worker, daemon=True).start()
        elif act == "deep_scan_host":
            host_ds = str(msg.get("host") or "").strip()
            if host_ds and self.current_project_id and not self.is_running_job:
                pid_ds = int(self.current_project_id)
                px_ds = str(self._proxy_url or "").strip()
                if px_ds and not _is_valid_proxy_url(px_ds):
                    self.log_msg("[PROXY-FAIL-CLOSED] Invalid proxy URL rejected for deep subdomain scan.")
                else:
                    with self._lock:
                        self._reset_sessions()
                        cancel_ds = threading.Event()
                        self._active_cancel_event = cancel_ds
                        self._pause_requested = False
                        self.recon_agent.cancel_events[pid_ds] = cancel_ds
                        parsed_ds = _sanitize_auth_header(self._auth_a)
                        if parsed_ds is not None:
                            self.recon_agent.session.headers[parsed_ds[0]] = parsed_ds[1]
                        if px_ds:
                            self.recon_agent.session.proxies.update({"http": px_ds, "https": px_ds})
                            if hasattr(self.recon_agent, "osint_session"):
                                self.recon_agent.osint_session.proxies.update({"http": px_ds, "https": px_ds})
                        self.is_running_job = True

                    def _prog_ds(frac: float, text: str) -> None:
                        cl = max(0.0, min(1.0, float(frac)))
                        self.emit("progress", {"frac": cl, "text": text, "running": 0.0 < cl < 1.0})

                    def _ds_worker() -> None:
                        try:
                            if not cancel_ds.is_set():
                                self.recon_agent.run_single_subdomain_deep_recon(pid_ds, host_ds, self.log_msg, progress_fn=_prog_ds)
                        finally:
                            with self._lock:
                                self.is_running_job = False
                            self.emit("projects", {"projects": self.db.get_projects(), "current_id": self.current_project_id})
                            self.emit("bundle", self._build_bundle_payload(self.current_project_id))

                    threading.Thread(target=_ds_worker, daemon=True).start()
        elif act == "toggle_live_proxy":
            if self._live_proxy_active:
                self.stop_live_proxy()
                self.log_msg("[LIVE-PROXY] Local HTTP/HTTPS loopback proxy stopped.")
            else:
                px_lp = str(self._proxy_url or "").strip()
                if px_lp and not _is_valid_proxy_url(px_lp):
                    self.log_msg("[PROXY-FAIL-CLOSED] Invalid upstream proxy URL rejected for Live Proxy.")
                else:
                    try:
                        p_num = int(msg.get("port") or 8088)
                    except (TypeError, ValueError):
                        p_num = 8088
                    safe_port = max(1024, min(65535, p_num))
                    mitm = bool(msg.get("mitm", False))
                    ca_dir = str(self.runtime_dir / "workspaces")
                    st_lp = fast_go_live_proxy_start(
                        f"127.0.0.1:{safe_port}",
                        mitm=mitm,
                        ca_dir=ca_dir,
                        upstream_proxy=px_lp,
                    )
                    if not st_lp.get("running"):
                        self.log_msg(f"[ERR] Live Proxy startup failed: {st_lp.get('error', 'bind_failed')}")
                    else:
                        stop_ev_lp = threading.Event()
                        self._live_proxy_stop_ev = stop_ev_lp
                        self._live_proxy_active = True
                        _push("proxy_state", {
                            "running": True,
                            "addr": st_lp.get("addr"),
                            "mitm": bool(st_lp.get("mitm")),
                            "ca_cert": st_lp.get("ca_cert") or "",
                        })
                        self.log_msg(f"[LIVE-PROXY] Listening on http://{st_lp.get('addr')} (TLS-MITM={bool(st_lp.get('mitm'))})")

                        def _proxy_poller() -> None:
                            cached_pid = 0
                            cached_sg: ScopeGuard | None = None
                            while not stop_ev_lp.wait(0.4):
                                poll_res = fast_go_live_proxy_poll()
                                if not poll_res.get("running"):
                                    break
                                for ev in (poll_res.get("entries") or []):
                                    if not isinstance(ev, dict):
                                        continue
                                    self.emit("proxy_entry", ev)
                                    pid_p = self.current_project_id
                                    u_s = str(ev.get("url") or "")
                                    m_s = str(ev.get("method") or "GET").upper()
                                    if pid_p and m_s != "CONNECT" and u_s.startswith(("http://", "https://")):
                                        if pid_p != cached_pid or cached_sg is None:
                                            proj_p = self.db.get_project(int(pid_p)) or {}
                                            cached_sg = ScopeGuard(str(proj_p.get("in_scope") or ""), str(proj_p.get("out_of_scope") or ""))
                                            cached_pid = int(pid_p)
                                        if cached_sg.is_in_scope(u_s, proxy_active=True)[0]:
                                            cat = "api_endpoint" if ("/api/" in u_s.lower() or "json" in str(ev.get("content_type") or "").lower()) else "live_proxy"
                                            self.db.upsert_endpoint(int(pid_p), u_s, method=m_s, params=list(ev.get("params") or []), category=cat, status_code=int(ev.get("status") or 0), source="live_proxy")

                        threading.Thread(target=_proxy_poller, daemon=True).start()
        elif act == "sync_kev":
            px = str(self._proxy_url or "").strip()
            if px and not _is_valid_proxy_url(px):
                self.log_msg("[PROXY-FAIL-CLOSED] Invalid proxy URL rejected for KEV sync.")
            else:
                px_map = {"http": px, "https": px} if px else None
                info = sync_cisa_kev_feed(proxies=px_map)
                self.log_msg(f"[KEV-SYNC] {info}")

        return {"ok": True, "seq": self._event_seq, "events": immediate}


class BrowserStudioServer:
    """Authenticated loopback HTTP server hosting `ui/studio_app.html`."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8480,
        *,
        allow_remote: bool = False,
        require_boot_token: bool = True,
        db_path: str | Path | None = None,
        reports_dir: str | Path | None = None,
        lang: str = "en",
    ) -> None:
        if not allow_remote and not _is_loopback_bind_host(host):
            raise ValueError(
                f"Refusing non-loopback Browser Studio bind host '{host}' without --ui-allow-remote"
            )
        self.allow_remote = bool(allow_remote)
        self.backend = BrowserStudioBackend(db_path=db_path, reports_dir=reports_dir, lang=lang)
        self.require_boot_token = require_boot_token
        self._raw_html = STUDIO_HTML_PATH.read_text(encoding="utf-8")
        m_csp = re.search(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', self._raw_html, re.I)
        self.csp_policy = m_csp.group(1) if m_csp else "default-src 'none'; script-src 'none';"

        srv_ref = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _check_session_cookie(self) -> bool:
                if not srv_ref.require_boot_token:
                    return True
                raw_ck = self.headers.get("Cookie", "")
                if not raw_ck:
                    return False
                ck = SimpleCookie()
                try:
                    ck.load(raw_ck)
                except Exception:
                    return False
                morsel = ck.get("deadhand_studio_sid")
                return bool(morsel and hmac.compare_digest(morsel.value, srv_ref.backend.session_cookie))

            def _check_host_authority(self) -> bool:
                if srv_ref.allow_remote:
                    return True
                raw_h = str(self.headers.get("Host") or "").strip().lower()
                if not raw_h:
                    return False
                try:
                    u_h = urllib.parse.urlparse(f"http://{raw_h}")
                    h_only = (u_h.hostname or "").strip()
                except Exception:
                    return False
                return bool(h_only and _is_loopback_bind_host(h_only))

            def _check_csrf_and_origin(self) -> bool:
                if not self._check_host_authority() or not self._check_session_cookie():
                    return False
                got_csrf = str(self.headers.get("X-DeadHand-Csrf") or "")
                if not got_csrf or not hmac.compare_digest(got_csrf, srv_ref.backend.csrf_token):
                    return False
                origin = str(self.headers.get("Origin") or "").strip()
                if origin:
                    u_or = urllib.parse.urlparse(origin)
                    host_hdr = str(self.headers.get("Host") or "").strip().lower()
                    if u_or.netloc.lower() != host_hdr:
                        return False
                return True

            def _send_bytes(
                self,
                status: int,
                content_type: str,
                body: bytes,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", srv_ref.csp_policy)
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_host_authority():
                    self._send_bytes(
                        HTTPStatus.FORBIDDEN,
                        "text/plain; charset=utf-8",
                        b"DEADHAND Studio loopback Host header required.",
                    )
                    return
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path in ("/", "/index.html"):
                    tok_q = (qs.get("token") or [""])[0]
                    set_ck_hdr: dict[str, str] = {}
                    if tok_q and hmac.compare_digest(tok_q, srv_ref.backend.boot_token):
                        set_ck_hdr["Set-Cookie"] = (
                            f"deadhand_studio_sid={srv_ref.backend.session_cookie}; "
                            "HttpOnly; SameSite=Strict; Path=/"
                        )
                    elif not self._check_session_cookie():
                        self._send_bytes(
                            HTTPStatus.FORBIDDEN,
                            "text/plain; charset=utf-8",
                            b"DEADHAND Studio session token required (?token=...).",
                        )
                        return
                    meta_tag = (
                        f'<meta name="deadhand-browser-studio" '
                        f'data-csrf="{html.escape(srv_ref.backend.csrf_token, quote=True)}" '
                        f'data-lang="{html.escape(srv_ref.backend.lang, quote=True)}">\n</head>'
                    )
                    rendered = srv_ref._raw_html.replace("</head>", meta_tag, 1).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", rendered, set_ck_hdr)
                    return

                if parsed.path == "/api/v1/studio/events":
                    if not self._check_csrf_and_origin():
                        self._send_bytes(
                            HTTPStatus.FORBIDDEN,
                            "application/json; charset=utf-8",
                            b'{"ok":false,"error":"csrf_or_session_invalid"}',
                        )
                        return
                    try:
                        cur = max(0, int((qs.get("cursor") or ["0"])[0]))
                    except ValueError:
                        cur = 0
                    seq, items = srv_ref.backend.events_since(cur)
                    payload = json.dumps({"ok": True, "seq": seq, "events": items}, ensure_ascii=False).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", payload)
                    return

                self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")

            def do_POST(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path != "/api/v1/studio/ipc":
                    self._send_bytes(HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", b'{"ok":false}')
                    return
                if not self._check_csrf_and_origin():
                    self._send_bytes(
                        HTTPStatus.FORBIDDEN,
                        "application/json; charset=utf-8",
                        b'{"ok":false,"error":"csrf_or_origin_rejected"}',
                    )
                    return
                try:
                    clen = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    clen = 0
                if clen <= 0 or clen > 2_097_152:
                    self._send_bytes(
                        HTTPStatus.BAD_REQUEST,
                        "application/json; charset=utf-8",
                        b'{"ok":false,"error":"invalid_body_length"}',
                    )
                    return
                raw_body = self.rfile.read(clen)
                try:
                    msg = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    self._send_bytes(
                        HTTPStatus.BAD_REQUEST,
                        "application/json; charset=utf-8",
                        b'{"ok":false,"error":"invalid_json"}',
                    )
                    return
                if not isinstance(msg, dict):
                    self._send_bytes(
                        HTTPStatus.BAD_REQUEST,
                        "application/json; charset=utf-8",
                        b'{"ok":false,"error":"object_required"}',
                    )
                    return
                try:
                    res = srv_ref.backend.handle_ipc(msg)
                except Exception as exc:
                    err_b = json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False).encode("utf-8")
                    self._send_bytes(HTTPStatus.BAD_REQUEST, "application/json; charset=utf-8", err_b)
                    return
                out_b = json.dumps(res, ensure_ascii=False).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", out_b)

        self._httpd = ThreadingHTTPServer((host, int(port)), _Handler)
        bound_host, bound_port = self._httpd.server_address[:2]
        disp_host = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
        self.base_url = f"http://{disp_host}:{bound_port}"
        self.launch_url = (
            f"{self.base_url}/?token={self.backend.boot_token}" if require_boot_token else f"{self.base_url}/"
        )
        self._thread: threading.Thread | None = None

    def start_background(self) -> str:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.launch_url

    def serve_forever(self, open_browser: bool = True) -> None:
        if open_browser:
            threading.Timer(0.25, lambda: webbrowser.open(self.launch_url)).start()
        try:
            self._httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        try:
            self._httpd.shutdown()
            self._httpd.server_close()
        finally:
            self.backend.close()
