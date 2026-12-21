#!/usr/bin/env python3
import atexit
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path

# Snap (VS Code) muhitidan chaqirilganda GTK3 schema to'qnashuvini oldini olish
if sys.argv and sys.argv[0] != "-c" and any("/snap/" in os.environ.get(k, "") for k in ("GSETTINGS_SCHEMA_DIR", "XDG_DATA_DIRS", "GTK_PATH", "GIO_MODULE_DIR")):
    for k in ("GSETTINGS_SCHEMA_DIR", "GTK_PATH", "GIO_MODULE_DIR", "LD_LIBRARY_PATH", "GTK_EXE_PREFIX", "GTK_DATA_PREFIX"):
        os.environ.pop(k, None)
    os.environ["XDG_DATA_DIRS"] = "/usr/local/share:/usr/share:/var/lib/snapd/desktop"
    os.execv(sys.executable, [sys.executable] + sys.argv)

os.environ.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
os.environ.setdefault("WEBKIT_DISABLE_COMPOSITING_MODE", "1")

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk

WebKit2 = None
for _wk_ver in ("4.1", "4.0"):
    try:
        gi.require_version("WebKit2", _wk_ver)
        from gi.repository import WebKit2 as _WK2
        WebKit2 = _WK2
        break
    except Exception:
        pass

GLib.set_prgname("deadhand")
GLib.set_application_name("DEADHAND Recon Studio")
Gdk.set_program_class("deadhand")

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from agents.recon_agent import DeadHandReconEngine, clear_virtual_host_ip_map
from agents.triage_chain_agent import DeadHandTriageEngine
from agents.vuln_agent import DeadHandVulnAuditor
from agents import active_web_auditor, cli_orchestrator, protocol_and_client, runtime_and_network, surface_prober
from core.database import DatabaseManager
from core.i18n_catalog import get_ordered_languages, normalize_lang_code, tr
from core.models import SCAN_PROFILES, get_scan_profile, resolve_default_state_db_path, resolve_writable_runtime_dir
from core.scope_guard import ScopeGuard

RUNTIME_DIR = resolve_writable_runtime_dir(BASE_DIR)
DARK_CSS = (BASE_DIR / "ui" / "gtk_dark.css").read_bytes()
STUDIO_HTML_PATH = BASE_DIR / "ui" / "studio_app.html"


class DeadHandNativeWindow(Gtk.Window):
    def __init__(self):
        super().__init__(title="DEADHAND Recon & Attack Surface Studio v0.1.0")
        self.set_default_size(1400, 840)
        self.maximize()
        icon_path = BASE_DIR / "ui" / "deadhand-icon.svg"
        if not icon_path.exists():
            icon_path = BASE_DIR / "ui" / "deadhand-studio-icon.svg"
        if icon_path.exists():
            try:
                self.set_icon_from_file(str(icon_path))
            except Exception:
                pass

        settings = Gtk.Settings.get_default()
        if settings:
            settings.set_property("gtk-application-prefer-dark-theme", True)
        provider = Gtk.CssProvider()
        provider.load_from_data(DARK_CSS)
        scr = Gdk.Screen.get_default()
        if scr is not None:
            Gtk.StyleContext.add_provider_for_screen(
                scr, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

        self.db = DatabaseManager(str(resolve_default_state_db_path(RUNTIME_DIR)))
        self.db.reset_stale_running_projects()
        reg_pf = RUNTIME_DIR / "config" / "tools_registry.yaml"
        if not reg_pf.is_file():
            reg_pf = BASE_DIR / "config" / "tools_registry.yaml"
        self.recon_agent = DeadHandReconEngine(self.db, str(reg_pf))
        self.vuln_agent = DeadHandVulnAuditor(self.db, shared_session=self.recon_agent.session)
        self._lang = normalize_lang_code(os.environ.get("DEADHAND_LANG", "en"))
        self._syncing_lang_widget = False
        self._headerbar = None
        self.lang_combo = None
        self.triage_agent = DeadHandTriageEngine(self.db, str(RUNTIME_DIR / "reports"), lang=self._lang)

        self.current_project_id = None
        self.is_running_job = False
        self._pause_requested = False
        self._last_data_sig = None
        self._last_polled_rev: tuple[int, int] | None = None
        self._ui_ready = False
        self._pending_js: list[tuple[str, object]] = []
        self._log_lock = threading.Lock()
        self._log_queue: list[str] = []
        self._bundle_loading = False
        self._profile_id = "external_easm"
        self._recon_mode = "full"
        self._auth_a = ""
        self._auth_b = ""
        self._proxy_url = ""
        self._since_git_ref = ""
        self._lsc_target = ""
        self._live_proxy_proc: subprocess.Popen | None = None
        self._shutting_down = False
        self.webview = None
        self.connect("delete-event", lambda *_a: (self._shutdown_workstation(from_destroy=False), False)[1])
        self.connect("destroy", lambda *_a: self._shutdown_workstation(from_destroy=True))
        atexit.register(self.stop_live_proxy)
        atexit.register(self._shutdown_workstation, True)

        self._build_ui()
        self.refresh_projects()
        self.refresh_tools()
        self.refresh_daemon_telemetry()
        self.log_msg("[DEADHAND v0.1.0 Workstation] Sovereign Polyglot Rust + Go UDS Daemon + C++17 Native Systems (>76% Native Code, ABI 1000, Live Proxy :8088) initialized.")
        GLib.timeout_add(220, self._flush_log_queue)
        GLib.timeout_add(2500, self._periodic_refresh)

    @staticmethod
    def _safe_int(val: object, default: int = 0) -> int:
        try:
            return int(val)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _is_valid_proxy_url(raw_px: str) -> bool:
        s = (raw_px or "").strip()
        if not s:
            return True
        if any(c.isspace() or ord(c) < 32 for c in s):
            return False
        try:
            p = urllib.parse.urlparse(s)
            pt = p.port
        except ValueError:
            return False
        if (p.scheme or "").lower() not in ("http", "https", "socks5", "socks5h"):
            return False
        if not (p.hostname or "").strip():
            return False
        return pt is None or (1 <= int(pt) <= 65535)

    @staticmethod
    def _sanitize_auth_header(raw_auth: str) -> tuple[str, str] | None:
        clean = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw_auth or "")).strip()
        if not clean:
            return None
        if clean.lower().startswith(("bearer ", "basic ")):
            return ("Authorization", clean)
        if ":" in clean:
            k_raw, v_raw = clean.split(":", 1)
            k_cl = k_raw.strip()
            v_cl = v_raw.strip()
            if (
                k_cl
                and v_cl
                and re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", k_cl)
                and k_cl.lower() not in (
                    "host",
                    "content-length",
                    "transfer-encoding",
                    "connection",
                    "upgrade",
                    "te",
                    "trailer",
                    "proxy-authorization",
                )
            ):
                return (k_cl, v_cl)
            return None
        return ("Cookie", clean)

    @staticmethod
    def _set_clipboard_text_safe(text: str) -> bool:
        try:
            disp = Gdk.Display.get_default()
            if disp is None:
                return False
            cb = Gtk.Clipboard.get_for_display(disp, Gdk.SELECTION_CLIPBOARD)
            if cb is None:
                return False
            cb.set_text(str(text or ""), -1)
            return True
        except Exception:
            return False

    @staticmethod
    def _redact_proxy_for_log(raw_px: str) -> str:
        try:
            p = urllib.parse.urlsplit((raw_px or "").strip())
            if p.username or p.password:
                h_fmt = f"[{p.hostname}]" if (p.hostname and ":" in p.hostname) else (p.hostname or "")
                netloc = f"***@{h_fmt}:{p.port}" if p.port else f"***@{h_fmt}"
                return urllib.parse.urlunsplit((p.scheme, netloc, p.path, "", ""))
        except Exception:
            pass
        return (raw_px or "").strip()

    def _get_owned_finding(self, finding_id: int) -> dict | None:
        if not self.current_project_id or finding_id <= 0:
            return None
        f_obj = self.db.get_finding_by_id(int(finding_id))
        if not isinstance(f_obj, dict):
            return None
        if int(f_obj.get("project_id") or 0) != int(self.current_project_id):
            return None
        return f_obj

    def _js_emit(self, event_name: str, payload: object):
        if getattr(self, "_shutting_down", False):
            return

        def _send():
            if getattr(self, "_shutting_down", False):
                return False
            if not self._ui_ready or self.webview is None:
                self._pending_js.append((event_name, payload))
                return False
            ev_json = json.dumps(event_name).encode("utf-8", "replace").decode("utf-8")
            pl_json = (
                json.dumps(payload, ensure_ascii=False)
                .encode("utf-8", "replace")
                .decode("utf-8")
                .replace("\u2028", "\\u2028")
                .replace("\u2029", "\\u2029")
            )
            js_code = f"window.__deadhandDispatch && window.__deadhandDispatch({ev_json}, {pl_json});"
            if hasattr(self.webview, "evaluate_javascript"):
                self.webview.evaluate_javascript(js_code, -1, None, None, None, None, None)
            else:
                self.webview.run_javascript(js_code, None, None, None)
            return False
        GLib.idle_add(_send)

    def _build_ui(self):
        hb = Gtk.HeaderBar()
        hb.set_show_close_button(True)
        hb.props.title = tr("win_title", self._lang)
        hb.props.subtitle = "v0.1.0  •  Rust + Go UDS Daemon + C++17 Native Studio  •  Live Proxy :8088  •  641k+ Threat Intel & 330k+ Notus LSC"
        self._headerbar = hb
        self.lang_combo = Gtk.ComboBoxText()
        for l_meta in get_ordered_languages():
            self.lang_combo.append(str(l_meta["code"]), str(l_meta["native_name"]))
        self.lang_combo.set_active_id(self._lang)
        self.lang_combo.set_tooltip_text(tr("tip_lang_select", self._lang))
        self.lang_combo.connect("changed", self._on_gtk_lang_changed)
        hb.pack_end(self.lang_combo)
        self.set_titlebar(hb)

        if WebKit2 is not None and STUDIO_HTML_PATH.is_file():
            ucm = WebKit2.UserContentManager()
            ucm.register_script_message_handler("deadhand")
            ucm.connect("script-message-received::deadhand", self._on_webkit_ipc)
            self.webview = WebKit2.WebView.new_with_user_content_manager(ucm)
            ws = self.webview.get_settings()
            ws.set_property("enable-javascript", True)
            ws.set_property("enable-webgl", False)
            ws.set_property("enable-media-stream", False)
            for wk_prop in ("allow-file-access-from-file-urls", "allow-universal-access-from-file-urls", "enable-java", "enable-plugins"):
                try:
                    ws.set_property(wk_prop, False)
                except Exception:
                    pass
            if hasattr(WebKit2, "HardwareAccelerationPolicy") and hasattr(ws, "set_hardware_acceleration_policy"):
                try:
                    ws.set_hardware_acceleration_policy(WebKit2.HardwareAccelerationPolicy.NEVER)
                except Exception:
                    pass
            self.webview.connect("decide-policy", self._on_decide_policy)
            self.webview.connect("web-process-terminated", self._on_web_process_terminated)
            self.webview.set_background_color(Gdk.RGBA(0.035, 0.035, 0.043, 1.0))
            self.webview.set_hexpand(True)
            self.webview.set_vexpand(True)
            self.add(self.webview)
            self.webview.load_html(STUDIO_HTML_PATH.read_text(encoding="utf-8"), STUDIO_HTML_PATH.parent.as_uri() + "/")
            return
        self.add(Gtk.Label(label="gir1.2-webkit2-4.1 required for DEADHAND Studio UI"))

    def _on_decide_policy(self, _webview, decision, decision_type):
        try:
            if WebKit2 is not None:
                if decision_type == WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION:
                    decision.ignore()
                    return True
                if decision_type == WebKit2.PolicyDecisionType.NAVIGATION_ACTION:
                    nav_act = decision.get_navigation_action() if hasattr(decision, "get_navigation_action") else None
                    req = nav_act.get_request() if (nav_act is not None and hasattr(nav_act, "get_request")) else None
                    uri = str(req.get_uri() or "") if (req is not None and hasattr(req, "get_uri")) else ""
                    allowed_base = STUDIO_HTML_PATH.parent.as_uri() + "/"
                    if uri and uri != "about:blank" and not uri.startswith(allowed_base):
                        decision.ignore()
                        return True
        except Exception:
            pass
        return False

    def _on_web_process_terminated(self, _webview, _reason):
        self._ui_ready = False
        self._last_data_sig = None
        if self.webview is not None and STUDIO_HTML_PATH.is_file():
            GLib.timeout_add(150, lambda: (self.webview.load_html(STUDIO_HTML_PATH.read_text(encoding="utf-8"), STUDIO_HTML_PATH.parent.as_uri() + "/"), False)[1])

    def _on_webkit_ipc(self, _ucm, js_res):
        if self.webview is not None and hasattr(self.webview, "get_uri"):
            cur_uri = str(self.webview.get_uri() or "")
            allowed_base = STUDIO_HTML_PATH.parent.as_uri() + "/"
            if cur_uri and cur_uri != "about:blank" and not cur_uri.startswith(allowed_base):
                return
        try:
            raw = js_res.get_js_value().to_string() if hasattr(js_res, "get_js_value") else ""
            msg = json.loads(raw or "{}")
        except Exception:
            return
        if not isinstance(msg, dict):
            return
        act = str(msg.get("action") or "")
        if act == "ready":
            self._ui_ready = True
            if not os.environ.get("DEADHAND_LANG") and msg.get("lang"):
                self._apply_lang_state(str(msg.get("lang")), emit_to_js=False)
            else:
                self._js_emit("lang_sync", {"lang": self._lang})
            pending = list(self._pending_js)
            self._pending_js.clear()
            for ev_nm, pl in pending:
                self._js_emit(ev_nm, pl)
            self.refresh_projects()
            self.refresh_tools()
            self.refresh_daemon_telemetry()
            self.load_bundle()
        elif act == "set_lang":
            self._apply_lang_state(str(msg.get("lang") or "en"), emit_to_js=False)
        elif act == "ping_daemon":
            self.refresh_daemon_telemetry()
        elif act == "select_project":
            if self.is_running_job:
                self.log_msg("[BUSY] Faol skan vaqtida loyihani almashtirib bo'lmaydi.")
                self.refresh_projects()
                return
            pid = self._safe_int(msg.get("project_id"), 0)
            if pid > 0 and self.db.get_project(pid):
                self.current_project_id = pid
                self._auth_a = ""
                self._auth_b = ""
                self._proxy_url = ""
                proj_sel = self.db.get_project(pid) or {}
                meta_notes = self._extract_project_meta_notes(proj_sel)
                self._since_git_ref = str(meta_notes.get("since_git_ref") or "")
                self._lsc_target = str(meta_notes.get("lsc_target") or "")
                sel_prof = str(proj_sel.get("scan_profile") or "external_easm").strip().lower()
                self._profile_id = sel_prof if sel_prof in SCAN_PROFILES else "external_easm"
                self._recon_mode = str(get_scan_profile(self._profile_id).get("recon_mode") or "full")
                self._js_emit(
                    "profile_sync",
                    {
                        "profile": self._profile_id,
                        "recon_mode": self._recon_mode,
                        "clear_proxy": True,
                        "since_git_ref": self._since_git_ref,
                        "lsc_target": self._lsc_target,
                    },
                )
                self._reset_agent_sessions()
                self._last_data_sig = None
                self.load_bundle()
        elif act == "delete_project":
            self.on_delete_project(None)
        elif act == "create_project":
            self._ipc_create_project(msg)
        elif act == "set_profile":
            if self.is_running_job:
                self.log_msg("[BUSY] Faol skan vaqtida profilni almashtirib bo'lmaydi.")
                self._js_emit("profile_sync", {"profile": self._profile_id, "recon_mode": self._recon_mode})
                return
            p_id = str(msg.get("profile") or "external_easm")
            self._profile_id = p_id if p_id in SCAN_PROFILES else "external_easm"
            self._recon_mode = str(get_scan_profile(self._profile_id).get("recon_mode") or "full")
            self._js_emit("profile_sync", {"profile": self._profile_id, "recon_mode": self._recon_mode})
        elif act == "save_config":
            if self.is_running_job:
                self.log_msg("[BUSY] Faol skan vaqtida Auth/Proxy sozlamalarini o'zgartirib bo'lmaydi.")
                return
            cand_px = str(msg.get("proxy") or "").strip()
            if cand_px and not self._is_valid_proxy_url(cand_px):
                self.log_msg(f"[PROXY-FAIL-CLOSED] Noto'g'ri proksi manzili rad etildi: {self._redact_proxy_for_log(cand_px)}")
                return
            rm_in = str(msg.get("recon_mode") or "full").strip().lower()
            self._recon_mode = rm_in if rm_in in ("full", "subdomains", "ports", "web_js") else "full"
            self._auth_a = str(msg.get("auth_a") or "").strip()
            self._auth_b = str(msg.get("auth_b") or "").strip()
            self._proxy_url = cand_px
            self._since_git_ref = str(msg.get("since_git_ref") or "").strip()
            self._lsc_target = str(msg.get("lsc_target") or "").strip()
        elif act == "run_phase":
            if self.is_running_job:
                self.log_msg("[BUSY] Joriy skan yakunlanishini kuting yoki Stop tugmasini bosing.")
                return
            if "proxy" in msg and msg["proxy"] is not None:
                cand_px_rp = str(msg["proxy"]).strip()
                if cand_px_rp and not self._is_valid_proxy_url(cand_px_rp):
                    self.log_msg(f"[PROXY-FAIL-CLOSED] Ruxsat etilmagan proksi manzili: {self._redact_proxy_for_log(cand_px_rp)}")
                    return
            req_phase = str(msg.get("phase") or "all").strip().lower()
            if req_phase not in ("all", "recon", "vuln", "triage"):
                self.log_msg(f"[ERR] Noma'lum skan bosqichi rad etildi: {req_phase}")
                return
            for k_in, attr_nm in (
                ("profile", "_profile_id"),
                ("recon_mode", "_recon_mode"),
                ("auth_a", "_auth_a"),
                ("auth_b", "_auth_b"),
                ("proxy", "_proxy_url"),
                ("since_git_ref", "_since_git_ref"),
                ("lsc_target", "_lsc_target"),
            ):
                if k_in in msg and msg[k_in] is not None:
                    val_s = str(msg[k_in]).strip()
                    if k_in == "profile" and val_s not in SCAN_PROFILES:
                        val_s = "external_easm"
                    elif k_in == "recon_mode":
                        val_s = val_s.lower() if val_s.lower() in ("full", "subdomains", "ports", "web_js") else "full"
                    setattr(self, attr_nm, val_s)
            self.on_run_agent(req_phase)
        elif act == "pause_resume":
            self.on_pause_resume()
        elif act == "abort":
            self.on_abort()
        elif act == "deep_scan_host":
            self.on_deep_scan_selected_subdomain(None, explicit_host=str(msg.get("host") or ""))
        elif act == "surface_brief":
            self.on_ai_dossier_analysis(None, explicit_host=str(msg.get("host") or ""))
        elif act == "copy_curl":
            self.on_copy_curl(None, method=str(msg.get("method") or "GET"), url=str(msg.get("url") or ""), auth=str(msg.get("auth") or ""))
        elif act == "send_repeater":
            self.on_send_repeater(None, method=str(msg.get("method") or "GET"), url=str(msg.get("url") or ""), req_body=str(msg.get("body") or ""), auth=str(msg.get("auth") or ""), proxy_val=str(msg.get("proxy") or ""), headers_raw=str(msg.get("headers") or ""))
        elif act == "verify_bola_live":
            self.on_verify_bola_live(
                method=str(msg.get("method") or "GET"),
                url=str(msg.get("url") or ""),
                headers_raw=str(msg.get("headers") or ""),
                req_body=str(msg.get("body") or ""),
                auth_a=str(msg.get("auth_a") or ""),
                auth_b=str(msg.get("auth_b") or ""),
                proxy_val=str(msg.get("proxy") or ""),
                finding_id=self._safe_int(msg.get("finding_id"), 0),
            )
        elif act == "reverify_finding":
            self.on_reverify_finding(
                None,
                finding_id=self._safe_int(msg.get("finding_id"), 0),
                auth_a=str(msg.get("auth_a") or ""),
                auth_b=str(msg.get("auth_b") or ""),
                proxy_val=str(msg.get("proxy") or ""),
            )
        elif act == "toggle_live_proxy":
            self.on_toggle_live_proxy(port=self._safe_int(msg.get("port"), 8088), mitm=bool(msg.get("mitm", False)))
        elif act == "copy_reproducer":
            self.on_copy_reproducer(None, finding_id=self._safe_int(msg.get("finding_id"), 0))
        elif act == "set_triage":
            self.on_set_triage(str(msg.get("status") or "Verified"), finding_id=self._safe_int(msg.get("finding_id"), 0))
        elif act == "retriage_project":
            if self.is_running_job:
                self.log_msg("[BUSY] Faol skan vaqtida Re-Triage bajarilmaydi.")
                return
            if self.current_project_id:
                rt_pid = int(self.current_project_id)
                self.is_running_job = True

                def _rt_worker():
                    try:
                        stats = self.db.retriage_and_clean_project(rt_pid)
                        if stats.get("has_http_services"):
                            surface_prober.classify_auth_portals_and_schema(self.db, rt_pid, lambda _m: None)
                        self.triage_agent.run_triage_and_chaining(rt_pid, self.log_msg)
                        self._last_data_sig = None
                        GLib.idle_add(lambda: self.load_bundle() or False)
                        self.log_msg(f"[RE-TRIAGE] Loyiha #{rt_pid} tozalandi: {stats}")
                    finally:
                        self.is_running_job = False

                threading.Thread(target=_rt_worker, daemon=True).start()
        elif act == "generate_report":
            self.on_generate_report(None)
        elif act == "export_artifacts":
            self.on_export_artifacts(None)
        elif act == "add_manual":
            self.on_add_manual(None, data=msg)
        elif act == "compare_drift":
            self.on_compare_surface_drift(None, base_id=self._safe_int(msg.get("base_id"), 0))
        elif act == "toggle_tool":
            tid = str(msg.get("id") or "")
            if tid:
                cur = next((bool(t.get("enabled")) for t in self.recon_agent.get_tools_status() if t.get("id") == tid), False)
                try:
                    self.recon_agent.toggle_tool(tid, not cur)
                except OSError as exc:
                    self.log_msg(f"[ERR] Native modul holatini saqlab bo'lmadi ({tid}): {exc}")
                self.refresh_tools()
        elif act == "audit_jwt":
            self.on_audit_jwt(None, token=str(msg.get("token") or ""))
        elif act == "sync_kev":
            self.on_sync_kev_feed(None)

    def log_msg(self, msg: str):
        import time as _time
        no_ansi = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", str(msg or ""))
        no_ctrl = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", no_ansi)
        clean_m = re.sub(r"[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F]", "", no_ctrl).replace("  ", " ").strip()
        if not clean_m:
            return
        ts_prefix = "" if clean_m.startswith("[") and ":" in clean_m[:10] else f"[{_time.strftime('%H:%M:%S')}] "
        with self._log_lock:
            self._log_queue.append(f"{ts_prefix}{clean_m}"[:320])
            if len(self._log_queue) > 250:
                self._log_queue = self._log_queue[-250:]

    def _flush_log_queue(self):
        with self._log_lock:
            if not self._log_queue:
                return True
            batch = self._log_queue[:80]
            self._log_queue = self._log_queue[80:]
        self._js_emit("logs", {"lines": batch})
        return True


    def refresh_projects(self):
        projs = self.db.get_projects()
        if projs and not self.current_project_id:
            self.current_project_id = int(projs[0]["id"])
        self._js_emit("projects", {"projects": projs, "current_id": self.current_project_id})

    def on_delete_project(self, _btn):
        if not self.current_project_id:
            return
        if self.is_running_job:
            self.log_msg("[!] Faol skan vaqtida loyihani o'chirib bo'lmaydi. Avval Stop tugmasini bosing.")
            return
        old_id = self.current_project_id
        self.db.delete_project(old_id)
        active_web_auditor.clear_project_dedup_state(old_id)
        protocol_and_client.clear_project_dedup_state(old_id)
        runtime_and_network.clear_project_dedup_state(old_id)
        if hasattr(self.recon_agent, "_seen_js_by_proj"):
            self.recon_agent._seen_js_by_proj.pop(old_id, None)
        if hasattr(self.recon_agent, "_apex_suite_lock"):
            with self.recon_agent._apex_suite_lock:
                self.recon_agent._ran_apex_suites.pop(old_id, None)
        if hasattr(self.recon_agent, "_cache_lock") and hasattr(self.recon_agent, "_http_get_cache"):
            with self.recon_agent._cache_lock:
                self.recon_agent._http_get_cache.clear()
        self._reset_agent_sessions()
        self.current_project_id = None
        self._last_data_sig = None
        self.refresh_projects()
        self.load_bundle()
        self.log_msg(f"[DELETE] Loyiha #{old_id} bazadan o'chirildi.")


    @staticmethod
    def _format_finding_detail(f_obj: dict) -> str:
        from core.compliance_exporter import map_finding_compliance_controls
        from core.remediation_cookbook import build_fix_patch_snippet, build_safe_reproducer

        fid = f_obj.get("id", "")
        ev_str = str(f_obj.get("evidence", "") or "-")
        asset_s = str(f_obj.get("asset", "") or "").strip()
        m_cpe = re.search(r"(cpe:2\.3:[^\s|]+)", ev_str)
        cpe_line = f"NIST CPE 2.3: {m_cpe.group(1)}" if m_cpe else ""
        ver_cmd = build_safe_reproducer(f_obj)
        patch_snip = build_fix_patch_snippet(f_obj)
        comp_c = map_finding_compliance_controls(f_obj)

        detail_lines = [
            f"FINDING #{fid}  |  {f_obj.get('severity', '').upper()} (CVSS {f_obj.get('cvss_score', '')})  |  STATUS: {f_obj.get('triage_status', '')}",
            "─" * 88,
            f"Title       : {f_obj.get('title', '')}",
            f"Category    : {f_obj.get('category', '')}   |   Module: {f_obj.get('agent', '')}",
            f"Confidence  : {f_obj.get('confidence', '')}",
        ]
        if cpe_line:
            detail_lines.append(cpe_line)
        detail_lines.extend([
            f"Taxonomy    : {f_obj.get('cwe', '')}   |   {f_obj.get('owasp', '')}",
            f"MITRE v15   : {comp_c.get('mitre_attack_v15', '-')}   |   NIST CSF 2.0: {comp_c.get('nist_csf_2', '-')}",
            f"Compliance  : {comp_c['owasp_api_2023']}  |  {comp_c['pci_dss_v4']}  |  {comp_c['iso_27001_2022']}  |  {comp_c.get('soc2_tsc', '-')}",
            f"CVSS Vector : {f_obj.get('cvss_vector', '')}",
            f"Target Asset: {asset_s}",
            "",
            "[TECHNICAL EVIDENCE / TELEMETRY]",
            ev_str,
            "",
            "[READ-ONLY VERIFICATION REPRODUCER]",
            ver_cmd,
            "",
            "[ROOT CAUSE ANALYSIS]",
            str(f_obj.get("root_cause", "") or "-"),
            "",
            "[REMEDIATION & FIX PATCH]",
            str(f_obj.get("remediation", "") or "-"),
            patch_snip,
        ])
        return "\n".join(detail_lines)

    def on_ai_dossier_analysis(self, _btn, explicit_host: str = ""):
        if not self.current_project_id:
            return
        pid = self.current_project_id
        dom_name = explicit_host or getattr(self, "_selected_domain", "")

        def _ai_worker():
            ai_txt = cli_orchestrator.generate_ai_tactical_analysis(self.db, pid, dom_name)
            dossier_txt = surface_prober.build_target_dossier(self.db, pid, dom_name)
            self._js_emit("brief", {"text": ai_txt + "\n\n" + dossier_txt})
            self.log_msg(f"[SURFACE-BRIEF] Tactical analysis generated for '{dom_name or 'Primary Target'}'.")

        threading.Thread(target=_ai_worker, daemon=True).start()

    def _periodic_refresh(self):
        if self.is_running_job:
            self.refresh_daemon_telemetry()
        if self.current_project_id and self.is_running_job:
            cur_rev = (int(self.current_project_id), int(getattr(self.db, "_data_rev", 0)))
            if self._last_data_sig is not None and self._last_polled_rev == cur_rev:
                return True
            self.load_bundle(preserve_if_unchanged=True)
        return True

    def load_bundle(self, preserve_if_unchanged: bool = False):
        if not self.current_project_id:
            self._js_emit("bundle", {"domains": [], "ports": [], "http_services": [], "endpoints": [], "js_assets": [], "findings": [], "bug_chains": []})
            return
        if preserve_if_unchanged and self._bundle_loading:
            return
        if not preserve_if_unchanged:
            self._last_polled_rev = None
        pid_req = int(self.current_project_id)
        self._bundle_loading = True

        def _bundle_worker():
            try:
                rev_snap = int(getattr(self.db, "_data_rev", 0))
                b = self.db.get_project_bundle(pid_req)
                self._last_polled_rev = (pid_req, rev_snap)
                doms = b.get("domains", [])
                ports = b.get("ports", [])
                https = b.get("http_services", [])
                eps = b.get("endpoints", [])
                js_list = b.get("js_assets", [])
                finds = b.get("findings", [])
                chains = b.get("bug_chains", [])
                fp_cnt = sum(1 for f in finds if f.get("triage_status") == "False-Positive")
                rem_cnt = sum(1 for f in finds if f.get("triage_status") == "Remediated")
                rev_cnt = sum(1 for f in finds if f.get("triage_status") == "Manual-Review")
                sig = (pid_req, len(doms), len(ports), len(https), len(eps), len(js_list), len(finds), fp_cnt, rem_cnt, rev_cnt, len(chains))
                if preserve_if_unchanged and sig == self._last_data_sig:
                    return
                self._last_data_sig = sig
                from core.compliance_exporter import build_compliance_matrix, map_finding_compliance_controls
                from core.remediation_cookbook import build_fix_patch_snippet, build_safe_reproducer
                posture_sc = build_compliance_matrix(b).get("posture_score", 100)
                slim_https = [
                    {
                        "id": s.get("id"), "url": s.get("url"), "status_code": s.get("status_code"),
                        "title": s.get("title"), "server": s.get("server"), "tech_stack": s.get("tech_stack"),
                        "content_length": s.get("content_length"), "waf": s.get("waf"), "priority_score": s.get("priority_score"),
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
                        f["compliance_line"] = f"{cc.get('mitre_attack_v15', '-')} | {cc.get('nist_csf_2', '-')} | {cc.get('soc2_tsc', '-')}"
                    except Exception:
                        pass
                if self.current_project_id == pid_req:
                    self._js_emit("bundle", {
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
                    })
            finally:
                self._bundle_loading = False

        threading.Thread(target=_bundle_worker, daemon=True).start()

    def on_pause_resume(self):
        if not self.current_project_id:
            self.log_msg("[!] Avval loyiha tanlang!")
            return
        if self.is_running_job:
            self._pause_requested = True
            ev = getattr(self, "_active_cancel_event", None)
            if ev is not None:
                ev.set()
            self.recon_agent.abort_project(self.current_project_id, self.log_msg)
            self.vuln_agent.abort_project(self.current_project_id)
            self.db.pause_project_scan(self.current_project_id)
            self.refresh_projects()
            self.log_msg(f"[PAUSE] Loyiha #{self.current_project_id} SQLite WAL checkpoint holatida vaqtincha to'xtatildi.")
        else:
            self.on_run_agent("all", resume=True)

    @staticmethod
    def _extract_project_meta_notes(proj_row: dict | None) -> dict:
        raw_n = str((proj_row or {}).get("notes") or "").strip()
        if raw_n.startswith("{") and raw_n.endswith("}"):
            try:
                obj = json.loads(raw_n)
                return obj if isinstance(obj, dict) else {}
            except Exception:
                return {}
        return {}

    @staticmethod
    def _classify_studio_target_and_lsc(raw_target: str, code_path: str) -> tuple[str, str]:
        return ScopeGuard.classify_studio_target_and_lsc(raw_target, code_path)

    def _ipc_create_project(self, msg: dict):
        if self.is_running_job:
            self.log_msg("[BUSY] Faol skan vaqtida yangi loyiha yaratib bo'lmaydi. Avval Stop tugmasini bosing.")
            return
        raw_target = str(msg.get("target") or "").strip()
        code_p = str(msg.get("code_path") or "").strip()
        git_ref = str(msg.get("since_git_ref") or "").strip()
        explicit_lsc = str(msg.get("lsc_target") or "").strip()
        if not raw_target and not code_p and not explicit_lsc:
            self.log_msg("[ERR] Asosiy nishon (Domain / IP / OCI / SSH) yoki manba kodi yo'li kiritilishi shart!")
            return
        norm_in_target, derived_lsc = self._classify_studio_target_and_lsc(raw_target or explicit_lsc, code_p)
        eff_lsc = explicit_lsc or derived_lsc
        target, default_in_sc = ScopeGuard.normalize_project_target(norm_in_target)
        if not target:
            self.log_msg("[ERR] Noto'g'ri nishon formati (Domain / IP / CIDR / oci:// / oci-registry:// / ssh:// kiriting)!")
            return
        seed_u = ScopeGuard.extract_seed_url(norm_in_target)
        seed_pq = ScopeGuard.extract_seed_path_query(norm_in_target)
        self._since_git_ref = git_ref
        self._lsc_target = eff_lsc
        eff_prof = self._profile_id or "external_easm"
        if target in ("repo-audit.local", "oci-audit.local", "netos-audit.local") and eff_prof == "external_easm":
            eff_prof = "credentialed_compliance"
            self._profile_id = eff_prof
        def_disp = f"{target}{seed_pq.split('?', 1)[0][:48]}" if seed_pq else target
        name = str(msg.get("name") or "").strip() or (Path(code_p).name if (target == "repo-audit.local" and code_p) else def_disp)
        in_sc = str(msg.get("in_scope") or "").strip() or default_in_sc
        out_sc = str(msg.get("out_scope") or "").strip()
        notes_meta = {k: v for k, v in (("lsc_target", eff_lsc), ("since_git_ref", git_ref), ("seed_url", seed_u)) if v}
        notes_s = json.dumps(notes_meta, ensure_ascii=False) if notes_meta else ""
        pid = self.db.create_project(name, target, in_sc, out_sc, code_p, notes=notes_s, scan_profile=eff_prof)
        self.current_project_id = pid
        self._last_data_sig = None
        self.refresh_projects()
        self.load_bundle()
        self._js_emit(
            "profile_sync",
            {
                "profile": self._profile_id,
                "recon_mode": self._recon_mode,
                "since_git_ref": self._since_git_ref,
                "lsc_target": self._lsc_target,
            },
        )
        self.log_msg(f"[INIT] Yangi loyiha #{pid} yaratildi va faollashtirildi: {name} ({target}) | Profil={self._profile_id}")
        auto_p = str(msg.get("auto_phase") or "").strip().lower()
        if auto_p in ("all", "recon", "vuln", "triage"):
            self.on_run_agent(auto_p)

    def _reset_agent_sessions(self) -> None:
        clear_virtual_host_ip_map()
        self.recon_agent.session.headers.clear()
        self.recon_agent.session.cookies.clear()
        self.recon_agent.session.headers.update({
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        })
        self.recon_agent.session.proxies.clear()
        if hasattr(self.recon_agent, "osint_session"):
            self.recon_agent.osint_session.proxies.clear()
        self.vuln_agent.configure_context(primary_auth="", secondary_auth="", proxy_url="")

    def _prepare_agent_runtime_session(self, pid: int) -> tuple[threading.Event, bool]:
        self._reset_agent_sessions()
        proxy_val = (self._proxy_url or "").strip()
        if proxy_val and not self._is_valid_proxy_url(proxy_val):
            self.log_msg(f"[PROXY-FAIL-CLOSED] Ruxsat etilmagan proksi manzili: {self._redact_proxy_for_log(proxy_val)}")
            return threading.Event(), False
        cancel_event = threading.Event()
        self._active_cancel_event = cancel_event
        self.recon_agent.cancel_events[pid] = cancel_event
        self.vuln_agent.cancel_events[pid] = cancel_event
        auth = self._auth_a
        auth_b = self._auth_b
        parsed_auth = self._sanitize_auth_header(auth)
        if parsed_auth is not None:
            self.recon_agent.session.headers[parsed_auth[0]] = parsed_auth[1]
        if proxy_val:
            self.recon_agent.session.proxies.update({"http": proxy_val, "https": proxy_val})
            if hasattr(self.recon_agent, "osint_session"):
                self.recon_agent.osint_session.proxies.update({"http": proxy_val, "https": proxy_val})
            self.log_msg(f"[PROXY] Outbound Proxy ulandi: {self._redact_proxy_for_log(proxy_val)}")
        self.vuln_agent.configure_context(
            primary_auth=auth,
            secondary_auth=auth_b,
            proxy_url=proxy_val,
            since_git_ref=self._since_git_ref,
        )
        return cancel_event, True

    def on_run_agent(self, agent_type: str, resume: bool = False):
        agent_type = str(agent_type or "all").strip().lower()
        if agent_type not in ("all", "recon", "vuln", "triage"):
            self.log_msg(f"[ERR] Noma'lum skan bosqichi rad etildi: {agent_type}")
            return
        if not self.current_project_id:
            self.log_msg("[ERR] Avval loyiha yarating yoki tanlang!")
            return
        if self.is_running_job:
            self.log_msg("[!] Joriy skan yakunlanishini kuting yoki Stop tugmasini bosing.")
            return
        pid = self.current_project_id
        cancel_event, ok_rt = self._prepare_agent_runtime_session(pid)
        if not ok_rt:
            return
        self.is_running_job = True
        self._pause_requested = False

        proj_row = self.db.get_project(pid) or {}
        if not resume and agent_type == "all":
            if str(proj_row.get("status") or "").upper() == "PAUSED":
                resume = True
        ckpt = self.db.get_scan_checkpoint(pid) if resume else {}
        done_phases = list(dict.fromkeys(ckpt.get("completed_phases") or [])) if resume else []
        if resume:
            res_prof = str(ckpt.get("scan_profile") or proj_row.get("scan_profile") or self._profile_id or "external_easm").strip().lower()
            self._profile_id = res_prof if res_prof in SCAN_PROFILES else "external_easm"
            prof_spec = get_scan_profile(self._profile_id)
            rec_mode = str(prof_spec.get("recon_mode") or "full")
            self._recon_mode = rec_mode
            self._js_emit("profile_sync", {"profile": self._profile_id, "recon_mode": rec_mode})
            self.log_msg(f"[RESUME] Loyiha #{pid} davom ettirilmoqda (Profil={self._profile_id}, bajarilgan bosqichlar: {done_phases})")
        else:
            prof_spec = get_scan_profile(self._profile_id)
            rec_mode = self._recon_mode or str(prof_spec.get("recon_mode") or "full")


        run_proxy = str(self._proxy_url or "").strip()
        run_lsc = str(self._lsc_target or "").strip()
        run_git_ref = str(self._since_git_ref or "").strip()
        run_lang = str(self._lang or "en").strip()

        def update_prog(frac: float, text: str):
            self._js_emit("progress", {"frac": max(0.0, min(1.0, frac)), "text": text, "running": frac < 1.0 and frac > 0.0})

        def worker():
            cur_phase = "init"
            eff_enable_cli = bool(prof_spec.get("enable_cli", True))
            active_tool_ids = self.recon_agent.resolve_active_tool_ids(enable_cli=eff_enable_cli)
            meta_n = self._extract_project_meta_notes(proj_row)
            eff_lsc = str(run_lsc or meta_n.get("lsc_target") or "").strip()
            eff_git_ref = str(run_git_ref or meta_n.get("since_git_ref") or "").strip()
            proj_tgt = str(proj_row.get("primary_target") or "").strip().lower()
            skip_net_recon = proj_tgt in ("repo-audit.local", "oci-audit.local", "netos-audit.local") or eff_lsc.lower().startswith(("oci://", "oci-registry://"))
            try:
                if (not skip_net_recon) and agent_type in ("recon", "all") and not cancel_event.is_set() and "recon" not in done_phases:
                    cur_phase = "recon"
                    self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="RUNNING_RECON")
                    self.recon_agent.run_full_recon(
                        pid,
                        active_tool_ids,
                        self.log_msg,
                        recon_mode=rec_mode or "full",
                        progress_fn=update_prog,
                        cancel_event=cancel_event,
                        resume_skip_completed=bool(resume),
                    )
                    post_rec_st = str((self.db.get_project(pid) or {}).get("status") or "").strip().upper()
                    if post_rec_st in ("SCOPE_BLOCKED", "ABORTED"):
                        self.log_msg(f"[HALT] Razvedka pre-flight himoyasi tomonidan to'xtatildi ({post_rec_st}).")
                        update_prog(0.0, f"To'xtatildi: {post_rec_st}")
                        return
                    if not cancel_event.is_set():
                        done_phases.append("recon")
                        self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="RECON_COMPLETED")
                if eff_lsc and agent_type in ("vuln", "all") and not cancel_event.is_set() and "ssh_lsc" not in done_phases:
                    cur_phase = "ssh_lsc"
                    from core.credentialed_auditor import run_credentialed_ssh_audit

                    update_prog(0.86, "Phase 2A: OCI / Registry / SSH Notus LSC & Container SBOM Audit...")
                    run_credentialed_ssh_audit(self.db, pid, eff_lsc, self.log_msg, proxy_url=run_proxy)
                    if not cancel_event.is_set():
                        done_phases.append("ssh_lsc")
                if agent_type in ("vuln", "all") and not cancel_event.is_set() and "vuln" not in done_phases:
                    cur_phase = "vuln"
                    self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="RUNNING_VULN_AUDIT")
                    update_prog(0.89, "Phase 2: Vulnerability, NVT, AI/MCP, SCA & SAST Audit...")
                    self.vuln_agent.run_assessment(
                        pid, self.log_msg, enable_cli=eff_enable_cli, progress_fn=update_prog, cancel_event=cancel_event,
                        active_dast=(not skip_net_recon) and bool(prof_spec.get("active_dast", True)),
                        socket_audit=(not skip_net_recon) and bool(prof_spec.get("socket_audit", True)),
                        active_tool_ids=active_tool_ids,
                        resume_skip_completed=bool(resume),
                        since_git_ref=eff_git_ref,
                    )
                    if not cancel_event.is_set():
                        done_phases.append("vuln")
                        self.db.save_scan_checkpoint(pid, cur_phase, done_phases, scan_profile=str(prof_spec["id"]), status="VULN_AUDIT_COMPLETED")
                if agent_type in ("triage", "all") and not cancel_event.is_set():
                    cur_phase = "triage"
                    update_prog(0.96, "Phase 3: Triage, Attack-Graph Chaining & Report Generation...")
                    self.triage_agent.run_triage_and_chaining(pid, self.log_msg)
                    if "triage" not in done_phases:
                        done_phases.append("triage")
                    self.db.save_scan_checkpoint(pid, "completed", done_phases, scan_profile=str(prof_spec["id"]), status="AUDIT_READY_FOR_REPORT")
                    rep_res = self.triage_agent.generate_reports(pid, lang=run_lang)
                    rep_txt = f"Hisobot fayllari saqlandi:\n- {rep_res['markdown_path']}\n- {rep_res['html_path']}\n\n{rep_res['markdown_preview']}"
                    self._js_emit("report_text", {"text": rep_txt})
                    self.log_msg(f"[REPORT] Avtomatik hisobot yaratildi: {rep_res['html_path']}")
                if cancel_event.is_set():
                    if self._pause_requested:
                        self.db.pause_project_scan(pid, current_phase=cur_phase, completed_phases=done_phases, scan_profile=str(prof_spec["id"]))
                        update_prog(0.0, "Jarayon vaqtincha to'xtatildi (PAUSED — Resume tayyor).")
                    else:
                        self.db.update_project_status(pid, "ABORTED")
                        update_prog(0.0, "Jarayon foydalanuvchi tomonidan to'xtatildi.")
                else:
                    update_prog(1.0, "Barcha tanlangan jarayonlar yakunlandi.")
            finally:
                self.is_running_job = False
                self._last_data_sig = None
                try:
                    from core.models import release_runtime_memory
                    release_runtime_memory(self.db)
                except Exception:
                    pass
                GLib.idle_add(lambda: self.refresh_projects() or False)
                GLib.idle_add(lambda: self.load_bundle() or False)

        threading.Thread(target=worker, daemon=True).start()


    def on_abort(self):
        self._pause_requested = False
        ev = getattr(self, "_active_cancel_event", None)
        if ev is not None:
            ev.set()
        if self.current_project_id:
            proj_cur = self.db.get_project(self.current_project_id) or {}
            st_cur = str(proj_cur.get("status") or "").upper()
            if self.is_running_job or st_cur == "PAUSED" or st_cur.startswith("RUNNING_"):
                self.recon_agent.abort_project(self.current_project_id, self.log_msg)
                self.vuln_agent.abort_project(self.current_project_id)
                self.db.update_project_status(self.current_project_id, "ABORTED")
                self.refresh_projects()

    def on_copy_curl(self, _btn, method: str = "GET", url: str = "", auth: str = ""):
        raw_m = (method or "GET").upper()
        m_clean = raw_m if raw_m in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD") else "GET"
        u_clean = re.sub(r"[\x00-\x1f\x7f]+", "", (url or "").strip())
        if not u_clean or not u_clean.lower().startswith(("http://", "https://")):
            return
        parsed_auth = self._sanitize_auth_header(auth or self._auth_a)
        h_val = f"{parsed_auth[0]}: {parsed_auth[1]}" if parsed_auth is not None else ""
        h_flag = f" -H {shlex.quote(h_val)}" if h_val else ""
        cmd = f"curl -i -s -k -X {shlex.quote(m_clean)}{h_flag} -- {shlex.quote(u_clean)}"
        self._set_clipboard_text_safe(cmd)
        log_h = " -H '<REDACTED>'" if h_val else ""
        self.log_msg(f"[CLIPBOARD] cURL nusxalandi: curl -i -s -k -X {m_clean}{log_h} -- {u_clean}")

    def on_send_repeater(self, _btn, method: str = "GET", url: str = "", req_body: str = "", auth: str = "", proxy_val: str = "", headers_raw: str = ""):
        if not url:
            return
        if not self.current_project_id:
            self._js_emit("repeater", {"output": "[HTTP REPEATER BLOCKED] Avval loyiha yarating yoki tanlang."})
            return
        proj_r = self.db.get_project(self.current_project_id) or {}
        if not proj_r:
            self._js_emit("repeater", {"output": "[HTTP REPEATER BLOCKED] Loyiha topilmadi."})
            return
        eff_px_rep = (proxy_val or self._proxy_url or "").strip()
        if eff_px_rep and not self._is_valid_proxy_url(eff_px_rep):
            err_px = f"[PROXY-FAIL-CLOSED] Ruxsat etilmagan proksi manzili: {self._redact_proxy_for_log(eff_px_rep)}"
            self._js_emit("repeater", {"output": err_px})
            self.log_msg(err_px)
            return
        rep_scope = ScopeGuard(proj_r.get("in_scope") or "", proj_r.get("out_of_scope") or "")

        def _req_worker():
            out = cli_orchestrator.send_repeater_request(
                method or "GET", url, auth or self._auth_a, eff_px_rep,
                custom_headers_raw=headers_raw, req_body=req_body, scope=rep_scope,
            )
            self._js_emit("repeater", {"output": out})

        threading.Thread(target=_req_worker, daemon=True).start()

    def on_verify_bola_live(
        self,
        method: str = "GET",
        url: str = "",
        headers_raw: str = "",
        req_body: str = "",
        auth_a: str = "",
        auth_b: str = "",
        proxy_val: str = "",
        finding_id: int = 0,
    ):
        if not url:
            return
        from core.http_engine import is_unsafe_redirect_target
        from core.nvt_declarative_engine import _is_safe_readonly_step_py
        pid = self.current_project_id
        m_up = (method or "GET").strip().upper()

        def _emit_bola_block(err_msg: str) -> None:
            self._js_emit("repeater", {"output": err_msg})
            self._js_emit("role_diff", {
                "finding_id": int(finding_id or 0),
                "method": m_up,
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
            self.log_msg(err_msg)

        if not pid:
            _emit_bola_block("[SCOPE-BLOCKED] Avval loyiha yarating yoki tanlang.")
            return
        if m_up not in ("GET", "HEAD", "OPTIONS", "POST") or (m_up == "POST" and req_body and not _is_safe_readonly_step_py("POST", "/", req_body)):
            _emit_bola_block(f"[READ-ONLY-GUARD] Mutating HTTP verb '{m_up}' blocked by DEADHAND defensive read-only policy.")
            return
        px_u = (proxy_val or self._proxy_url or "").strip()
        if px_u and not self._is_valid_proxy_url(px_u):
            _emit_bola_block(f"[PROXY-FAIL-CLOSED] Ruxsat etilmagan proksi manzili: {self._redact_proxy_for_log(px_u)}")
            return
        proj_r = self.db.get_project(pid) or {}
        if not proj_r:
            _emit_bola_block("[SCOPE-BLOCKED] Loyiha topilmadi.")
            return
        sc_g = ScopeGuard(proj_r.get("in_scope") or "", proj_r.get("out_of_scope") or "")
        ok_s, rsn = sc_g.is_in_scope(url, proxy_active=bool(px_u))
        if not ok_s:
            _emit_bola_block(f"[SCOPE-BLOCKED] {url} ko'lam tashqarisida ({rsn}).")
            return
        snap_auth_a = auth_a or self._auth_a
        snap_auth_b = auth_b or self._auth_b

        def _bola_worker():
            from core.native_bridge import fast_go_verify_bola_live
            if is_unsafe_redirect_target(url, sc_g, proxy_active=bool(px_u)):
                _emit_bola_block(f"[SSRF-BLOCKED] {url} ichki/loopback/metadata yoki ruxsatsiz manzil sifatida bloklandi.")
                return
            if px_u and not cli_orchestrator._verify_proxy_fail_closed(px_u):
                _emit_bola_block(f"[PROXY-FAIL-CLOSED] Proksi ulanib bo'lmadi: {self._redact_proxy_for_log(px_u)}")
                return
            rep = fast_go_verify_bola_live(
                m_up, url, headers_raw=headers_raw, body=req_body,
                auth_a=snap_auth_a, auth_b=snap_auth_b,
                proxy_url=px_u,
            ) or {}
            out_txt = str(rep.get("report_text") or "Go Access Matrix Verifier javob qaytarmadi.")
            self._js_emit("repeater", {"output": out_txt})
            if rep:
                self._js_emit("role_diff", {**rep, "finding_id": int(finding_id or 0)})
            else:
                self._js_emit("role_diff", {
                    "finding_id": int(finding_id or 0),
                    "method": m_up,
                    "url": url,
                    "error": out_txt,
                    "report_text": out_txt,
                    "role_a_status": 0,
                    "role_b_status": 0,
                    "anon_status": 0,
                    "role_a_body": out_txt,
                    "role_b_body": out_txt,
                    "anon_body": out_txt,
                })
            hits = rep.get("findings") or []
            if pid and hits:
                h0 = hits[0]
                self.db.upsert_finding(
                    pid, "DEADHAND-Schema", f"[CONFIRMED] {h0.get('class', 'BOLA')} on {h0.get('method', 'GET')} {h0.get('endpoint', '')}",
                    "Broken Object / Function Level Authorization", str(h0.get("severity") or "High"), 8.6,
                    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", str(h0.get("cwe") or "CWE-639"),
                    "A01:2021 - Broken Access Control", url, str(h0.get("evidence") or ""),
                    "Ikki rol o'rtasidagi jonli takroriy tekshiruv obyekt/funksiya avtorizatsiyasi buzilganini tasdiqladi.",
                    "Server tomonida har bir resurs identifikatori ustidan joriy sessiya egasi (`owner_id`) huquqini tekshiring.",
                    confidence=f"QoD: {int(h0.get('confidence_qod') or 95)}%",
                )
                self._last_data_sig = None
                GLib.idle_add(lambda: self.load_bundle() or False)

        threading.Thread(target=_bola_worker, daemon=True).start()

    def _shutdown_workstation(self, from_destroy: bool = False) -> None:
        was_shutting = getattr(self, "_shutting_down", False)
        self._shutting_down = True
        self._ui_ready = False
        if from_destroy:
            self.webview = None
        self.stop_live_proxy(emit_ui=False)
        if was_shutting:
            return
        ev = getattr(self, "_active_cancel_event", None)
        if ev is not None:
            ev.set()
        pid = getattr(self, "current_project_id", None)
        if pid and getattr(self, "is_running_job", False):
            try:
                self.recon_agent.abort_project(int(pid), lambda _m: None)
                self.vuln_agent.abort_project(int(pid))
                self.db.pause_project_scan(int(pid), current_phase="shutdown")
            except Exception:
                pass
        for attr_s in ("session", "osint_session"):
            sess_o = getattr(self.recon_agent, attr_s, None)
            if sess_o is not None and hasattr(sess_o, "close"):
                try:
                    sess_o.close()
                except Exception:
                    pass
        try:
            self.db.close()
        except Exception:
            pass

    def stop_live_proxy(self, emit_ui: bool = True):
        proc = self._live_proxy_proc
        self._live_proxy_proc = None
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                proc.wait(timeout=1.5)
            except Exception:
                pass
            if proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    proc.wait(timeout=0.5)
                except Exception:
                    pass
        if emit_ui and self._ui_ready and not getattr(self, "_shutting_down", False):
            self._js_emit("proxy_state", {"running": False, "addr": "", "mitm": False, "ca_cert": ""})

    def on_toggle_live_proxy(self, port: int = 8088, mitm: bool = False):
        if self._live_proxy_proc is not None and self._live_proxy_proc.poll() is None:
            self.stop_live_proxy()
            self.log_msg("[LIVE-PROXY] Mahalliy HTTP/HTTPS proksi to'xtatildi.")
            return
        from core.native_bridge import get_go_indexer_bin
        gobin = get_go_indexer_bin()
        if gobin is None:
            self.log_msg("[ERR] Go native indexer topilmadi — Live Proxy ishga tushmadi.")
            return
        safe_port = max(1024, min(65535, int(port or 8088)))
        ca_dir = str(RUNTIME_DIR / "workspaces")
        px_u = (self._proxy_url or "").strip()
        if px_u and not self._is_valid_proxy_url(px_u):
            self.log_msg(f"[PROXY-FAIL-CLOSED] Live Proxy uchun ruxsat etilmagan upstream proksi manzili: {self._redact_proxy_for_log(px_u)}")
            return
        cmd = [str(gobin), "-live-proxy", f"127.0.0.1:{safe_port}", "-proxy-ca-dir", ca_dir]
        if mitm:
            cmd.append("-proxy-mitm")
        if px_u:
            cmd.extend(["-proxy-url", px_u])
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, start_new_session=True,
        )
        self._live_proxy_proc = proc

        def _proxy_reader():
            cached_pid = 0
            cached_sg: ScopeGuard | None = None
            try:
                if proc.stdout is not None:
                    for raw_ln in proc.stdout:
                        ln = raw_ln.strip()
                        if not ln.startswith("{"):
                            continue
                        try:
                            ev = json.loads(ln)
                            if not isinstance(ev, dict):
                                continue
                            if ev.get("type") == "proxy_ready":
                                self._js_emit("proxy_state", {"running": True, "addr": ev.get("addr"), "mitm": bool(ev.get("mitm")), "ca_cert": ev.get("ca_cert") or ""})
                                self.log_msg(f"[LIVE-PROXY] Faol tinglanmoqda: http://{ev.get('addr')} (TLS-MITM={bool(ev.get('mitm'))})")
                            elif ev.get("type") == "proxy_entry":
                                self._js_emit("proxy_entry", ev)
                                pid = self.current_project_id
                                u_str = str(ev.get("url") or "")
                                m_str = str(ev.get("method") or "GET").upper()
                                if pid and m_str != "CONNECT" and u_str.startswith(("http://", "https://")):
                                    if pid != cached_pid or cached_sg is None:
                                        proj_p = self.db.get_project(pid) or {}
                                        cached_sg = ScopeGuard(proj_p.get("in_scope") or "", proj_p.get("out_of_scope") or "")
                                        cached_pid = pid
                                    if cached_sg.is_in_scope(u_str, proxy_active=True)[0]:
                                        cat = "api_endpoint" if ("/api/" in u_str.lower() or "json" in str(ev.get("content_type") or "").lower()) else "live_proxy"
                                        self.db.upsert_endpoint(pid, u_str, method=m_str, params=list(ev.get("params") or []), category=cat, status_code=self._safe_int(ev.get("status"), 0), source="live_proxy")
                        except Exception:
                            continue
            except Exception:
                pass
            finally:
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass
                if proc.poll() is None:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
                if self._live_proxy_proc is proc:
                    self._live_proxy_proc = None
                    self._js_emit("proxy_state", {"running": False, "addr": "", "mitm": False, "ca_cert": ""})

        threading.Thread(target=_proxy_reader, daemon=True).start()

    def on_sync_kev_feed(self, _btn):
        self.log_msg("[CISA-KEV] Rasmiy CISA Known Exploited Vulnerabilities katalogi yangilanmoqda...")

        def _kev_worker():
            from core.feed_updater import sync_cisa_kev_feed, enrich_project_findings_with_kev
            px_val = (self._proxy_url or "").strip()
            if px_val and not self._is_valid_proxy_url(px_val):
                self.log_msg(f"[PROXY-FAIL-CLOSED] KEV sinxronizatsiyasi bloklandi (noto'g'ri proksi): {self._redact_proxy_for_log(px_val)}")
                return
            sess_px = {"http": px_val, "https": px_val} if px_val else None
            res = sync_cisa_kev_feed(proxies=sess_px)
            if res.get("ok"):
                if self.current_project_id:
                    enrich_project_findings_with_kev(self.db, self.current_project_id, self.log_msg, proxies=sess_px)
                    GLib.idle_add(lambda: self.load_bundle() or False)
                self.log_msg(f"[CISA-KEV] Katalog muvaffaqiyatli yangilandi: {res.get('count')} ta KEV yozuvi ({res.get('catalog_version')}) -> {res.get('path')}")
            else:
                self.log_msg(f"[CISA-KEV] Lokal kesh faol ({res.get('count')} ta KEV): {res.get('error')}")

        threading.Thread(target=_kev_worker, daemon=True).start()

    def on_export_artifacts(self, _btn):
        if not self.current_project_id:
            return
        pid = int(self.current_project_id)

        def _exp_worker():
            res = cli_orchestrator.export_project_artifacts(self.db, pid)
            msg = (
                "--- DEADHAND v0.1.0 MULTI-FORMAT & 7-FRAMEWORK ARTIFACTS EXPORTED ---\n"
                f"- OASIS SARIF 2.1.0 (GitHub/DefectDojo): {res['sarif_json']}\n"
                f"- CycloneDX 1.5 VEX SBOM (CPE + purl): {res['cyclonedx_sbom_json']}\n"
                f"- ISO/IEC 5962 SPDX 2.3 SBOM (purl + CPE): {res['spdx_sbom_json']}\n"
                f"- CI/CD JUnit XML Gate: {res['junit_xml']}\n"
                f"- 7-Framework Compliance (+MITRE ATT&CK v15): {res['compliance_matrix_json']}\n"
                f"- Burp Suite Scope JSON: {res['burp_scope_json']}\n"
                f"- Verified Live HTTP Services: {res['live_urls_txt']}\n"
                f"- Subdomains List: {res['subdomains_txt']}\n"
                f"- Findings CSV: {res['findings_csv']}\n"
                f"- Full Database JSON: {res['full_json']}\n"
            )
            self._js_emit("report_text", {"text": msg})
            self.log_msg("[EXPORT] SARIF 2.1.0, CycloneDX VEX SBOM, JUnit XML, 7-Framework Matrix va CSV saqlandi.")

        threading.Thread(target=_exp_worker, daemon=True).start()


    def on_compare_surface_drift(self, _btn, base_id: int = 0):
        if not self.current_project_id or not base_id:
            return
        cur_id = int(self.current_project_id)
        b_id = int(base_id)
        if not self.db.get_project(b_id):
            self.log_msg(f"[ERR] Solishtirish uchun loyiha #{b_id} topilmadi.")
            return

        def _drift_worker():
            from core.surface_diff_engine import compute_project_diff, format_diff_report_text
            diff_obj = compute_project_diff(self.db.get_project_bundle(b_id), self.db.get_project_bundle(cur_id))
            self._js_emit("report_text", {"text": format_diff_report_text(diff_obj)})
            self.log_msg(f"[DRIFT] Project #{b_id} -> #{cur_id} taqqoslandi: {diff_obj['drift_level']}")

        threading.Thread(target=_drift_worker, daemon=True).start()

    def on_copy_reproducer(self, _btn, finding_id: int = 0):
        f_obj = self._get_owned_finding(int(finding_id or 0))
        if f_obj:
            from core.remediation_cookbook import build_safe_reproducer
            cmd = build_safe_reproducer(f_obj)
            self._set_clipboard_text_safe(cmd)
            self._js_emit("studio_toast", {"kind": "ok", "text": f"Topilma #{finding_id} tekshiruv buyrug'i nusxalandi"})
            self.log_msg(f"[REPRODUCER] Nusxalandi: Topilma #{finding_id}")

    def on_reverify_finding(self, _btn, finding_id: int = 0, auth_a: str = "", auth_b: str = "", proxy_val: str = ""):
        fid = int(finding_id or 0)
        if not self._get_owned_finding(fid):
            return
        eff_a = (auth_a or self._auth_a or "").strip()
        eff_b = (auth_b or self._auth_b or "").strip()
        eff_px = (proxy_val or self._proxy_url or "").strip()
        if eff_px and not self._is_valid_proxy_url(eff_px):
            msg_px = f"[PROXY-FAIL-CLOSED] Ruxsat etilmagan proksi manzili: {self._redact_proxy_for_log(eff_px)}"
            self._js_emit("reverify_result", {"ok": False, "finding_id": fid, "summary": msg_px, "unreachable": True})
            self.log_msg(msg_px)
            return

        def _rv_worker():
            res = cli_orchestrator.reverify_single_finding(
                self.db, fid, auth_a=eff_a, auth_b=eff_b, proxy_url=eff_px
            )
            if isinstance(res.get("diff"), dict):
                self._js_emit("role_diff", res["diff"])
            self._js_emit("reverify_result", res)
            self._last_data_sig = None
            GLib.idle_add(lambda: self.load_bundle() or False)
            self.log_msg(f"[RE-VERIFY #{fid}] {res.get('triage_status') or 'UNCHANGED'} — {res.get('summary')}")

        threading.Thread(target=_rv_worker, daemon=True).start()

    def on_set_triage(self, status: str, finding_id: int = 0):
        allowed_st = ("Verified", "Remediated", "Manual-Review", "False-Positive", "Risk-Accepted")
        fid = int(finding_id or 0)
        if status in allowed_st and self._get_owned_finding(fid):
            self.db.update_finding_triage(fid, status)
            self._last_data_sig = None
            self.load_bundle()
            self.log_msg(f"[TRIAGE] Topilma #{fid} statusi '{status}' ga o'zgartirildi.")

    def on_add_manual(self, _btn, data: dict | None = None):
        if not self.current_project_id:
            return
        d = data or {}
        title = str(d.get("title") or "").strip() or "Manual PoC Finding"
        raw_sev = str(d.get("severity") or "High").strip().capitalize()
        sev = raw_sev if raw_sev in ("Critical", "High", "Medium", "Low") else "High"
        try:
            cvss = max(0.0, min(10.0, float(str(d.get("cvss") or 7.5).strip())))
        except ValueError:
            cvss = 7.5
        self.db.upsert_finding(
            self.current_project_id, "DEADHAND-Manual-PoC", title, "Manual Verification",
            sev, cvss, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "CWE-284", "A01:2021 - Broken Access Control",
            str(d.get("asset") or "").strip(), str(d.get("evidence") or "").strip(),
            "Manual verification by security auditor", str(d.get("remediation") or "").strip(),
            confidence="Confirmed-PoC (QoD: 99%)", triage_status="Verified"
        )
        self._last_data_sig = None
        self.load_bundle()
        self.log_msg(f"[MANUAL PoC] Qo'shildi: {title} ({sev})")

    def _on_gtk_lang_changed(self, combo):
        if self._syncing_lang_widget:
            return
        cid = combo.get_active_id() if combo is not None else "en"
        if cid:
            self._apply_lang_state(cid, emit_to_js=True)

    def _apply_lang_state(self, raw_lang: str, *, emit_to_js: bool = True):
        code = normalize_lang_code(raw_lang)
        self._lang = code
        self.triage_agent.lang = code
        def _sync_chrome():
            if self._headerbar is not None:
                self._headerbar.props.title = tr("win_title", code)
            if self.lang_combo is not None and self.lang_combo.get_active_id() != code:
                self._syncing_lang_widget = True
                try:
                    self.lang_combo.set_active_id(code)
                    self.lang_combo.set_tooltip_text(tr("tip_lang_select", code))
                finally:
                    self._syncing_lang_widget = False
            return False
        GLib.idle_add(_sync_chrome)
        if emit_to_js:
            self._js_emit("lang_sync", {"lang": code})

    def on_generate_report(self, _btn):
        if not self.current_project_id:
            return
        pid = int(self.current_project_id)
        rep_lang = self._lang

        def _rep_worker():
            res = self.triage_agent.generate_reports(pid, lang=rep_lang)
            txt = f"{res['markdown_path']}\n{res['html_path']}\n\n{res['markdown_preview']}"
            self._js_emit("report_text", {"text": txt})
            self.log_msg(f"[REPORT:{rep_lang}] {res['markdown_path']}")

        threading.Thread(target=_rep_worker, daemon=True).start()

    def refresh_tools(self):
        self._js_emit("tools", self.recon_agent.get_tools_status())

    def refresh_daemon_telemetry(self):
        if getattr(self, "_daemon_pinging", False):
            return
        self._daemon_pinging = True

        def _ping_worker():
            try:
                from core.native_bridge import fast_go_daemon_ping
                p_obj = fast_go_daemon_ping(timeout_s=2.0)
                ipc_s = str(p_obj.get("ipc") or "")
                is_ok = (
                    ipc_s in ("AF_UNIX_SO_PEERCRED", "AF_UNIX_LOCAL_PEERCRED", "TCP_LOOPBACK_TOKEN")
                    and int(p_obj.get("abi") or 0) >= 1000
                )
                self._js_emit("daemon_telemetry", {
                    "active": is_ok,
                    "ipc": "UDS_DAEMON_ACTIVE" if is_ok else "STANDBY",
                    "peercred": "OK" if is_ok else "NONE",
                    "abi": int(p_obj.get("abi") or 0),
                    "rpc_count": int(p_obj.get("rpc_count") or 0),
                    "active_hosts": int(p_obj.get("active_hosts") or 0),
                    "congestion_hosts": int(p_obj.get("congestion_hosts") or 0),
                    "socket_addr": str(p_obj.get("socket_addr") or ""),
                })
            except Exception:
                pass
            finally:
                self._daemon_pinging = False

        threading.Thread(target=_ping_worker, daemon=True).start()

    def on_audit_jwt(self, _btn, token: str = ""):
        tok = (token or "").strip()
        if tok:
            threading.Thread(
                target=lambda: self.log_msg(f"[JWT AUDIT] {json.dumps(self.vuln_agent.audit_jwt_token(tok), ensure_ascii=False)}"),
                daemon=True,
            ).start()

    def on_deep_scan_selected_subdomain(self, _btn, explicit_host: str = ""):
        host = (explicit_host or "").strip()
        if not self.current_project_id or not host:
            return
        if self.is_running_job:
            self.log_msg("[BUSY] Joriy skanerlash jarayoni tugashini kuting.")
            return
        pid = self.current_project_id
        cancel_event, ok_rt = self._prepare_agent_runtime_session(pid)
        if not ok_rt:
            return
        self.is_running_job = True
        self._pause_requested = False

        def update_prog(frac: float, text: str):
            self._js_emit("progress", {"frac": max(0.0, min(1.0, frac)), "text": text, "running": frac < 1.0 and frac > 0.0})

        def _worker():
            try:
                if not cancel_event.is_set():
                    self.recon_agent.run_single_subdomain_deep_recon(pid, host, self.log_msg, progress_fn=update_prog)
            finally:
                self.is_running_job = False
                self._last_data_sig = None
                try:
                    from core.models import release_runtime_memory
                    release_runtime_memory(self.db)
                except Exception:
                    pass
                GLib.idle_add(lambda: self.refresh_projects() or False)
                GLib.idle_add(lambda: self.load_bundle() or False)

        threading.Thread(target=_worker, daemon=True).start()


DeadHandStudioWindow = DeadHandNativeWindow


if __name__ == "__main__":
    win = DeadHandStudioWindow()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    win.present()
    Gtk.main()

