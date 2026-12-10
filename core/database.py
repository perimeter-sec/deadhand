import contextlib
import copy
import ipaddress
import json
import os
import queue
import re
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from core.models import resolve_writable_runtime_dir


def ensure_high_nofile_rlimit(target_soft: int = 65536) -> int:
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        desired = target_soft if hard == resource.RLIM_INFINITY else min(int(hard), int(target_soft))
        if desired > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
            return int(desired)
        return int(soft)
    except Exception:
        return 0

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, primary_target TEXT NOT NULL,
    in_scope TEXT NOT NULL, out_of_scope TEXT DEFAULT '', source_code_path TEXT DEFAULT '',
    notes TEXT DEFAULT '', scan_profile TEXT DEFAULT 'external_easm',
    checkpoint_json TEXT DEFAULT '{}', status TEXT DEFAULT 'READY', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, domain TEXT NOT NULL,
    ip TEXT DEFAULT '', cname TEXT DEFAULT '', records_json TEXT DEFAULT '{}',
    cdn_waf TEXT DEFAULT '', source TEXT DEFAULT '', in_scope INTEGER DEFAULT 1,
    created_at TEXT NOT NULL, UNIQUE(project_id, domain)
);
CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, host TEXT NOT NULL,
    ip TEXT DEFAULT '', port INTEGER NOT NULL, protocol TEXT DEFAULT 'tcp',
    service TEXT DEFAULT '', version TEXT DEFAULT '', banner TEXT DEFAULT '',
    source TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(project_id, host, port, protocol)
);
CREATE TABLE IF NOT EXISTS http_services (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, url TEXT NOT NULL,
    status_code INTEGER DEFAULT 0, title TEXT DEFAULT '', server TEXT DEFAULT '',
    tech_stack TEXT DEFAULT '[]', content_length INTEGER DEFAULT 0, headers_json TEXT DEFAULT '{}',
    security_headers_json TEXT DEFAULT '{}', cookies_json TEXT DEFAULT '[]',
    tls_json TEXT DEFAULT '{}', waf TEXT DEFAULT '', priority_score INTEGER DEFAULT 0,
    source TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(project_id, url)
);
CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, url TEXT NOT NULL,
    method TEXT DEFAULT 'GET', params_json TEXT DEFAULT '[]', category TEXT DEFAULT 'general',
    risk_tags_json TEXT DEFAULT '[]', status_code INTEGER DEFAULT 0, source TEXT DEFAULT '',
    created_at TEXT NOT NULL, UNIQUE(project_id, url, method)
);
CREATE TABLE IF NOT EXISTS js_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, js_url TEXT NOT NULL,
    endpoints_json TEXT DEFAULT '[]', params_json TEXT DEFAULT '[]', sinks_json TEXT DEFAULT '[]',
    secrets_hints_json TEXT DEFAULT '[]', created_at TEXT NOT NULL, UNIQUE(project_id, js_url)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, agent TEXT NOT NULL,
    title TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL,
    cvss_score REAL DEFAULT 0.0, cvss_vector TEXT DEFAULT '', cwe TEXT DEFAULT '',
    owasp TEXT DEFAULT '', asset TEXT NOT NULL, evidence TEXT DEFAULT '',
    root_cause TEXT DEFAULT '', remediation TEXT DEFAULT '', confidence TEXT DEFAULT 'High',
    triage_status TEXT DEFAULT 'Verified', rule_id TEXT DEFAULT '',
    qod_score INTEGER DEFAULT 90, canonical_host TEXT DEFAULT '',
    created_at TEXT NOT NULL, UNIQUE(project_id, title, asset)
);
CREATE TABLE IF NOT EXISTS bug_chains (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, chain_title TEXT NOT NULL,
    severity TEXT NOT NULL, cvss_score REAL DEFAULT 0.0, nodes_json TEXT DEFAULT '[]',
    attack_scenario TEXT DEFAULT '', impact TEXT DEFAULT '', remediation TEXT DEFAULT '',
    created_at TEXT NOT NULL, UNIQUE(project_id, chain_title)
);
CREATE TABLE IF NOT EXISTS task_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, agent TEXT NOT NULL,
    tool TEXT NOT NULL, status TEXT NOT NULL, command TEXT DEFAULT '',
    summary TEXT DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, domains_json TEXT DEFAULT '[]',
    ports_json TEXT DEFAULT '[]', endpoints_json TEXT DEFAULT '[]', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_agents (
    agent_id TEXT PRIMARY KEY, project_id INTEGER NOT NULL, hostname TEXT NOT NULL,
    os_type TEXT NOT NULL, os_release TEXT DEFAULT '', kernel_version TEXT DEFAULT '',
    cert_fingerprint TEXT DEFAULT '', inventory_sha256 TEXT NOT NULL,
    inventory_json TEXT NOT NULL, package_count INTEGER DEFAULT 0,
    status TEXT DEFAULT 'ACTIVE', last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domains_proj ON domains(project_id);
CREATE INDEX IF NOT EXISTS idx_ports_proj ON ports(project_id);
CREATE INDEX IF NOT EXISTS idx_http_proj ON http_services(project_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_proj ON endpoints(project_id);
CREATE INDEX IF NOT EXISTS idx_js_proj ON js_assets(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_proj ON findings(project_id, cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_chains_proj ON bug_chains(project_id);
CREATE INDEX IF NOT EXISTS idx_logs_proj ON task_logs(project_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_snaps_proj ON scan_snapshots(project_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_fleet_proj ON fleet_agents(project_id);
"""



class DatabaseManager:
    def __init__(self, db_path: str | Path | None = None):
        rt_dir = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
        default_db = rt_dir / "workspaces" / "apex_state.db"
        raw_p = str(db_path).strip() if db_path is not None else ""
        self._is_memory = raw_p == ":memory:"
        self.db_path = Path(":memory:") if self._is_memory else (Path(db_path) if db_path else default_db)
        if not self._is_memory:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        ensure_high_nofile_rlimit(65536)
        self._lock = threading.RLock()
        self._data_rev = 0
        self._closed = False
        self._read_local = threading.local()
        self._read_pool_cap = 8
        self._read_pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(maxsize=self._read_pool_cap)
        self._read_conns: list[sqlite3.Connection] = []
        self._bundle_cache: dict[int, tuple[tuple[int, int, int], dict]] = {}
        self._pre_ingest_dropped: dict[int, int] = {}
        if self._is_memory:
            self._conn = sqlite3.connect(":memory:", timeout=60, check_same_thread=False)
        else:
            self._conn = sqlite3.connect(str(self.db_path), timeout=60, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if not self._is_memory:
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=30000;")
        self._conn.execute("PRAGMA temp_store=MEMORY;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            existing_cols = {
                str(r[1]) for r in self._conn.execute("PRAGMA table_info(projects)").fetchall()
            }
            if "scan_profile" not in existing_cols:
                self._conn.execute("ALTER TABLE projects ADD COLUMN scan_profile TEXT DEFAULT 'external_easm'")
            if "checkpoint_json" not in existing_cols:
                self._conn.execute("ALTER TABLE projects ADD COLUMN checkpoint_json TEXT DEFAULT '{}'")
            f_cols = {
                str(r[1]) for r in self._conn.execute("PRAGMA table_info(findings)").fetchall()
            }
            if "rule_id" not in f_cols:
                self._conn.execute("ALTER TABLE findings ADD COLUMN rule_id TEXT DEFAULT ''")
            if "qod_score" not in f_cols:
                self._conn.execute("ALTER TABLE findings ADD COLUMN qod_score INTEGER DEFAULT 90")
            if "canonical_host" not in f_cols:
                self._conn.execute("ALTER TABLE findings ADD COLUMN canonical_host TEXT DEFAULT ''")
            self._conn.commit()

    def _open_new_read_conn(self) -> sqlite3.Connection:
        rc = sqlite3.connect(str(self.db_path), timeout=60, check_same_thread=False)
        rc.row_factory = sqlite3.Row
        rc.execute("PRAGMA query_only=ON;")
        rc.execute("PRAGMA busy_timeout=30000;")
        rc.execute("PRAGMA cache_size=-4096;")
        return rc

    def _get_read_conn(self) -> sqlite3.Connection:
        if self._is_memory:
            return self._conn
        active = getattr(self._read_local, "active_conn", None)
        if active is not None:
            return active
        try:
            return self._read_pool.get_nowait()
        except queue.Empty:
            return self._open_new_read_conn()

    @contextlib.contextmanager
    def _read_scope(self):
        if self._is_memory:
            with self._lock:
                yield self._conn
            return
        depth = int(getattr(self._read_local, "depth", 0) or 0)
        active = getattr(self._read_local, "active_conn", None)
        if depth > 0 and active is not None:
            self._read_local.depth = depth + 1
            try:
                yield active
            finally:
                self._read_local.depth = depth
            return
        pooled = False
        try:
            rc = self._read_pool.get_nowait()
            pooled = True
        except queue.Empty:
            rc = self._open_new_read_conn()
        self._read_local.active_conn = rc
        self._read_local.depth = 1
        try:
            yield rc
        finally:
            self._read_local.active_conn = None
            self._read_local.depth = 0
            if self._closed:
                with contextlib.suppress(Exception):
                    rc.close()
            else:
                try:
                    self._read_pool.put_nowait(rc)
                    if not pooled:
                        with self._lock:
                            if rc not in self._read_conns:
                                self._read_conns.append(rc)
                except queue.Full:
                    with contextlib.suppress(Exception):
                        rc.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            while True:
                try:
                    c_q = self._read_pool.get_nowait()
                    if c_q not in self._read_conns:
                        self._read_conns.append(c_q)
                except queue.Empty:
                    break
            conns = list(self._read_conns)
            self._read_conns.clear()
            if getattr(self._read_local, "active_conn", None) is not None:
                self._read_local.active_conn = None
                self._read_local.depth = 0
            for rc in conns:
                with contextlib.suppress(Exception):
                    rc.close()
            if self._conn is not None:
                with contextlib.suppress(Exception):
                    self._conn.close()

    @contextlib.contextmanager
    def _get_conn(self, bump_rev: bool = True):
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
                if bump_rev:
                    self._data_rev += 1
            except Exception:
                self._conn.rollback()
                raise


    @staticmethod
    def now() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def create_project(
        self,
        name: str,
        primary_target: str,
        in_scope: str,
        out_of_scope: str = "",
        source_code_path: str = "",
        notes: str = "",
        scan_profile: str = "external_easm",
    ) -> int:
        prof = (scan_profile or "external_easm").strip().lower() or "external_easm"
        with self._lock, self._get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO projects (name, primary_target, in_scope, out_of_scope, source_code_path, notes, scan_profile, checkpoint_json, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, '{}', 'READY', ?)",
                (name, primary_target, in_scope, out_of_scope, source_code_path, notes, prof, self.now()),
            )
            return int(cur.lastrowid)

    def get_projects(self) -> list[dict]:
        with self._read_scope() as rconn:
            return [dict(r) for r in rconn.execute("SELECT * FROM projects ORDER BY id DESC").fetchall()]

    def get_project(self, project_id: int) -> dict | None:
        with self._read_scope() as rconn:
            row = rconn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            return dict(row) if row else None

    def update_project_status(self, project_id: int, status: str):
        with self._lock, self._get_conn() as conn:
            conn.execute("UPDATE projects SET status = ? WHERE id = ?", (status, project_id))

    def reset_stale_running_projects(self):
        with self._lock, self._get_conn() as conn:
            conn.execute(
                "UPDATE projects SET status = CASE WHEN checkpoint_json IS NOT NULL AND checkpoint_json NOT IN ('', '{}') THEN 'PAUSED' ELSE 'READY' END WHERE status LIKE 'RUNNING%'"
            )

    def wal_checkpoint(self, mode: str = "PASSIVE") -> tuple[int, int, int]:
        safe_mode = mode.upper() if mode.upper() in ("PASSIVE", "FULL", "RESTART", "TRUNCATE") else "PASSIVE"
        with self._lock:
            self._conn.commit()
            row = self._conn.execute(f"PRAGMA wal_checkpoint({safe_mode})").fetchone()
            if row and len(row) >= 3:
                return int(row[0]), int(row[1]), int(row[2])
            return 0, 0, 0

    def get_project_checkpoint(self, project_id: int) -> dict:
        proj = self.get_project(project_id)
        if not proj:
            return {}
        try:
            obj = json.loads(str(proj.get("checkpoint_json") or "{}"))
        except Exception:
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        obj.setdefault("wave_id", "")
        obj.setdefault("completed_hosts", [])
        obj.setdefault("completed_waves", [])
        obj.setdefault("waves", {})
        obj.setdefault("meta", {})
        obj.setdefault("updated_at", "")
        obj.setdefault("completed_phases", [])
        obj.setdefault("current_phase", "")
        obj.setdefault("scan_profile", str(proj.get("scan_profile") or "external_easm"))
        obj["status"] = str(proj.get("status") or "READY")
        return obj

    def get_scan_checkpoint(self, project_id: int) -> dict:
        return self.get_project_checkpoint(project_id)

    def save_project_checkpoint(
        self,
        project_id: int,
        wave_id: str,
        completed_hosts: list[str],
        meta: dict | None = None,
    ) -> dict:
        w_id = str(wave_id or "").strip()
        norm_hosts = list(
            dict.fromkeys([str(h).strip().lower() for h in (completed_hosts or []) if str(h).strip()])
        )
        in_meta = dict(meta) if isinstance(meta, dict) else {}
        ts = self.now()

        with self._lock, self._get_conn() as conn:
            row = conn.execute(
                "SELECT scan_profile, status, checkpoint_json FROM projects WHERE id = ?",
                (int(project_id),),
            ).fetchone()
            if not row:
                return {}
            try:
                prev = json.loads(str(row["checkpoint_json"] or "{}"))
            except Exception:
                prev = {}
            if not isinstance(prev, dict):
                prev = {}

            waves_map = dict(prev.get("waves")) if isinstance(prev.get("waves"), dict) else {}
            if w_id:
                prev_w = waves_map.get(w_id) if isinstance(waves_map.get(w_id), dict) else {}
                prev_w_hosts = [
                    str(h).strip().lower()
                    for h in (prev_w.get("completed_hosts") or [])
                    if str(h).strip()
                ]
                prev_w_meta = dict(prev_w.get("meta")) if isinstance(prev_w.get("meta"), dict) else {}
                waves_map[w_id] = {
                    "completed_hosts": list(dict.fromkeys([*prev_w_hosts, *norm_hosts])),
                    "updated_at": ts,
                    "meta": {**prev_w_meta, **in_meta},
                }

            prev_waves = [str(w).strip() for w in (prev.get("completed_waves") or []) if str(w).strip()]
            comp_waves = list(dict.fromkeys([*prev_waves, *([w_id] if w_id else [])]))
            prev_hosts = [
                str(h).strip().lower() for h in (prev.get("completed_hosts") or []) if str(h).strip()
            ]
            all_hosts = list(dict.fromkeys([*prev_hosts, *norm_hosts]))
            prev_meta = dict(prev.get("meta")) if isinstance(prev.get("meta"), dict) else {}

            payload = {
                **prev,
                "scan_profile": str(prev.get("scan_profile") or row["scan_profile"] or "external_easm"),
                "current_phase": str(prev.get("current_phase") or w_id),
                "completed_phases": list(prev.get("completed_phases") or []),
                "wave_id": w_id or str(prev.get("wave_id") or ""),
                "completed_hosts": all_hosts,
                "completed_waves": comp_waves,
                "waves": waves_map,
                "meta": {**prev_meta, **in_meta},
                "updated_at": ts,
            }
            conn.execute(
                "UPDATE projects SET checkpoint_json = ? WHERE id = ?",
                (json.dumps(payload), int(project_id)),
            )
            st_val = str(row["status"] or "READY")
        self.wal_checkpoint("PASSIVE")
        return {**payload, "status": st_val}

    def save_scan_checkpoint(
        self,
        project_id: int,
        current_phase: str,
        completed_phases: list[str],
        scan_profile: str = "",
        status: str = "RUNNING",
    ) -> dict:
        comp_uniq = list(dict.fromkeys([str(p) for p in (completed_phases or []) if p]))
        ts = self.now()
        with self._lock, self._get_conn() as conn:
            row = conn.execute(
                "SELECT scan_profile, checkpoint_json FROM projects WHERE id = ?",
                (int(project_id),),
            ).fetchone()
            try:
                prev = json.loads(str((row["checkpoint_json"] if row else "{}") or "{}"))
            except Exception:
                prev = {}
            if not isinstance(prev, dict):
                prev = {}
            prof = (
                scan_profile
                or str(prev.get("scan_profile") or (row["scan_profile"] if row else "") or "external_easm")
            ).strip().lower()
            payload = {
                **prev,
                "scan_profile": prof,
                "current_phase": str(current_phase or ""),
                "completed_phases": comp_uniq,
                "updated_at": ts,
            }
            conn.execute(
                "UPDATE projects SET scan_profile = ?, checkpoint_json = ?, status = ? WHERE id = ?",
                (prof, json.dumps(payload), status, int(project_id)),
            )
        self.wal_checkpoint("PASSIVE")
        return payload

    def pause_project_scan(
        self,
        project_id: int,
        current_phase: str = "",
        completed_phases: list[str] | None = None,
        scan_profile: str = "",
    ) -> dict:
        prev = self.get_scan_checkpoint(project_id)
        comp = completed_phases if completed_phases is not None else list(prev.get("completed_phases") or [])
        cur_p = current_phase or str(prev.get("current_phase") or "interrupted")
        prof = scan_profile or str(prev.get("scan_profile") or "external_easm")
        return self.save_scan_checkpoint(project_id, cur_p, comp, scan_profile=prof, status="PAUSED")

    def delete_project(self, project_id: int):
        with self._lock, self._get_conn() as conn:
            for tbl in ("domains", "ports", "http_services", "endpoints", "js_assets", "findings", "bug_chains", "task_logs", "scan_snapshots"):
                conn.execute(f"DELETE FROM {tbl} WHERE project_id = ?", (project_id,))
            conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))

    def save_scan_snapshot(self, project_id: int, domains: list[str], ports: list[str], endpoints: list[str]):
        with self._lock, self._get_conn() as conn:
            conn.execute(
                "INSERT INTO scan_snapshots (project_id, domains_json, ports_json, endpoints_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (project_id, json.dumps(domains), json.dumps(ports), json.dumps(endpoints), self.now()),
            )

    def get_latest_snapshot(self, project_id: int) -> dict | None:
        with self._read_scope() as rconn:
            row = rconn.execute("SELECT * FROM scan_snapshots WHERE project_id = ? ORDER BY id DESC LIMIT 1", (project_id,)).fetchone()
            return dict(row) if row else None



    def upsert_domain(self, project_id: int, domain: str, ip: str = "", cname: str = "", records: dict | None = None, cdn_waf: str = "", source: str = "recon"):
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain:
            return
        ip = (ip or "").strip()
        if ip:
            try:
                ip_obj = ipaddress.ip_address(ip)
                mapped_v4 = getattr(ip_obj, "ipv4_mapped", None)
                check_obj = mapped_v4 or ip_obj
                if check_obj.is_loopback or check_obj.is_unspecified or check_obj.is_link_local:
                    is_explicit_local = (
                        domain in ("127.0.0.1", "::1", "localhost")
                        or domain.endswith((".local", ".localhost", ".test", ".htb", ".corp", ".internal"))
                        or source in ("primary_target", "apex_domain", "manual", "test")
                    )
                    if not is_explicit_local:
                        cname = cname or f"loopback:{ip}"
                        ip = ""
            except ValueError:
                ip = ""
        merged_recs = dict(records or {})
        with self._lock, self._get_conn() as conn:
            if merged_recs:
                ex_dom = conn.execute(
                    "SELECT records_json FROM domains WHERE project_id = ? AND domain = ?",
                    (project_id, domain),
                ).fetchone()
                if ex_dom:
                    try:
                        old_recs = json.loads(ex_dom["records_json"] or "{}")
                    except Exception:
                        old_recs = {}
                    if isinstance(old_recs, dict):
                        combined_r = dict(old_recs)
                        combined_r.update(merged_recs)
                        merged_recs = combined_r
            conn.execute(
                """INSERT INTO domains (project_id, domain, ip, cname, records_json, cdn_waf, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, domain) DO UPDATE SET
                ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE domains.ip END,
                cname = CASE WHEN excluded.cname != '' THEN excluded.cname ELSE domains.cname END,
                records_json = CASE WHEN excluded.records_json != '{}' THEN excluded.records_json ELSE domains.records_json END,
                cdn_waf = CASE WHEN excluded.cdn_waf != '' THEN excluded.cdn_waf ELSE domains.cdn_waf END""",
                (project_id, domain, ip, cname or "", json.dumps(merged_recs), cdn_waf or "", source or "recon", self.now()),
            )

    def upsert_port(self, project_id: int, host: str, port: int, protocol: str = "tcp", ip: str = "", service: str = "", version: str = "", banner: str = "", source: str = "spectre_socket"):
        host = (host or ip).strip().lower().rstrip(".")
        ip = (ip or "").strip()
        if not host or int(port) <= 0:
            return
        with self._lock, self._get_conn() as conn:
            conn.execute(
                """INSERT INTO ports (project_id, host, ip, port, protocol, service, version, banner, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, host, port, protocol) DO UPDATE SET
                ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE ports.ip END,
                service = CASE
                    WHEN excluded.service != '' AND excluded.service NOT IN ('tcp-open', 'shodan-port') THEN excluded.service
                    WHEN ports.service IN ('', 'tcp-open', 'shodan-port') AND excluded.service != '' THEN excluded.service
                    ELSE ports.service
                END,
                version = CASE
                    WHEN excluded.version != '' AND (ports.version = '' OR excluded.version NOT IN ('TLSv1', 'TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3')) THEN excluded.version
                    ELSE ports.version
                END,
                banner = CASE WHEN excluded.banner != '' THEN excluded.banner ELSE ports.banner END,
                source = CASE WHEN excluded.service NOT IN ('', 'tcp-open', 'shodan-port') THEN excluded.source ELSE ports.source END""",
                (project_id, host, ip, int(port), protocol, service, version, banner, source, self.now()),
            )

    def upsert_http_service(self, project_id: int, url: str, status_code: int, title: str = "", server: str = "", tech_stack: list | None = None, content_length: int = 0, headers: dict | None = None, security_headers: dict | None = None, cookies: list | None = None, tls_info: dict | None = None, waf: str = "", priority_score: int = 0, source: str = "http_probe"):
        merged_tech = [str(x) for x in (tech_stack or []) if x]
        with self._lock, self._get_conn() as conn:
            if merged_tech:
                ex_row = conn.execute("SELECT tech_stack FROM http_services WHERE project_id = ? AND url = ?", (project_id, url)).fetchone()
                if ex_row:
                    try:
                        old_tech = json.loads(ex_row["tech_stack"] or "[]")
                    except Exception:
                        old_tech = []
                    merged_tech = list(dict.fromkeys([str(x) for x in (old_tech + merged_tech) if x]))
            conn.execute(
                """INSERT INTO http_services (project_id, url, status_code, title, server, tech_stack, content_length, headers_json, security_headers_json, cookies_json, tls_json, waf, priority_score, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, url) DO UPDATE SET
                status_code = CASE WHEN excluded.status_code > 0 THEN excluded.status_code ELSE http_services.status_code END,
                title = CASE WHEN excluded.title != '' THEN excluded.title ELSE http_services.title END,
                server = CASE WHEN excluded.server != '' THEN excluded.server ELSE http_services.server END,
                tech_stack = CASE WHEN excluded.tech_stack != '[]' THEN excluded.tech_stack ELSE http_services.tech_stack END,
                content_length = CASE WHEN excluded.content_length > 0 THEN excluded.content_length ELSE http_services.content_length END,
                headers_json = CASE WHEN excluded.headers_json != '{}' THEN excluded.headers_json ELSE http_services.headers_json END,
                security_headers_json = CASE WHEN excluded.security_headers_json != '{}' THEN excluded.security_headers_json ELSE http_services.security_headers_json END,
                cookies_json = CASE WHEN excluded.cookies_json != '[]' THEN excluded.cookies_json ELSE http_services.cookies_json END,
                tls_json = CASE WHEN excluded.tls_json != '{}' THEN excluded.tls_json ELSE http_services.tls_json END,
                waf = CASE WHEN excluded.waf != '' THEN excluded.waf ELSE http_services.waf END,
                priority_score = MAX(http_services.priority_score, excluded.priority_score),
                source = CASE WHEN excluded.source != '' THEN excluded.source ELSE http_services.source END""",
                (project_id, url, int(status_code or 0), title or "", server or "", json.dumps(merged_tech), int(content_length or 0), json.dumps(headers or {}), json.dumps(security_headers or {}), json.dumps(cookies or []), json.dumps(tls_info or {}), waf or "", int(priority_score or 0), source or "http_probe", self.now()),
            )

    def merge_http_tech_stack(self, project_id: int, url: str, new_techs: list[str]):
        if not new_techs or not url:
            return
        norm_u = str(url).strip()
        alt_u = norm_u[:-1] if norm_u.endswith("/") else f"{norm_u}/"
        with self._lock, self._get_conn() as conn:
            target_u = norm_u
            row = conn.execute("SELECT tech_stack FROM http_services WHERE project_id = ? AND url = ?", (project_id, target_u)).fetchone()
            if not row and alt_u != norm_u:
                row = conn.execute("SELECT tech_stack FROM http_services WHERE project_id = ? AND url = ?", (project_id, alt_u)).fetchone()
                if row:
                    target_u = alt_u
            if row:
                try:
                    cur_t = json.loads(row["tech_stack"] or "[]")
                except Exception:
                    cur_t = []
                merged = list(dict.fromkeys([str(x) for x in (cur_t + list(new_techs)) if x]))
                conn.execute("UPDATE http_services SET tech_stack = ? WHERE project_id = ? AND url = ?", (json.dumps(merged), project_id, target_u))

    def upsert_endpoint(self, project_id: int, url: str, method: str = "GET", params: list | None = None, category: str = "general", risk_tags: list | None = None, status_code: int = 0, source: str = "crawler"):
        if not url:
            return
        import urllib.parse as _up
        raw_u = str(url).strip()
        q_params: list[str] = []
        if "?" in raw_u and raw_u.startswith(("http://", "https://")):
            try:
                pu = _up.urlsplit(raw_u)
                for qk, _ in _up.parse_qsl(pu.query, keep_blank_values=True):
                    qk_c = qk.strip()
                    if qk_c and len(qk_c) <= 64 and qk_c not in q_params:
                        q_params.append(qk_c)
                url = _up.urlunsplit((pu.scheme, pu.netloc, pu.path or "/", "", ""))
            except Exception:
                url = raw_u
        with self._lock, self._get_conn() as conn:
            proj_sc = conn.execute("SELECT in_scope, out_of_scope FROM projects WHERE id = ?", (project_id,)).fetchone()
            if proj_sc and str(proj_sc["in_scope"] or "").strip():
                from core.scope_guard import ScopeGuard
                sg = ScopeGuard(str(proj_sc["in_scope"] or ""), str(proj_sc["out_of_scope"] or ""))
                if not sg.is_in_scope(str(url))[0]:
                    return
            m_up = method.upper()
            merged_params = list(dict.fromkeys([str(x) for x in (list(params or []) + q_params) if x]))
            merged_tags = [str(x) for x in (risk_tags or []) if x]
            if merged_params or merged_tags:
                existing = conn.execute(
                    "SELECT params_json, risk_tags_json FROM endpoints WHERE project_id = ? AND url = ? AND method = ?",
                    (project_id, url, m_up),
                ).fetchone()
                if existing:
                    try:
                        old_p = json.loads(existing["params_json"] or "[]")
                    except Exception:
                        old_p = []
                    try:
                        old_t = json.loads(existing["risk_tags_json"] or "[]")
                    except Exception:
                        old_t = []
                    merged_params = list(dict.fromkeys([str(x) for x in (old_p + merged_params) if x]))
                    merged_tags = list(dict.fromkeys([str(x) for x in (old_t + merged_tags) if x]))
            conn.execute(
                """INSERT INTO endpoints (project_id, url, method, params_json, category, risk_tags_json, status_code, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, url, method) DO UPDATE SET
                params_json = CASE WHEN excluded.params_json != '[]' THEN excluded.params_json ELSE endpoints.params_json END,
                category = CASE WHEN excluded.category NOT IN ('general', 'web_page') THEN excluded.category ELSE endpoints.category END,
                risk_tags_json = CASE WHEN excluded.risk_tags_json != '[]' THEN excluded.risk_tags_json ELSE endpoints.risk_tags_json END,
                status_code = CASE WHEN excluded.status_code > 0 THEN excluded.status_code ELSE endpoints.status_code END""",
                (project_id, url, m_up, json.dumps(merged_params), category, json.dumps(merged_tags), int(status_code), source, self.now()),
            )

    def upsert_js_asset(self, project_id: int, js_url: str, endpoints: list | None = None, params: list | None = None, sinks: list | None = None, secrets_hints: list | None = None):
        m_eps = [str(x) for x in (endpoints or []) if x]
        m_prm = [str(x) for x in (params or []) if x]
        m_snk = [str(x) for x in (sinks or []) if x]
        m_sec = [str(x) for x in (secrets_hints or []) if x]
        with self._lock, self._get_conn() as conn:
            ex = conn.execute(
                "SELECT endpoints_json, params_json, sinks_json, secrets_hints_json FROM js_assets WHERE project_id = ? AND js_url = ?",
                (project_id, js_url),
            ).fetchone()
            if ex:
                for cur_list, col_name in ((m_eps, "endpoints_json"), (m_prm, "params_json"), (m_snk, "sinks_json"), (m_sec, "secrets_hints_json")):
                    try:
                        old_l = json.loads(ex[col_name] or "[]")
                    except Exception:
                        old_l = []
                    merged_l = list(dict.fromkeys([str(x) for x in (old_l + cur_list) if x]))
                    cur_list[:] = merged_l
            conn.execute(
                """INSERT INTO js_assets (project_id, js_url, endpoints_json, params_json, sinks_json, secrets_hints_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, js_url) DO UPDATE SET
                endpoints_json = CASE WHEN excluded.endpoints_json != '[]' THEN excluded.endpoints_json ELSE js_assets.endpoints_json END,
                params_json = CASE WHEN excluded.params_json != '[]' THEN excluded.params_json ELSE js_assets.params_json END,
                sinks_json = CASE WHEN excluded.sinks_json != '[]' THEN excluded.sinks_json ELSE js_assets.sinks_json END,
                secrets_hints_json = CASE WHEN excluded.secrets_hints_json != '[]' THEN excluded.secrets_hints_json ELSE js_assets.secrets_hints_json END""",
                (project_id, js_url, json.dumps(m_eps), json.dumps(m_prm), json.dumps(m_snk), json.dumps(m_sec), self.now()),
            )

    @staticmethod
    def normalize_confidence_label(confidence: str) -> str:
        c = (confidence or "").strip()
        if not c or c == "High":
            return "High (QoD: 90%)"
        if c == "Confirmed-PoC":
            return "Confirmed-PoC (QoD: 95%)"
        if c == "Static-SAST":
            return "Static-SAST (QoD: 80%)"
        if c == "Manual-Review":
            return "Manual-Review (QoD: 60%)"
        return c

    def upsert_finding(self, project_id: int, agent: str, title: str, category: str, severity: str, cvss_score: float, cvss_vector: str, cwe: str, owasp: str, asset: str, evidence: str, root_cause: str, remediation: str, confidence: str = "High", triage_status: str = "Verified"):
        from core.native_bridge import fast_rust_canonicalize_finding
        can = fast_rust_canonicalize_finding(
            agent, title, category, severity, float(cvss_score or 0.0), cwe, asset, evidence, root_cause, confidence
        )
        if can.get("verdict") == "DROP":
            with self._lock:
                self._pre_ingest_dropped[int(project_id)] = self._pre_ingest_dropped.get(int(project_id), 0) + 1
            return
        agent = str(can.get("agent") or self.normalize_agent_tag(agent, category, asset))
        title = str(can.get("title") or title)
        severity = str(can.get("severity") or severity)
        cvss_val = float(can.get("cvss_score") if can.get("cvss_score") is not None else (cvss_score or 0.0))
        cwe = str(can.get("cwe") or cwe or "")
        evidence = str(can.get("evidence") if can.get("evidence") is not None else (evidence or ""))
        root_cause = str(can.get("root_cause") if can.get("root_cause") is not None else (root_cause or ""))
        confidence = str(can.get("confidence") or self.normalize_confidence_label(confidence))
        rule_id = str(can.get("rule_id") or "")
        qod_score = int(can.get("qod_score") or 90)
        canonical_host = str(can.get("canonical_host") or "")
        with self._lock, self._get_conn() as conn:
            tl_in = title.lower()
            if cwe.upper() == "CWE-298" or "expired x.509 tls certificate (" in tl_in or tl_in.startswith("expired ssl/tls certificate ("):
                if "expired x.509 tls certificate (" in tl_in:
                    has_cls_tls = conn.execute(
                        "SELECT 1 FROM findings WHERE project_id = ? AND title LIKE 'Expired SSL/TLS Certificate (%' LIMIT 1",
                        (project_id,),
                    ).fetchone()
                    if has_cls_tls is not None:
                        return
                elif tl_in.startswith("expired ssl/tls certificate ("):
                    conn.execute(
                        "DELETE FROM findings WHERE project_id = ? AND title LIKE '%Expired X.509 TLS Certificate (%'",
                        (project_id,),
                    )
            if rule_id.startswith("SEM_") and canonical_host:
                ex_sem = conn.execute(
                    "SELECT id, title, cvss_score, qod_score, triage_status FROM findings WHERE project_id = ? AND rule_id = ? AND canonical_host = ? ORDER BY id ASC LIMIT 1",
                    (project_id, rule_id, canonical_host),
                ).fetchone()
                if ex_sem is not None:
                    ex_id = int(ex_sem["id"])
                    ex_t = str(ex_sem["title"] or "").lower()
                    in_t = title.lower()
                    ex_cv = float(ex_sem["cvss_score"] or 0.0)
                    ex_qod = int(ex_sem["qod_score"] or 0)
                    should_upgrade = (
                        ("[confirmed]" in in_t and "[confirmed]" not in ex_t)
                        or ("across " in in_t and "across " not in ex_t)
                        or (qod_score > ex_qod and ("[confirmed]" in in_t or "[confirmed]" not in ex_t))
                        or (cvss_val > ex_cv and qod_score >= ex_qod and ("[confirmed]" in in_t or "[confirmed]" not in ex_t))
                    )
                    if should_upgrade:
                        dup_ta = conn.execute(
                            "SELECT id FROM findings WHERE project_id = ? AND title = ? AND asset = ? AND id != ?",
                            (project_id, title, asset, ex_id),
                        ).fetchone()
                        if dup_ta:
                            conn.execute("DELETE FROM findings WHERE id = ?", (int(dup_ta["id"]),))
                        eff_st = (
                            "False-Positive"
                            if str(ex_sem["triage_status"] or "") == "False-Positive"
                            else (triage_status or "Verified")
                        )
                        conn.execute(
                            """UPDATE findings SET agent = ?, title = ?, category = ?, severity = ?, cvss_score = ?,
                            cvss_vector = CASE WHEN ? != '' THEN ? ELSE cvss_vector END,
                            cwe = CASE WHEN ? != '' THEN ? ELSE cwe END,
                            owasp = CASE WHEN ? != '' THEN ? ELSE owasp END,
                            asset = ?, evidence = ?,
                            root_cause = CASE WHEN ? != '' THEN ? ELSE root_cause END,
                            remediation = CASE WHEN ? != '' THEN ? ELSE remediation END,
                            confidence = ?, triage_status = ?, rule_id = ?, qod_score = ?, canonical_host = ?
                            WHERE id = ?""",
                            (
                                agent, title, category, severity, cvss_val,
                                cvss_vector or "", cvss_vector or "",
                                cwe, cwe,
                                owasp or "", owasp or "",
                                asset, evidence,
                                root_cause, root_cause,
                                remediation or "", remediation or "",
                                confidence or "High", eff_st, rule_id, qod_score, canonical_host, ex_id,
                            ),
                        )
                    return
            conn.execute(
                """INSERT INTO findings (project_id, agent, title, category, severity, cvss_score, cvss_vector, cwe, owasp, asset, evidence, root_cause, remediation, confidence, triage_status, rule_id, qod_score, canonical_host, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, title, asset) DO UPDATE SET
                agent = excluded.agent,
                category = excluded.category,
                severity = excluded.severity,
                cvss_score = excluded.cvss_score,
                cvss_vector = CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_vector ELSE findings.cvss_vector END,
                cwe = CASE WHEN excluded.cwe != '' THEN excluded.cwe ELSE findings.cwe END,
                owasp = CASE WHEN excluded.owasp != '' THEN excluded.owasp ELSE findings.owasp END,
                evidence = excluded.evidence,
                root_cause = CASE WHEN excluded.root_cause != '' THEN excluded.root_cause ELSE findings.root_cause END,
                remediation = CASE WHEN excluded.remediation != '' THEN excluded.remediation ELSE findings.remediation END,
                confidence = excluded.confidence,
                rule_id = CASE WHEN excluded.rule_id != '' THEN excluded.rule_id ELSE findings.rule_id END,
                qod_score = excluded.qod_score,
                canonical_host = CASE WHEN excluded.canonical_host != '' THEN excluded.canonical_host ELSE findings.canonical_host END,
                triage_status = CASE
                    WHEN findings.triage_status = 'False-Positive' THEN 'False-Positive'
                    ELSE excluded.triage_status
                END""",
                (project_id, agent, title, category, severity, cvss_val, cvss_vector or "", cwe or "", owasp or "", asset, evidence, root_cause, remediation or "", confidence or "High", triage_status or "Verified", rule_id, qod_score, canonical_host, self.now()),
            )

    def upsert_bug_chain(self, project_id: int, chain_title: str, severity: str, cvss_score: float, nodes: list, attack_scenario: str, impact: str, remediation: str):
        with self._lock, self._get_conn() as conn:
            conn.execute(
                """INSERT INTO bug_chains (project_id, chain_title, severity, cvss_score, nodes_json, attack_scenario, impact, remediation, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, chain_title) DO UPDATE SET
                severity = excluded.severity,
                cvss_score = excluded.cvss_score,
                nodes_json = excluded.nodes_json,
                attack_scenario = excluded.attack_scenario,
                impact = CASE WHEN excluded.impact != '' THEN excluded.impact ELSE bug_chains.impact END,
                remediation = CASE WHEN excluded.remediation != '' THEN excluded.remediation ELSE bug_chains.remediation END""",
                (project_id, chain_title, severity, float(cvss_score or 0.0), json.dumps(nodes or []), attack_scenario or "", impact or "", remediation or "", self.now()),
            )

    def log_task(self, project_id: int, agent: str, tool: str, status: str, command: str = "", summary: str = ""):
        with self._lock, self._get_conn(bump_rev=(agent == "SPECTRE-Intel")) as conn:
            conn.execute(
                "INSERT INTO task_logs (project_id, agent, tool, status, command, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project_id, agent, tool, status, command, summary, self.now()),
            )
            self._bundle_cache.pop(int(project_id), None)

    def get_finding_by_id(self, finding_id: int) -> dict | None:
        with self._read_scope() as rconn:
            row = rconn.execute("SELECT * FROM findings WHERE id = ?", (int(finding_id),)).fetchone()
            return dict(row) if row is not None else None

    def record_finding_reverification(self, finding_id: int, new_status: str, stamp_note: str) -> None:
        clean_note = str(stamp_note or "").replace("\r", " ").replace("\n", " ").strip()[:180]
        stamp = f"[RE-VERIFY {self.now()}] {clean_note}"
        with self._lock, self._get_conn() as conn:
            row = conn.execute("SELECT evidence FROM findings WHERE id = ?", (int(finding_id),)).fetchone()
            if row is None:
                return
            base_ev = re.sub(r"\s*\|\s*\[RE-VERIFY [^\]]*\].*$", "", str(row["evidence"] or "")).strip()
            new_ev = f"{base_ev} | {stamp}" if base_ev else stamp
            conn.execute(
                "UPDATE findings SET triage_status = ?, evidence = ? WHERE id = ?",
                (str(new_status), new_ev, int(finding_id)),
            )

    def update_finding_triage(self, finding_id: int, triage_status: str):
        with self._lock, self._get_conn() as conn:
            conn.execute("UPDATE findings SET triage_status = ? WHERE id = ?", (triage_status, int(finding_id)))

    @staticmethod
    def normalize_agent_tag(agent: str, category: str = "", asset: str = "") -> str:
        ag = (agent or "").strip()
        if not ag:
            return "SPECTRE-Web"
        if ag.startswith("SPECTRE-") and not ag.startswith(("SPECTRE-Agent", "SPECTRE-ACT_", "SPECTRE-ActiveWeb", "SPECTRE-SchemaIAM", "SPECTRE-TLS-Audit")):
            return ag
        if ag == "SPECTRE-ActiveWeb":
            return "SPECTRE-Web"
        if ag == "SPECTRE-SchemaIAM":
            return "SPECTRE-Schema"
        if ag == "SPECTRE-TLS-Audit":
            return "SPECTRE-Protocol"
        if ag.startswith("SPECTRE-ACT_"):
            return "SPECTRE-Recon" if "r1_" in (category or "") else "SPECTRE-Web"
        ag_u = ag.upper()
        cat_u = (category or "").upper()
        if "CICD" in ag_u or "CI/CD" in cat_u or "WORKFLOW" in cat_u:
            return "SPECTRE-CICD"
        if "AI-" in ag_u or "AI " in ag_u or "AI/" in cat_u or "LLM" in cat_u or "MCP" in cat_u:
            return "SPECTRE-AI-Security"
        if "IAC" in ag_u or "IAC" in cat_u or "CONTAINER" in cat_u:
            return "SPECTRE-IaC"
        if "SCA" in ag_u or "SCA" in cat_u or "SUPPLY" in cat_u:
            return "SPECTRE-SCA"
        if "SAST" in ag_u or "SAST" in cat_u:
            return "SPECTRE-SAST"
        if "SOCKET" in ag_u or "NETWORKAUDIT" in ag_u or "PROTOCOLAUDIT" in ag_u or "DATABASE" in cat_u or ":22" in (asset or ""):
            return "SPECTRE-Socket-NVT"
        if "TLS" in ag_u or "CACHE" in ag_u:
            return "SPECTRE-Protocol"
        if "CORS" in ag_u:
            return "SPECTRE-Origin"
        if "BOLA" in ag_u or "AUTHZ" in ag_u or "JWT" in ag_u:
            return "SPECTRE-Schema"
        if ag.startswith(("Agent-1", "SPECTRE-Agent1")):
            return "SPECTRE-Recon"
        return "SPECTRE-Web"

    def delete_finding_by_id(self, finding_id: int) -> None:
        with self._lock, self._get_conn() as conn:
            conn.execute("DELETE FROM findings WHERE id = ?", (int(finding_id),))

    def clear_project_bug_chains(self, project_id: int) -> None:
        with self._lock, self._get_conn() as conn:
            conn.execute("DELETE FROM bug_chains WHERE project_id = ?", (int(project_id),))

    def update_finding_triage_and_confidence(
        self,
        finding_id: int,
        triage_status: str,
        confidence: str | None = None,
        qod_score: int | None = None,
    ) -> None:
        eff_qod = qod_score
        if eff_qod is None and confidence is not None:
            m_q = re.search(r"QoD:\s*(\d+)%", confidence)
            if m_q:
                eff_qod = int(m_q.group(1))
        with self._lock, self._get_conn() as conn:
            if confidence is not None and eff_qod is not None:
                conn.execute(
                    "UPDATE findings SET triage_status = ?, confidence = ?, qod_score = ? WHERE id = ?",
                    (triage_status, confidence, int(eff_qod), int(finding_id)),
                )
            elif confidence is not None:
                conn.execute(
                    "UPDATE findings SET triage_status = ?, confidence = ? WHERE id = ?",
                    (triage_status, confidence, int(finding_id)),
                )
            elif eff_qod is not None:
                conn.execute(
                    "UPDATE findings SET triage_status = ?, qod_score = ? WHERE id = ?",
                    (triage_status, int(eff_qod), int(finding_id)),
                )
            else:
                conn.execute("UPDATE findings SET triage_status = ? WHERE id = ?", (triage_status, int(finding_id)))

    _LEGACY_TASK_LOG_MIGRATIONS: dict[str, tuple[str, str]] = {
        "crtsh_builtin": ("spectre_osint_mesh", "native:osint_mesh"),
        "subfinder": ("spectre_dns_resolver", "native:go_recon_dns"),
        "sublist3r": ("spectre_dns_resolver", "native:go_recon_dns"),
        "amass": ("spectre_dns_resolver", "native:go_recon_dns"),
        "assetfinder": ("spectre_dns_resolver", "native:go_recon_dns"),
        "chaos": ("spectre_dns_resolver", "native:go_recon_dns"),
        "findomain": ("spectre_dns_resolver", "native:go_recon_dns"),
        "dns_enum_builtin": ("spectre_dns_permutation", "native:go_dns_permutation"),
        "gotator": ("spectre_dns_permutation", "native:go_dns_permutation"),
        "dnsgen": ("spectre_dns_permutation", "native:go_dns_permutation"),
        "dnsx": ("spectre_dns_resolver", "native:go_recon_dns"),
        "puredns": ("spectre_dns_resolver", "native:go_recon_dns"),
        "shuffledns": ("spectre_dns_resolver", "native:go_recon_dns"),
        "fierce": ("spectre_dns_resolver", "native:go_recon_dns"),
        "dig": ("spectre_dns_axfr_verifier", "native:go_dns_axfr"),
        "cero": ("spectre_ct_san_correlator", "native:go_tls_san"),
        "whois": ("spectre_asn_org_mapper", "native:go_asn_classifier"),
        "tls_inspector_builtin": ("spectre_tls_asn_intel", "native:go_tls_posture"),
        "naabu": ("spectre_epoll_portscan", "native:cpp_epoll_tcp"),
        "nmap": ("spectre_proto_demux", "native:go_service_demux"),
        "mapcidr": ("spectre_cidr_aggregator", "native:cidr_aggregate"),
        "netexec": ("spectre_smb_ssh_wire", "native:go_smb_ssh_wire"),
        "nxc": ("spectre_smb_ssh_wire", "native:go_smb_ssh_wire"),
        "kerbrute": ("spectre_kerberos_kdc_wire", "native:go_kerberos_kdc"),
        "http_prober_builtin": ("spectre_http_prober", "native:go_http_probe"),
        "httprobe": ("spectre_http_prober", "native:go_http_probe"),
        "whatweb": ("spectre_cpe_fingerprinter", "native:go_http_cpe_probe"),
        "httpx": ("spectre_cpe_fingerprinter", "native:go_http_cpe_probe"),
        "wafw00f": ("spectre_cdn_waf_classifier", "native:go_waf_classifier"),
        "katana": ("spectre_http2_bfs", "native:go_http2_bfs"),
        "gospider": ("spectre_http2_bfs", "native:go_http2_bfs"),
        "hakrawler": ("spectre_http2_bfs", "native:go_http2_bfs"),
        "subjs": ("spectre_js_ast_intel", "native:rust_js_deconstructor"),
        "js_intelligence_builtin": ("spectre_js_ast_intel", "native:rust_js_deconstructor"),
        "wayback_builtin": ("spectre_archive_cdx", "native:go_archive_cdx"),
        "gau": ("spectre_archive_cdx", "native:go_archive_cdx"),
        "waybackurls": ("spectre_archive_cdx", "native:go_archive_cdx"),
        "waymore": ("spectre_archive_cdx", "native:go_archive_cdx"),
        "openapi_swagger_builtin": ("spectre_openapi_schema", "native:go_openapi_schema"),
        "ffuf": ("spectre_route_cataloger", "native:go_route_cataloger"),
        "gobuster": ("spectre_route_cataloger", "native:go_route_cataloger"),
        "wfuzz": ("spectre_route_cataloger", "native:go_route_cataloger"),
        "dirsearch": ("spectre_config_artifact_verifier", "native:go_config_verifier"),
        "arjun": ("spectre_param_miner", "native:go_param_bisect"),
        "dom_route_inspector": ("spectre_dom_route_lexer", "native:rust_dom_route_lexer"),
        "rt_headless_v8": ("spectre_dom_route_lexer", "native:rust_dom_route_lexer"),
        "s3scanner": ("spectre_cloud_storage", "native:go_cloud_storage_acl"),
        "nuclei": ("spectre_nvt_cluster", "native:go_nvt_cluster"),
        "dalfox": ("spectre_reflection_ast", "native:go_reflection_ast"),
        "trufflehog": ("spectre_secret_vault", "native:rust_secret_vault"),
        "gitleaks": ("spectre_secret_vault", "native:rust_secret_vault"),
        "holehe": ("spectre_contact_osint", "native:passive_contact_osint"),
    }

    def retriage_and_clean_project(self, project_id: int) -> dict[str, int]:
        removed_endpoints = 0
        normalized_agents = 0
        migrated_task_logs = 0
        removed_task_logs = 0
        with self._lock, self._get_conn() as conn:
            removed_findings = int(self._pre_ingest_dropped.pop(int(project_id), 0))
            import hashlib as _hl_db
            proj_r = conn.execute("SELECT primary_target FROM projects WHERE id = ?", (project_id,)).fetchone()
            pt_raw = str(proj_r["primary_target"] or "").strip() if proj_r else ""
            pt_dom = pt_raw.splitlines()[0].strip() if pt_raw else ""
            cache_u_map: dict[str, str] = {}
            for jr in conn.execute("SELECT js_url FROM js_assets WHERE project_id = ?", (project_id,)).fetchall():
                ju = str(jr["js_url"] or "").strip()
                if ju:
                    h20 = _hl_db.sha256(ju.encode("utf-8", errors="ignore")).hexdigest()[:20]
                    cache_u_map[f"u_{h20}.js"] = ju
                    cache_u_map[f"u_{h20}.cache"] = ju
                    cache_u_map[h20[:10]] = ju
            pt_rows_db = conn.execute("SELECT host, ip, port, source FROM ports WHERE project_id = ?", (project_id,)).fetchall()
            live_hp_set = {
                (str(pr["host"] or pr["ip"] or "").lower(), int(pr["port"] or 0))
                for pr in pt_rows_db
                if str(pr["source"] or "").lower() != "shodan_internetdb"
            }
            from core.native_bridge import fast_rust_canonicalize_finding
            f_rows = conn.execute(
                "SELECT id, agent, title, category, severity, cwe, asset, evidence, root_cause, cvss_score, confidence FROM findings WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            single_portal_cnt = sum(1 for r in f_rows if "authentication / login portal identified (" in str(r["title"] or "").lower())
            has_multi_portal = any("authentication / login portals identified (" in str(r["title"] or "").lower() for r in f_rows) or single_portal_cnt > 1
            has_tls_audit_expired = any(str(r["title"] or "").lower().startswith("expired ssl/tls certificate (") for r in f_rows)
            sem_groups: dict[tuple[str, str], list[tuple[float, int, int]]] = {}
            for r in f_rows:
                fid = int(r["id"])
                title = str(r["title"] or "")
                tl = title.lower()
                asset = str(r["asset"] or "")
                evid = str(r["evidence"] or "")
                ev_l = evid.lower()
                ag = str(r["agent"] or "")
                cat = str(r["category"] or "")
                cwe_s = str(r["cwe"] or "")
                rc_cur = str(r["root_cause"] or "")
                sev_cur = str(r["severity"] or "")
                cvss_cur = float(r["cvss_score"] or 0.0)
                conf_cur = str(r["confidence"] or "")
                if not asset.endswith(".cache") and (re.match(r"^u_[0-9a-f]{16,}\.", asset) or re.match(r"^[0-9a-f]{10}_", asset) or "spectre_js_cache" in asset):
                    base_a = asset.rsplit("/", 1)[-1]
                    mapped_a = cache_u_map.get(base_a) or cache_u_map.get(base_a[:10]) or (f"https://{pt_dom}" if pt_dom else asset)
                    if mapped_a != asset:
                        dup_a = conn.execute(
                            "SELECT id FROM findings WHERE project_id = ? AND title = ? AND asset = ? AND id != ?",
                            (project_id, title, mapped_a, fid),
                        ).fetchone()
                        if dup_a:
                            conn.execute("DELETE FROM findings WHERE id = ?", (fid,))
                            removed_findings += 1
                            continue
                        conn.execute("UPDATE findings SET asset = ? WHERE id = ?", (mapped_a, fid))
                        asset = mapped_a
                can = fast_rust_canonicalize_finding(ag, title, cat, sev_cur, cvss_cur, cwe_s, asset, evid, rc_cur, conf_cur)
                if (
                    can.get("verdict") == "DROP"
                    or ("authentication / login portal identified (" in tl and has_multi_portal)
                    or ("expired x.509 tls certificate (" in tl and has_tls_audit_expired)
                ):
                    conn.execute("DELETE FROM findings WHERE id = ?", (fid,))
                    removed_findings += 1
                    continue
                new_ag = str(can.get("agent") or ag)
                new_t = str(can.get("title") or title)
                if "TruffleHog Verified Secret:" in new_t:
                    new_t = new_t.replace("TruffleHog Verified Secret:", "Verified Credential Exposure:")
                elif "TruffleHog Candidate Secret Pattern:" in new_t:
                    new_t = new_t.replace("TruffleHog Candidate Secret Pattern:", "Candidate Secret Pattern:")
                elif "Gitleaks Secret Leak" in new_t:
                    new_t = new_t.replace("Gitleaks Secret Leak", "Hardcoded Secret Exposure")
                new_sev = str(can.get("severity") or sev_cur)
                new_cvss = float(can.get("cvss_score") if can.get("cvss_score") is not None else cvss_cur)
                new_cwe = str(can.get("cwe") or cwe_s)
                new_ev = str(can.get("evidence") if can.get("evidence") is not None else evid)
                m_rv_tail = re.search(r"(\|\s*\[RE-VERIFY [^\]]*\].*)$", evid)
                if m_rv_tail and "[RE-VERIFY " not in new_ev:
                    new_ev = f"{new_ev.rstrip()} {m_rv_tail.group(1)}"
                new_rc = str(can.get("root_cause") if can.get("root_cause") is not None else rc_cur)
                if new_rc.startswith("TruffleHog tomonidan"):
                    new_rc = "SPECTRE Rust/C++17 CRC32 va struktura verifikatori tomonidan kodda tasdiqlangan maxfiy kalit aniqlandi."
                elif new_rc.startswith("Gitleaks tomonidan"):
                    new_rc = "SPECTRE Rust/C++17 entropiya va format auditori tomonidan manba kodida hardcoded kalit aniqlandi."
                new_conf = str(can.get("confidence") or conf_cur)
                qod_sc = int(can.get("qod_score") or 90)
                rule_id = str(can.get("rule_id") or "")
                can_host = str(can.get("canonical_host") or "")
                if ":" in asset and not asset.startswith("http") and "cpe:/a:" in ev_l and "QoD: 75%" in new_conf:
                    ah_p, ap_s = asset.rsplit(":", 1)
                    if ap_s.isdigit() and (ah_p.lower(), int(ap_s)) not in live_hp_set:
                        new_conf = "Manual-Review (QoD: 60% [Passive Shodan Cache])"
                        qod_sc = 60
                if new_ag != ag:
                    normalized_agents += 1
                dup_t = conn.execute(
                    "SELECT id FROM findings WHERE project_id = ? AND title = ? AND asset = ? AND id != ?",
                    (project_id, new_t, asset, fid),
                ).fetchone()
                if dup_t:
                    conn.execute("DELETE FROM findings WHERE id = ?", (fid,))
                    removed_findings += 1
                    continue
                conn.execute(
                    "UPDATE findings SET agent = ?, title = ?, severity = ?, cvss_score = ?, cwe = ?, evidence = ?, root_cause = ?, confidence = ?, rule_id = ?, qod_score = ?, canonical_host = ? WHERE id = ?",
                    (new_ag, new_t, new_sev, new_cvss, new_cwe, new_ev, new_rc, new_conf, rule_id, qod_sc, can_host, fid),
                )
                if rule_id.startswith("SEM_") and can_host:
                    conf_b = 1 if "[confirmed]" in new_t.lower() else 0
                    sem_groups.setdefault((can_host, rule_id), []).append((conf_b, qod_sc, new_cvss, fid))
            for grp_items in sem_groups.values():
                if len(grp_items) > 1:
                    grp_items.sort(key=lambda x: (-x[0], -x[1], -x[2], x[3]))
                    for _, _, _, dup_fid in grp_items[1:]:
                        conn.execute("DELETE FROM findings WHERE id = ?", (dup_fid,))
                        removed_findings += 1
            prim_own_ips: set[str] = set()
            if pt_dom:
                pt_low = pt_dom.lower()
                for dr_p in conn.execute("SELECT id, domain, ip, cdn_waf, records_json FROM domains WHERE project_id = ?", (project_id,)).fetchall():
                    dn_p = str(dr_p["domain"] or "").strip().lower()
                    if dn_p in (pt_low, f"www.{pt_low}"):
                        if dr_p["ip"]:
                            prim_own_ips.add(str(dr_p["ip"]).strip())
                        try:
                            rc_p = json.loads(dr_p["records_json"] or "{}")
                            for a_v in rc_p.get("A", []) or []:
                                if a_v:
                                    prim_own_ips.add(str(a_v).strip())
                        except Exception:
                            pass
                        hs_p = conn.execute(
                            "SELECT server, waf, headers_json FROM http_services WHERE project_id = ? AND status_code = 200 AND (url LIKE ? OR url LIKE ?) LIMIT 1",
                            (project_id, f"https://{dn_p}%", f"http://{dn_p}%"),
                        ).fetchone()
                        if hs_p and str(hs_p["server"] or "").strip() and "cloudflare" not in f"{hs_p['server'] or ''} {hs_p['waf'] or ''} {hs_p['headers_json'] or ''}".lower():
                            if "cloudflare" in str(dr_p["cdn_waf"] or "").lower():
                                conn.execute("UPDATE domains SET cdn_waf = '' WHERE id = ?", (int(dr_p["id"]),))
            orig_rows = conn.execute(
                "SELECT id, title, asset, evidence FROM findings WHERE project_id = ? AND (title LIKE 'Direct Origin Server IP Confirmed:%' OR title LIKE 'Direct Origin Server IPs Confirmed (%') ORDER BY id ASC",
                (project_id,),
            ).fetchall()
            orig_by_host: dict[str, list[sqlite3.Row]] = {}
            for or_r in orig_rows:
                ot_s = str(or_r["title"] or "")
                ev_o = str(or_r["evidence"] or "")
                m_oh = re.search(r":\s*([0-9a-fA-F.:]+)\s*\(([^)]+)\)", ot_s)
                if m_oh:
                    ip_single, oh_h = m_oh.group(1).strip(), m_oh.group(2).strip().lower()
                    if pt_dom and oh_h in (pt_dom.lower(), f"www.{pt_dom.lower()}") and ip_single in prim_own_ips:
                        conn.execute("DELETE FROM findings WHERE id = ?", (int(or_r["id"]),))
                        removed_findings += 1
                        continue
                    orig_by_host.setdefault(oh_h, []).append(or_r)
                else:
                    m_grp = re.search(r"Nodes for ([^)]+)\)", ot_s)
                    if m_grp and pt_dom and m_grp.group(1).strip().lower() in (pt_dom.lower(), f"www.{pt_dom.lower()}"):
                        grp_ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ev_o.split("||", 1)[0])
                        if grp_ips and all(gip in prim_own_ips for gip in grp_ips):
                            conn.execute("DELETE FROM findings WHERE id = ?", (int(or_r["id"]),))
                            removed_findings += 1
            for oh_host, oh_items in orig_by_host.items():
                if len(oh_items) > 1:
                    ips_oh = []
                    for it_o in oh_items:
                        m_ip = re.search(r":\s*([0-9a-fA-F.:]+)\s*\(", str(it_o["title"] or ""))
                        if m_ip and m_ip.group(1) not in ips_oh:
                            ips_oh.append(m_ip.group(1))
                    keep_id = int(oh_items[0]["id"])
                    new_ot = f"Direct Origin Server IPs Confirmed ({len(ips_oh)} Nodes for {oh_host})"
                    new_oa = f"https://{ips_oh[0]} (+{len(ips_oh) - 1} nodes, Host: {oh_host})"
                    new_oev = f"Confirmed Origin Nodes ({len(ips_oh)}): {', '.join(ips_oh[:8])} || {str(oh_items[0]['evidence'] or '')}"
                    oh_dup_ids = {int(dup_o["id"]) for dup_o in oh_items[1:]}
                    dup_orig_rows = conn.execute(
                        "SELECT id FROM findings WHERE project_id = ? AND title = ? AND asset = ? AND id != ?",
                        (project_id, new_ot, new_oa, keep_id),
                    ).fetchall()
                    for dr_o in dup_orig_rows:
                        d_oid = int(dr_o["id"])
                        conn.execute("DELETE FROM findings WHERE id = ?", (d_oid,))
                        oh_dup_ids.discard(d_oid)
                        removed_findings += 1
                    conn.execute("UPDATE findings SET title = ?, asset = ?, evidence = ? WHERE id = ?", (new_ot, new_oa, new_oev[:900], keep_id))
                    for d_oid in sorted(oh_dup_ids):
                        conn.execute("DELETE FROM findings WHERE id = ?", (d_oid,))
                        removed_findings += 1
            conn.execute(
                "UPDATE ports SET source = 'spectre_socket' WHERE project_id = ? AND source IN ('nmap', 'naabu', 'nmap_deep_nse')",
                (project_id,),
            )
            tl_rows = conn.execute(
                "SELECT id, agent, tool, command, summary FROM task_logs WHERE project_id = ? ORDER BY id ASC",
                (project_id,),
            ).fetchall()
            seen_migrated_logs: set[tuple[str, str, str]] = set()
            for tr in tl_rows:
                tid = int(tr["id"])
                tag_s = str(tr["agent"] or "")
                norm_tag = tag_s
                if tag_s.startswith(("Agent-1", "Agent-2", "Agent-3", "SPECTRE-Agent", "SPECTRE-ACT_", "SPECTRE-ActiveWeb", "SPECTRE-SchemaIAM", "SPECTRE-TLS-Audit")):
                    norm_tag = self.normalize_agent_tag(tag_s, str(tr["tool"] or ""))
                    normalized_agents += 1
                raw_tool = str(tr["tool"] or "").strip()
                raw_cmd = str(tr["command"] or "").strip()
                mig_spec = self._LEGACY_TASK_LOG_MIGRATIONS.get(raw_tool.lower())
                new_tool = mig_spec[0] if mig_spec else raw_tool
                new_cmd = raw_cmd
                if mig_spec:
                    m_u = re.search(r"https?://[^\s|/]+(?::\d+)?", raw_cmd)
                    if m_u:
                        tgt_tok = m_u.group(0).rstrip("/")
                    else:
                        m_p = re.search(r"\([^)]+\)", raw_cmd)
                        if m_p:
                            tgt_tok = m_p.group(0)
                        else:
                            toks_c = [t for t in raw_cmd.split() if not t.startswith(("builtin:", "native:", "-")) and "=" not in t]
                            tgt_tok = toks_c[-1] if toks_c else ""
                    new_cmd = f"{mig_spec[1]} {tgt_tok}".strip()
                elif new_cmd.startswith("builtin:"):
                    new_cmd = "native:" + new_cmd.removeprefix("builtin:")
                if mig_spec or new_tool.startswith("spectre_"):
                    m_uk = re.search(r"https?://[^\s|/]+(?::\d+)?", new_cmd)
                    dedup_tgt = m_uk.group(0).rstrip("/").lower() if m_uk else new_cmd.lower()
                    dedup_key = (norm_tag, new_tool, dedup_tgt)
                    if dedup_key in seen_migrated_logs:
                        conn.execute("DELETE FROM task_logs WHERE id = ?", (tid,))
                        removed_task_logs += 1
                        continue
                    seen_migrated_logs.add(dedup_key)
                if norm_tag != tag_s or new_tool != raw_tool or new_cmd != raw_cmd:
                    conn.execute(
                        "UPDATE task_logs SET agent = ?, tool = ?, command = ? WHERE id = ?",
                        (norm_tag, new_tool, new_cmd, tid),
                    )
                    if new_tool != raw_tool or new_cmd != raw_cmd:
                        migrated_task_logs += 1
            import urllib.parse
            catchall_origin_sc: dict[str, int] = {}
            for hs_ca in conn.execute("SELECT url, status_code FROM http_services WHERE project_id = ?", (project_id,)).fetchall():
                sc_ca = int(hs_ca["status_code"] or 0)
                if sc_ca in (401, 403, 405):
                    sp_ca = urllib.parse.urlsplit(str(hs_ca["url"] or "").strip())
                    if sp_ca.scheme and sp_ca.netloc:
                        catchall_origin_sc[f"{sp_ca.scheme.lower()}://{sp_ca.netloc.lower()}"] = sc_ca
            ep_rows = conn.execute("SELECT id, url, status_code, source FROM endpoints WHERE project_id = ?", (project_id,)).fetchall()
            mime_bogus_re = re.compile(
                r"(?i)^https?://[^/]+/(?:application|image|text|multipart|audio|video|font|zz-application)/"
                r"|/([^/]{2,32})/\1/\1(?:/|$)"
            )
            fuzz_flood_groups: dict[tuple[str, str], list[int]] = {}
            fuzz_200_origins: set[str] = set()
            for er in ep_rows:
                eu = str(er["url"] or "")
                e_src = str(er["source"] or "").strip().lower()
                e_sc = int(er["status_code"] or 0)
                sp_e = urllib.parse.urlsplit(eu)
                e_orig = f"{sp_e.scheme.lower()}://{sp_e.netloc.lower()}" if (sp_e.scheme and sp_e.netloc) else ""
                is_fuzz_src = e_src.startswith(("spectre_route_", "spectre_config_", "ffuf_ac_", "dirsearch_", "gobuster_", "wfuzz_"))
                if is_fuzz_src and e_sc == 200 and e_orig:
                    fuzz_200_origins.add(e_orig)
                is_root_catchall_fuzz = bool(
                    is_fuzz_src and e_orig and e_sc in (401, 403, 405) and catchall_origin_sc.get(e_orig) == e_sc
                )
                if "/cdn-cgi/" in eu or "%5c" in eu.lower() or "{param}{param}" in eu or mime_bogus_re.search(eu) or is_root_catchall_fuzz:
                    conn.execute("DELETE FROM endpoints WHERE id = ?", (int(er["id"]),))
                    removed_endpoints += 1
                    continue
                norm_ep_src = e_src
                if e_src.startswith(("ffuf_ac_", "gobuster_", "wfuzz_")):
                    norm_ep_src = f"spectre_route_{e_sc or e_src.rsplit('_', 1)[-1]}"
                elif e_src.startswith("dirsearch_"):
                    norm_ep_src = f"spectre_config_{e_sc or e_src.rsplit('_', 1)[-1]}"
                elif e_src in ("katana_deep", "gospider"):
                    norm_ep_src = "spectre_http2_bfs"
                elif e_src in ("arjun_param_miner", "spectre_param_param_miner"):
                    norm_ep_src = "spectre_param_miner"
                elif e_src.startswith("arjun_"):
                    norm_ep_src = f"spectre_param_{e_src.removeprefix('arjun_')}"
                if norm_ep_src != e_src:
                    conn.execute("UPDATE endpoints SET source = ? WHERE id = ?", (norm_ep_src, int(er["id"])))
                if is_fuzz_src and e_orig and e_sc in (301, 302, 307, 308, 401, 403, 405):
                    fuzz_flood_groups.setdefault((e_orig, norm_ep_src), []).append(int(er["id"]))
            for (f_orig, _), f_ids in fuzz_flood_groups.items():
                if len(f_ids) >= 24 and f_orig not in fuzz_200_origins:
                    for fid_del in f_ids:
                        conn.execute("DELETE FROM endpoints WHERE id = ?", (fid_del,))
                        removed_endpoints += 1
            seen_welcome_srv: set[str] = set()
            for hs_r in conn.execute("SELECT id, title, server FROM http_services WHERE project_id = ? ORDER BY id ASC", (project_id,)).fetchall():
                hs_t = str(hs_r["title"] or "").strip().lower()
                if hs_t in ("welcome to nginx!", "apache2 ubuntu default page", "apache2 debian default page"):
                    srv_k = str(hs_r["server"] or "default").lower()
                    if srv_k in seen_welcome_srv:
                        conn.execute("DELETE FROM http_services WHERE id = ?", (int(hs_r["id"]),))
                    else:
                        seen_welcome_srv.add(srv_k)
            conn.execute("DELETE FROM bug_chains WHERE project_id = ?", (project_id,))
            has_http = conn.execute("SELECT 1 FROM http_services WHERE project_id = ? LIMIT 1", (project_id,)).fetchone() is not None
        return {
            "removed_findings": removed_findings,
            "removed_endpoints": removed_endpoints,
            "normalized_agents": normalized_agents,
            "migrated_task_logs": migrated_task_logs,
            "removed_task_logs": removed_task_logs,
            "has_http_services": 1 if has_http else 0,
        }


    def _file_wal_signature(self) -> tuple[int, int]:
        if self._is_memory:
            return (0, 0)
        wal_m, wal_sz = 0, 0
        for p_cand in (str(self.db_path), f"{self.db_path}-wal"):
            try:
                st = os.stat(p_cand)
                wal_m ^= int(st.st_mtime_ns)
                wal_sz += int(st.st_size)
            except OSError:
                pass
        return (wal_m, wal_sz)

    def get_project_bundle(self, project_id: int) -> dict:
        wal_m, wal_sz = self._file_wal_signature()
        with self._lock:
            cache_sig = (self._data_rev, wal_m, wal_sz)
            cached = self._bundle_cache.get(project_id)
            if cached is not None and cached[0] == cache_sig:
                return copy.deepcopy(cached[1])
        with self._read_scope() as rconn:
            proj = rconn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            domains = [dict(r) for r in rconn.execute("SELECT * FROM domains WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()]
            ports = [dict(r) for r in rconn.execute("SELECT * FROM ports WHERE project_id = ? ORDER BY port ASC", (project_id,)).fetchall()]
            http_svcs = [dict(r) for r in rconn.execute("SELECT * FROM http_services WHERE project_id = ? ORDER BY priority_score DESC, id DESC", (project_id,)).fetchall()]
            endpoints = [dict(r) for r in rconn.execute("SELECT * FROM endpoints WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()]
            js_assets = [dict(r) for r in rconn.execute("SELECT * FROM js_assets WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()]
            findings = [dict(r) for r in rconn.execute("SELECT * FROM findings WHERE project_id = ? ORDER BY cvss_score DESC, id DESC", (project_id,)).fetchall()]
            chains = [dict(r) for r in rconn.execute("SELECT * FROM bug_chains WHERE project_id = ? ORDER BY cvss_score DESC", (project_id,)).fetchall()]
            logs = [dict(r) for r in rconn.execute("SELECT * FROM task_logs WHERE project_id = ? ORDER BY id DESC LIMIT 250", (project_id,)).fetchall()]
        res = {
            "project": dict(proj) if proj else {},
            "domains": domains,
            "ports": ports,
            "http_services": http_svcs,
            "endpoints": endpoints,
            "js_assets": js_assets,
            "findings": findings,
            "bug_chains": chains,
            "task_logs": logs,
        }
        with self._lock:
            if self._data_rev == cache_sig[0]:
                if len(self._bundle_cache) > 16:
                    self._bundle_cache.clear()
                self._bundle_cache[project_id] = (cache_sig, copy.deepcopy(res))
        return res

    def upsert_fleet_agent(
        self,
        project_id: int,
        agent_id: str,
        hostname: str,
        os_type: str,
        inventory_sha256: str,
        inventory_json: str,
        *,
        os_release: str = "",
        kernel_version: str = "",
        cert_fingerprint: str = "",
        package_count: int = 0,
        status: str = "ACTIVE",
    ) -> bool:
        now_s = self.now()
        aid = str(agent_id or "").strip()
        in_sha = str(inventory_sha256 or "").strip().lower()
        with self._lock:
            prev = self._conn.execute(
                "SELECT inventory_sha256 FROM fleet_agents WHERE agent_id = ?",
                (aid,),
            ).fetchone()
            changed = prev is None or str(prev[0] or "").strip().lower() != in_sha
            self._conn.execute(
                """
                INSERT INTO fleet_agents (
                    agent_id, project_id, hostname, os_type, os_release, kernel_version,
                    cert_fingerprint, inventory_sha256, inventory_json, package_count, status, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    project_id = excluded.project_id,
                    hostname = excluded.hostname,
                    os_type = excluded.os_type,
                    os_release = excluded.os_release,
                    kernel_version = excluded.kernel_version,
                    cert_fingerprint = excluded.cert_fingerprint,
                    inventory_sha256 = excluded.inventory_sha256,
                    inventory_json = excluded.inventory_json,
                    package_count = excluded.package_count,
                    status = excluded.status,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    aid,
                    int(project_id),
                    str(hostname or aid).strip(),
                    str(os_type or "linux").strip().lower(),
                    str(os_release or ""),
                    str(kernel_version or ""),
                    str(cert_fingerprint or ""),
                    in_sha,
                    str(inventory_json or "{}"),
                    int(package_count or 0),
                    str(status or "ACTIVE"),
                    now_s,
                ),
            )
            self._conn.commit()
            self._data_rev += 1
            return changed

    def get_fleet_agents(self, project_id: int | None = None) -> list[dict]:
        with self._read_scope() as rconn:
            if project_id is not None and int(project_id) > 0:
                rows = rconn.execute(
                    "SELECT * FROM fleet_agents WHERE project_id = ? ORDER BY last_seen_at DESC, agent_id ASC",
                    (int(project_id),),
                ).fetchall()
            else:
                rows = rconn.execute(
                    "SELECT * FROM fleet_agents ORDER BY last_seen_at DESC, agent_id ASC"
                ).fetchall()
            return [dict(r) for r in rows]

