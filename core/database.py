import base64
import contextlib
import copy
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import sqlite3
import stat
import threading
import urllib.parse
from datetime import datetime, timedelta
from pathlib import Path

from core.models import resolve_default_state_db_path, resolve_writable_runtime_dir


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
CREATE TABLE IF NOT EXISTS rbac_principals (
    principal_id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, role TEXT NOT NULL,
    password_hash TEXT DEFAULT '', oidc_subject TEXT DEFAULT '',
    status TEXT DEFAULT 'ACTIVE', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_trail (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
    actor TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL,
    target TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_lifecycle (
    finding_key TEXT PRIMARY KEY, project_id INTEGER NOT NULL, finding_id INTEGER DEFAULT 0,
    severity TEXT NOT NULL, is_kev INTEGER DEFAULT 0, lifecycle_state TEXT DEFAULT 'Open',
    owner_team TEXT DEFAULT 'SecOps', first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
    sla_due_at TEXT NOT NULL, remediated_at TEXT DEFAULT '', accepted_by TEXT DEFAULT '',
    acceptance_reason TEXT DEFAULT '', acceptance_expires_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scan_schedules (
    schedule_id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
    cron_expr TEXT NOT NULL, scan_profile TEXT DEFAULT 'external_easm',
    auto_verify_fix INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1,
    blackout_windows_json TEXT DEFAULT '[]',
    last_run_at TEXT DEFAULT '', next_run_at TEXT NOT NULL,
    created_by TEXT DEFAULT 'OrgAdmin', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credential_vault (
    vault_id TEXT PRIMARY KEY, label TEXT NOT NULL, protocol TEXT NOT NULL,
    allowed_scope TEXT NOT NULL, envelope_token TEXT NOT NULL,
    created_by TEXT DEFAULT 'OrgAdmin', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enterprise_assets (
    asset_uid TEXT PRIMARY KEY, project_id INTEGER NOT NULL, primary_ip TEXT NOT NULL,
    ip_history_json TEXT DEFAULT '[]', fqdn TEXT DEFAULT '', hostname TEXT DEFAULT '',
    mac_address TEXT DEFAULT '', oui_vendor TEXT DEFAULT '', os_family TEXT DEFAULT 'Unknown',
    os_version TEXT DEFAULT '', agent_id TEXT DEFAULT '', smb_machine_guid TEXT DEFAULT '',
    ssh_hostkey_sha256 TEXT DEFAULT '', tls_spki_sha256 TEXT DEFAULT '',
    open_ports_json TEXT DEFAULT '[]', criticality TEXT DEFAULT 'Standard',
    correlation_source TEXT DEFAULT 'ip', dhcp_rotations INTEGER DEFAULT 0,
    first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, scan_count INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS asset_finding_lifecycle (
    asset_finding_key TEXT PRIMARY KEY, asset_uid TEXT NOT NULL, project_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
    cwe TEXT DEFAULT '', port_proto TEXT DEFAULT '', state TEXT DEFAULT 'Open',
    first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, fixed_at TEXT DEFAULT '',
    reopened_at TEXT DEFAULT '', sightings INTEGER DEFAULT 1, reopened_count INTEGER DEFAULT 0,
    last_observed_ip TEXT DEFAULT ''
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
CREATE INDEX IF NOT EXISTS idx_lifecycle_proj ON finding_lifecycle(project_id, lifecycle_state);
CREATE INDEX IF NOT EXISTS idx_schedules_due ON scan_schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_vault_proto ON credential_vault(protocol, allowed_scope);
CREATE INDEX IF NOT EXISTS idx_ent_assets_proj ON enterprise_assets(project_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_asset_fl_uid ON asset_finding_lifecycle(asset_uid, state);
"""



_PG_HA_ALL_TABLES: tuple[str, ...] = (
    "projects", "domains", "ports", "http_services", "endpoints", "js_assets",
    "findings", "bug_chains", "task_logs", "scan_snapshots", "fleet_agents",
    "rbac_principals", "audit_trail", "finding_lifecycle", "scan_schedules",
    "credential_vault", "enterprise_assets", "asset_finding_lifecycle",
)


class DatabaseManager:
    def __init__(self, db_path: str | Path | None = None):
        rt_dir = resolve_writable_runtime_dir(Path(__file__).resolve().parent.parent)
        default_db = resolve_default_state_db_path(rt_dir)
        raw_p = str(db_path).strip() if db_path is not None else ""
        self.postgres_dsn: str = ""
        self.postgres_root_ca_pem: str = ""
        self.postgres_wire_meta: dict = {}
        self._hydrating_pg: bool = False
        self._pg_table_hashes: dict[str, str] = {}
        if raw_p and re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", raw_p):
            if raw_p.lower().startswith("sqlite:///"):
                raw_p = urllib.parse.unquote(raw_p[len("sqlite:///") :].split("?", 1)[0]) or ":memory:"
                db_path = raw_p
            elif raw_p.lower().startswith("sqlite://"):
                raw_p = urllib.parse.unquote(raw_p[len("sqlite://") :].split("?", 1)[0]) or ":memory:"
                db_path = raw_p
            elif raw_p.lower().startswith(("postgresql://", "postgres://")):
                from core.native_bridge import fast_go_postgres_wire_rpc
                pg_ping = fast_go_postgres_wire_rpc(
                    {"action": "ping_and_init", "dsn": raw_p, "connect_timeout_ms": 800}
                )
                if not pg_ping.get("ok"):
                    raise RuntimeError(
                        f"PostgreSQL v3 wire connection failed ({pg_ping.get('error', 'unreachable')}); "
                        "refusing silent in-memory fallback to prevent scan data loss."
                    )
                self.postgres_dsn = raw_p
                self.postgres_wire_meta = dict(pg_ping)
                raw_p = ":memory:"
                db_path = ":memory:"
            else:
                raise RuntimeError(
                    "Non-SQLite database DSN is not supported in sovereign SQLite WAL runtime; "
                    "refusing local file creation to prevent scan data loss or DSN exposure."
                )
        self._is_memory = raw_p == ":memory:"
        self.db_path = Path(":memory:") if self._is_memory else (Path(db_path) if db_path else default_db)
        if not self._is_memory:
            for sfx in ("", "-wal", "-shm"):
                cand_pf = Path(f"{self.db_path}{sfx}")
                try:
                    lst = os.lstat(cand_pf)
                except FileNotFoundError:
                    lst = None
                if lst is not None and (stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode)):
                    raise RuntimeError(f"Refusing non-regular or symlinked SQLite database path: {cand_pf}")
            if self.db_path.parent.is_symlink():
                raise RuntimeError(f"Refusing symlinked SQLite parent directory: {self.db_path.parent}")
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            if not self.db_path.exists():
                cr_flags = (
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                with contextlib.suppress(FileExistsError):
                    pre_fd = os.open(str(self.db_path), cr_flags, 0o600)
                    os.close(pre_fd)
                lst_after = os.lstat(self.db_path)
                if stat.S_ISLNK(lst_after.st_mode) or not stat.S_ISREG(lst_after.st_mode):
                    raise RuntimeError(f"Refusing non-regular SQLite database path: {self.db_path}")
        ensure_high_nofile_rlimit(65536)
        self._lock = threading.RLock()
        self._data_rev = 0
        self._closed = False
        self._read_local = threading.local()
        self._read_pool_cap = 8
        self._read_pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(maxsize=self._read_pool_cap)
        self._read_conns: list[sqlite3.Connection] = []
        self._bundle_cache: dict[int, tuple[tuple[int, int, int], dict]] = {}
        self._scope_cache: dict[int, tuple[str, str, object]] = {}
        self._pre_ingest_dropped: dict[int, int] = {}
        if self._is_memory:
            self._conn = sqlite3.connect(":memory:", timeout=60, check_same_thread=False)
        else:
            self._conn = sqlite3.connect(str(self.db_path), timeout=60, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if not self._is_memory:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            for sfx in ("", "-wal", "-shm"):
                pf_perm = Path(f"{self.db_path}{sfx}")
                if pf_perm.exists() and not pf_perm.is_symlink():
                    with contextlib.suppress(OSError):
                        os.chmod(pf_perm, 0o600)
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
            sched_cols = {
                str(r[1]) for r in self._conn.execute("PRAGMA table_info(scan_schedules)").fetchall()
            }
            if "blackout_windows_json" not in sched_cols:
                self._conn.execute("ALTER TABLE scan_schedules ADD COLUMN blackout_windows_json TEXT DEFAULT '[]'")
            self._conn.commit()
            if self.postgres_dsn and self.postgres_wire_meta.get("ok"):
                self._hydrate_from_postgres_ha()

    def _open_new_read_conn(self) -> sqlite3.Connection:
        rc = sqlite3.connect(str(self.db_path), timeout=60, check_same_thread=False)
        rc.row_factory = sqlite3.Row
        rc.execute("PRAGMA query_only=ON;")
        rc.execute("PRAGMA busy_timeout=30000;")
        rc.execute("PRAGMA cache_size=-4096;")
        return rc

    def _get_read_conn(self) -> sqlite3.Connection:
        with self._lock:
            if self._closed:
                raise sqlite3.ProgrammingError("DatabaseManager is closed")
        if self._is_memory:
            return self._conn
        active = getattr(self._read_local, "active_conn", None)
        if active is not None:
            return active
        try:
            return self._read_pool.get_nowait()
        except queue.Empty:
            rc = self._open_new_read_conn()
            with self._lock:
                if self._closed:
                    with contextlib.suppress(Exception):
                        rc.close()
                    raise sqlite3.ProgrammingError("DatabaseManager is closed")
                self._read_conns.append(rc)
            return rc

    @contextlib.contextmanager
    def _read_scope(self):
        if self._is_memory:
            with self._lock:
                if self._closed:
                    raise sqlite3.ProgrammingError("DatabaseManager is closed")
                yield self._conn
            return
        with self._lock:
            if self._closed:
                raise sqlite3.ProgrammingError("DatabaseManager is closed")
        depth = int(getattr(self._read_local, "depth", 0) or 0)
        active = getattr(self._read_local, "active_conn", None)
        if depth > 0 and active is not None:
            self._read_local.depth = depth + 1
            try:
                yield active
            finally:
                self._read_local.depth = depth
            return
        rc: sqlite3.Connection | None = None
        with self._lock:
            if self._closed:
                raise sqlite3.ProgrammingError("DatabaseManager is closed")
            try:
                rc = self._read_pool.get_nowait()
            except queue.Empty:
                rc = None
        if rc is None:
            rc = self._open_new_read_conn()
            with self._lock:
                if self._closed:
                    with contextlib.suppress(Exception):
                        rc.close()
                    raise sqlite3.ProgrammingError("DatabaseManager is closed")
                self._read_conns.append(rc)
        self._read_local.active_conn = rc
        self._read_local.depth = 1
        try:
            yield rc
        finally:
            self._read_local.active_conn = None
            self._read_local.depth = 0
            with contextlib.suppress(Exception):
                rc.rollback()
            with self._lock:
                if self._closed:
                    if rc in self._read_conns:
                        self._read_conns.remove(rc)
                    with contextlib.suppress(Exception):
                        rc.close()
                else:
                    try:
                        self._read_pool.put_nowait(rc)
                    except queue.Full:
                        if rc in self._read_conns:
                            self._read_conns.remove(rc)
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
            if self._closed:
                raise sqlite3.ProgrammingError("DatabaseManager is closed")
            try:
                yield self._conn
                self._conn.commit()
                if bump_rev:
                    self._data_rev += 1
                if self.postgres_dsn and self.postgres_wire_meta.get("ok") and not self._hydrating_pg:
                    self._flush_dirty_tables_to_postgres_ha()
            except Exception:
                self._conn.rollback()
                raise

    def _hydrate_from_postgres_ha(self) -> None:
        if not self.postgres_dsn or not self.postgres_wire_meta.get("ok"):
            return
        from core.native_bridge import fast_go_postgres_wire_rpc
        rep = fast_go_postgres_wire_rpc(
            {
                "action": "load_all_state",
                "dsn": self.postgres_dsn,
                "root_ca_pem": self.postgres_root_ca_pem,
            }
        )
        if not rep.get("ok"):
            raise RuntimeError(f"PostgreSQL v3 HA startup hydration failed: {rep.get('error', 'load_failed')}")
        row_map = {
            str(r.get("row_key") or ""): str(r.get("payload_b64") or "")
            for r in (rep.get("state_rows") or [])
            if isinstance(r, dict) and r.get("row_key")
        }
        with self._lock:
            self._hydrating_pg = True
            try:
                self._conn.execute("PRAGMA foreign_keys=OFF;")
                for tbl in _PG_HA_ALL_TABLES:
                    rk = f"table:{tbl}"
                    b64_s = row_map.get(rk, "")
                    if not b64_s:
                        continue
                    raw_bytes = base64.b64decode(b64_s.encode("ascii"))
                    rows = json.loads(raw_bytes.decode("utf-8"))
                    if not isinstance(rows, list):
                        continue
                    valid_cols = [
                        str(c[1]) for c in self._conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                    ]
                    self._conn.execute(f"DELETE FROM {tbl}")
                    for item in rows:
                        if not isinstance(item, dict):
                            continue
                        present = [c for c in valid_cols if c in item]
                        if not present:
                            continue
                        col_sql = ", ".join(present)
                        ph_sql = ", ".join("?" for _ in present)
                        vals = tuple(item[c] for c in present)
                        self._conn.execute(
                            f"INSERT OR REPLACE INTO {tbl} ({col_sql}) VALUES ({ph_sql})",
                            vals,
                        )
                    self._pg_table_hashes[tbl] = hashlib.sha256(raw_bytes).hexdigest()
                # Restore sqlite_sequence monotonic counters so new IDs never collide
                has_seq = self._conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
                ).fetchone()
                if has_seq:
                    for tbl, pk in (
                        ("projects", "id"), ("domains", "id"), ("ports", "id"),
                        ("http_services", "id"), ("endpoints", "id"), ("js_assets", "id"),
                        ("findings", "id"), ("bug_chains", "id"), ("task_logs", "id"),
                        ("scan_snapshots", "id"), ("audit_trail", "seq"), ("scan_schedules", "schedule_id"),
                    ):
                        mx = self._conn.execute(f"SELECT COALESCE(MAX({pk}), 0) FROM {tbl}").fetchone()[0]
                        if int(mx or 0) > 0:
                            self._conn.execute("DELETE FROM sqlite_sequence WHERE name = ?", (tbl,))
                            self._conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)", (tbl, int(mx)))
                self._conn.execute("PRAGMA foreign_keys=ON;")
                self._conn.commit()
                self._bundle_cache.clear()
                self._scope_cache.clear()
            finally:
                self._hydrating_pg = False

    def _flush_dirty_tables_to_postgres_ha(self) -> None:
        if not self.postgres_dsn or not self.postgres_wire_meta.get("ok") or self._hydrating_pg:
            return
        from core.native_bridge import fast_go_postgres_wire_rpc
        dirty_batch: list[dict[str, str]] = []
        pending_hashes: dict[str, str] = {}
        for tbl in _PG_HA_ALL_TABLES:
            rows = [dict(r) for r in self._conn.execute(f"SELECT * FROM {tbl}").fetchall()]
            raw_bytes = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            h_hex = hashlib.sha256(raw_bytes).hexdigest()
            if self._pg_table_hashes.get(tbl) != h_hex:
                dirty_batch.append({
                    "row_key": f"table:{tbl}",
                    "payload_b64": base64.b64encode(raw_bytes).decode("ascii"),
                })
                pending_hashes[tbl] = h_hex
        if not dirty_batch:
            return
        rep = fast_go_postgres_wire_rpc(
            {
                "action": "upsert_state_batch",
                "dsn": self.postgres_dsn,
                "root_ca_pem": self.postgres_root_ca_pem,
                "advisory_lock_key": 948271001,
                "state_rows": dirty_batch,
            }
        )
        if not rep.get("ok"):
            raise RuntimeError(f"PostgreSQL v3 HA write-through failed: {rep.get('error', 'upsert_failed')}")
        self._pg_table_hashes.update(pending_hashes)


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
            for tbl in (
                "domains", "ports", "http_services", "endpoints", "js_assets",
                "findings", "bug_chains", "task_logs", "scan_snapshots",
                "finding_lifecycle", "asset_finding_lifecycle", "enterprise_assets",
                "fleet_agents", "scan_schedules",
            ):
                conn.execute(f"DELETE FROM {tbl} WHERE project_id = ?", (project_id,))
            conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            self._bundle_cache.pop(int(project_id), None)
            self._scope_cache.pop(int(project_id), None)
            self._pre_ingest_dropped.pop(int(project_id), None)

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
                from core.scope_guard import ScopeGuard
                ip_obj = ipaddress.ip_address(ip)
                check_obj = ScopeGuard._unwrap_ip(ip_obj)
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

    def upsert_port(self, project_id: int, host: str, port: int, protocol: str = "tcp", ip: str = "", service: str = "", version: str = "", banner: str = "", source: str = "deadhand_socket"):
        host = (host or ip).strip().lower().rstrip(".")
        ip = (ip or "").strip()
        if not host or not (1 <= int(port) <= 65535):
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
        proj_sc = None
        with self._read_scope() as rconn:
            proj_sc = rconn.execute("SELECT in_scope, out_of_scope FROM projects WHERE id = ?", (project_id,)).fetchone()
        if proj_sc and str(proj_sc["in_scope"] or "").strip():
            in_sc_s = str(proj_sc["in_scope"] or "")
            out_sc_s = str(proj_sc["out_of_scope"] or "")
            sg_obj = None
            with self._lock:
                c_ent = self._scope_cache.get(int(project_id))
                if c_ent is not None and c_ent[0] == in_sc_s and c_ent[1] == out_sc_s:
                    sg_obj = c_ent[2]
            if sg_obj is None:
                from core.scope_guard import ScopeGuard
                sg_obj = ScopeGuard(in_sc_s, out_sc_s)
                with self._lock:
                    if len(self._scope_cache) > 64:
                        self._scope_cache.clear()
                    self._scope_cache[int(project_id)] = (in_sc_s, out_sc_s, sg_obj)
            if not sg_obj.is_in_scope(str(url), proxy_active=True)[0]:
                return
        with self._lock, self._get_conn() as conn:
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

    def upsert_finding(self, project_id: int, agent: str, title: str, category: str, severity: str, cvss_score: float, cvss_vector: str, cwe: str, owasp: str, asset: str, evidence: str, root_cause: str, remediation: str, confidence: str = "High", triage_status: str = "Verified", rule_id: str = ""):
        from core.native_bridge import fast_rust_canonicalize_finding
        if "Reverse-Proxy ACL Normalization Discrepancy (" in str(title or ""):
            title = str(title).replace(
                "Reverse-Proxy ACL Normalization Discrepancy (",
                "Reverse-Proxy vs Origin Path-Normalization Discrepancy (",
            )
        raw_asset_s = str(asset or "").strip()
        if raw_asset_s.lower().startswith(("http://", "https://")):
            try:
                pu_a = urllib.parse.urlsplit(raw_asset_s)
                sch_a = (pu_a.scheme or "").lower()
                hst_a = (pu_a.hostname or "").lower().rstrip(".")
                prt_a = pu_a.port
                if hst_a and sch_a in ("http", "https"):
                    if (sch_a == "http" and prt_a == 80) or (sch_a == "https" and prt_a == 443):
                        prt_a = None
                    dh_a = f"[{hst_a}]" if ":" in hst_a else hst_a
                    orig_a = f"{sch_a}://{dh_a}:{prt_a}" if prt_a else f"{sch_a}://{dh_a}"
                    pth_a = pu_a.path or ""
                    if str(cwe or "").strip().upper() == "CWE-525" and "cache-key discrepancy (" in str(title or "").lower():
                        asset = orig_a
                        title = re.sub(r"\(https?://[^)]+\)\s*$", f"({orig_a})", str(title), flags=re.IGNORECASE)
                    else:
                        asset = orig_a + pth_a + (f"?{pu_a.query}" if pu_a.query else "") + (f"#{pu_a.fragment}" if pu_a.fragment else "")
            except Exception:
                pass
        can = fast_rust_canonicalize_finding(
            agent, title, category, severity, float(cvss_score or 0.0), cwe, asset, evidence, root_cause, confidence
        )
        if can.get("verdict") == "DROP":
            with self._lock:
                self._pre_ingest_dropped[int(project_id)] = self._pre_ingest_dropped.get(int(project_id), 0) + 1
            return 0
        agent = str(can.get("agent") or self.normalize_agent_tag(agent, category, asset))
        title = str(can.get("title") or title)
        severity = str(can.get("severity") or severity)
        cvss_val = float(can.get("cvss_score") if can.get("cvss_score") is not None else (cvss_score or 0.0))
        cwe = str(can.get("cwe") or cwe or "")
        evidence = str(can.get("evidence") if can.get("evidence") is not None else (evidence or ""))
        root_cause = str(can.get("root_cause") if can.get("root_cause") is not None else (root_cause or ""))
        confidence = str(can.get("confidence") or self.normalize_confidence_label(confidence))
        can_rule_id = str(can.get("rule_id") or "")
        rule_id = can_rule_id if (can_rule_id.startswith("SEM_") or not rule_id) else str(rule_id)
        qod_score = int(can.get("qod_score") or 90)
        canonical_host = str(can.get("canonical_host") or "")
        with self._lock, self._get_conn() as conn:
            tl_in = title.lower()
            if cwe.upper() == "CWE-298" or "expired x.509 tls certificate (" in tl_in or tl_in.startswith("expired ssl/tls certificate ("):
                if "expired x.509 tls certificate (" in tl_in:
                    has_cls_tls = conn.execute(
                        "SELECT id FROM findings WHERE project_id = ? AND title LIKE 'Expired SSL/TLS Certificate (%' LIMIT 1",
                        (project_id,),
                    ).fetchone()
                    if has_cls_tls is not None:
                        return int(has_cls_tls["id"])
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
                        or (("across " in in_t or " hosts)" in in_t) and ("across " not in ex_t and " hosts)" not in ex_t))
                        or (("(" in in_t and ")" in in_t) and ("(" not in ex_t))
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
                            str(ex_sem["triage_status"])
                            if str(ex_sem["triage_status"] or "") in ("False-Positive", "Risk-Accepted")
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
                    return ex_id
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
                    WHEN findings.triage_status IN ('False-Positive', 'Risk-Accepted') THEN findings.triage_status
                    ELSE excluded.triage_status
                END""",
                (project_id, agent, title, category, severity, cvss_val, cvss_vector or "", cwe or "", owasp or "", asset, evidence, root_cause, remediation or "", confidence or "High", triage_status or "Verified", rule_id, qod_score, canonical_host, self.now()),
            )
            f_id_row = conn.execute(
                "SELECT id FROM findings WHERE project_id = ? AND title = ? AND asset = ? LIMIT 1",
                (project_id, title, asset),
            ).fetchone()
            return int(f_id_row["id"]) if f_id_row else 0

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
        with self._lock, self._get_conn(bump_rev=(agent == "DEADHAND-Intel")) as conn:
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
            if triage_status in {"Remediated", "False-Positive", "Risk-Accepted", "Verified", "Manual-Review"}:
                lc_st = (
                    "Remediated"
                    if triage_status == "Remediated"
                    else ("False-Positive" if triage_status == "False-Positive" else ("Risk-Accepted" if triage_status == "Risk-Accepted" else "Open"))
                )
                rem_ts = self.now() if lc_st == "Remediated" else ""
                conn.execute(
                    """
                    UPDATE finding_lifecycle SET
                        lifecycle_state = ?,
                        remediated_at = CASE WHEN ? != '' THEN ? ELSE '' END,
                        accepted_by = '', acceptance_reason = '', acceptance_expires_at = ''
                    WHERE finding_id = ?
                    """,
                    (lc_st, rem_ts, rem_ts, int(finding_id)),
                )

    @staticmethod
    def normalize_agent_tag(agent: str, category: str = "", asset: str = "") -> str:
        ag = (agent or "").strip()
        if not ag:
            return "DEADHAND-Web"
        if ag.startswith("DEADHAND-") and not ag.startswith(("DEADHAND-Agent", "DEADHAND-ACT_", "DEADHAND-ActiveWeb", "DEADHAND-SchemaIAM", "DEADHAND-TLS-Audit")):
            return ag
        if ag == "DEADHAND-ActiveWeb":
            return "DEADHAND-Web"
        if ag == "DEADHAND-SchemaIAM":
            return "DEADHAND-Schema"
        if ag == "DEADHAND-TLS-Audit":
            return "DEADHAND-Protocol"
        if ag.startswith("DEADHAND-ACT_"):
            return "DEADHAND-Recon" if "r1_" in (category or "") else "DEADHAND-Web"
        ag_u = ag.upper()
        cat_u = (category or "").upper()
        if "CICD" in ag_u or "CI/CD" in cat_u or "WORKFLOW" in cat_u:
            return "DEADHAND-CICD"
        if "AI-" in ag_u or "AI " in ag_u or "AI/" in cat_u or "LLM" in cat_u or "MCP" in cat_u:
            return "DEADHAND-AI-Security"
        if "IAC" in ag_u or "IAC" in cat_u or "CONTAINER" in cat_u:
            return "DEADHAND-IaC"
        if "SCA" in ag_u or "SCA" in cat_u or "SUPPLY" in cat_u:
            return "DEADHAND-SCA"
        if "SAST" in ag_u or "SAST" in cat_u:
            return "DEADHAND-SAST"
        if "SOCKET" in ag_u or "NETWORKAUDIT" in ag_u or "PROTOCOLAUDIT" in ag_u or "DATABASE" in cat_u or ":22" in (asset or ""):
            return "DEADHAND-Socket-NVT"
        if "TLS" in ag_u or "CACHE" in ag_u:
            return "DEADHAND-Protocol"
        if "CORS" in ag_u:
            return "DEADHAND-Origin"
        if "BOLA" in ag_u or "AUTHZ" in ag_u or "JWT" in ag_u:
            return "DEADHAND-Schema"
        if ag.startswith(("Agent-1", "DEADHAND-Agent1")):
            return "DEADHAND-Recon"
        return "DEADHAND-Web"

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
            if triage_status in {"Remediated", "False-Positive", "Risk-Accepted", "Verified", "Manual-Review"}:
                lc_st = (
                    "Remediated"
                    if triage_status == "Remediated"
                    else ("False-Positive" if triage_status == "False-Positive" else ("Risk-Accepted" if triage_status == "Risk-Accepted" else "Open"))
                )
                rem_ts = self.now() if lc_st == "Remediated" else ""
                conn.execute(
                    """
                    UPDATE finding_lifecycle SET
                        lifecycle_state = ?,
                        remediated_at = CASE WHEN ? != '' THEN ? ELSE '' END,
                        accepted_by = '', acceptance_reason = '', acceptance_expires_at = ''
                    WHERE finding_id = ?
                    """,
                    (lc_st, rem_ts, rem_ts, int(finding_id)),
                )

    _LEGACY_TASK_LOG_MIGRATIONS: dict[str, tuple[str, str]] = {
        "crtsh_builtin": ("deadhand_osint_mesh", "native:osint_mesh"),
        "subfinder": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "sublist3r": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "amass": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "assetfinder": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "chaos": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "findomain": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "dns_enum_builtin": ("deadhand_dns_permutation", "native:go_dns_permutation"),
        "gotator": ("deadhand_dns_permutation", "native:go_dns_permutation"),
        "dnsgen": ("deadhand_dns_permutation", "native:go_dns_permutation"),
        "dnsx": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "puredns": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "shuffledns": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "fierce": ("deadhand_dns_resolver", "native:go_recon_dns"),
        "dig": ("deadhand_dns_axfr_verifier", "native:go_dns_axfr"),
        "cero": ("deadhand_ct_san_correlator", "native:go_tls_san"),
        "whois": ("deadhand_asn_org_mapper", "native:go_asn_classifier"),
        "tls_inspector_builtin": ("deadhand_tls_asn_intel", "native:go_tls_posture"),
        "naabu": ("deadhand_epoll_portscan", "native:cpp_epoll_tcp"),
        "nmap": ("deadhand_proto_demux", "native:go_service_demux"),
        "mapcidr": ("deadhand_cidr_aggregator", "native:cidr_aggregate"),
        "netexec": ("deadhand_smb_ssh_wire", "native:go_smb_ssh_wire"),
        "nxc": ("deadhand_smb_ssh_wire", "native:go_smb_ssh_wire"),
        "kerbrute": ("deadhand_kerberos_kdc_wire", "native:go_kerberos_kdc"),
        "http_prober_builtin": ("deadhand_http_prober", "native:go_http_probe"),
        "httprobe": ("deadhand_http_prober", "native:go_http_probe"),
        "whatweb": ("deadhand_cpe_fingerprinter", "native:go_http_cpe_probe"),
        "httpx": ("deadhand_cpe_fingerprinter", "native:go_http_cpe_probe"),
        "wafw00f": ("deadhand_cdn_waf_classifier", "native:go_waf_classifier"),
        "katana": ("deadhand_http2_bfs", "native:go_http2_bfs"),
        "gospider": ("deadhand_http2_bfs", "native:go_http2_bfs"),
        "hakrawler": ("deadhand_http2_bfs", "native:go_http2_bfs"),
        "subjs": ("deadhand_js_ast_intel", "native:rust_js_deconstructor"),
        "js_intelligence_builtin": ("deadhand_js_ast_intel", "native:rust_js_deconstructor"),
        "wayback_builtin": ("deadhand_archive_cdx", "native:go_archive_cdx"),
        "gau": ("deadhand_archive_cdx", "native:go_archive_cdx"),
        "waybackurls": ("deadhand_archive_cdx", "native:go_archive_cdx"),
        "waymore": ("deadhand_archive_cdx", "native:go_archive_cdx"),
        "openapi_swagger_builtin": ("deadhand_openapi_schema", "native:go_openapi_schema"),
        "ffuf": ("deadhand_route_cataloger", "native:go_route_cataloger"),
        "gobuster": ("deadhand_route_cataloger", "native:go_route_cataloger"),
        "wfuzz": ("deadhand_route_cataloger", "native:go_route_cataloger"),
        "dirsearch": ("deadhand_config_artifact_verifier", "native:go_config_verifier"),
        "arjun": ("deadhand_param_miner", "native:go_param_bisect"),
        "dom_route_inspector": ("deadhand_dom_route_lexer", "native:rust_dom_route_lexer"),
        "rt_headless_v8": ("deadhand_dom_route_lexer", "native:rust_dom_route_lexer"),
        "s3scanner": ("deadhand_cloud_storage", "native:go_cloud_storage_acl"),
        "nuclei": ("deadhand_nvt_cluster", "native:go_nvt_cluster"),
        "dalfox": ("deadhand_reflection_ast", "native:go_reflection_ast"),
        "trufflehog": ("deadhand_secret_vault", "native:rust_secret_vault"),
        "gitleaks": ("deadhand_secret_vault", "native:rust_secret_vault"),
        "holehe": ("deadhand_contact_osint", "native:passive_contact_osint"),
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
            from core.native_bridge import fast_rust_canonicalize_finding, is_vendor_js_or_map_py
            cache_u_map: dict[str, str] = {}
            non_vendor_js_by_fname: dict[str, str] = {}
            for jr in conn.execute("SELECT js_url FROM js_assets WHERE project_id = ?", (project_id,)).fetchall():
                ju = str(jr["js_url"] or "").strip()
                if ju:
                    h20 = _hl_db.sha256(ju.encode("utf-8", errors="ignore")).hexdigest()[:20]
                    cache_u_map[f"u_{h20}.js"] = ju
                    cache_u_map[f"u_{h20}.cache"] = ju
                    cache_u_map[h20[:10]] = ju
                    if not is_vendor_js_or_map_py(ju):
                        j_fn = ju.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1].strip().lower()
                        if j_fn:
                            non_vendor_js_by_fname.setdefault(j_fn, ju)
            pt_rows_db = conn.execute("SELECT host, ip, port, source FROM ports WHERE project_id = ?", (project_id,)).fetchall()
            live_hp_set = {
                (str(pr["host"] or pr["ip"] or "").lower(), int(pr["port"] or 0))
                for pr in pt_rows_db
                if str(pr["source"] or "").lower() != "shodan_internetdb"
            }
            smap_urls_db = [
                str(sr["asset"] or "").strip()
                for sr in conn.execute(
                    "SELECT asset FROM findings WHERE project_id = ? AND lower(title) LIKE '%exposed javascript sourcemap%'",
                    (project_id,),
                ).fetchall()
                if str(sr["asset"] or "").strip().startswith(("http://", "https://"))
            ]
            f_rows = conn.execute(
                "SELECT id, agent, title, category, severity, cwe, asset, evidence, root_cause, cvss_score, confidence FROM findings WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            single_portal_cnt = sum(1 for r in f_rows if "authentication / login portal identified (" in str(r["title"] or "").lower())
            has_multi_portal = any("authentication / login portals identified (" in str(r["title"] or "").lower() for r in f_rows) or single_portal_cnt > 1
            has_tls_audit_expired = any(str(r["title"] or "").lower().startswith("expired ssl/tls certificate (") for r in f_rows)
            sem_groups: dict[tuple[str, str], list[tuple[int, int, float, int]]] = {}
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
                asset_norm_sl = asset.replace("\\", "/")
                if "/workspaces/sourcemaps/" in asset_norm_sl:
                    after_sm = asset_norm_sl.split("/workspaces/sourcemaps/", 1)[1]
                    rel_sm_full = after_sm.split("/", 1)[1] if "/" in after_sm else after_sm
                    rel_sm_file = rel_sm_full.split(":", 1)[0]
                    if is_vendor_js_or_map_py(rel_sm_file):
                        conn.execute("DELETE FROM findings WHERE id = ?", (fid,))
                        removed_findings += 1
                        continue
                    non_vend_maps = [mu for mu in smap_urls_db if not is_vendor_js_or_map_py(mu)]
                    base_sm_u = non_vend_maps[0] if non_vend_maps else (f"https://{pt_dom}/sourcemaps" if pt_dom else "sourcemap://reconstructed")
                    mapped_sm = f"{base_sm_u}#{rel_sm_full}"
                    bname_sm = rel_sm_file.rsplit("/", 1)[-1]
                    if bname_sm and bname_sm not in title:
                        title = f"{title} [{bname_sm}]"
                        tl = title.lower()
                    dup_sm = conn.execute(
                        "SELECT id FROM findings WHERE project_id = ? AND title = ? AND asset = ? AND id != ?",
                        (project_id, title, mapped_sm, fid),
                    ).fetchone()
                    if dup_sm:
                        conn.execute("DELETE FROM findings WHERE id = ?", (fid,))
                        removed_findings += 1
                        continue
                    conn.execute("UPDATE findings SET title = ?, asset = ? WHERE id = ?", (title, mapped_sm, fid))
                    asset = mapped_sm
                if not asset.endswith(".cache") and (re.match(r"^u_[0-9a-f]{16,}\.", asset) or re.match(r"^[0-9a-f]{10}_", asset) or "deadhand_js_cache" in asset):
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
                    new_rc = "DEADHAND Rust/C++17 CRC32 va struktura verifikatori tomonidan kodda tasdiqlangan maxfiy kalit aniqlandi."
                elif new_rc.startswith("Gitleaks tomonidan"):
                    new_rc = "DEADHAND Rust/C++17 entropiya va format auditori tomonidan manba kodida hardcoded kalit aniqlandi."
                new_conf = str(can.get("confidence") or conf_cur)
                qod_sc = int(can.get("qod_score") or 90)
                rule_id = str(can.get("rule_id") or "")
                can_host = str(can.get("canonical_host") or "")
                if ":" in asset and not asset.startswith("http") and "cpe:/a:" in ev_l and "QoD: 75%" in new_conf:
                    ah_p, ap_s = asset.rsplit(":", 1)
                    if ap_s.isdigit() and (ah_p.lower(), int(ap_s)) not in live_hp_set:
                        new_conf = "Manual-Review (QoD: 60% [Passive Shodan Cache])"
                        qod_sc = 60
                if new_t.lower().startswith("dom xss sink") and is_vendor_js_or_map_py(asset):
                    rhs_ev = new_ev.split(":", 1)[1].strip() if ":" in new_ev else new_ev.strip()
                    first_seg = rhs_ev.split("|", 1)[0].strip()
                    first_bname = (first_seg.split()[0] if first_seg else "").strip().lower()
                    mapped_js = non_vendor_js_by_fname.get(first_bname, "")
                    if mapped_js and mapped_js != asset:
                        asset = mapped_js
                        re_can = fast_rust_canonicalize_finding(
                            new_ag, new_t, cat, new_sev, new_cvss, new_cwe, asset, new_ev, new_rc, new_conf,
                        )
                        if re_can.get("canonical_host"):
                            can_host = str(re_can["canonical_host"])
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
                    "UPDATE findings SET agent = ?, title = ?, severity = ?, cvss_score = ?, cwe = ?, asset = ?, evidence = ?, root_cause = ?, confidence = ?, rule_id = ?, qod_score = ?, canonical_host = ? WHERE id = ?",
                    (new_ag, new_t, new_sev, new_cvss, new_cwe, asset, new_ev, new_rc, new_conf, rule_id, qod_sc, can_host, fid),
                )
                if rule_id.startswith("SEM_") and can_host:
                    new_t_low = new_t.lower()
                    conf_b = 1 if "[confirmed]" in new_t_low else 0
                    clus_b = 2 if (" hosts)" in new_t_low or "across " in new_t_low) else (1 if ("(" in new_t_low and ")" in new_t_low) else 0)
                    sem_groups.setdefault((can_host, rule_id), []).append((conf_b, clus_b, qod_sc, new_cvss, fid))
            for grp_items in sem_groups.values():
                if len(grp_items) > 1:
                    grp_items.sort(key=lambda x: (-x[0], -x[1], -x[2], -x[3], x[4]))
                    for _, _, _, _, dup_fid in grp_items[1:]:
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
                        import urllib.parse as _up_cf
                        dn_esc = dn_p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                        hs_p = None
                        for cand_hs in conn.execute(
                            "SELECT url, server, waf, headers_json FROM http_services WHERE project_id = ? AND status_code = 200 AND (url LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\')",
                            (project_id, f"https://{dn_esc}%", f"http://{dn_esc}%"),
                        ).fetchall():
                            if (_up_cf.urlsplit(str(cand_hs["url"] or "")).hostname or "").lower() == dn_p:
                                hs_p = cand_hs
                                break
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
                    ip0_fmt = f"[{ips_oh[0]}]" if (ips_oh and ":" in ips_oh[0] and not ips_oh[0].startswith("[")) else (ips_oh[0] if ips_oh else oh_host)
                    new_ot = f"Direct Origin Server IPs Confirmed ({len(ips_oh)} Nodes for {oh_host})"
                    new_oa = f"https://{ip0_fmt} (+{len(ips_oh) - 1} nodes, Host: {oh_host})"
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
                "UPDATE ports SET source = 'deadhand_socket' WHERE project_id = ? AND source IN ('nmap', 'naabu', 'nmap_deep_nse')",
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
                if tag_s.startswith(("Agent-1", "Agent-2", "Agent-3", "DEADHAND-Agent", "DEADHAND-ACT_", "DEADHAND-ActiveWeb", "DEADHAND-SchemaIAM", "DEADHAND-TLS-Audit")):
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
                if mig_spec or new_tool.startswith("deadhand_"):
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
                is_fuzz_src = e_src.startswith(("deadhand_route_", "deadhand_config_", "ffuf_ac_", "dirsearch_", "gobuster_", "wfuzz_"))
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
                    norm_ep_src = f"deadhand_route_{e_sc or e_src.rsplit('_', 1)[-1]}"
                elif e_src.startswith("dirsearch_"):
                    norm_ep_src = f"deadhand_config_{e_sc or e_src.rsplit('_', 1)[-1]}"
                elif e_src in ("katana_deep", "gospider"):
                    norm_ep_src = "deadhand_http2_bfs"
                elif e_src in ("arjun_param_miner", "deadhand_param_param_miner"):
                    norm_ep_src = "deadhand_param_miner"
                elif e_src.startswith("arjun_"):
                    norm_ep_src = f"deadhand_param_{e_src.removeprefix('arjun_')}"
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
            if not self._is_memory:
                rconn.execute("BEGIN DEFERRED")
            try:
                proj = rconn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
                domains = [dict(r) for r in rconn.execute("SELECT * FROM domains WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()]
                ports = [dict(r) for r in rconn.execute("SELECT * FROM ports WHERE project_id = ? ORDER BY port ASC", (project_id,)).fetchall()]
                http_svcs = [dict(r) for r in rconn.execute("SELECT * FROM http_services WHERE project_id = ? ORDER BY priority_score DESC, id DESC", (project_id,)).fetchall()]
                endpoints = [dict(r) for r in rconn.execute("SELECT * FROM endpoints WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()]
                js_assets = [dict(r) for r in rconn.execute("SELECT * FROM js_assets WHERE project_id = ? ORDER BY id DESC", (project_id,)).fetchall()]
                findings = [dict(r) for r in rconn.execute("SELECT * FROM findings WHERE project_id = ? ORDER BY cvss_score DESC, id DESC", (project_id,)).fetchall()]
                chains = [dict(r) for r in rconn.execute("SELECT * FROM bug_chains WHERE project_id = ? ORDER BY cvss_score DESC", (project_id,)).fetchall()]
                logs = [dict(r) for r in rconn.execute("SELECT * FROM task_logs WHERE project_id = ? ORDER BY id DESC LIMIT 250", (project_id,)).fetchall()]
            finally:
                if not self._is_memory:
                    with contextlib.suppress(Exception):
                        rconn.rollback()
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
        with self._lock, self._get_conn() as conn:
            prev = conn.execute(
                "SELECT inventory_sha256 FROM fleet_agents WHERE agent_id = ?",
                (aid,),
            ).fetchone()
            changed = prev is None or str(prev[0] or "").strip().lower() != in_sha
            conn.execute(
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

    @classmethod
    def from_dsn(
        cls,
        dsn_or_path: str | Path | None = None,
        *,
        allow_ephemeral_fallback: bool = False,
        pg_root_ca_pem: str = "",
    ) -> "DatabaseManager":
        raw = str(dsn_or_path or "").strip()
        if not raw or raw == ":memory:":
            return cls(":memory:" if raw == ":memory:" else None)
        raw_low = raw.lower()
        if raw_low.startswith("sqlite:///"):
            tail = urllib.parse.unquote(raw[len("sqlite:///") :].split("?", 1)[0])
            return cls(":memory:" if tail in ("", ":memory:") else tail)
        if raw_low.startswith("sqlite://"):
            tail = urllib.parse.unquote(raw[len("sqlite://") :].split("?", 1)[0])
            return cls(":memory:" if tail in ("", ":memory:") else tail)
        if raw_low.startswith(("postgresql://", "postgres://")):
            from core.native_bridge import fast_go_postgres_wire_rpc
            pg_ping = fast_go_postgres_wire_rpc(
                {
                    "action": "ping_and_init",
                    "dsn": raw,
                    "root_ca_pem": str(pg_root_ca_pem or ""),
                    "connect_timeout_ms": 800,
                }
            )
            if pg_ping.get("ok"):
                inst = cls(":memory:")
                inst.postgres_dsn = raw
                inst.postgres_root_ca_pem = str(pg_root_ca_pem or "")
                inst.postgres_wire_meta = dict(pg_ping)
                inst._hydrate_from_postgres_ha()
                return inst
            if allow_ephemeral_fallback:
                inst = cls(":memory:")
                inst.postgres_dsn = raw
                return inst
            raise RuntimeError(
                f"PostgreSQL v3 wire connection failed ({pg_ping.get('error', 'unreachable')}); "
                "refusing silent in-memory fallback to prevent scan data loss. "
                "Use a reachable postgresql:// v3 HA endpoint or persistent sqlite:////abs/path/to/deadhand_state.db."
            )
        if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", raw):
            raise RuntimeError(
                "Unsupported database DSN scheme in sovereign SQLite WAL runtime; "
                "use sqlite:////abs/path/to/deadhand_state.db or --db /path/to/deadhand_state.db."
            )
        return cls(raw)

    def pg_try_advisory_lock(self, lock_key: int) -> bool:
        if not self.postgres_dsn or not self.postgres_wire_meta.get("ok"):
            raise RuntimeError("PostgreSQL v3 wire session is not active on this DatabaseManager.")
        from core.native_bridge import fast_go_postgres_wire_rpc
        rep = fast_go_postgres_wire_rpc(
            {
                "action": "advisory_lock",
                "dsn": self.postgres_dsn,
                "root_ca_pem": self.postgres_root_ca_pem,
                "advisory_lock_key": int(lock_key),
            }
        )
        return bool(rep.get("ok") and rep.get("lock_acquired"))

    def pg_advisory_unlock(self, lock_key: int) -> bool:
        if not self.postgres_dsn or not self.postgres_wire_meta.get("ok"):
            raise RuntimeError("PostgreSQL v3 wire session is not active on this DatabaseManager.")
        from core.native_bridge import fast_go_postgres_wire_rpc
        rep = fast_go_postgres_wire_rpc(
            {
                "action": "advisory_unlock",
                "dsn": self.postgres_dsn,
                "root_ca_pem": self.postgres_root_ca_pem,
                "advisory_lock_key": int(lock_key),
            }
        )
        return bool(rep.get("ok"))

    def sync_project_bundle_to_postgres(self, project_id: int) -> dict:
        if not self.postgres_dsn or not self.postgres_wire_meta.get("ok"):
            raise RuntimeError("PostgreSQL v3 wire session is not active on this DatabaseManager.")
        from core.native_bridge import fast_go_postgres_wire_rpc
        bnd = self.get_project_bundle(int(project_id))
        proj = bnd.get("project") or {}
        if not proj:
            return {"ok": False, "error": "project_not_found"}
        with self._lock:
            self._flush_dirty_tables_to_postgres_ha()
        raw_b = json.dumps(bnd, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return fast_go_postgres_wire_rpc(
            {
                "action": "upsert_state_batch",
                "dsn": self.postgres_dsn,
                "root_ca_pem": self.postgres_root_ca_pem,
                "state_rows": [
                    {
                        "row_key": f"bundle:{int(project_id)}",
                        "payload_b64": base64.b64encode(raw_b).decode("ascii"),
                    }
                ],
            }
        )

    def load_project_bundle_from_postgres(self, project_id: int) -> dict:
        if not self.postgres_dsn or not self.postgres_wire_meta.get("ok"):
            raise RuntimeError("PostgreSQL v3 wire session is not active on this DatabaseManager.")
        from core.native_bridge import fast_go_postgres_wire_rpc
        rep = fast_go_postgres_wire_rpc(
            {
                "action": "load_all_state",
                "dsn": self.postgres_dsn,
                "root_ca_pem": self.postgres_root_ca_pem,
            }
        )
        if not rep.get("ok"):
            return {}
        target_key = f"bundle:{int(project_id)}"
        for sr in (rep.get("state_rows") or []):
            if isinstance(sr, dict) and sr.get("row_key") == target_key and sr.get("payload_b64"):
                loaded = json.loads(base64.b64decode(str(sr["payload_b64"]).encode("ascii")).decode("utf-8"))
                return loaded if isinstance(loaded, dict) else {}
        self._hydrate_from_postgres_ha()
        return self.get_project_bundle(int(project_id))

    def export_control_plane_state(self) -> dict:
        projects = self.get_projects()
        all_findings: list[dict] = []
        agg_open = 0
        agg_rem = 0
        agg_risk = 0
        agg_exp = 0
        agg_breach = 0
        mttr_vals: list[float] = []
        for pr in projects:
            pid = int(pr["id"])
            sla = self.evaluate_project_sla_and_mttr(pid)
            agg_open += int(sla.get("total_open") or 0)
            agg_rem += int(sla.get("remediated_count") or 0)
            agg_risk += int(sla.get("active_risk_accepted") or 0)
            agg_exp += int(sla.get("expired_reactivations") or 0)
            agg_breach += int(sla.get("sla_breached_count") or 0)
            if float(sla.get("mttr_hours") or 0.0) > 0:
                mttr_vals.append(float(sla["mttr_hours"]))
        denom = max(1, agg_open + agg_rem)
        comp_pct = round(max(0.0, 100.0 * (1.0 - (agg_breach / float(denom)))), 2) if (agg_open + agg_rem) > 0 else 100.0
        avg_mttr = round(sum(mttr_vals) / len(mttr_vals), 2) if mttr_vals else 0.0
        with self._read_scope() as rconn:
            lc_map = {
                (int(lr["project_id"]), int(lr["finding_id"])): dict(lr)
                for lr in rconn.execute("SELECT * FROM finding_lifecycle").fetchall()
            }
            for r in rconn.execute("SELECT * FROM findings ORDER BY cvss_score DESC, id DESC").fetchall():
                fc = dict(r)
                fc["finding_key"] = f"proj:{fc['project_id']}:finding:{fc['id']}"
                lc = lc_map.get((int(fc["project_id"]), int(fc["id"])))
                if lc:
                    fc["lifecycle_state"] = str(lc.get("lifecycle_state") or "")
                    fc["remediated_at"] = str(lc.get("remediated_at") or "")
                    fc["accepted_by"] = str(lc.get("accepted_by") or "")
                    fc["acceptance_reason"] = str(lc.get("acceptance_reason") or "")
                    fc["acceptance_expires_at"] = str(lc.get("acceptance_expires_at") or "")
                all_findings.append(fc)
            p_rows = [
                {
                    "username": str(r["username"]),
                    "role": str(r["role"]),
                    "password_hash": str(r["password_hash"] or ""),
                }
                for r in rconn.execute(
                    "SELECT username, role, password_hash FROM rbac_principals WHERE status = 'ACTIVE' ORDER BY username ASC"
                ).fetchall()
            ]
            a_rows = [
                {
                    "seq": int(r["seq"]),
                    "timestamp": str(r["timestamp"]),
                    "actor": str(r["actor"]),
                    "role": str(r["role"]),
                    "action": str(r["action"]),
                    "target": str(r["target"]),
                    "prev_hash": str(r["prev_hash"]),
                    "entry_hash": str(r["entry_hash"]),
                }
                for r in rconn.execute("SELECT * FROM audit_trail ORDER BY seq ASC").fetchall()
            ]
        return {
            "principals": p_rows,
            "audit_log": a_rows,
            "projects": projects,
            "findings": all_findings,
            "sla_metrics": {
                "total_open": agg_open,
                "remediated_count": agg_rem,
                "active_risk_accepted": agg_risk,
                "expired_reactivations": agg_exp,
                "sla_breached_count": agg_breach,
                "sla_compliance_pct": comp_pct,
                "mttr_hours": avg_mttr,
            },
        }

    def sync_control_plane_state(self, state_obj: dict, *, hmac_key: str = "") -> dict:
        if not isinstance(state_obj, dict):
            return {"synced_principals": 0, "synced_findings": 0, "synced_audits": 0}
        now_s = self.now()
        n_pr = 0
        n_fn = 0
        n_au = 0
        hmac_key_b = str(hmac_key or "").encode("utf-8")
        distinct_pids = {
            int((f or {}).get("project_id") or 0)
            for f in (state_obj.get("findings") or [])
            if int((f or {}).get("project_id") or 0) > 0
        }
        for pid_seed in sorted(distinct_pids):
            self.sync_project_finding_lifecycles(pid_seed, now_ts=now_s)
        state_map = {
            "Open": ("Verified", "Open"),
            "In-Progress": ("Verified", "In-Progress"),
            "Verified": ("Verified", "Open"),
            "Manual-Review": ("Manual-Review", "Open"),
            "Remediated": ("Remediated", "Remediated"),
            "Risk-Accepted": ("Risk-Accepted", "Risk-Accepted"),
            "False-Positive": ("False-Positive", "False-Positive"),
        }
        with self._get_conn(bump_rev=True):
            for pr in state_obj.get("principals") or []:
                u = str((pr or {}).get("username") or "").strip()
                r = str((pr or {}).get("role") or "").strip()
                pw = str((pr or {}).get("password_hash") or "").strip()
                if (
                    not u
                    or len(u) > 128
                    or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "|" for ch in u)
                    or r not in {"OrgAdmin", "SecOpsEngineer", "ComplianceAuditor", "ExecutiveReadOnly"}
                ):
                    continue
                if pw and not _is_valid_pbkdf2_hash(pw):
                    continue
                self._conn.execute(
                    """
                    INSERT INTO rbac_principals (principal_id, username, role, password_hash, oidc_subject, status, created_at)
                    VALUES (?, ?, ?, ?, '', 'ACTIVE', ?)
                    ON CONFLICT(username) DO UPDATE SET
                        role = excluded.role,
                        password_hash = CASE WHEN excluded.password_hash != '' THEN excluded.password_hash ELSE rbac_principals.password_hash END,
                        status = 'ACTIVE'
                    """,
                    ("pr_" + secrets.token_hex(8), u, r, pw, now_s),
                )
                n_pr += 1
            for f in state_obj.get("findings") or []:
                fid = int((f or {}).get("id") or 0)
                pid = int((f or {}).get("project_id") or 0)
                lc_in = str((f or {}).get("lifecycle_state") or "").strip()
                tr_in = str((f or {}).get("triage_status") or "").strip()
                if lc_in in ("In-Progress", "Remediated", "Risk-Accepted", "False-Positive"):
                    raw_st = lc_in
                else:
                    raw_st = tr_in or lc_in
                if fid <= 0 or pid <= 0 or raw_st not in state_map:
                    continue
                tst, lc_st = state_map[raw_st]
                rem_at = ""
                acc_by = ""
                acc_rsn = ""
                acc_exp = ""
                if lc_st == "Remediated":
                    rem_at = str((f or {}).get("remediated_at") or "").strip() or now_s
                elif lc_st == "Risk-Accepted":
                    acc_by = str((f or {}).get("accepted_by") or "SecOps").strip()
                    acc_rsn = str((f or {}).get("acceptance_reason") or "").strip()
                    acc_exp = str((f or {}).get("acceptance_expires_at") or "").strip()
                    if len(acc_rsn) < 12 or not acc_exp or _parse_strict_ts(acc_exp) is None:
                        continue
                self._conn.execute("UPDATE findings SET triage_status = ? WHERE id = ? AND project_id = ?", (tst, fid, pid))
                self._conn.execute(
                    """
                    UPDATE finding_lifecycle SET
                        lifecycle_state = ?,
                        remediated_at = CASE WHEN ? != '' THEN ? WHEN ? != 'Remediated' THEN '' ELSE remediated_at END,
                        accepted_by = ?,
                        acceptance_reason = ?,
                        acceptance_expires_at = ?,
                        last_seen_at = ?
                    WHERE finding_key = ?
                    """,
                    (lc_st, rem_at, rem_at, lc_st, acc_by, acc_rsn, acc_exp, now_s, f"{pid}:{fid}"),
                )
                n_fn += 1
            last_au = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_trail ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            cur_seq = int(last_au["seq"]) if last_au else 0
            cur_prev_h = str(last_au["entry_hash"]) if last_au else AUDIT_CHAIN_GENESIS
            incoming_au = sorted(
                [ae for ae in (state_obj.get("audit_log") or []) if isinstance(ae, dict) and int(ae.get("seq") or 0) > cur_seq],
                key=lambda x: int(x.get("seq") or 0),
            )
            for ae in incoming_au:
                sq = int(ae.get("seq") or 0)
                prev_in = str(ae.get("prev_hash") or "")
                ent_in = str(ae.get("entry_hash") or "").strip().lower()
                if sq != cur_seq + 1 or prev_in != cur_prev_h or len(ent_in) != 64:
                    break
                if any(c not in "0123456789abcdef" for c in ent_in):
                    break
                ts_a = str(ae.get("timestamp") or now_s)
                act_a = str(ae.get("actor") or "system")
                rol_a = str(ae.get("role") or "OrgAdmin")
                acn_a = str(ae.get("action") or "EVENT")
                tgt_a = str(ae.get("target") or "")
                if any(
                    any((ch in "|\r\n" or ord(ch) < 0x20 or ord(ch) == 0x7F) for ch in fld)
                    for fld in (ts_a, act_a, rol_a, acn_a, tgt_a)
                ):
                    break
                if hmac_key_b:
                    exp_msg = f"{sq}|{ts_a}|{act_a}|{rol_a}|{acn_a}|{tgt_a}|{prev_in}".encode("utf-8")
                    exp_hmac = hmac.new(hmac_key_b, exp_msg, hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(ent_in, exp_hmac):
                        break
                self._conn.execute(
                    """
                    INSERT INTO audit_trail (seq, timestamp, actor, role, action, target, prev_hash, entry_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (sq, ts_a, act_a, rol_a, acn_a, tgt_a, prev_in, ent_in),
                )
                cur_seq = sq
                cur_prev_h = ent_in
                n_au += 1
        return {"synced_principals": n_pr, "synced_findings": n_fn, "synced_audits": n_au}

    def create_rbac_principal(
        self,
        username: str,
        role: str,
        password: str = "",
        *,
        oidc_subject: str = "",
    ) -> str:
        valid_roles = {"OrgAdmin", "SecOpsEngineer", "ComplianceAuditor", "ExecutiveReadOnly"}
        u_clean = str(username or "").strip()
        r_clean = str(role or "").strip()
        if (
            not u_clean
            or len(u_clean) > 128
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "|" for ch in u_clean)
            or r_clean not in valid_roles
        ):
            return ""
        pw_hash = hash_pbkdf2_password(password) if password else ""
        if password and not pw_hash:
            return ""
        pid = "pr_" + secrets.token_hex(8)
        now_s = self.now()
        with self._get_conn(bump_rev=False):
            self._conn.execute(
                """
                INSERT INTO rbac_principals (principal_id, username, role, password_hash, oidc_subject, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
                ON CONFLICT(username) DO UPDATE SET
                    role = excluded.role,
                    password_hash = CASE WHEN excluded.password_hash != '' THEN excluded.password_hash ELSE rbac_principals.password_hash END,
                    oidc_subject = CASE WHEN excluded.oidc_subject != '' THEN excluded.oidc_subject ELSE rbac_principals.oidc_subject END,
                    status = 'ACTIVE'
                """,
                (pid, u_clean, r_clean, pw_hash, str(oidc_subject or ""), now_s),
            )
        row = self.get_rbac_principal(u_clean)
        return str((row or {}).get("principal_id") or pid)

    def get_rbac_principal(self, username: str) -> dict | None:
        u_clean = str(username or "").strip()
        if not u_clean:
            return None
        with self._read_scope() as rconn:
            row = rconn.execute(
                "SELECT * FROM rbac_principals WHERE username = ?",
                (u_clean,),
            ).fetchone()
            return dict(row) if row else None

    def list_rbac_principals(self) -> list[dict]:
        with self._read_scope() as rconn:
            rows = rconn.execute(
                "SELECT principal_id, username, role, oidc_subject, status, created_at FROM rbac_principals ORDER BY username ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def authenticate_rbac_principal(self, username: str, password: str) -> dict | None:
        rec = self.get_rbac_principal(username)
        if not rec or rec.get("status") != "ACTIVE":
            return None
        if not verify_pbkdf2_password(password, str(rec.get("password_hash") or "")):
            return None
        return {k: v for k, v in rec.items() if k != "password_hash"}

    def append_audit_event(
        self,
        actor: str,
        role: str,
        action: str,
        target: str,
        hmac_key: str,
        *,
        now_ts: str | None = None,
    ) -> dict:
        key_b = str(hmac_key or "").encode("utf-8")
        if not key_b:
            raise ValueError("audit hmac_key required")
        def _clean_au_field(v: object, dflt: str) -> str:
            raw_s = str(v or dflt).replace("|", "/")
            cleaned = "".join(" " if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in raw_s).strip()
            return cleaned or dflt

        ts = _clean_au_field(now_ts or self.now(), self.now())
        act_s = _clean_au_field(actor, "system")
        rol_s = _clean_au_field(role, "system")
        acn_s = _clean_au_field(action, "EVENT")
        tgt_s = _clean_au_field(target, "-")
        with self._get_conn(bump_rev=False):
            last = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_trail ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = (int(last[0]) + 1) if last else 1
            prev_h = str(last[1]) if last else AUDIT_CHAIN_GENESIS
            msg = f"{next_seq}|{ts}|{act_s}|{rol_s}|{acn_s}|{tgt_s}|{prev_h}".encode("utf-8")
            entry_h = hmac.new(key_b, msg, hashlib.sha256).hexdigest()
            self._conn.execute(
                """
                INSERT INTO audit_trail (seq, timestamp, actor, role, action, target, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, ts, act_s, rol_s, acn_s, tgt_s, prev_h, entry_h),
            )
        return {
            "seq": next_seq,
            "timestamp": ts,
            "actor": act_s,
            "role": rol_s,
            "action": acn_s,
            "target": tgt_s,
            "prev_hash": prev_h,
            "entry_hash": entry_h,
        }

    def verify_audit_trail_integrity(self, hmac_key: str) -> dict:
        key_b = str(hmac_key or "").encode("utf-8")
        if not key_b:
            return {"valid": False, "checked": 0, "broken_seq": 0, "reason": "empty_hmac_key"}
        with self._read_scope() as rconn:
            rows = rconn.execute("SELECT * FROM audit_trail ORDER BY seq ASC").fetchall()
        exp_prev = AUDIT_CHAIN_GENESIS
        for idx, r in enumerate(rows):
            exp_seq = idx + 1
            seq = int(r["seq"])
            if seq != exp_seq:
                return {"valid": False, "checked": idx, "broken_seq": exp_seq, "reason": "non_contiguous_sequence"}
            if str(r["prev_hash"]) != exp_prev:
                return {"valid": False, "checked": idx, "broken_seq": seq, "reason": "prev_hash_chain_break"}
            msg = f"{seq}|{r['timestamp']}|{r['actor']}|{r['role']}|{r['action']}|{r['target']}|{r['prev_hash']}".encode("utf-8")
            comp = hmac.new(key_b, msg, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(r["entry_hash"]).lower(), comp):
                return {"valid": False, "checked": idx, "broken_seq": seq, "reason": "entry_hmac_mismatch"}
            exp_prev = comp
        return {"valid": True, "checked": len(rows), "broken_seq": 0, "reason": "OK"}

    def sync_project_finding_lifecycles(self, project_id: int, *, now_ts: str | None = None) -> int:
        ts_str = str(now_ts or self.now())
        base_dt = _parse_ts(ts_str)
        synced = 0
        with self._get_conn(bump_rev=False):
            self._conn.execute(
                "DELETE FROM finding_lifecycle WHERE project_id = ? AND finding_id NOT IN (SELECT id FROM findings WHERE project_id = ?)",
                (int(project_id), int(project_id)),
            )
            f_rows = self._conn.execute(
                "SELECT id, title, severity, asset, evidence, triage_status FROM findings WHERE project_id = ?",
                (int(project_id),),
            ).fetchall()
            for fr in f_rows:
                fid = int(fr["id"])
                fkey = f"{int(project_id)}:{fid}"
                sev = str(fr["severity"] or "Medium")
                blob = f"{fr['title']} {fr['evidence']}"
                is_kev = 1 if ("[CISA-KEV" in blob or "CISA KEV" in blob) else 0
                sla_h = _sla_hours_for_finding(sev, bool(is_kev))
                due_s = _fmt_ts(base_dt + timedelta(hours=sla_h))
                triage_st = str(fr["triage_status"] or "Verified")
                if triage_st == "Remediated":
                    init_state = "Remediated"
                elif triage_st == "False-Positive":
                    init_state = "False-Positive"
                elif triage_st == "Risk-Accepted":
                    init_state = "Risk-Accepted"
                else:
                    init_state = "Open"
                rem_at = ts_str if init_state == "Remediated" else ""
                self._conn.execute(
                    """
                    INSERT INTO finding_lifecycle (
                        finding_key, project_id, finding_id, severity, is_kev, lifecycle_state,
                        owner_team, first_seen_at, last_seen_at, sla_due_at, remediated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'SecOps', ?, ?, ?, ?)
                    ON CONFLICT(finding_key) DO UPDATE SET
                        severity = excluded.severity,
                        is_kev = excluded.is_kev,
                        last_seen_at = excluded.last_seen_at,
                        lifecycle_state = CASE
                            WHEN excluded.lifecycle_state IN ('False-Positive', 'Remediated') THEN excluded.lifecycle_state
                            ELSE finding_lifecycle.lifecycle_state
                        END
                    """,
                    (fkey, int(project_id), fid, sev, is_kev, init_state, ts_str, ts_str, due_s, rem_at),
                )
                synced += 1
        return synced

    def transition_finding_lifecycle(
        self,
        project_id: int,
        finding_id: int,
        new_state: str,
        *,
        actor: str = "SecOps",
        reason: str = "",
        expires_at: str = "",
        owner_team: str = "",
        now_ts: str | None = None,
    ) -> bool:
        allowed = {"Open", "In-Progress", "Remediated", "Risk-Accepted"}
        st_clean = str(new_state or "").strip()
        if st_clean not in allowed:
            return False
        ts_str = str(now_ts or self.now())
        if st_clean == "Risk-Accepted":
            if (
                len(str(reason or "").strip()) < 12
                or not str(expires_at or "").strip()
                or _parse_strict_ts(str(expires_at or "").strip()) is None
            ):
                raise ValueError("Risk-Accepted requires reason (>=12 chars) and valid ISO expires_at timestamp")
        self.sync_project_finding_lifecycles(project_id, now_ts=ts_str)
        fkey = f"{int(project_id)}:{int(finding_id)}"
        with self._get_conn():
            rem_at = ts_str if st_clean == "Remediated" else ""
            acc_by = str(actor or "SecOps").strip() if st_clean == "Risk-Accepted" else ""
            acc_rsn = str(reason or "").strip() if st_clean == "Risk-Accepted" else ""
            acc_exp = str(expires_at or "").strip() if st_clean == "Risk-Accepted" else ""
            self._conn.execute(
                """
                UPDATE finding_lifecycle SET
                    lifecycle_state = ?,
                    remediated_at = CASE WHEN ? != '' THEN ? ELSE '' END,
                    accepted_by = ?,
                    acceptance_reason = ?,
                    acceptance_expires_at = ?,
                    owner_team = CASE WHEN ? != '' THEN ? ELSE owner_team END,
                    last_seen_at = ?
                WHERE finding_key = ?
                """,
                (st_clean, rem_at, rem_at, acc_by, acc_rsn, acc_exp, owner_team, owner_team, ts_str, fkey),
            )
            triage_map = {
                "Remediated": "Remediated",
                "Risk-Accepted": "Risk-Accepted",
                "Open": "Verified",
                "In-Progress": "Verified",
            }
            self._conn.execute(
                "UPDATE findings SET triage_status = ? WHERE id = ? AND project_id = ?",
                (triage_map[st_clean], int(finding_id), int(project_id)),
            )
        return True

    def evaluate_project_sla_and_mttr(self, project_id: int, *, now_ts: str | None = None) -> dict:
        ts_str = str(now_ts or self.now())
        now_dt = _parse_ts(ts_str)
        self.sync_project_finding_lifecycles(project_id, now_ts=ts_str)
        expired_reactivations = 0
        with self._get_conn():
            exp_rows = self._conn.execute(
                """
                SELECT finding_key, finding_id, acceptance_expires_at
                FROM finding_lifecycle
                WHERE project_id = ? AND lifecycle_state = 'Risk-Accepted' AND acceptance_expires_at != ''
                """,
                (int(project_id),),
            ).fetchall()
            for er in exp_rows:
                if _parse_ts(str(er["acceptance_expires_at"])) <= now_dt:
                    expired_reactivations += 1
                    self._conn.execute(
                        """
                        UPDATE finding_lifecycle
                        SET lifecycle_state = 'Open', accepted_by = '', acceptance_reason = '', acceptance_expires_at = ''
                        WHERE finding_key = ?
                        """,
                        (str(er["finding_key"]),),
                    )
                    self._conn.execute(
                        "UPDATE findings SET triage_status = 'Verified' WHERE id = ? AND project_id = ?",
                        (int(er["finding_id"]), int(project_id)),
                    )

        with self._read_scope() as rconn:
            rows = rconn.execute(
                "SELECT * FROM finding_lifecycle WHERE project_id = ? ORDER BY finding_id ASC",
                (int(project_id),),
            ).fetchall()
        total_open = 0
        remediated_cnt = 0
        active_accepted = 0
        breached = 0
        due_soon = 0
        mttr_samples: list[float] = []
        for r in rows:
            st = str(r["lifecycle_state"] or "Open")
            if st == "Remediated":
                remediated_cnt += 1
                if r["remediated_at"] and r["first_seen_at"]:
                    hrs = max(0.0, (_parse_ts(str(r["remediated_at"])) - _parse_ts(str(r["first_seen_at"]))).total_seconds() / 3600.0)
                    mttr_samples.append(hrs)
            elif st == "Risk-Accepted":
                active_accepted += 1
            elif st == "False-Positive":
                continue
            else:
                total_open += 1
                due_dt = _parse_ts(str(r["sla_due_at"]))
                rem_h = (due_dt - now_dt).total_seconds() / 3600.0
                if rem_h < 0.0:
                    breached += 1
                elif rem_h <= 48.0:
                    due_soon += 1
        denom = total_open + remediated_cnt
        comp_pct = round(((denom - breached) / denom) * 100.0, 2) if denom > 0 else 100.0
        mttr_h = round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else 0.0
        return {
            "project_id": int(project_id),
            "evaluated_at": ts_str,
            "total_open": total_open,
            "remediated_count": remediated_cnt,
            "active_risk_accepted": active_accepted,
            "expired_reactivations": expired_reactivations,
            "sla_breached_count": breached,
            "sla_due_soon_count": due_soon,
            "sla_compliance_pct": comp_pct,
            "mttr_hours": mttr_h,
        }

    def upsert_scan_schedule(
        self,
        project_id: int,
        cron_expr: str,
        *,
        scan_profile: str = "external_easm",
        auto_verify_fix: bool = True,
        blackout_windows: list[dict] | str | None = None,
        created_by: str = "OrgAdmin",
        now_ts: str | None = None,
    ) -> int:
        ts_str = str(now_ts or self.now())
        next_s = compute_next_cron_run(cron_expr, ts_str)
        if isinstance(blackout_windows, str):
            bw_json = blackout_windows.strip() or "[]"
        elif isinstance(blackout_windows, list):
            bw_json = json.dumps(blackout_windows, ensure_ascii=False)
        else:
            bw_json = "[]"
        with self._get_conn(bump_rev=False):
            cur = self._conn.execute(
                """
                INSERT INTO scan_schedules (
                    project_id, cron_expr, scan_profile, auto_verify_fix, enabled,
                    blackout_windows_json, last_run_at, next_run_at, created_by, created_at
                ) VALUES (?, ?, ?, ?, 1, ?, '', ?, ?, ?)
                """,
                (int(project_id), str(cron_expr).strip(), str(scan_profile), 1 if auto_verify_fix else 0, bw_json, next_s, str(created_by), ts_str),
            )
            return int(cur.lastrowid or 0)

    def evaluate_blackout_and_checkpoint_pause(
        self,
        project_id: int,
        blackout_windows: list[dict] | str | None = None,
        *,
        eval_timestamp_rfc3339: str = "",
    ) -> dict:
        from core.native_bridge import fast_go_eval_scan_window
        rules: list[dict] = []
        if isinstance(blackout_windows, list):
            rules = list(blackout_windows)
        elif isinstance(blackout_windows, str) and blackout_windows.strip():
            rules = json.loads(blackout_windows)
        else:
            with self._read_scope() as rconn:
                rows = rconn.execute(
                    "SELECT blackout_windows_json FROM scan_schedules WHERE project_id = ? AND enabled = 1",
                    (int(project_id),),
                ).fetchall()
                for r in rows:
                    parsed = json.loads(str(r["blackout_windows_json"] or "[]"))
                    if isinstance(parsed, list):
                        rules.extend(parsed)
        rep = fast_go_eval_scan_window(
            {"eval_timestamp_rfc3339": str(eval_timestamp_rfc3339 or ""), "blackout_windows": rules}
        )
        if rep.get("ok") and rep.get("in_blackout"):
            self.pause_project_scan(int(project_id), current_phase="blackout_window_freeze")
            rep["project_status"] = "PAUSED"
        return rep

    def get_due_scan_schedules(self, *, now_ts: str | None = None) -> list[dict]:
        ts_str = str(now_ts or self.now())
        with self._read_scope() as rconn:
            rows = rconn.execute(
                "SELECT * FROM scan_schedules WHERE enabled = 1 AND next_run_at <= ? ORDER BY next_run_at ASC",
                (ts_str,),
            ).fetchall()
            return [dict(r) for r in rows]

    def store_vault_credential(
        self,
        vault_id: str,
        protocol: str,
        allowed_scope: str,
        master_secret: str,
        secret_payload: dict[str, str],
        *,
        label: str = "",
        created_by: str = "OrgAdmin",
    ) -> bool:
        from core.native_bridge import fast_go_seal_credential_vault

        vid = str(vault_id or "").strip()
        proto = str(protocol or "").strip().lower()
        scope = str(allowed_scope or "").strip().lower()
        if not vid or not proto or not scope or len(str(master_secret or "")) < 12 or not secret_payload:
            return False
        sealed = fast_go_seal_credential_vault(vid, proto, scope, master_secret, secret_payload)
        tok = str(sealed.get("envelope_token") or "")
        if not sealed.get("ok") or not tok.startswith("spvault1$"):
            return False
        with self._get_conn(bump_rev=False) as conn:
            conn.execute(
                """
                INSERT INTO credential_vault (vault_id, label, protocol, allowed_scope, envelope_token, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(vault_id) DO UPDATE SET
                    label = excluded.label,
                    protocol = excluded.protocol,
                    allowed_scope = excluded.allowed_scope,
                    envelope_token = excluded.envelope_token,
                    created_by = excluded.created_by
                """,
                (vid, str(label or vid).strip(), proto, scope, tok, str(created_by or "OrgAdmin"), self.now()),
            )
        return True

    def unseal_vault_credential(
        self,
        vault_id: str,
        protocol: str,
        target_scope: str,
        master_secret: str,
    ) -> dict[str, str] | None:
        from core.native_bridge import fast_go_unseal_credential_vault

        vid = str(vault_id or "").strip()
        proto = str(protocol or "").strip().lower()
        scope = str(target_scope or "").strip().lower()
        if not vid or not proto or not scope:
            return None
        with self._read_scope() as rconn:
            row = rconn.execute(
                "SELECT vault_id, protocol, allowed_scope, envelope_token FROM credential_vault WHERE vault_id = ?",
                (vid,),
            ).fetchone()
        if row is None:
            return None
        res = fast_go_unseal_credential_vault(vid, proto, scope, master_secret, str(row["envelope_token"] or ""))
        if not res.get("ok") or not isinstance(res.get("secret_payload"), dict):
            return None
        return {str(k): str(v) for k, v in res["secret_payload"].items()}

    def list_vault_credentials(self) -> list[dict]:
        with self._read_scope() as rconn:
            rows = rconn.execute(
                "SELECT vault_id, label, protocol, allowed_scope, created_by, created_at FROM credential_vault ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_enterprise_assets_cmdb(self, project_id: int | None = None) -> list[dict]:
        with self._read_scope() as rconn:
            if project_id is not None and int(project_id) > 0:
                rows = rconn.execute(
                    "SELECT * FROM enterprise_assets WHERE project_id = ? ORDER BY last_seen_at DESC, asset_uid ASC",
                    (int(project_id),),
                ).fetchall()
            else:
                rows = rconn.execute(
                    "SELECT * FROM enterprise_assets ORDER BY last_seen_at DESC, asset_uid ASC"
                ).fetchall()
        out: list[dict] = []
        for r in rows:
            d = dict(r)
            try:
                d["ip_history"] = json.loads(d.get("ip_history_json") or "[]")
            except Exception:
                d["ip_history"] = []
            try:
                d["open_ports"] = json.loads(d.get("open_ports_json") or "[]")
            except Exception:
                d["open_ports"] = []
            out.append(d)
        return out

    def correlate_and_upsert_assets(
        self,
        project_id: int,
        observations: list[dict],
        *,
        now_ts: str | None = None,
    ) -> dict:
        from core.native_bridge import fast_rust_resolve_asset_identity

        ts_str = str(now_ts or self.now())
        existing = self.get_enterprise_assets_cmdb(project_id)
        rust_rep = fast_rust_resolve_asset_identity(observations, existing_assets=existing)
        resolved = list(rust_rep.get("resolved_assets") or [])
        dhcp_rotations = 0
        with self._get_conn(bump_rev=False) as conn:
            for item in resolved:
                uid = str(item.get("asset_uid") or "").strip()
                if not uid:
                    continue
                dhcp_changed = 1 if item.get("dhcp_ip_changed") else 0
                dhcp_rotations += dhcp_changed
                ip_hist_s = json.dumps(list(item.get("ip_history") or []), ensure_ascii=False)
                ports_s = json.dumps(list(item.get("open_ports") or []), ensure_ascii=False)
                conn.execute(
                    """
                    INSERT INTO enterprise_assets (
                        asset_uid, project_id, primary_ip, ip_history_json, fqdn, hostname,
                        mac_address, oui_vendor, os_family, os_version, agent_id,
                        smb_machine_guid, ssh_hostkey_sha256, tls_spki_sha256,
                        open_ports_json, criticality, correlation_source, dhcp_rotations,
                        first_seen_at, last_seen_at, scan_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    ON CONFLICT(asset_uid) DO UPDATE SET
                        project_id = excluded.project_id,
                        primary_ip = excluded.primary_ip,
                        ip_history_json = excluded.ip_history_json,
                        fqdn = CASE WHEN excluded.fqdn != '' THEN excluded.fqdn ELSE enterprise_assets.fqdn END,
                        hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE enterprise_assets.hostname END,
                        mac_address = CASE WHEN excluded.mac_address != '' THEN excluded.mac_address ELSE enterprise_assets.mac_address END,
                        oui_vendor = CASE WHEN excluded.oui_vendor != '' THEN excluded.oui_vendor ELSE enterprise_assets.oui_vendor END,
                        os_family = CASE WHEN excluded.os_family != 'Unknown' THEN excluded.os_family ELSE enterprise_assets.os_family END,
                        os_version = CASE WHEN excluded.os_version != '' THEN excluded.os_version ELSE enterprise_assets.os_version END,
                        agent_id = CASE WHEN excluded.agent_id != '' THEN excluded.agent_id ELSE enterprise_assets.agent_id END,
                        smb_machine_guid = CASE WHEN excluded.smb_machine_guid != '' THEN excluded.smb_machine_guid ELSE enterprise_assets.smb_machine_guid END,
                        ssh_hostkey_sha256 = CASE WHEN excluded.ssh_hostkey_sha256 != '' THEN excluded.ssh_hostkey_sha256 ELSE enterprise_assets.ssh_hostkey_sha256 END,
                        tls_spki_sha256 = CASE WHEN excluded.tls_spki_sha256 != '' THEN excluded.tls_spki_sha256 ELSE enterprise_assets.tls_spki_sha256 END,
                        open_ports_json = excluded.open_ports_json,
                        criticality = excluded.criticality,
                        correlation_source = excluded.correlation_source,
                        dhcp_rotations = enterprise_assets.dhcp_rotations + excluded.dhcp_rotations,
                        last_seen_at = excluded.last_seen_at,
                        scan_count = enterprise_assets.scan_count + 1
                    """,
                    (
                        uid,
                        int(project_id),
                        str(item.get("primary_ip") or ""),
                        ip_hist_s,
                        str(item.get("fqdn") or ""),
                        str(item.get("hostname") or ""),
                        str(item.get("mac_address") or ""),
                        str(item.get("oui_vendor") or ""),
                        str(item.get("os_family") or "Unknown"),
                        str(item.get("os_version") or ""),
                        str(item.get("agent_id") or ""),
                        str(item.get("smb_machine_guid") or ""),
                        str(item.get("ssh_hostkey_sha256") or ""),
                        str(item.get("tls_spki_sha256") or ""),
                        ports_s,
                        str(item.get("criticality") or "Standard"),
                        str(item.get("correlation_source") or "ip"),
                        dhcp_changed,
                        ts_str,
                        ts_str,
                    ),
                )
        return {
            "ok": bool(rust_rep.get("ok")),
            "resolved_count": len(resolved),
            "dhcp_rotations_detected": dhcp_rotations,
            "resolved_assets": resolved,
        }

    def sync_asset_finding_scan(
        self,
        asset_uid: str,
        project_id: int,
        observed_findings: list[dict],
        *,
        observed_ip: str = "",
        full_rescan: bool = True,
        now_ts: str | None = None,
    ) -> dict:
        uid = str(asset_uid or "").strip()
        if not uid:
            return {"ok": False, "open_count": 0, "fixed_count": 0, "reopened_count": 0}
        ts_str = str(now_ts or self.now())
        ip_s = str(observed_ip or "").strip()
        seen_keys: set[str] = set()
        new_cnt = 0
        reopened_cnt = 0
        fixed_cnt = 0

        with self._get_conn(bump_rev=False) as conn:
            prev_rows = {
                str(r["asset_finding_key"]): dict(r)
                for r in conn.execute(
                    "SELECT * FROM asset_finding_lifecycle WHERE asset_uid = ?",
                    (uid,),
                ).fetchall()
            }
            for f in observed_findings or []:
                rid = str(f.get("rule_id") or "").strip()
                title = str(f.get("title") or rid or "Finding").strip()
                port_proto = str(f.get("port_proto") or "").strip().lower()
                sig = rid.lower() if rid else hashlib.sha256(title.lower().encode("utf-8")).hexdigest()[:16]
                af_key = f"{uid}:{sig}:{port_proto}" if port_proto else f"{uid}:{sig}"
                seen_keys.add(af_key)
                sev = str(f.get("severity") or "Medium").strip()
                cwe = str(f.get("cwe") or "").strip()
                prev = prev_rows.get(af_key)
                if prev is None:
                    new_cnt += 1
                    conn.execute(
                        """
                        INSERT INTO asset_finding_lifecycle (
                            asset_finding_key, asset_uid, project_id, rule_id, title, severity,
                            cwe, port_proto, state, first_seen_at, last_seen_at, fixed_at,
                            reopened_at, sightings, reopened_count, last_observed_ip
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, '', '', 1, 0, ?)
                        """,
                        (af_key, uid, int(project_id), rid or sig, title, sev, cwe, port_proto, ts_str, ts_str, ip_s),
                    )
                elif str(prev.get("state") or "Open") == "Fixed":
                    reopened_cnt += 1
                    conn.execute(
                        """
                        UPDATE asset_finding_lifecycle SET
                            state = 'Reopened',
                            severity = ?,
                            last_seen_at = ?,
                            reopened_at = ?,
                            sightings = sightings + 1,
                            reopened_count = reopened_count + 1,
                            last_observed_ip = CASE WHEN ? != '' THEN ? ELSE last_observed_ip END
                        WHERE asset_finding_key = ?
                        """,
                        (sev, ts_str, ts_str, ip_s, ip_s, af_key),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE asset_finding_lifecycle SET
                            severity = ?,
                            last_seen_at = ?,
                            sightings = sightings + 1,
                            last_observed_ip = CASE WHEN ? != '' THEN ? ELSE last_observed_ip END
                        WHERE asset_finding_key = ?
                        """,
                        (sev, ts_str, ip_s, ip_s, af_key),
                    )
            if full_rescan:
                for af_key, prev in prev_rows.items():
                    if af_key not in seen_keys and str(prev.get("state") or "") in ("Open", "Reopened"):
                        fixed_cnt += 1
                        conn.execute(
                            """
                            UPDATE asset_finding_lifecycle SET
                                state = 'Fixed',
                                fixed_at = ?
                            WHERE asset_finding_key = ?
                            """,
                            (ts_str, af_key),
                        )
            rows_after = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM asset_finding_lifecycle WHERE asset_uid = ? ORDER BY asset_finding_key ASC",
                    (uid,),
                ).fetchall()
            ]
        open_now = sum(1 for r in rows_after if str(r.get("state")) in ("Open", "Reopened"))
        return {
            "ok": True,
            "asset_uid": uid,
            "new_findings": new_cnt,
            "open_count": open_now,
            "fixed_transitions": fixed_cnt,
            "reopened_transitions": reopened_cnt,
            "records": rows_after,
        }

    def get_asset_finding_history(self, asset_uid: str) -> list[dict]:
        uid = str(asset_uid or "").strip()
        if not uid:
            return []
        with self._read_scope() as rconn:
            rows = rconn.execute(
                "SELECT * FROM asset_finding_lifecycle WHERE asset_uid = ? ORDER BY first_seen_at ASC, asset_finding_key ASC",
                (uid,),
            ).fetchall()
            return [dict(r) for r in rows]


AUDIT_CHAIN_GENESIS = "GENESIS_0000000000000000000000000000000000000000000000000000000000000000"
PBKDF2_ITERS = 210000


def _is_valid_pbkdf2_hash(encoded: str) -> bool:
    parts = str(encoded or "").strip().split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iters = int(parts[1])
        salt = bytes.fromhex(parts[2])
        dk = bytes.fromhex(parts[3])
    except Exception:
        return False
    return 10000 <= iters <= 2000000 and 8 <= len(salt) <= 64 and len(dk) == 32


def hash_pbkdf2_password(password: str, *, iterations: int = PBKDF2_ITERS) -> str:
    pw = str(password or "")
    iters = int(iterations)
    if len(pw) < 8 or len(pw) > 256 or iters < 10000 or iters > 2000000:
        return ""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iters, dklen=32)
    return f"pbkdf2_sha256${iters}${salt.hex()}${dk.hex()}"


def verify_pbkdf2_password(password: str, encoded: str) -> bool:
    pw_s = str(password or "")
    if len(pw_s) > 256:
        return False
    parts = str(encoded or "").strip().split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iters = int(parts[1])
        salt = bytes.fromhex(parts[2])
        exp_dk = bytes.fromhex(parts[3])
    except Exception:
        return False
    if iters < 10000 or iters > 2000000 or len(salt) < 8 or len(exp_dk) != 32:
        return False
    got_dk = hashlib.pbkdf2_hmac("sha256", str(password or "").encode("utf-8"), salt, iters, dklen=32)
    return hmac.compare_digest(got_dk, exp_dk)


def translate_sqlite_to_postgres_sql(sql: str) -> str:
    out = re.sub(
        r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b",
        "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
        str(sql or ""),
        flags=re.I,
    )
    out = re.sub(r"\?", "%s", out)
    return out


def _parse_strict_ts(ts_str: str) -> datetime | None:
    s = str(ts_str or "").strip().replace("T", " ").rstrip("Z")
    if not s:
        return None
    for fmt, slen in (("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%d %H:%M", 16), ("%Y-%m-%d", 10)):
        if len(s) >= slen:
            try:
                return datetime.strptime(s[:slen], fmt)
            except ValueError:
                continue
    return None


def _parse_ts(ts_str: str) -> datetime:
    parsed = _parse_strict_ts(ts_str)
    return parsed if parsed is not None else datetime.now()


def _fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _sla_hours_for_finding(severity: str, is_kev: bool) -> int:
    if is_kev:
        return 48
    sev_l = str(severity or "medium").strip().lower()
    return {"critical": 168, "high": 720, "medium": 2160, "low": 4320}.get(sev_l, 2160)


def _parse_cron_field_set(expr: str, min_v: int, max_v: int, *, allow_sunday_7: bool = False) -> frozenset[int]:
    eff_max = 7 if (allow_sunday_7 and max_v == 6) else max_v
    raw = str(expr or "").strip()
    if not raw:
        raise ValueError("Empty cron field")
    allowed: set[int] = set()
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            raise ValueError(f"Empty cron token in {expr!r}")
        step = 1
        if "/" in tok:
            base, step_s = tok.split("/", 1)
            if not step_s.isdigit() or int(step_s) <= 0:
                raise ValueError(f"Invalid cron step in {expr!r}")
            step = int(step_s)
        else:
            base = tok
        if base == "*":
            lo, hi = min_v, max_v
        elif "-" in base:
            a_s, b_s = base.split("-", 1)
            if not a_s.isdigit() or not b_s.isdigit():
                raise ValueError(f"Invalid cron range in {expr!r}")
            lo, hi = int(a_s), int(b_s)
            if lo < min_v or hi > eff_max or lo > hi:
                raise ValueError(f"Out-of-bounds cron range in {expr!r}")
        else:
            if not base.isdigit():
                raise ValueError(f"Invalid cron value in {expr!r}")
            v_exact = int(base)
            if v_exact < min_v or v_exact > eff_max:
                raise ValueError(f"Out-of-bounds cron value in {expr!r}")
            if "/" in tok:
                lo, hi = v_exact, max_v
            else:
                allowed.add(0 if (allow_sunday_7 and v_exact == 7) else v_exact)
                continue
        for v in range(lo, hi + 1, step):
            allowed.add(0 if (allow_sunday_7 and v == 7) else v)
    if not allowed:
        raise ValueError(f"No matching values in cron field {expr!r}")
    return frozenset(allowed)


def _cron_field_matches(expr: str, val: int, min_v: int, max_v: int) -> bool:
    try:
        fset = _parse_cron_field_set(expr, min_v, max_v, allow_sunday_7=(min_v == 0 and max_v == 6))
    except ValueError:
        return False
    norm_v = 0 if (min_v == 0 and max_v == 6 and val == 7) else val
    return norm_v in fset


def compute_next_cron_run(cron_expr: str, from_ts: str | None = None) -> str:
    fields = str(cron_expr or "").strip().split()
    if len(fields) != 5:
        raise ValueError(f"Expected 5-field cron expression, got: {cron_expr!r}")
    m_f, h_f, dom_f, mon_f, dow_f = fields
    m_set = _parse_cron_field_set(m_f, 0, 59)
    h_set = _parse_cron_field_set(h_f, 0, 23)
    dom_set = _parse_cron_field_set(dom_f, 1, 31)
    mon_set = _parse_cron_field_set(mon_f, 1, 12)
    dow_set = _parse_cron_field_set(dow_f, 0, 6, allow_sunday_7=True)
    max_days_per_mon = {1: 31, 2: 29, 3: 31, 4: 30, 5: 31, 6: 30, 7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31}
    if not any(any(d <= max_days_per_mon[mn] for d in dom_set) for mn in mon_set):
        raise ValueError(f"Impossible calendar date in cron expression: {cron_expr!r}")
    base = _parse_ts(from_ts or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    cand = base.replace(second=0, microsecond=0) + timedelta(minutes=1)
    for _ in range(525600 * 4):
        if cand.month not in mon_set:
            if cand.month == 12:
                cand = cand.replace(year=cand.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                cand = cand.replace(month=cand.month + 1, day=1, hour=0, minute=0)
            continue
        cron_dow = (cand.weekday() + 1) % 7
        if cand.day not in dom_set or cron_dow not in dow_set:
            cand = (cand + timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cand.hour not in h_set:
            cand = (cand + timedelta(hours=1)).replace(minute=0)
            continue
        if cand.minute not in m_set:
            cand += timedelta(minutes=1)
            continue
        return _fmt_ts(cand)
    raise ValueError(f"Cron expression produced no run within 4 years: {cron_expr!r}")

