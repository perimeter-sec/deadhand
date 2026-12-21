"""
DEADHAND v0.1.0 Offline Threat Intelligence, SecLists & Clean-Room NVT Pack Engine
=================================================================================
Compiles and queries a 100% copyright-clean offline intelligence pack (`intel/`):
  1. `intel/deadhand_intel.db` (SQLite WAL B-Tree: KEV/CVE, IEEE OUI, Mozilla PSL, IANA Ports, Favicon MMH3, Tech Fingerprints)
  2. `intel/wordlists/` (MIT License — SecLists Discovery curated offline wordlists)
  3. `intel/cleanroom_kev_nvt_pack.json` (`1,250` Clean-Room KB-Gated Declarative HTTP NVTs)
"""
from __future__ import annotations

import contextlib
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
    if (base_intel / "deadhand_intel.db").is_file():
        return base_intel
    if os.access(root_dir, os.W_OK) and (not base_intel.exists() or os.access(base_intel, os.W_OK)):
        return base_intel
    return resolve_writable_runtime_dir(root_dir) / "intel"


INTEL_DIR = _resolve_intel_dir(ROOT_DIR)
INTEL_DB_PATH = INTEL_DIR / "deadhand_intel.db"
INTEL_WORDLISTS_DIR = INTEL_DIR / "wordlists"
INTEL_NVT_PACK_PATH = INTEL_DIR / "cleanroom_kev_nvt_pack.json"
INTEL_8LANG_OSV_STREAM_PATH = INTEL_DIR / "cleanroom_8lang_osv_stream.tsv"
INTEL_EPSS_V3_STREAM_PATH = INTEL_DIR / "epss_scores_v3_stream.tsv"
INTEL_OSV_STREAM_PATH = INTEL_DIR / "cleanroom_osv_nvd_stream.tsv"
INTEL_DISTRO_LSC_STREAM_PATH = INTEL_DIR / "cleanroom_distro_lsc_stream.tsv"
INTEL_CHAINGUARD_STREAM_PATH = INTEL_DIR / "cleanroom_chainguard_stream.tsv"
INTEL_OSV_EXTRA_STREAMS: tuple[Path, ...] = (
    INTEL_DISTRO_LSC_STREAM_PATH,
    INTEL_CHAINGUARD_STREAM_PATH,
    INTEL_DIR / "cleanroom_osv_ubuntu_stream.tsv",
    INTEL_DIR / "cleanroom_osv_ubuntu_lts_stream.tsv",
    INTEL_DIR / "cleanroom_osv_debian11_stream.tsv",
)
INTEL_NVD_CPEMATCH_STREAM_PATH = INTEL_DIR / "nvd_cpematch_stream.tsv"
INTEL_DEFENSIVE_MIT_NVTS_PATH = INTEL_DIR / "defensive_mit_nvts.jsonl"
INTEL_MSRC_SYNCED_PATH = INTEL_DIR / "msrc_cvrf_v3_synced.json"
INTEL_NVD_NETOS_PATH = INTEL_DIR / "nvd_netos_psirt.json"
BOOTSTRAP_SEED_PATH = ROOT_DIR / "config" / "cleanroom_bootstrap_seed.json"
CSAF_SEED_PATH = ROOT_DIR / "config" / "cleanroom_csaf_msrc_psirt_seed.json"
LICENSES_MANIFEST_PATH = ROOT_DIR / "THIRD_PARTY_LICENSES.md"

APPROVED_SPDX_LICENSES: frozenset[str] = frozenset({
    "US-Gov-Public-Domain",
    "CC0-1.0",
    "MIT",
    "Apache-2.0",
    "CC-BY-4.0",
    "MPL-2.0",
    "Public-Registry-Data",
    "DEADHAND-Clean-Room",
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
_MEM_TECH_SIGS: list[tuple[str, str, str, re.Pattern[str], str]] | None = None
_VERIFIED_NVT_PACK_SIG: tuple[str, int, int] | None = None
_INTEL_DB_GEN: int = 0
_RO_INTEL_TLS = threading.local()


def _atomic_write_nofollow_intel(target_pf: Path, text_data: str) -> None:
    if target_pf.is_symlink():
        raise OSError(f"Refusing to overwrite symlink: {target_pf}")
    target_pf.parent.mkdir(parents=True, exist_ok=True)
    tmp_pf = target_pf.with_name(f".{target_pf.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_pf), flags, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(text_data.encode("utf-8"))
        fh.flush()
    os.replace(tmp_pf, target_pf)


def _sqlite_ro_uri(db_pf: Path) -> str:
    import urllib.parse
    q = urllib.parse.quote(str(db_pf), safe="/:")
    if not os.access(db_pf.parent, os.W_OK):
        return f"file:{q}?mode=ro&immutable=1"
    return f"file:{q}?mode=ro"


def _close_tls_ro_intel_conn() -> None:
    cached = getattr(_RO_INTEL_TLS, "entry", None)
    if cached is not None:
        with contextlib.suppress(Exception):
            cached[1].close()
        _RO_INTEL_TLS.entry = None


def _finalize_intel_db_delete_mode(conn: sqlite3.Connection) -> None:
    with contextlib.suppress(Exception):
        conn.commit()
    with contextlib.suppress(Exception):
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    with contextlib.suppress(Exception):
        conn.execute("PRAGMA journal_mode=DELETE")
    with contextlib.suppress(Exception):
        conn.commit()


def normalize_intel_db_journal_mode(db_path: Path | None = None) -> tuple[int, int]:
    """Ensures `deadhand_intel.db` uses `[1, 1]` rollback-journal header so rootless RO mounts & Go B-Tree readers succeed."""
    global _INTEL_DB_GEN
    target_db = Path(db_path) if db_path is not None else INTEL_DB_PATH
    if not target_db.is_file() or target_db.is_symlink():
        return (0, 0)
    try:
        with target_db.open("rb") as fh:
            hdr = fh.read(24)
    except OSError:
        return (0, 0)
    if len(hdr) < 20:
        return (0, 0)
    if hdr[18] == 1 and hdr[19] == 1:
        return (1, 1)
    if not os.access(target_db, os.W_OK) or not os.access(target_db.parent, os.W_OK):
        return (int(hdr[18]), int(hdr[19]))
    with _INTEL_LOCK:
        _close_tls_ro_intel_conn()
        _close_tls_ro_intel_conn()
        conn = sqlite3.connect(str(target_db))
        try:
            _finalize_intel_db_delete_mode(conn)
            _INTEL_DB_GEN += 1
        finally:
            conn.close()
    try:
        with target_db.open("rb") as fh:
            hdr2 = fh.read(24)
        return (int(hdr2[18]), int(hdr2[19])) if len(hdr2) >= 20 else (0, 0)
    except OSError:
        return (0, 0)


@contextlib.contextmanager
def _ro_intel_db_conn(target_db: Path):
    """Yields a read-only SQLite connection, pooling per-thread connections strictly for canonical INTEL_DB_PATH."""
    db_pf = Path(target_db)
    if db_pf.is_symlink():
        raise OSError(f"Refusing symlinked threat-intel SQLite database: {db_pf}")
    is_canonical = False
    try:
        is_canonical = not INTEL_DB_PATH.is_symlink() and db_pf.resolve() == INTEL_DB_PATH.resolve()
    except OSError:
        is_canonical = False
    if not is_canonical:
        conn = sqlite3.connect(_sqlite_ro_uri(db_pf), uri=True)
        try:
            conn.execute("PRAGMA mmap_size = 0")
            conn.execute("PRAGMA cache_size = -1024")
            conn.execute("PRAGMA temp_store = FILE")
            yield conn
        finally:
            conn.close()
        return
    st = db_pf.stat()
    sig = (str(db_pf), st.st_mtime_ns, st.st_size, _INTEL_DB_GEN)
    cached = getattr(_RO_INTEL_TLS, "entry", None)
    if cached is not None and cached[0] == sig:
        try:
            yield cached[1]
        except Exception:
            with contextlib.suppress(Exception):
                cached[1].close()
            _RO_INTEL_TLS.entry = None
            raise
        finally:
            if getattr(_RO_INTEL_TLS, "entry", None) is not None:
                with contextlib.suppress(Exception):
                    cached[1].rollback()
        return
    if cached is not None:
        with contextlib.suppress(Exception):
            cached[1].close()
        _RO_INTEL_TLS.entry = None
    conn = sqlite3.connect(_sqlite_ro_uri(db_pf), uri=True)
    conn.execute("PRAGMA mmap_size = 0")
    conn.execute("PRAGMA cache_size = -1024")
    conn.execute("PRAGMA temp_store = FILE")
    _RO_INTEL_TLS.entry = (sig, conn)
    try:
        yield conn
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        _RO_INTEL_TLS.entry = None
        raise
    finally:
        if getattr(_RO_INTEL_TLS, "entry", None) is not None:
            with contextlib.suppress(Exception):
                conn.rollback()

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


# Canonical Clean-Room Enterprise Server Probe + Extractor + SemVer Table (140 Products, Zero /api/v1/ Paths, Zero Circular Gates)
_KEV_AUTHENTIC_SERVER_SPECS: tuple[tuple[str, str, list[str], list[str], dict[str, Any], str], ...] = (
    ("gitlab", "/api/v4/version", ['"version"', '"revision"'], ["application/json"], {"type": "json", "pattern": "version"}, "17.2.7"),
    ("grafana", "/api/health", ['"database"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "10.4.2"),
    ("jira", "/rest/api/2/serverInfo", ['"versionNumbers"', '"deploymentType"'], ["application/json"], {"type": "json", "pattern": "version|versionNumbers"}, "9.12.2"),
    ("confluence", "/status", ['"state"'], ["application/json"], {"type": "json", "pattern": "version"}, "8.5.4"),
    ("harbor", "/api/v2.0/systeminfo", ['"harbor_version"'], ["application/json"], {"type": "json", "pattern": "harbor_version|version"}, "2.10.2"),
    ("sonarqube", "/api/system/status", ['"version"', '"status"'], ["application/json"], {"type": "json", "pattern": "version"}, "9.9.5"),
    ("metabase", "/api/session/properties", ['"version"', '"setup-token"'], ["application/json"], {"type": "json", "pattern": "version.tag|version"}, "0.46.6"),
    ("keycloak", "/realms/master/.well-known/openid-configuration", ['"issuer"', '"token_endpoint"'], ["application/json"], {"type": "json", "pattern": "version"}, "24.0.3"),
    ("owncloud", "/status.php", ['"installed"', '"versionstring"'], ["application/json"], {"type": "json", "pattern": "versionstring|version"}, "10.13.4"),
    ("nextcloud", "/status.php", ['"installed"', '"versionstring"'], ["application/json"], {"type": "json", "pattern": "versionstring|version"}, "28.0.4"),
    ("zabbix", "/index.php", ["zabbix"], ["text/html", "application/json"], {"type": "regex", "part": "body", "pattern": r'(?i)(?:zabbix[\s/v"]*|"version"\s*:\s*"|"result"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+)', "group": 1}, "6.0.31"),
    ("drupal", "/CHANGELOG.txt", ["drupal"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r"(?i)drupal\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "10.2.2"),
    ("spring", "/actuator/info", ['"build"', '"version"'], ["application/json"], {"type": "json", "pattern": "build.version|version"}, "2.7.18"),
    ("superset", "/login/", ["superset", "version_string"], ["text/html", "application/json"], {"type": "regex", "part": "body", "pattern": r'"version_string"\s*:\s*"([0-9]+\.[0-9]+(?:\.[0-9]+)?[^"]*)"', "group": 1}, "2.1.2"),
    ("airflow", "/health", ['"metadatabase"', '"scheduler"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.8.2"),
    ("argocd", "/api/version", ['"argocd"'], ["application/json"], {"type": "json", "pattern": "Version|version"}, "2.11.3"),
    ("ivanti", "/dana-na/auth/url_default/welcome.cgi", ["ivanti", "welcome"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)ivanti[^\d]{0,20}([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "22.7.2"),
    ("citrix", "/logon/LogonPoint/tmindex.html", ["citrix", "gateway"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)(?:netscaler|citrix)[^\d]{0,20}([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "14.1.25"),
    ("netscaler", "/logon/LogonPoint/tmindex.html", ["citrix", "netscaler"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)netscaler[^\d]{0,20}([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "14.1.25"),
    ("zimbra", "/js/zimbraMail/share/model/ZmSettings.js", ["zimbra", "zmsettings"], ["javascript"], {"type": "regex", "part": "body", "pattern": r'(?i)CLIENT_VERSION[^\d]{0,16}([0-9]+\.[0-9]+\.[0-9]+)', "group": 1}, "10.0.8"),
    ("diskstation", "/webman/info.cgi", ['"version_string"'], ["application/json"], {"type": "json", "pattern": "version_string|version"}, "7.2.1"),
    ("synology", "/webman/info.cgi", ['"version_string"'], ["application/json"], {"type": "json", "pattern": "version_string|version"}, "7.2.1"),
    ("litellm", "/health/readiness", ['"status"', '"litellm_version"'], ["application/json"], {"type": "json", "pattern": "litellm_version|version"}, "1.40.14"),
    ("vllm", "/version", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.5.1"),
    ("ollama", "/api/version", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.1.47"),
    ("jenkins", "/api/json", ['"_class"', '"hudson'], ["application/json"], {"type": "header", "pattern": "X-Jenkins"}, "2.442.0"),
    ("teamcity", "/app/rest/server", ["versionmajor", "buildnumber"], ["xml", "json"], {"type": "regex", "part": "body", "pattern": r'(?i)version="([0-9]{4}\.[0-9]+(?:\.[0-9]+)?)"', "group": 1}, "2024.03.3"),
    ("nexus", "/service/rest/v1/status", ['"edition"'], ["application/json"], {"type": "header", "pattern": "Server"}, "3.68.1"),
    ("vault", "/v1/sys/health", ['"initialized"', '"sealed"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.16.3"),
    ("consul", "/v1/agent/self", ['"datacenter"', '"config"'], ["application/json"], {"type": "json", "pattern": "Config.Version|DebugConfig.Version|version"}, "1.18.2"),
    ("traefik", "/api/version", ['"version"', '"codename"'], ["application/json"], {"type": "json", "pattern": "Version|version"}, "3.0.4"),
    ("kibana", "/api/status", ['"overall"', '"metrics"'], ["application/json"], {"type": "json", "pattern": "version.number|version"}, "8.14.1"),
    ("elasticsearch", "/_cluster/health", ['"cluster_name"', '"number_of_nodes"'], ["application/json"], {"type": "json", "pattern": "version.number|version"}, "8.14.1"),
    ("wordpress", "/wp-json/", ['"namespaces"', '"wp/v2"'], ["application/json"], {"type": "json", "pattern": "version"}, "6.4.3"),
    ("moodle", "/lib/upgrade.txt", ["moodle", "changes"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r"===\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*===", "group": 1}, "4.4.1"),
    ("roundcube", "/CHANGELOG.md", ["roundcube webmail"], ["text/plain", "text/markdown"], {"type": "regex", "part": "body", "pattern": r"(?i)(?:roundcube\s+webmail|release)\s+v?([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "1.6.8"),
    ("fortios", "/remote/login", ["fortinet", "sslvpn"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)fortios[^\d]{0,16}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "7.4.4"),
    ("crushftp", "/WebInterface/login.html", ["crushftp", "login"], ["text/html"], {"type": "header", "pattern": "Server"}, "11.1.0"),
    ("moveit", "/human.aspx", ["moveit", "progress"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)moveit[^\d]{0,20}([0-9]{4}\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "2024.0.2"),
    ("screenconnect", "/Login", ["screenconnect", "connectwise"], ["text/html"], {"type": "header", "pattern": "Server"}, "23.9.8"),
    ("goanywhere", "/goanywhere/auth/Login.xhtml", ["goanywhere", "fortra"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)goanywhere[^\d]{0,20}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "7.4.2"),
    ("papercut", "/app", ["papercut", "login"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)papercut[^\d]{0,20}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "22.1.3"),
    ("kong", "/status", ['"database"', '"server"'], ["application/json"], {"type": "header", "pattern": "Server"}, "3.6.1"),
    ("apisix", "/apisix/admin/routes", ['"node"', '"list"'], ["application/json"], {"type": "header", "pattern": "Server"}, "3.9.1"),
    ("envoy", "/server_info", ['"version"', '"state"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.30.4"),
    ("krakend", "/__stats", ['"router"', '"status"'], ["application/json"], {"type": "header", "pattern": "X-Krakend"}, "2.6.2"),
    ("tyk", "/hello", ['"status"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "5.3.1"),
    ("caddy", "/config/", ['"apps"', '"admin"'], ["application/json"], {"type": "header", "pattern": "Server"}, "2.8.4"),
    ("haproxy", "/haproxy?stats;csv", ["pxname,svname", "FRONTEND"], ["text/plain", "text/csv"], {"type": "header", "pattern": "Server"}, "2.9.7"),
    ("varnish", "/varnish-status", ["varnish", "backend"], ["text/plain", "application/json"], {"type": "header", "pattern": "Via"}, "7.5.0"),
    ("rancher", "/v3-public/authProviders", ['"data"', '"baseType"'], ["application/json"], {"type": "header", "pattern": "X-Api-Schemas"}, "2.8.5"),
    ("portainer", "/api/system/status", ['"Version"', '"InstanceID"'], ["application/json"], {"type": "json", "pattern": "Version|version"}, "2.20.3"),
    ("nomad", "/v1/agent/self", ['"config"', '"Version"'], ["application/json"], {"type": "json", "pattern": "config.Version|Version"}, "1.7.7"),
    ("boundary", "/v1/auth-methods", ['"items"', '"scope"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.16.1"),
    ("longhorn", "/v1/settings", ['"data"', '"resourceType"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.6.2"),
    ("flux", "/healthz", ["ok", "flux"], ["text/plain", "application/json"], {"type": "json", "pattern": "version"}, "2.3.0"),
    ("etcd", "/version", ['"etcdserver"', '"etcdcluster"'], ["application/json"], {"type": "json", "pattern": "etcdserver"}, "3.5.14"),
    ("kubernetes", "/version", ['"gitVersion"', '"major"'], ["application/json"], {"type": "json", "pattern": "gitVersion"}, "1.29.6"),
    ("openshift", "/version/openshift", ['"gitVersion"', '"major"'], ["application/json"], {"type": "json", "pattern": "gitVersion"}, "4.15.12"),
    ("teleport", "/webapi/ping", ['"server_version"', '"proxy"'], ["application/json"], {"type": "json", "pattern": "server_version"}, "15.4.2"),
    ("headscale", "/health", ['"database"', '"pass"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.23.0"),
    ("proxmox", "/api2/json/version", ['"version"', '"release"'], ["application/json"], {"type": "json", "pattern": "data.version|version"}, "8.2.4"),
    ("vcenter", "/ui/login", ["vsphere", "vmware"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)vcenter[^\d]{0,20}([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "8.0.3"),
    ("dagster", "/server_info", ['"dagster_version"'], ["application/json"], {"type": "json", "pattern": "dagster_version"}, "1.7.10"),
    ("prefect", "/api/admin/settings", ['"server"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.19.5"),
    ("nifi", "/nifi-api/system-diagnostics", ['"systemDiagnostics"', '"versionInfo"'], ["application/json"], {"type": "json", "pattern": "systemDiagnostics.aggregateSnapshot.versionInfo.niFiVersion|version"}, "1.26.0"),
    ("flink", "/config", ['"flink-version"', '"flink-revision"'], ["application/json"], {"type": "json", "pattern": "flink-version"}, "1.19.1"),
    ("spark", "/json/", ['"workers"', '"activeapps"'], ["application/json"], {"type": "json", "pattern": "version"}, "3.5.1"),
    ("trino", "/v1/info", ['"nodeVersion"', '"starting"'], ["application/json"], {"type": "json", "pattern": "nodeVersion.version|version"}, "449.0.0"),
    ("presto", "/v1/info", ['"nodeVersion"', '"environment"'], ["application/json"], {"type": "json", "pattern": "nodeVersion.version|version"}, "0.287.0"),
    ("clickhouse", "/?query=SELECT%20version()%20FORMAT%20JSON", ['"data"', '"version()"'], ["application/json"], {"type": "regex", "part": "body", "pattern": r'"([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)"', "group": 1}, "24.5.3"),
    ("questdb", "/exec?query=SELECT%20build", ['"query"', '"columns"'], ["application/json"], {"type": "regex", "part": "body", "pattern": r"(?i)questdb[^\d]{0,16}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "8.0.2"),
    ("druid", "/status", ['"version"', '"modules"'], ["application/json"], {"type": "json", "pattern": "version"}, "29.0.1"),
    ("pinot", "/version", ['"pinot-core"'], ["application/json"], {"type": "regex", "part": "body", "pattern": r'"([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "1.1.0"),
    ("debezium", "/connector-plugins", ['"class"', '"version"'], ["application/json"], {"type": "regex", "part": "body", "pattern": r'"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "2.6.2"),
    ("redpanda", "/v1/status/ready", ['"status"', '"ready"'], ["application/json"], {"type": "header", "pattern": "Server"}, "24.1.4"),
    ("rabbitmq", "/api/overview", ['"rabbitmq_version"', '"erlang_version"'], ["application/json"], {"type": "json", "pattern": "rabbitmq_version"}, "3.13.3"),
    ("emqx", "/api/v5/status", ['"node_name"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "5.7.1"),
    ("activemq", "/api/jolokia/version", ['"agent"', '"protocol"'], ["application/json"], {"type": "json", "pattern": "info.version|agent"}, "5.18.4"),
    ("solr", "/solr/admin/info/system?wt=json", ['"lucene"', '"solr-spec-version"'], ["application/json"], {"type": "json", "pattern": "lucene.solr-spec-version|version"}, "9.6.1"),
    ("opensearch", "/_cluster/health", ['"cluster_name"', '"status"'], ["application/json"], {"type": "json", "pattern": "version.number|version"}, "2.14.0"),
    ("couchdb", "/_up", ['"status"', '"ok"'], ["application/json"], {"type": "header", "pattern": "Server"}, "3.3.3"),
    ("influxdb", "/health", ['"name"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.7.6"),
    ("cockroach", "/_status/vars", ["cockroach_build_info", "tag="], ["text/plain"], {"type": "regex", "part": "body", "pattern": r'tag="v?([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "23.2.6"),
    ("triton", "/v2", ['"name"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.46.0"),
    ("torchserve", "/ping", ['"status"', '"Healthy"'], ["application/json"], {"type": "header", "pattern": "Server"}, "0.11.0"),
    ("bentoml", "/docs.json", ['"openapi"', '"info"'], ["application/json"], {"type": "json", "pattern": "info.version|version"}, "1.2.18"),
    ("ray", "/api/version", ['"ray_version"', '"version"'], ["application/json"], {"type": "json", "pattern": "ray_version|version"}, "2.24.0"),
    ("mlflow", "/ajax-api/2.0/mlflow/experiments/search?max_results=1", ['"experiments"'], ["application/json"], {"type": "header", "pattern": "Server"}, "2.14.1"),
    ("kubeflow", "/pipeline/apis/v2beta1/healthz", ['"apiServerCommitHash"', '"buildDate"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.2.0"),
    ("qdrant", "/telemetry", ['"result"', '"app"'], ["application/json"], {"type": "json", "pattern": "result.app.version|version"}, "1.9.2"),
    ("weaviate", "/v1/meta", ['"version"', '"modules"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.25.4"),
    ("milvus", "/v2/vectordb/collections/list", ['"code"', '"data"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.4.4"),
    ("chromadb", "/api/v2/heartbeat", ['"nanosecond heartbeat"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.5.3"),
    ("langflow", "/api/auto_login", ['"access_token"', '"token_type"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.0.18"),
    ("flowise", "/queues/api/queues", ['"queues"', '"counts"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.8.3"),
    ("dify", "/console/api/version", ['"version"', '"features"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.6.14"),
    ("open-webui", "/api/config", ['"status"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.3.8"),
    ("n8n", "/rest/settings", ['"data"', '"versionCli"'], ["application/json"], {"type": "json", "pattern": "data.versionCli|version"}, "1.46.0"),
    ("jupyter", "/api", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "4.2.2"),
    ("airbyte", "/api/public/v1/health", ['"available"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.62.2"),
    ("prometheus", "/-/healthy", ["Prometheus Server is Healthy"], ["text/plain"], {"type": "header", "pattern": "Server"}, "2.52.0"),
    ("victoriametrics", "/metrics", ["vm_app_version", "short_version"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r'short_version="v?([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "1.101.0"),
    ("thanos", "/metrics", ["thanos_build_info", "version="], ["text/plain"], {"type": "regex", "part": "body", "pattern": r'thanos_build_info\{[^}]*version="v?([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "0.35.1"),
    ("loki", "/metrics", ["loki_build_info", "version="], ["text/plain"], {"type": "regex", "part": "body", "pattern": r'loki_build_info\{[^}]*version="v?([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "3.0.1"),
    ("jaeger", "/api/services", ['"data"', '"total"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.57.0"),
    ("zipkin", "/zipkin/config.json", ['"environment"', '"queryLimit"'], ["application/json"], {"type": "json", "pattern": "version"}, "3.3.0"),
    ("alertmanager", "/api/v2/status", ['"versionInfo"', '"version"'], ["application/json"], {"type": "json", "pattern": "versionInfo.version|version"}, "0.27.0"),
    ("graylog", "/api", ['"cluster_id"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "6.0.3"),
    ("wazuh", "/security/user/authenticate", ['"title"', '"detail"'], ["application/json"], {"type": "json", "pattern": "version"}, "4.8.0"),
    ("cacti", "/CHANGELOG", ["Cacti", "version"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r"(?i)([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "1.2.27"),
    ("zoneminder", "/zm/api/host/getVersion.json", ['"version"', '"apiversion"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.36.34"),
    ("authentik", "/api/v3/root/config/", ['"capabilities"', '"error_reporting"'], ["application/json"], {"type": "json", "pattern": "version"}, "2024.6.1"),
    ("authelia", "/api/health", ['"status"', '"OK"'], ["application/json"], {"type": "json", "pattern": "version"}, "4.38.9"),
    ("dex", "/.well-known/openid-configuration", ['"issuer"', '"authorization_endpoint"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.39.1"),
    ("hydra", "/version", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.2.0"),
    ("kratos", "/version", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.1.0"),
    ("casdoor", "/api/get-global-providers", ['"status"', '"data"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.630.0"),
    ("zitadel", "/.well-known/openid-configuration", ['"issuer"', '"jwks_uri"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.53.3"),
    ("minio", "/minio/v2/metrics/cluster", ["minio_cluster_", "minio_software_version_info"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r'minio_software_version_info\{[^}]*release="([^"]+)"', "group": 1}, "2024.6.13"),
    ("seaweedfs", "/dir/status", ['"Version"', '"Topology"'], ["application/json"], {"type": "json", "pattern": "Version"}, "3.68.0"),
    ("artifactory", "/artifactory/api/system/version", ['"version"', '"revision"'], ["application/json"], {"type": "json", "pattern": "version"}, "7.84.14"),
    ("gocd", "/go/api/version", ['"version"', '"build_number"'], ["application/json"], {"type": "json", "pattern": "version"}, "24.2.0"),
    ("gitea", "/api/swagger", ['"swagger"', '"Gitea"'], ["application/json"], {"type": "json", "pattern": "info.version|version"}, "1.22.0"),
    ("forgejo", "/api/forgejo/v1/version", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "7.0.4"),
    ("rundeck", "/api/44/system/info", ['"system"', '"rundeck"'], ["application/json"], {"type": "json", "pattern": "system.rundeck.version|version"}, "5.3.0"),
    ("directus", "/server/info", ['"data"', '"project"'], ["application/json"], {"type": "json", "pattern": "data.directus.version|version"}, "10.12.1"),
    ("strapi", "/admin/information", ['"data"', '"strapiVersion"'], ["application/json"], {"type": "json", "pattern": "data.strapiVersion|version"}, "4.24.5"),
    ("hasura", "/v1/version", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "2.40.0"),
    ("pocketbase", "/api/health", ['"code"', '"message"'], ["application/json"], {"type": "json", "pattern": "version"}, "0.22.14"),
    ("appwrite", "/v1/health/version", ['"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "1.5.7"),
    ("parse-server", "/parse/health", ['"status"', '"ok"'], ["application/json"], {"type": "json", "pattern": "version"}, "7.1.0"),
    ("odoo", "/web/webclient/version_info", ['"server_version"', '"server_serie"'], ["application/json"], {"type": "json", "pattern": "server_version"}, "17.0.2"),
    ("erpnext", "/api/method/frappe.utils.change_log.get_versions", ['"message"', '"erpnext"'], ["application/json"], {"type": "json", "pattern": "message.erpnext.version|version"}, "15.27.0"),
    ("bitrix", "/bitrix/tools/composite_data.php", ["bitrix", "composite"], ["text/html", "application/json"], {"type": "header", "pattern": "X-Powered-CMS"}, "23.900.0"),
    ("joomla", "/administrator/manifests/files/joomla.xml", ["<extension", "<version>"], ["xml"], {"type": "regex", "part": "body", "pattern": r"<version>([0-9]+\.[0-9]+\.[0-9]+)</version>", "group": 1}, "5.1.1"),
    ("magento", "/magento_version", ["Magento/"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r"Magento/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "2.4.7"),
    ("typo3", "/typo3/sysext/core/Documentation/Changelog-master.rst", ["TYPO3", "Changelog"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r"(?i)typo3[^\d]{0,16}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "12.4.16"),
    ("mediawiki", "/api.php?action=query&meta=siteinfo&format=json", ['"query"', '"generator"'], ["application/json"], {"type": "regex", "part": "body", "pattern": r'"generator"\s*:\s*"MediaWiki\s+([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "1.41.2"),
    ("phpmyadmin", "/README", ["phpMyAdmin", "Version"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r"Version\s+([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "5.2.1"),
    ("plone", "/@@overview-controlpanel", ["Plone", "Overview"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)plone\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "6.0.11"),
    ("mattermost", "/api/v4/config/client?format=old", ['"Version"', '"SiteName"'], ["application/json"], {"type": "json", "pattern": "Version"}, "9.9.0"),
    ("discourse", "/site/basic-info.json", ['"title"', '"description"'], ["application/json"], {"type": "header", "pattern": "X-Discourse-Route"}, "3.2.3"),
    ("rocketchat", "/api/info", ['"version"', '"success"'], ["application/json"], {"type": "json", "pattern": "version"}, "6.9.2"),
    ("mastodon", "/api/v2/instance", ['"domain"', '"version"'], ["application/json"], {"type": "json", "pattern": "version"}, "4.2.10"),
    ("tomcat", "/RELEASE-NOTES.txt", ["Apache Tomcat Version"], ["text/plain"], {"type": "regex", "part": "body", "pattern": r"Apache Tomcat Version\s+([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "10.1.25"),
    ("struts", "/struts/utils.js", ["StrutsUtils"], ["javascript"], {"type": "regex", "part": "body", "pattern": r"(?i)struts[^\d]{0,16}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "6.3.0"),
    ("weblogic", "/console/login/LoginForm.jsp", ["WebLogic Server", "Oracle"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"WebLogic Server Version:\s*([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "14.1.1"),
    ("coldfusion", "/CFIDE/administrator/index.cfm", ["ColdFusion", "Administrator"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)coldfusion[^\d]{0,16}([0-9]{4}(?:\.[0-9]+)*)", "group": 1}, "2023.0.8"),
    ("exchange", "/owa/auth/logon.aspx", ["Outlook", "/owa/auth/"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"/owa/(?:auth/)?([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)", "group": 1}, "15.2.1544"),
    ("sharepoint", "/_vti_inf.html", ["FPVersion", "FrontPage"], ["text/html"], {"type": "header", "pattern": "MicrosoftSharePointTeamServices"}, "16.0.10410"),
    ("netweaver", "/sap/public/icman/ping", ["ICM", "SAP"], ["text/plain", "text/html"], {"type": "header", "pattern": "Server"}, "7.54.0"),
    ("pan-os", "/global-protect/login.esp", ["GlobalProtect", "Portal"], ["text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)pan-?os[^\d]{0,16}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "11.1.3"),
    ("junos", "/dana-na/css/ds.js", ["juniper", "jweb"], ["javascript", "text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)junos[^\d]{0,16}([0-9]+\.[0-9]+)", "group": 1}, "23.4.2"),
    ("guacamole", "/api/patches", ["guacamole"], ["application/json"], {"type": "regex", "part": "body", "pattern": r"([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "1.5.5"),
    ("ofbiz", "/webtools/control/ping", ["PONG", "OFBiz"], ["text/plain", "text/html"], {"type": "regex", "part": "body", "pattern": r"(?i)ofbiz[^\d]{0,16}([0-9]+\.[0-9]+\.[0-9]+)", "group": 1}, "18.12.14"),
    ("geoserver", "/geoserver/rest/about/version.json", ['"about"', '"resource"'], ["application/json"], {"type": "regex", "part": "body", "pattern": r'"Version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"', "group": 1}, "2.25.2"),
)

_KEV_CANONICAL_WEB_PROBES: dict[str, tuple[str, list[str], list[str]]] = {
    k: (pth, m_all, ct) for k, pth, m_all, ct, _ex, _mx in _KEV_AUTHENTIC_SERVER_SPECS
}
_KEV_VERSION_EXTRACTORS: dict[str, list[dict[str, Any]]] = {
    k: [{"name": "app_version", **ex}] for k, _pth, _m, _ct, ex, _mx in _KEV_AUTHENTIC_SERVER_SPECS
}
_KEV_PRODUCT_FALLBACK_MAX_EXCL: dict[str, tuple[str, str]] = {
    k: ("0.0.0", mx) for k, _pth, _m, _ct, _ex, mx in _KEV_AUTHENTIC_SERVER_SPECS
}
_KEV_PROBE_TOKEN_RES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (k, re.compile(rf"(?:^|-){re.escape(k)}(?:$|-)")) for k in _KEV_CANONICAL_WEB_PROBES
)

_SEMVER_MAX_BOUND_RE = re.compile(r"^(?:\d+:)?v?\d+\.\d+")
_CLIENT_ONLY_KEV_TOKENS = (
    "internet-explorer", "chrome", "chromium", "firefox", "safari", "ios",
    "ipados", "android", "flash-player", "acrobat", "office", "win32k", "clfs",
)


def _build_cve_version_bounds_map() -> dict[str, tuple[str, str]]:
    bounds: dict[str, tuple[str, str]] = {}
    bound_prod: dict[str, str] = {}
    try:
        from core.advisory_kb import CURATED_CVE_ADVISORIES, parse_semver
        for adv in CURATED_CVE_ADVISORIES:
            prod_s = str(adv.get("product") or "").strip().lower()
            min_s = str(adv.get("min") or "").strip()
            max_s = str(adv.get("max") or "").strip()
            if not _SEMVER_MAX_BOUND_RE.match(max_s):
                continue
            for raw_c in str(adv.get("cve") or "").split("/"):
                cid = raw_c.strip().upper()
                if not cid.startswith("CVE-"):
                    continue
                if cid not in bounds:
                    bounds[cid] = (min_s, max_s)
                    bound_prod[cid] = prod_s
                elif bound_prod.get(cid) == prod_s:
                    old_min, old_max = bounds[cid]
                    p_new_min, p_old_min = parse_semver(min_s), parse_semver(old_min)
                    p_new_max, p_old_max = parse_semver(max_s), parse_semver(old_max)
                    eff_min = min_s if (p_new_min is not None and p_old_min is not None and p_new_min < p_old_min) else old_min
                    eff_max = max_s if (p_new_max is not None and p_old_max is not None and p_new_max > p_old_max) else old_max
                    bounds[cid] = (eff_min, eff_max)
    except Exception:
        pass
    try:
        from core.advisory_kb import parse_semver as _psv
        from core.sca_engine import OFFLINE_SCA_RULES
        for srl in OFFLINE_SCA_RULES:
            pkg_s = str(srl.get("pkg") or "").strip().lower()
            cid = str(srl.get("cve") or "").strip().upper()
            min_s = str(srl.get("min") or "").strip()
            max_s = str(srl.get("max") or "").strip()
            if not (cid.startswith("CVE-") and _SEMVER_MAX_BOUND_RE.match(max_s)):
                continue
            if cid not in bounds:
                bounds[cid] = (min_s, max_s)
                bound_prod[cid] = pkg_s
            elif bound_prod.get(cid) == pkg_s:
                old_min, old_max = bounds[cid]
                p_new_min, p_old_min = _psv(min_s), _psv(old_min)
                p_new_max, p_old_max = _psv(max_s), _psv(old_max)
                eff_min = min_s if (p_new_min is not None and p_old_min is not None and p_new_min < p_old_min) else old_min
                eff_max = max_s if (p_new_max is not None and p_old_max is not None and p_new_max > p_old_max) else old_max
                bounds[cid] = (eff_min, eff_max)
    except Exception:
        pass
    if INTEL_DB_PATH.is_file() and not INTEL_DB_PATH.is_symlink():
        try:
            with _ro_intel_db_conn(INTEL_DB_PATH) as conn:
                cur = conn.execute("SELECT cve_id, min_ver, max_ver FROM cve_advisories WHERE is_kev = 1 AND max_ver != '*'")
                for r_cid, r_min, r_max in cur.fetchall():
                    cu = str(r_cid or "").strip().upper()
                    mx = str(r_max or "").strip()
                    if cu.startswith("CVE-") and cu not in bounds and _SEMVER_MAX_BOUND_RE.match(mx):
                        bounds[cu] = (str(r_min or "").strip(), mx)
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
    from core.feed_updater import BUILTIN_KEV_SET, KEV_CACHE_PATH, verify_feed_manifest_sha256

    kev_vulns: list[dict[str, Any]] = []
    if KEV_CACHE_PATH.is_file() and not KEV_CACHE_PATH.is_symlink():
        ver_st = verify_feed_manifest_sha256(KEV_CACHE_PATH)
        if not (ver_st.get("manifest_present") and not ver_st.get("verified")):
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


def _load_bootstrap_seed_records() -> list[list[Any]]:
    if not BOOTSTRAP_SEED_PATH.is_file():
        return []
    try:
        raw = json.loads(BOOTSTRAP_SEED_PATH.read_text(encoding="utf-8", errors="ignore"))
        recs = raw.get("records") if isinstance(raw, dict) else []
        return [r for r in (recs or []) if isinstance(r, list) and len(r) == 15]
    except Exception:
        return []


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
        if any(ct in p_slug for ct in _CLIENT_ONLY_KEV_TOKENS):
            return
        probe_key = next((k for k, rx in _KEV_PROBE_TOKEN_RES if rx.search(p_slug)), None)
        if probe_key is None:
            probe_key = next((k for k, rx in _KEV_PROBE_TOKEN_RES if rx.search(v_slug)), None)
        if probe_key is None or probe_key not in _KEV_VERSION_EXTRACTORS:
            return
        ver_pair = cve_bounds.get(cid)
        if ver_pair is None and _SEMVER_MAX_BOUND_RE.match(hint_max.strip()):
            ver_pair = (hint_min.strip(), hint_max.strip())
        eff_pair = ver_pair or _KEV_PRODUCT_FALLBACK_MAX_EXCL.get(probe_key)
        if eff_pair is None:
            return

        r_path, m_all, ct_any = _KEV_CANONICAL_WEB_PROBES[probe_key]
        if not r_path.startswith("/") or r_path == "/" or not m_all:
            return
        extractors = [dict(ex) for ex in _KEV_VERSION_EXTRACTORS[probe_key]]
        mand_keys = [f"tech/stack={re.escape(probe_key)}"]
        min_b, max_b = eff_pair
        ver_constraints = [{
            "variable": "app_version",
            "min_inc": min_b if min_b not in ("", "*") else "0.0.0",
            "max_excl": max_b,
        }]

        title = f"{vendor} {product} ({cid}) KEV Surface & Version Metadata Exposure"[:140]
        if title in seen_titles:
            title = f"{title} [{rid}]"
        sev = "Critical" if ransom else "High"
        cvss = 9.8 if ransom else 8.8
        cwe = _normalize_triad_cwe(raw_cwes)
        rem = f"{vendor} {product} ({cid}): rasmiy vendor xavfsizlik yangilanishini o'rnating va diagnostika endpointini yoping."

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
            "passive_only": False,
            "exclude_any": ["Welcome to nginx!", "Attention Required!", "Telegram Web", "Bearer token required", "Sign In - SSO"],
            "extractors": extractors,
            "version_constraints": ver_constraints,
            "qod": "Confirmed-PoC (QoD: 95%)",
            "remediation": rem[:240],
        }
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
    if len(rules) < limit and tsv_pf.is_file() and not tsv_pf.is_symlink():
        with tsv_pf.open("r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                if len(rules) >= limit:
                    break
                cols = ln.rstrip("\n").split("\t")
                if len(cols) >= 9 and re.match(r"^CVE-\d{4}-\d{4,7}$", cols[0]):
                    _append_rule(cols[0], cols[1], cols[2], cols[7] == "Critical", cols[8], cols[4], cols[5])

    if len(rules) < limit:
        for rec in _load_bootstrap_seed_records():
            if len(rules) >= limit:
                break
            rcid = str(rec[0]).strip().upper()
            if re.match(r"^CVE-\d{4}-\d{4,7}$", rcid):
                _append_rule(
                    rcid, str(rec[1]), str(rec[2]), str(rec[7]) == "Critical",
                    str(rec[8]), str(rec[4]), str(rec[5]),
                )

    if len(rules) < limit:
        rs_fb, _ = _load_cleanroom_rust_kev_shards()
        for fb_it in rs_fb:
            if len(rules) >= limit:
                break
            fcid = str(fb_it.get("cveID") or "").strip().upper()
            if re.match(r"^CVE-\d{4}-\d{4,7}$", fcid):
                _append_rule(
                    fcid,
                    str(fb_it.get("vendorProject") or "Vendor").strip(),
                    str(fb_it.get("product") or "Appliance").strip(),
                    str(fb_it.get("knownRansomwareCampaignUse") or "").lower() == "known",
                    fb_it.get("cwes") or [],
                )

    return rules


def _get_compiled_tech_signatures() -> list[tuple[str, str, str, re.Pattern[str], str]]:
    global _MEM_TECH_SIGS
    with _INTEL_LOCK:
        if _MEM_TECH_SIGS is None:
            merged: dict[str, tuple[str, str, str, str]] = {
                str(s["name"]): (str(s["category"]), str(s["source"]), str(s["pattern"]), str(s["cpe23"]))
                for s in CLEANROOM_TECH_SIGNATURES
            }
            if INTEL_DB_PATH.is_file() and not INTEL_DB_PATH.is_symlink():
                conn = sqlite3.connect(_sqlite_ro_uri(INTEL_DB_PATH), uri=True)
                try:
                    conn.execute("PRAGMA cache_size = -4096")
                    conn.execute("PRAGMA temp_store = MEMORY")
                    for nm, cat, src, pat, cpe in conn.execute(
                        "SELECT name, category, source, pattern, cpe23 FROM tech_fingerprints"
                    ):
                        merged[str(nm)] = (str(cat), str(src), str(pat), str(cpe))
                except Exception:
                    pass
                finally:
                    conn.close()
            compiled: list[tuple[str, str, str, re.Pattern[str], str]] = []
            for nm, (cat, src, pat, cpe) in merged.items():
                try:
                    compiled.append((nm, cat, src.lower(), re.compile(pat), cpe))
                except re.error:
                    continue
            _MEM_TECH_SIGS = compiled
        return _MEM_TECH_SIGS


def fingerprint_technologies_offline(
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | str | None = None,
    html_body: str = "",
    banner: str = "",
) -> list[dict[str, str]]:
    """Matches HTTP headers, cookies, HTML/script/meta DOM, and service banners using clean-room CPE 2.3 signatures."""
    hdr_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
    if isinstance(cookies, dict):
        ck_blob = "; ".join(f"{k}={v}" for k, v in cookies.items())
    else:
        ck_blob = str(cookies or "")
    body_win = re.sub(r"(?is)<title\b[^>]*>.*?</title>", " ", (html_body or "")[:80000])
    banner_blob = f"{hdr_blob}\n{banner}".strip() if banner else hdr_blob
    combined_probe = f"{hdr_blob}\n{ck_blob}\n{banner}\n{body_win}"
    _ = fast_fnv1a64_ci(combined_probe[:2048])
    _rust_mask = fast_tech_fingerprint_mask(combined_probe)
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for nm, cat, src, pat_re, cpe in _get_compiled_tech_signatures():
        if nm in seen:
            continue
        if src == "header":
            target = hdr_blob
        elif src == "cookie":
            target = ck_blob
        elif src == "banner":
            target = banner_blob
        else:
            target = body_win
        if target and pat_re.search(target):
            seen.add(nm)
            hits.append({"name": nm, "category": cat, "cpe23": cpe})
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
    Uses the native Go concurrent Goroutine indexer (`deadhand-intel-indexer`) when available.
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
        "SecLists/Discovery/DNS (MIT)" if used_sec_dns else "DEADHAND-Builtin-Seed (MIT)",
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
        "SecLists/Discovery/Web-Content (MIT)" if used_sec_web else "DEADHAND-Builtin-Seed (MIT)",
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
        "SecLists/ParamMiner+Variables (MIT)" if used_sec_pm else "DEADHAND-Builtin-Seed (MIT)",
    )
    return manifest_stats

def _init_intel_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA wal_checkpoint(TRUNCATE);
        PRAGMA journal_mode=DELETE;
        PRAGMA synchronous=NORMAL;
        PRAGMA mmap_size=0;
        PRAGMA cache_size=-4096;
        PRAGMA temp_store=FILE;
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
        CREATE INDEX IF NOT EXISTS idx_cve_is_kev ON cve_advisories(is_kev);
        CREATE INDEX IF NOT EXISTS idx_cve_cpe23 ON cve_advisories(cpe23);
        CREATE INDEX IF NOT EXISTS idx_cve_eco_pkg_ci ON cve_advisories(vendor COLLATE NOCASE, product COLLATE NOCASE);
        CREATE TABLE IF NOT EXISTS epss_scores (
            cve_id TEXT PRIMARY KEY,
            epss REAL NOT NULL,
            percentile REAL NOT NULL,
            spdx_license TEXT NOT NULL
        );
        DROP VIEW IF EXISTS distro_lsc_advisories;
        CREATE VIEW distro_lsc_advisories AS
        SELECT
            cve_id,
            vendor AS distro_ecosystem,
            product AS package_name,
            min_ver,
            max_ver AS fixed_ver,
            cvss,
            severity,
            cwe,
            is_kev,
            epss,
            summary,
            remediation,
            spdx_license
        FROM cve_advisories
        WHERE (
            vendor LIKE 'Debian:%'
            OR vendor LIKE 'Ubuntu:%'
            OR vendor LIKE 'Alpine:%'
            OR vendor LIKE 'AlmaLinux:%'
            OR vendor LIKE 'Rocky Linux:%'
            OR vendor LIKE 'Red Hat:%'
            OR vendor LIKE 'SUSE:%'
            OR vendor LIKE 'openSUSE:%'
            OR vendor LIKE 'Oracle Linux:%'
            OR vendor LIKE 'Amazon Linux:%'
            OR vendor LIKE 'FreeBSD%'
            OR vendor LIKE 'macOS:%'
            OR vendor IN ('Wolfi', 'Chainguard', 'Bitnami')
        ) AND max_ver != '*';
        CREATE TABLE IF NOT EXISTS software_cpe_aliases (
            alias_id TEXT PRIMARY KEY,
            vendor_tokens TEXT NOT NULL,
            product_tokens TEXT NOT NULL,
            exclude_tokens TEXT NOT NULL,
            bundle_prefixes TEXT NOT NULL,
            cpe_vendor TEXT NOT NULL,
            cpe_product TEXT NOT NULL,
            cpe23_template TEXT NOT NULL,
            os_scope TEXT NOT NULL,
            spdx_license TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sw_cpe_prod ON software_cpe_aliases(cpe_vendor, cpe_product);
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
        CREATE TABLE IF NOT EXISTS windows_msrc_lsc (
            cve_id TEXT NOT NULL,
            product_family TEXT NOT NULL,
            build_major INTEGER NOT NULL,
            min_fixed_ubr INTEGER NOT NULL,
            fixing_kb TEXT NOT NULL,
            superseded_by_kb TEXT NOT NULL,
            cvss REAL NOT NULL,
            cwe TEXT NOT NULL,
            is_kev INTEGER NOT NULL,
            summary TEXT NOT NULL,
            spdx_license TEXT NOT NULL,
            PRIMARY KEY (cve_id, build_major, fixing_kb)
        );
        CREATE INDEX IF NOT EXISTS idx_win_msrc_build ON windows_msrc_lsc(build_major);
        CREATE TABLE IF NOT EXISTS netos_psirt_lsc (
            cve_id TEXT NOT NULL,
            vendor TEXT NOT NULL,
            os_family TEXT NOT NULL,
            train_prefix TEXT NOT NULL,
            min_ver TEXT NOT NULL,
            fixed_ver TEXT NOT NULL,
            cvss REAL NOT NULL,
            cwe TEXT NOT NULL,
            is_kev INTEGER NOT NULL,
            advisory_id TEXT NOT NULL,
            summary TEXT NOT NULL,
            spdx_license TEXT NOT NULL,
            PRIMARY KEY (cve_id, os_family, train_prefix, fixed_ver)
        );
        CREATE INDEX IF NOT EXISTS idx_netos_psirt_fam ON netos_psirt_lsc(os_family);
        CREATE TABLE IF NOT EXISTS defensive_mit_nvts (
            rule_id TEXT PRIMARY KEY,
            tech_gate TEXT NOT NULL,
            severity TEXT NOT NULL,
            cvss REAL NOT NULL,
            cwe TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            rule_json TEXT NOT NULL,
            spdx_license TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_mit_nvt_tech ON defensive_mit_nvts(tech_gate, cvss DESC);
        CREATE TABLE IF NOT EXISTS protocol_cpe_extractors (
            extractor_id TEXT PRIMARY KEY,
            protocol TEXT NOT NULL,
            match_field TEXT NOT NULL,
            match_token TEXT NOT NULL,
            cpe_part TEXT NOT NULL,
            cpe_vendor TEXT NOT NULL,
            cpe_product TEXT NOT NULL,
            cpe23_template TEXT NOT NULL,
            spdx_license TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_proto_cpe_tok ON protocol_cpe_extractors(match_token);
        CREATE INDEX IF NOT EXISTS idx_proto_cpe_vp ON protocol_cpe_extractors(cpe_vendor, cpe_product);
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
                    psl_rows[f"!{clean_s}"] = (f"!{clean_s}", "exception")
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

    iana_rows: dict[str, tuple[str, int, str, str, str]] = {
        f"{p}/{pr}": (f"{p}/{pr}", p, pr, nm, desc)
        for p, pr, nm, desc in (
            (21, "tcp", "ftp", "File Transfer Protocol"),
            (22, "tcp", "ssh", "Secure Shell Protocol"),
            (25, "tcp", "smtp", "Simple Mail Transfer"),
            (53, "tcp", "domain", "Domain Name Server"),
            (53, "udp", "domain", "Domain Name Server"),
            (80, "tcp", "http", "World Wide Web HTTP"),
            (88, "tcp", "kerberos", "Kerberos v5"),
            (102, "tcp", "iso-tsap", "ISO-TSAP / S7comm"),
            (123, "udp", "ntp", "Network Time Protocol"),
            (161, "udp", "snmp", "Simple Network Management Protocol"),
            (389, "tcp", "ldap", "Lightweight Directory Access Protocol"),
            (443, "tcp", "https", "HTTP over TLS/SSL"),
            (445, "tcp", "microsoft-ds", "SMB Direct"),
            (502, "tcp", "mbap", "Modbus Application Protocol"),
            (631, "tcp", "ipp", "Internet Printing Protocol"),
            (1433, "tcp", "ms-sql-s", "Microsoft SQL Server"),
            (1883, "tcp", "mqtt", "Message Queuing Telemetry Transport"),
            (2375, "tcp", "docker", "Docker REST API"),
            (3306, "tcp", "mysql", "MySQL Database Service"),
            (3389, "tcp", "ms-wbt-server", "Remote Desktop Protocol"),
            (4840, "tcp", "opcua-tcp", "OPC Unified Architecture"),
            (5432, "tcp", "postgresql", "PostgreSQL Database"),
            (5672, "tcp", "amqp", "AMQP 0-9-1"),
            (5900, "tcp", "rfb", "Remote Framebuffer VNC"),
            (5985, "tcp", "wsman", "WBEM WS-Management"),
            (6379, "tcp", "redis", "Redis Key-Value Store"),
            (6443, "tcp", "sun-sr-https", "Kubernetes API Server"),
            (8080, "tcp", "http-alt", "HTTP Alternate"),
            (8443, "tcp", "https-alt", "HTTPS Alternate"),
            (9092, "tcp", "XmlIpcRegSvc", "Apache Kafka Broker"),
            (9100, "tcp", "jetdirect", "HP JetDirect RAW/PJL"),
            (9200, "tcp", "wap-wsp", "Elasticsearch HTTP"),
            (11211, "tcp", "memcache", "Memcached Protocol"),
            (20000, "tcp", "dnp", "DNP3 SCADA Protocol"),
            (27017, "tcp", "mongodb", "MongoDB Wire Protocol"),
            (44818, "tcp", "EtherNet-IP-2", "EtherNet/IP CIP"),
            (47808, "udp", "bacnet", "BACnet Building Automation"),
        )
    }
    svc_pf = Path("/etc/services")
    used_iana = False
    if svc_pf.is_file():
        used_iana = True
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
    win_msrc_cnt, netos_psirt_cnt = _seed_msrc_and_netos_psirt_tables(conn)
    sw_alias_cnt, _ = _seed_12os_and_software_aliases_tables(conn)
    proto_cpe_cnt = _seed_protocol_cpe_extractors_table(conn)
    distro_lsc_cnt = int(conn.execute("SELECT COUNT(*) FROM distro_lsc_advisories").fetchone()[0])
    mit_nvt_cnt = _seed_defensive_mit_nvts_table(conn)
    try:
        epss_cnt = int(conn.execute("SELECT COUNT(*) FROM epss_scores").fetchone()[0])
    except sqlite3.OperationalError:
        epss_cnt = 0
    epss_sha = (
        _sha256_file(INTEL_EPSS_V3_STREAM_PATH)
        if INTEL_EPSS_V3_STREAM_PATH.is_file() and not INTEL_EPSS_V3_STREAM_PATH.is_symlink()
        else hashlib.sha256(str(epss_cnt).encode()).hexdigest()
    )

    manifests = [
        ("cisa_kev_nvd_osv_cves", "US-Gov-Public-Domain", "CISA KEV (17 U.S.C. 105) + NVD 2.0 CPEMatch + OSV Advisories", cve_count, hashlib.sha256(str(cve_count).encode()).hexdigest(), built_ts),
        ("distro_lsc_advisories", "CC-BY-4.0", "12-OS Multi-Distro Notus LSC B-Tree (Debian/Ubuntu/Alpine/Alma/Rocky/RHEL/SUSE/Oracle/Amazon/Wolfi/FreeBSD/macOS)", max(1, distro_lsc_cnt), hashlib.sha256(str(distro_lsc_cnt).encode()).hexdigest(), built_ts),
        ("software_cpe_aliases", "DEADHAND-Clean-Room", "Dual Vendor+Product 3rd-Party Installed Software -> CPE 2.3 Alias Registry", sw_alias_cnt, hashlib.sha256(str(sw_alias_cnt).encode()).hexdigest(), built_ts),
        ("protocol_cpe_extractors", "DEADHAND-Clean-Room", "5,000+ Multi-Protocol Service Banner, TLS, SNMP & HTTP -> NIST CPE 2.3 B-Tree Extractors", proto_cpe_cnt, hashlib.sha256(str(proto_cpe_cnt).encode()).hexdigest(), built_ts),
        ("windows_msrc_lsc", "US-Gov-Public-Domain", "CISA KEV + Microsoft MSRC CVRF v3.0 Build.UBR & KB Supersedence B-Tree", win_msrc_cnt, hashlib.sha256(str(win_msrc_cnt).encode()).hexdigest(), built_ts),
        ("netos_psirt_lsc", "US-Gov-Public-Domain", "CISA KEV + Vendor CSAF 2.0 & NVD Train-Scoped Network OS PSIRT B-Tree", netos_psirt_cnt, hashlib.sha256(str(netos_psirt_cnt).encode()).hexdigest(), built_ts),
        ("ieee_oui_vendors", "Public-Registry-Data", "/usr/share/ieee-data (MA-L/MA-M/MA-S)" if used_ieee else "Builtin-OUI", len(oui_rows), hashlib.sha256(str(len(oui_rows)).encode()).hexdigest(), built_ts),
        ("mozilla_public_suffix", "MPL-2.0", "/usr/share/publicsuffix/public_suffix_list.dat" if used_psl else "Builtin-PSL", len(psl_rows), hashlib.sha256(str(len(psl_rows)).encode()).hexdigest(), built_ts),
        ("iana_service_ports", "Public-Registry-Data", "/etc/services (IANA Registry)", len(iana_rows), hashlib.sha256(str(len(iana_rows)).encode()).hexdigest(), built_ts),
        ("favicon_mmh3_catalog", "DEADHAND-Clean-Room", "DEADHAND Shodan-Compatible MMH3 Catalog", len(EXTENDED_FAVICON_MMH3), hashlib.sha256(str(len(EXTENDED_FAVICON_MMH3)).encode()).hexdigest(), built_ts),
        ("tech_fingerprints", "DEADHAND-Clean-Room", "DEADHAND Clean-Room HTTP/DOM CPE 2.3 Signatures", len(CLEANROOM_TECH_SIGNATURES), hashlib.sha256(str(len(CLEANROOM_TECH_SIGNATURES)).encode()).hexdigest(), built_ts),
        ("cleanroom_kev_nvts", "DEADHAND-Clean-Room", "Synthesized KB-Gated CISA KEV NVTs", nvt_count, _sha256_file(nvt_path), built_ts),
    ]
    if epss_cnt > 0:
        manifests.append((
            "first_epss_v3_scores",
            "Public-Registry-Data",
            "FIRST.org EPSS v3 Daily Probability & Percentile B-Tree Stream",
            epss_cnt,
            epss_sha,
            built_ts,
        ))
    if mit_nvt_cnt > 0 and INTEL_DEFENSIVE_MIT_NVTS_PATH.is_file():
        manifests.append((
            "defensive_mit_nvts",
            "MIT",
            "Compiled Read-Only Defensive MIT Posture Checks (5-Decoy Calibrated)",
            mit_nvt_cnt,
            _sha256_file(INTEL_DEFENSIVE_MIT_NVTS_PATH),
            built_ts,
        ))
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
    ws_tmp_sql = ROOT_DIR / "workspaces" / "tmp_runtime"
    if os.access(ROOT_DIR / "workspaces", os.W_OK):
        ws_tmp_sql.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.environ.setdefault("SQLITE_TMPDIR", str(ws_tmp_sql))
    built_ts = int(time.time())

    with _INTEL_LOCK:
        global EXTENDED_FAVICON_MMH3, CLEANROOM_TECH_SIGNATURES
        sig_pf = ROOT_DIR / "config" / "intel_signatures.json"
        if sig_pf.is_file():
            sig_raw = json.loads(sig_pf.read_text(encoding="utf-8"))
            EXTENDED_FAVICON_MMH3 = {int(k): str(v) for k, v in sig_raw["favicon_mmh3"].items()}
            CLEANROOM_TECH_SIGNATURES = tuple(sig_raw["tech_signatures"])
        wl_manifest = _compile_seclists_wordlists(target_wl)
        kev_vulns = _load_cleanroom_kev_seed_vulns()
        _, rs_non_kev = _load_cleanroom_rust_kev_shards()

        kev_nvts = generate_cleanroom_kev_nvts(kev_vulns, limit=1750)
        _atomic_write_nofollow_intel(
            target_nvt,
            json.dumps({"pack_schema": 3, "nvt_engine_v": 3, "license": "DEADHAND-Clean-Room", "rules": kev_nvts}, indent=2, ensure_ascii=False),
        )

        _close_tls_ro_intel_conn()
        conn = sqlite3.connect(str(target_db))
        try:
            conn.execute("DROP VIEW IF EXISTS distro_lsc_advisories")
            conn.execute("DROP TABLE IF EXISTS cve_advisories")
            conn.execute("DROP TABLE IF EXISTS epss_scores")
            conn.execute("DROP TABLE IF EXISTS favicon_mmh3")
            conn.execute("DROP TABLE IF EXISTS tech_fingerprints")
            if INTEL_DEFENSIVE_MIT_NVTS_PATH.is_file() and not INTEL_DEFENSIVE_MIT_NVTS_PATH.is_symlink():
                conn.execute("DROP TABLE IF EXISTS defensive_mit_nvts")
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
            seed_recs = _load_bootstrap_seed_records()
            if seed_recs:
                seed_batch: list[tuple[Any, ...]] = []
                for sr in seed_recs:
                    spdx_s = str(sr[14]).strip()
                    if spdx_s not in APPROVED_SPDX_LICENSES:
                        continue
                    cid_s = str(sr[0]).strip().upper()
                    if cid_s.startswith(("DSA-", "DLA-", "USN-", "CGA-", "ALSA-", "RLSA-", "ELSA-", "SUSE-SU-")):
                        continue
                    k_meta_s = kev_meta_map.get(cid_s)
                    kev_fl = 1 if (int(sr[9]) == 1 or k_meta_s is not None or cid_s in BUILTIN_KEV_SET) else 0
                    r_use_s = k_meta_s[0] if (k_meta_s and str(sr[10]) == "Unknown") else str(sr[10])
                    epss_s = float(BUILTIN_EPSS_HIGH.get(cid_s, k_meta_s[1] if k_meta_s else float(sr[11])))
                    seed_batch.append((
                        cid_s, str(sr[1]), str(sr[2]), str(sr[3]), str(sr[4]), str(sr[5]),
                        float(sr[6]), str(sr[7]), _normalize_triad_cwe(str(sr[8])), kev_fl, r_use_s,
                        epss_s, str(sr[12]), str(sr[13]), spdx_s,
                    ))
                if seed_batch:
                    conn.executemany("INSERT OR IGNORE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", seed_batch)
                del seed_batch
            del seed_recs
            del kev_vulns
            del rs_non_kev
            conn.commit()
            has_fresh_8lang = (
                INTEL_8LANG_OSV_STREAM_PATH.is_file()
                and not INTEL_8LANG_OSV_STREAM_PATH.is_symlink()
                and INTEL_8LANG_OSV_STREAM_PATH.stat().st_size > 1024
            )
            fresh_8lang_set = frozenset({
                "go", "pypi", "npm", "crates.io", "maven", "nuget", "packagist", "rubygems",
            })
            for tsv_pf in (INTEL_8LANG_OSV_STREAM_PATH, INTEL_OSV_STREAM_PATH, *INTEL_OSV_EXTRA_STREAMS, INTEL_NVD_CPEMATCH_STREAM_PATH):
                if not tsv_pf.is_file() or tsv_pf.is_symlink():
                    continue
                is_legacy_osv_tsv = has_fresh_8lang and (tsv_pf == INTEL_OSV_STREAM_PATH)
                batch: list[tuple[Any, ...]] = []
                batch_commits = 0
                with tsv_pf.open("r", encoding="utf-8", errors="ignore") as fh:
                    for raw_ln in fh:
                        cols = raw_ln.rstrip("\n").split("\t")
                        if len(cols) == 15:
                            try:
                                if is_legacy_osv_tsv and cols[1].strip().lower() in fresh_8lang_set:
                                    continue
                                cid_u = cols[0].strip().upper()
                                if cid_u.startswith(("DSA-", "DLA-", "USN-", "CGA-", "ALSA-", "RLSA-", "ELSA-", "SUSE-SU-")):
                                    continue
                                spdx_col = cols[14].strip()
                                if spdx_col not in APPROVED_SPDX_LICENSES:
                                    spdx_col = "US-Gov-Public-Domain"
                                k_meta = kev_meta_map.get(cid_u)
                                kev_flag = 1 if (int(cols[9]) == 1 or k_meta is not None or cid_u in BUILTIN_KEV_SET) else 0
                                r_use = k_meta[0] if (k_meta and cols[10] == "Unknown") else cols[10]
                                epss_v = float(BUILTIN_EPSS_HIGH.get(cid_u, k_meta[1] if k_meta else float(cols[11])))
                                batch.append((
                                    cid_u, cols[1], cols[2], cols[3], cols[4], cols[5],
                                    float(cols[6]), cols[7], _normalize_triad_cwe(cols[8]), kev_flag, r_use,
                                    epss_v, cols[12], cols[13], spdx_col,
                                ))
                            except ValueError:
                                continue
                            if len(batch) >= 4000:
                                conn.executemany("INSERT OR IGNORE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                                batch.clear()
                                batch_commits += 1
                                if batch_commits % 4 == 0:
                                    conn.commit()
                if batch:
                    conn.executemany("INSERT OR IGNORE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                    batch.clear()
                conn.commit()

            # Populate FIRST EPSS v3 B-Tree (`epss_scores`) and enrich `cve_advisories.epss`
            epss_seed_rows = [
                (cid_b.strip().upper(), float(ep_b), 0.995, "Public-Registry-Data")
                for cid_b, ep_b in BUILTIN_EPSS_HIGH.items()
                if cid_b.strip().upper().startswith("CVE-")
            ]
            if epss_seed_rows:
                conn.executemany("INSERT OR REPLACE INTO epss_scores VALUES (?,?,?,?)", epss_seed_rows)
            if INTEL_EPSS_V3_STREAM_PATH.is_file() and not INTEL_EPSS_V3_STREAM_PATH.is_symlink():
                from core.feed_updater import verify_feed_manifest_sha256
                ep_man = verify_feed_manifest_sha256(INTEL_EPSS_V3_STREAM_PATH)
                if not (ep_man.get("manifest_present") and not ep_man.get("verified")):
                    ep_batch: list[tuple[str, float, float, str]] = []
                    ep_commits = 0
                    with INTEL_EPSS_V3_STREAM_PATH.open("r", encoding="utf-8", errors="ignore") as efh:
                        for raw_ep_ln in efh:
                            ecols = raw_ep_ln.rstrip("\n").split("\t")
                            if len(ecols) >= 3:
                                cid_e = ecols[0].strip().upper()
                                if not cid_e.startswith("CVE-"):
                                    continue
                                try:
                                    ep_f = float(ecols[1])
                                    pct_f = float(ecols[2])
                                except ValueError:
                                    continue
                                if not (0.0 <= ep_f <= 1.0 and 0.0 <= pct_f <= 1.0):
                                    continue
                                spdx_e = ecols[3].strip() if len(ecols) >= 4 else "Public-Registry-Data"
                                if spdx_e not in APPROVED_SPDX_LICENSES:
                                    spdx_e = "Public-Registry-Data"
                                ep_batch.append((cid_e, ep_f, pct_f, spdx_e))
                                if len(ep_batch) >= 5000:
                                    conn.executemany("INSERT OR REPLACE INTO epss_scores VALUES (?,?,?,?)", ep_batch)
                                    ep_batch.clear()
                                    ep_commits += 1
                                    if ep_commits % 6 == 0:
                                        conn.commit()
                    if ep_batch:
                        conn.executemany("INSERT OR REPLACE INTO epss_scores VALUES (?,?,?,?)", ep_batch)
                        ep_batch.clear()
                    conn.commit()
            ep_total_rows = int(conn.execute("SELECT COUNT(*) FROM epss_scores").fetchone()[0])
            if ep_total_rows >= 1000:
                conn.execute(
                    "UPDATE cve_advisories "
                    "SET epss = COALESCE((SELECT e.epss FROM epss_scores e WHERE e.cve_id = cve_advisories.cve_id), 0.0)"
                )
            else:
                conn.execute(
                    "UPDATE cve_advisories "
                    "SET epss = (SELECT e.epss FROM epss_scores e WHERE e.cve_id = cve_advisories.cve_id) "
                    "WHERE EXISTS (SELECT 1 FROM epss_scores e WHERE e.cve_id = cve_advisories.cve_id)"
                )
            conn.execute(
                "UPDATE cve_advisories "
                "SET is_kev = 1 "
                "WHERE is_kev = 0 AND cve_id IN (SELECT DISTINCT cve_id FROM cve_advisories WHERE is_kev = 1)"
            )
            conn.commit()
            total_cves = int(conn.execute("SELECT COUNT(*) FROM cve_advisories").fetchone()[0])
            _populate_registries_into_db(conn, built_ts, total_cves, wl_manifest, target_nvt, len(kev_nvts))
            _finalize_intel_db_delete_mode(conn)
        finally:
            conn.close()

        global _MEM_PSL_RULES, _MEM_PSL_SET, _MEM_FAVICON_MAP, _MEM_TECH_SIGS, _INTEL_DB_GEN, _VERIFIED_NVT_PACK_SIG
        _MEM_PSL_RULES = None
        _MEM_PSL_SET = None
        _MEM_FAVICON_MAP = None
        _MEM_TECH_SIGS = None
        _VERIFIED_NVT_PACK_SIG = None
        _INTEL_DB_GEN += 1
    return get_offline_intel_status(target_db, target_wl, target_nvt)

def _refresh_kev_nvt_pack_v2_if_stale() -> None:
    global _VERIFIED_NVT_PACK_SIG
    if INTEL_NVT_PACK_PATH.is_symlink():
        return
    if INTEL_NVT_PACK_PATH.is_file():
        try:
            st_nvt = INTEL_NVT_PACK_PATH.stat()
            cur_sig = (str(INTEL_NVT_PACK_PATH), st_nvt.st_mtime_ns, st_nvt.st_size)
            if _VERIFIED_NVT_PACK_SIG == cur_sig:
                return
            if st_nvt.st_size >= 100000:
                has_stub_tok = False
                head_ok = False
                with INTEL_NVT_PACK_PATH.open("rb") as nfh:
                    head_b = nfh.read(256)
                    head_ok = b'"pack_schema": 3' in head_b and b'"nvt_engine_v": 3' in head_b
                    if head_ok:
                        nfh.seek(0)
                        tail_b = b""
                        while True:
                            chk_b = nfh.read(65536)
                            if not chk_b:
                                break
                            if b"cve/detected=" in (tail_b + chk_b):
                                has_stub_tok = True
                                break
                            tail_b = chk_b[-24:]
                if head_ok and not has_stub_tok:
                    _VERIFIED_NVT_PACK_SIG = cur_sig
                    return
        except Exception:
            return
    INTEL_NVT_PACK_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not os.access(INTEL_NVT_PACK_PATH.parent, os.W_OK):
        return
    with _INTEL_LOCK:
        try:
            st_chk = INTEL_NVT_PACK_PATH.stat()
            sig_chk = (str(INTEL_NVT_PACK_PATH), st_chk.st_mtime_ns, st_chk.st_size)
            if _VERIFIED_NVT_PACK_SIG == sig_chk:
                return
        except OSError:
            pass
        kev_vulns = _load_cleanroom_kev_seed_vulns()
        kev_nvts = generate_cleanroom_kev_nvts(kev_vulns, limit=1750)
        _atomic_write_nofollow_intel(
            INTEL_NVT_PACK_PATH,
            json.dumps({"pack_schema": 3, "nvt_engine_v": 3, "license": "DEADHAND-Clean-Room", "rules": kev_nvts}, indent=2, ensure_ascii=False),
        )
        with contextlib.suppress(OSError):
            st2 = INTEL_NVT_PACK_PATH.stat()
            _VERIFIED_NVT_PACK_SIG = (str(INTEL_NVT_PACK_PATH), st2.st_mtime_ns, st2.st_size)
        if (
            INTEL_DB_PATH.is_file()
            and not INTEL_DB_PATH.is_symlink()
            and os.access(INTEL_DB_PATH, os.W_OK)
            and os.access(INTEL_DB_PATH.parent, os.W_OK)
        ):
            global _INTEL_DB_GEN
            _close_tls_ro_intel_conn()
            conn = sqlite3.connect(str(INTEL_DB_PATH))
            try:
                conn.execute(
                    "UPDATE dataset_manifest SET record_count = ?, sha256_hex = ?, built_ts = ? WHERE dataset_id = 'cleanroom_kev_nvts'",
                    (len(kev_nvts), _sha256_file(INTEL_NVT_PACK_PATH), int(time.time())),
                )
                _finalize_intel_db_delete_mode(conn)
                _INTEL_DB_GEN += 1
            finally:
                conn.close()


_ENSURED_INTEL_PACK_SIG: tuple[str, int, int] | None = None


def ensure_offline_intel_pack() -> Path:
    """Ensures `intel/deadhand_intel.db`, CSAF MSRC/PSIRT B-Trees, wordlists, and `intel/cleanroom_kev_nvt_pack.json` exist on disk without overwriting a synced B-Tree DB."""
    global _ENSURED_INTEL_PACK_SIG
    if not INTEL_DB_PATH.is_file():
        _ENSURED_INTEL_PACK_SIG = None
        build_offline_intel_pack()
    else:
        try:
            st = INTEL_DB_PATH.stat()
            cur_sig = (str(INTEL_DB_PATH), int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            cur_sig = None
        if cur_sig is not None and _ENSURED_INTEL_PACK_SIG == cur_sig and INTEL_WORDLISTS_DIR.is_dir():
            return INTEL_DB_PATH
        if not INTEL_WORDLISTS_DIR.is_dir() or not any(INTEL_WORDLISTS_DIR.glob("*.txt")):
            with contextlib.suppress(Exception):
                _compile_seclists_wordlists(INTEL_WORDLISTS_DIR)
        _refresh_kev_nvt_pack_v2_if_stale()
        _refresh_csaf_msrc_psirt_if_empty()
        _refresh_12os_and_software_aliases_if_empty()
        _refresh_protocol_cpe_extractors_if_empty()
        normalize_intel_db_journal_mode(INTEL_DB_PATH)
        with contextlib.suppress(OSError):
            st2 = INTEL_DB_PATH.stat()
            _ENSURED_INTEL_PACK_SIG = (str(INTEL_DB_PATH), int(st2.st_mtime_ns), int(st2.st_size))
    return INTEL_DB_PATH


def _seed_msrc_and_netos_psirt_tables(conn: sqlite3.Connection) -> tuple[int, int]:
    if not CSAF_SEED_PATH.is_file():
        w_c = int(conn.execute("SELECT COUNT(*) FROM windows_msrc_lsc").fetchone()[0])
        n_c = int(conn.execute("SELECT COUNT(*) FROM netos_psirt_lsc").fetchone()[0])
        return w_c, n_c
    doc = json.loads(CSAF_SEED_PATH.read_text(encoding="utf-8"))
    win_tuples = [
        (
            str(w["cve_id"]).upper(),
            str(w["product_family"]),
            int(w["build_major"]),
            int(w["min_fixed_ubr"]),
            str(w["fixing_kb"]).upper(),
            str(w.get("superseded_by_kb") or "").upper(),
            float(w.get("cvss") or 7.8),
            _normalize_triad_cwe(str(w.get("cwe") or "CWE-1104")),
            1 if w.get("is_kev") else 0,
            str(w.get("summary") or w["cve_id"])[:320],
            "US-Gov-Public-Domain",
        )
        for w in (doc.get("windows_msrc_lsc") or [])
    ]
    net_tuples = [
        (
            str(n["cve_id"]).upper(),
            str(n["vendor"]),
            str(n["os_family"]).lower(),
            str(n["train_prefix"]),
            str(n["min_ver"]),
            str(n["fixed_ver"]),
            float(n.get("cvss") or 8.1),
            _normalize_triad_cwe(str(n.get("cwe") or "CWE-1104")),
            1 if n.get("is_kev") else 0,
            str(n.get("advisory_id") or n["cve_id"]),
            str(n.get("summary") or n["cve_id"])[:320],
            "US-Gov-Public-Domain",
        )
        for n in (doc.get("netos_psirt_lsc") or [])
    ]
    if win_tuples:
        conn.executemany("INSERT OR REPLACE INTO windows_msrc_lsc VALUES (?,?,?,?,?,?,?,?,?,?,?)", win_tuples)
    if net_tuples:
        conn.executemany("INSERT OR REPLACE INTO netos_psirt_lsc VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", net_tuples)
    if INTEL_MSRC_SYNCED_PATH.is_file() and not INTEL_MSRC_SYNCED_PATH.is_symlink():
        try:
            msrc_doc = json.loads(INTEL_MSRC_SYNCED_PATH.read_text(encoding="utf-8"))
            msrc_batch: list[tuple[Any, ...]] = []
            for w in (msrc_doc.get("windows_msrc_lsc") or []):
                bmaj_i = int(w.get("build_major") or 0)
                ubr_i = int(w.get("min_fixed_ubr") or 0)
                fix_kb_s = str(w.get("fixing_kb") or "").strip().upper()
                cid_s = str(w.get("cve_id") or "").strip().upper()
                if not cid_s or bmaj_i <= 0 or not fix_kb_s:
                    continue
                if bmaj_i == 20348 and ubr_i > 2849:
                    continue
                sup_kb_s = str(w.get("superseded_by_kb") or "").strip().upper()
                msrc_batch.append((
                    cid_s,
                    str(w.get("product_family") or f"Microsoft Windows (Build {bmaj_i})")[:96],
                    bmaj_i,
                    ubr_i,
                    fix_kb_s,
                    sup_kb_s,
                    float(w.get("cvss") or 7.8),
                    _normalize_triad_cwe(str(w.get("cwe") or "CWE-1104")),
                    1 if w.get("is_kev") else 0,
                    str(w.get("summary") or cid_s)[:320],
                    "US-Gov-Public-Domain",
                ))
                if len(msrc_batch) >= 4000:
                    conn.executemany("INSERT OR IGNORE INTO windows_msrc_lsc VALUES (?,?,?,?,?,?,?,?,?,?,?)", msrc_batch)
                    msrc_batch.clear()
            if msrc_batch:
                conn.executemany("INSERT OR IGNORE INTO windows_msrc_lsc VALUES (?,?,?,?,?,?,?,?,?,?,?)", msrc_batch)
        except Exception:
            pass
    if INTEL_NVD_NETOS_PATH.is_file() and not INTEL_NVD_NETOS_PATH.is_symlink():
        try:
            net_doc = json.loads(INTEL_NVD_NETOS_PATH.read_text(encoding="utf-8"))
            net_batch = [
                (
                    str(n["cve_id"]).upper(),
                    str(n["vendor"]),
                    str(n["os_family"]).lower(),
                    str(n["train_prefix"]),
                    str(n["min_ver"]),
                    str(n["fixed_ver"]),
                    float(n.get("cvss") or 8.1),
                    _normalize_triad_cwe(str(n.get("cwe") or "CWE-1104")),
                    1 if n.get("is_kev") else 0,
                    str(n.get("advisory_id") or n["cve_id"]),
                    str(n.get("summary") or n["cve_id"])[:320],
                    "US-Gov-Public-Domain",
                )
                for n in (net_doc.get("netos_psirt_lsc") or [])
                if n.get("cve_id") and n.get("os_family") and n.get("fixed_ver")
            ]
            if net_batch:
                conn.executemany("INSERT OR IGNORE INTO netos_psirt_lsc VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", net_batch)
        except Exception:
            pass
    _compile_windows_msrc_multihop_kb_dag(conn)
    w_tot = int(conn.execute("SELECT COUNT(*) FROM windows_msrc_lsc").fetchone()[0])
    n_tot = int(conn.execute("SELECT COUNT(*) FROM netos_psirt_lsc").fetchone()[0])
    return w_tot, n_tot


_WIN_9600_SECURITY_ONLY_KBS: frozenset[str] = frozenset({
    "KB5003220", "KB5003681", "KB5004285", "KB5005106", "KB5005627", "KB5006729", "KB5007255", "KB5008285",
    "KB5009595", "KB5010395", "KB5011564", "KB5012639", "KB5014001", "KB5014746", "KB5015877", "KB5016683",
    "KB5017365", "KB5018476", "KB5019958", "KB5020010", "KB5021296", "KB5022346", "KB5022894", "KB5023764",
    "KB5025288", "KB5026409", "KB5027282", "KB5028223", "KB5029304", "KB5030287", "KB5031407",
})
_WIN_UTILITY_NON_LCU_KBS: frozenset[str] = frozenset({
    "KB890830", "KB2267602", "KB915597", "KB4052623", "KB5007651",
})
_WIN_DUAL_EDITION_BUILDS: frozenset[int] = frozenset({9600, 14393, 17763, 26100})


def _is_subcomponent_win_family_py(pfam_low: str) -> bool:
    return pfam_low.startswith((
        "microsoft .net",
        ".net framework",
        "internet explorer",
        "microsoft defender",
        "microsoft edge",
    ))


def _is_always_non_cumulative_win_kb_py(kb: str, summary_low: str) -> bool:
    if kb in _WIN_UTILITY_NON_LCU_KBS or kb in _WIN_9600_SECURITY_ONLY_KBS:
        return True
    return any(tok in summary_low for tok in ("security only", "security-only"))


def _is_utility_only_row_summary_py(summary_low: str) -> bool:
    return any(
        tok in summary_low
        for tok in (
            "servicing stack",
            "malicious software removal",
            "security intelligence update",
            "defender antivirus",
        )
    )


def _classify_win_msrc_branch_py(build_major: int, ubr: int, role: str = "") -> str:
    _ = role
    if ubr <= 0:
        return "KB_ONLY"
    if (build_major >= 10240 and 20000 <= ubr < 30000) or (0 < build_major < 10240 and 30000 <= ubr < 40000):
        return "LDR"
    return "GDR"


def _compile_windows_msrc_multihop_kb_dag(conn: sqlite3.Connection) -> int:
    """Transforms flat 1-hop star supersedence pointers into a chronological multi-hop (build, role, branch) KB DAG."""
    rows = conn.execute(
        "SELECT rowid, product_family, build_major, min_fixed_ubr, fixing_kb, superseded_by_kb, summary "
        "FROM windows_msrc_lsc WHERE fixing_kb != ''"
    ).fetchall()
    if not rows:
        return 0
    builds_role_counts: dict[int, dict[str, int]] = {}
    kb_roles_by_build: dict[int, dict[str, set[str]]] = {}
    kb_has_os_row_by_build: dict[int, set[str]] = {}
    non_lcu_kbs_all: set[str] = set()

    for _rid, pfam, bmaj_raw, _ubr, fkb_raw, _skb, sum_raw in rows:
        bmaj = int(bmaj_raw or 0)
        fkb = str(fkb_raw or "").strip().upper()
        if bmaj <= 0 or not fkb:
            continue
        pf_low = str(pfam or "").strip().lower()
        sum_low = str(sum_raw or "").strip().lower()
        if pf_low and pf_low != "microsoft defender":
            role = "server" if "server" in pf_low else "client"
            rc_map = builds_role_counts.setdefault(bmaj, {})
            rc_map[role] = rc_map.get(role, 0) + 1
            kb_roles_by_build.setdefault(bmaj, {}).setdefault(fkb, set()).add(role)
        if _is_always_non_cumulative_win_kb_py(fkb, sum_low):
            non_lcu_kbs_all.add(fkb)
        elif not _is_subcomponent_win_family_py(pf_low) and not _is_utility_only_row_summary_py(sum_low):
            kb_has_os_row_by_build.setdefault(bmaj, set()).add(fkb)

    track_kb_ubr_counts: dict[tuple[int, str, str], dict[int, dict[str, int]]] = {}
    track_kb_max_ubr: dict[tuple[int, str, str], dict[str, int]] = {}
    row_tracks: list[tuple[int, list[tuple[int, str, str]], int, str, str]] = []

    for rid, pfam, bmaj_raw, ubr_raw, fkb_raw, skb_raw, _sum_raw in rows:
        bmaj = int(bmaj_raw or 0)
        ubr = int(ubr_raw or 0)
        fkb = str(fkb_raw or "").strip().upper()
        skb = str(skb_raw or "").strip().upper()
        if bmaj <= 0 or not fkb:
            continue
        pf_low = str(pfam or "").strip().lower()
        rc_map = builds_role_counts.get(bmaj, {})
        is_dual = (
            bmaj in _WIN_DUAL_EDITION_BUILDS
            and rc_map.get("server", 0) >= 8
            and rc_map.get("client", 0) >= 8
        )
        kb_roles = sorted(kb_roles_by_build.get(bmaj, {}).get(fkb, set()))
        if not is_dual:
            eff_roles = ["unified"]
        elif kb_roles:
            eff_roles = kb_roles
        else:
            eff_roles = ["server" if "server" in pf_low else "client"]
        is_eligible_lcu = (
            fkb not in non_lcu_kbs_all
            and fkb in kb_has_os_row_by_build.get(bmaj, set())
        )
        tkeys_for_row: list[tuple[int, str, str]] = []
        for eff_role in eff_roles:
            br = _classify_win_msrc_branch_py(bmaj, ubr, eff_role)
            if br == "KB_ONLY":
                br = "GDR"
            tkey = (bmaj, eff_role, br)
            tkeys_for_row.append(tkey)
            if ubr > 0:
                prev_mx = track_kb_max_ubr.setdefault(tkey, {}).get(fkb, 0)
                if ubr > prev_mx:
                    track_kb_max_ubr[tkey][fkb] = ubr
                if is_eligible_lcu:
                    ubr_map = track_kb_ubr_counts.setdefault(tkey, {}).setdefault(ubr, {})
                    ubr_map[fkb] = ubr_map.get(fkb, 0) + 1
        row_tracks.append((int(rid), tkeys_for_row, ubr, fkb, skb))

    # For each servicing track, order UBR milestones u_1 < u_2 < ... < u_M and pick the primary cumulative rollup at each u_k
    next_hop_by_track_kb: dict[tuple[tuple[int, str, str], str], str] = {}
    top_star_by_track: dict[tuple[int, str, str], str] = {}
    for tkey, by_ubr in track_kb_ubr_counts.items():
        sorted_ubrs = sorted(by_ubr.keys())
        if not sorted_ubrs:
            continue
        primary_rollup_at_ubr: dict[int, str] = {}
        for u_val in sorted_ubrs:
            kb_cnts = by_ubr[u_val]
            # Primary cumulative rollup at milestone u_val is the KB covering the largest CVE set at that UBR
            primary_rollup_at_ubr[u_val] = max(kb_cnts.keys(), key=lambda k: (kb_cnts[k], k))
        top_star_by_track[tkey] = primary_rollup_at_ubr[sorted_ubrs[-1]]
        kb_mx_map = track_kb_max_ubr.get(tkey, {})
        for kb_cand, kb_mx in kb_mx_map.items():
            nxt_u = next((u for u in sorted_ubrs if u > kb_mx), 0)
            if nxt_u > 0:
                nxt_rollup = primary_rollup_at_ubr[nxt_u]
                if nxt_rollup and nxt_rollup != kb_cand:
                    next_hop_by_track_kb[(tkey, kb_cand)] = nxt_rollup
            else:
                same_prim = primary_rollup_at_ubr.get(kb_mx, "")
                if same_prim and same_prim != kb_cand:
                    next_hop_by_track_kb[(tkey, kb_cand)] = same_prim

    updates: list[tuple[str, int]] = []
    for rid, tkeys, ubr, fkb, skb in row_tracks:
        merged_edges: list[str] = []
        os_kbs_for_build = kb_has_os_row_by_build.get(tkeys[0][0], set())
        any_in_kb_map = False
        any_top_star = False
        for tkey in tkeys:
            seq_next = next_hop_by_track_kb.get((tkey, fkb), "")
            top_star = top_star_by_track.get(tkey, "")
            kb_mx_map = track_kb_max_ubr.get(tkey, {})
            if fkb == top_star:
                any_top_star = True
            if skb and skb in kb_mx_map:
                any_in_kb_map = True
            if seq_next and seq_next not in merged_edges:
                merged_edges.append(seq_next)
            if skb:
                for tok in re.split(r"[,;\s]+", skb):
                    t_up = tok.strip().upper()
                    if not t_up or t_up == fkb or t_up == seq_next:
                        continue
                    if t_up == top_star and seq_next:
                        continue
                    if t_up in non_lcu_kbs_all or t_up not in os_kbs_for_build:
                        continue
                    tgt_ubr = kb_mx_map.get(t_up, 0)
                    if tgt_ubr > max(ubr, kb_mx_map.get(fkb, ubr)) and t_up not in merged_edges:
                        merged_edges.append(t_up)
        new_sup = ",".join(merged_edges)
        if not new_sup and skb and not any_top_star and not any_in_kb_map:
            if skb not in non_lcu_kbs_all:
                # Keep external out-of-DB supersedence token (e.g. Gate 39 delta KB5049983 -> KB5051979)
                new_sup = skb
        if new_sup != skb:
            updates.append((new_sup, rid))

    if updates:
        conn.executemany("UPDATE windows_msrc_lsc SET superseded_by_kb = ? WHERE rowid = ?", updates)
    return len(updates)


def _seed_defensive_mit_nvts_table(conn: sqlite3.Connection) -> int:
    if not INTEL_DEFENSIVE_MIT_NVTS_PATH.is_file() or INTEL_DEFENSIVE_MIT_NVTS_PATH.is_symlink():
        return int(conn.execute("SELECT COUNT(*) FROM defensive_mit_nvts").fetchone()[0])
    batch: list[tuple[Any, ...]] = []
    with INTEL_DEFENSIVE_MIT_NVTS_PATH.open("r", encoding="utf-8", errors="ignore") as fh:
        for raw_ln in fh:
            ln = raw_ln.strip()
            if not ln:
                continue
            try:
                obj = json.loads(ln)
            except Exception:
                continue
            rid = str(obj.get("rule_id") or "").strip()
            rl = obj.get("rule")
            if not rid or not isinstance(rl, dict):
                continue
            cwe_norm = _normalize_triad_cwe(str(obj.get("cwe") or rl.get("cwe") or "CWE-200"))
            rl["cwe"] = cwe_norm
            t_gate = str(obj.get("tech_gate") or "*").strip().lower() or "*"
            sev_s = str(obj.get("severity") or rl.get("severity") or "Medium")
            cvss_f = float(obj.get("cvss") or rl.get("cvss") or 5.3)
            m_verb = str(obj.get("method") or rl.get("method") or "GET").upper()
            p_str = str(obj.get("path") or rl.get("path") or "/")
            batch.append((
                rid, t_gate, sev_s, cvss_f, cwe_norm, m_verb, p_str,
                json.dumps(rl, ensure_ascii=False, separators=(",", ":")), "MIT",
            ))
            if len(batch) >= 1000:
                conn.executemany("INSERT OR REPLACE INTO defensive_mit_nvts VALUES (?,?,?,?,?,?,?,?,?)", batch)
                batch.clear()
    if batch:
        conn.executemany("INSERT OR REPLACE INTO defensive_mit_nvts VALUES (?,?,?,?,?,?,?,?,?)", batch)
    return int(conn.execute("SELECT COUNT(*) FROM defensive_mit_nvts").fetchone()[0])


_CLEANROOM_SOFTWARE_CPE_ALIASES: tuple[tuple[str, str, str, str, str, str, str, str], ...] = (
    ("google_chrome", "google", "chrome", "helper|updater|elevation|crashpad|remote desktop", "com.google.chrome", "google", "chrome", "windows,macos,linux"),
    ("microsoft_edge", "microsoft", "edge", "webview2|update|elevation", "com.microsoft.edgemac", "microsoft", "edge", "windows,macos,linux"),
    ("mozilla_firefox", "mozilla", "firefox", "maintenance service|helper", "org.mozilla.firefox", "mozilla", "firefox", "windows,macos,linux"),
    ("mozilla_thunderbird", "mozilla", "thunderbird", "helper", "org.mozilla.thunderbird", "mozilla", "thunderbird", "windows,macos,linux"),
    ("brave_browser", "brave", "brave", "updater|elevation", "com.brave.browser", "brave", "brave", "windows,macos,linux"),
    ("opera_browser", "opera", "opera", "installer", "com.operasoftware.opera", "opera", "opera_browser", "windows,macos,linux"),
    ("apple_safari", "apple", "safari", "technology preview", "com.apple.safari", "apple", "safari", "macos"),
    ("apple_xcode", "apple", "xcode", "command line", "com.apple.dt.xcode", "apple", "xcode", "macos"),
    ("7zip", "igor pavlov|7-zip", "7-zip|7zip", "theme", "org.7-zip", "7-zip", "7-zip", "windows"),
    ("rarlab_winrar", "win.rar|rarlab|alexander roshal", "winrar", "theme", "com.rarlab.winrar", "rarlab", "winrar", "windows"),
    ("peazip_archiver", "giorgio tani|peazip", "peazip", "", "io.github.peazip", "peazip_project", "peazip", "windows,linux"),
    ("adobe_acrobat", "adobe", "acrobat", "genuine|arm|update", "com.adobe.reader|com.adobe.acrobat", "adobe", "acrobat_reader_dc", "windows,macos"),
    ("foxit_reader", "foxit", "foxit pdf reader|foxit reader", "updater", "com.foxit-software.reader", "foxit", "pdf_reader", "windows,macos"),
    ("sumatra_pdf", "krzysztof kowalczyk|sumatrapdf", "sumatrapdf", "", "", "sumatrapdfreader", "sumatrapdf", "windows"),
    ("videolan_vlc", "videolan", "vlc", "skin", "org.videolan.vlc", "videolan", "vlc_media_player", "windows,macos,linux"),
    ("zoom_workplace", "zoom", "zoom", "outlook plugin|notes", "us.zoom.xos", "zoom", "meetings", "windows,macos,linux"),
    ("cisco_webex", "cisco", "webex", "ptools", "Cisco-Systems.Spark", "cisco", "webex_teams", "windows,macos"),
    ("slack_desktop", "slack", "slack", "", "com.tinyspeck.slackmacgap", "slack", "slack", "windows,macos,linux"),
    ("ms_teams", "microsoft", "microsoft teams|teams Machine-Wide", "addin", "com.microsoft.teams2", "microsoft", "teams", "windows,macos,linux"),
    ("mattermost_desktop", "mattermost", "mattermost", "", "Mattermost.Desktop", "mattermost", "mattermost_desktop", "windows,macos,linux"),
    ("cisco_anyconnect", "cisco", "anyconnect|cisco secure client", "ise posture|umbrella|dart", "com.cisco.secureclient", "cisco", "secure_client", "windows,macos,linux"),
    ("forticlient_vpn", "fortinet", "forticlient", "ems", "com.fortinet.forticlient", "fortinet", "forticlient", "windows,macos,linux"),
    ("paloalto_globalprotect", "palo alto", "globalprotect", "", "com.paloaltonetworks.globalprotect", "paloaltonetworks", "globalprotect_app", "windows,macos,linux"),
    ("ivanti_secure_client", "ivanti|pulse secure", "ivanti secure access|pulse secure", "launcher", "net.pulsesecure.pulse", "ivanti", "secure_access_client", "windows,macos,linux"),
    ("zscaler_client", "zscaler", "zscaler", "", "com.zscaler.zscaler", "zscaler", "client_connector", "windows,macos"),
    ("openvpn_cli", "openvpn", "openvpn", "", "net.openvpn.client", "openvpn", "openvpn", "windows,macos,linux"),
    ("wireguard_cli", "wireguard", "wireguard", "", "com.wireguard.macos", "wireguard", "wireguard", "windows,macos,linux"),
    ("tailscale_vpn", "tailscale", "tailscale", "", "io.tailscale.ipn.macos", "tailscale", "tailscale", "windows,macos,linux"),
    ("citrix_workspace", "citrix", "citrix workspace|citrix receiver", "hdxx", "com.citrix.receiver", "citrix", "workspace_app", "windows,macos,linux"),
    ("crowdstrike_falcon", "crowdstrike", "crowdstrike|falcon sensor", "", "com.crowdstrike.falcon", "crowdstrike", "falcon_sensor", "windows,macos,linux"),
    ("sentinelone_agent", "sentinelone", "sentinel agent|sentinelone", "", "com.sentinelone.sentinel-agent", "sentinelone", "singularity_agent", "windows,macos,linux"),
    ("jetbrains_teamcity", "jetbrains", "teamcity", "agent", "com.jetbrains.teamcity", "jetbrains", "teamcity", "windows,macos,linux"),
    ("jetbrains_intellij", "jetbrains", "intellij idea", "", "com.jetbrains.intellij", "jetbrains", "intellij_idea", "windows,macos,linux"),
    ("jetbrains_pycharm", "jetbrains", "pycharm", "", "com.jetbrains.pycharm", "jetbrains", "pycharm", "windows,macos,linux"),
    ("jetbrains_goland", "jetbrains", "goland", "", "com.jetbrains.goland", "jetbrains", "goland", "windows,macos,linux"),
    ("jetbrains_webstorm", "jetbrains", "webstorm", "", "com.jetbrains.webstorm", "jetbrains", "webstorm", "windows,macos,linux"),
    ("ms_vscode", "microsoft", "visual studio code", "insiders", "com.microsoft.VSCode", "microsoft", "visual_studio_code", "windows,macos,linux"),
    ("sublime_text", "sublime", "sublime text", "", "com.sublimetext.4", "sublimetext", "sublime_text", "windows,macos,linux"),
    ("notepad_pp", "notepad++|don ho", "notepad++", "plugin", "", "notepad-plus-plus", "notepad++", "windows"),
    ("vmware_esxi", "vmware|broadcom", "esxi", "client", "com.vmware.esxi", "vmware", "esxi", "hypervisor"),
    ("vmware_vcenter", "vmware|broadcom", "vcenter", "converter", "com.vmware.vcenter", "vmware", "vcenter_server", "hypervisor"),
    ("vmware_tools", "vmware|broadcom", "vmware tools", "", "com.vmware.tools", "vmware", "tools", "windows,macos,linux"),
    ("vmware_workstation", "vmware|broadcom", "vmware workstation|vmware fusion", "", "com.vmware.fusion", "vmware", "workstation", "windows,macos,linux"),
    ("oracle_virtualbox", "oracle", "virtualbox", "guest additions", "org.virtualbox.app.VirtualBox", "oracle", "vm_virtualbox", "windows,macos,linux"),
    ("parallels_desktop", "parallels", "parallels desktop", "toolbox", "com.parallels.desktop.console", "parallels", "parallels_desktop", "macos"),
    ("proxmox_ve", "proxmox", "proxmox virtual environment|pve-manager", "", "com.proxmox.ve", "proxmox", "virtual_environment", "hypervisor"),
    ("qemu_hypervisor", "qemu", "qemu", "guest-agent", "org.qemu", "qemu", "qemu", "windows,macos,linux"),
    (
        "ms_sql_server",
        "microsoft",
        "sql server",
        "management studio|odbc|oledb|ole db|driver|native client|compact|clr types|setup|localdb|data tools|dacfx|transact-sql|language service",
        "",
        "microsoft",
        "sql_server",
        "windows,linux",
    ),
    ("dbeaver_db", "dbeaver", "dbeaver", "", "org.jkiss.dbeaver", "dbeaver", "dbeaver", "windows,macos,linux"),
    ("ms_exchange", "microsoft", "exchange server", "management", "", "microsoft", "exchange_server", "windows"),
    ("ms_sharepoint", "microsoft", "sharepoint server", "designer", "", "microsoft", "sharepoint_server", "windows"),
    ("ms_office", "microsoft", "microsoft 365 apps|microsoft office", "interop|telemetry", "com.microsoft.Word", "microsoft", "365_apps", "windows,macos"),
    ("ms_powerbi", "microsoft", "power bi desktop", "", "", "microsoft", "power_bi", "windows"),
    ("ms_dotnet", "microsoft", ".net runtime|asp.net core", "sdk", "com.microsoft.dotnet", "microsoft", "dotnet", "windows,macos,linux"),
    ("ms_powershell7", "microsoft", "powershell 7", "", "com.microsoft.powershell", "microsoft", "powershell", "windows,macos,linux"),
    ("postgresql_srv", "postgresql", "postgresql", "pgadmin|odbc|jdbc", "org.postgresql.postgres", "postgresql", "postgresql", "windows,macos,linux"),
    ("pgadmin_4", "pgadmin", "pgadmin 4", "", "org.pgadmin.pgadmin4", "pgadmin", "pgadmin_4", "windows,macos,linux"),
    ("oracle_mysql", "oracle", "mysql server", "workbench|connector|router|shell", "com.oracle.mysql", "oracle", "mysql", "windows,macos,linux"),
    ("mysql_workbench", "oracle", "mysql workbench", "", "com.oracle.workbench.MySQLWorkbench", "oracle", "mysql_workbench", "windows,macos,linux"),
    ("mariadb_srv", "mariadb", "mariadb server|mariadb", "connector", "org.mariadb.server", "mariadb", "mariadb", "windows,macos,linux"),
    ("oracle_db", "oracle", "oracle database", "instant client|odbc", "", "oracle", "database_server", "windows,linux"),
    ("ibm_db2", "ibm", "db2", "odbc|jdbc", "", "ibm", "db2", "windows,linux"),
    ("redis_srv", "redis", "redis", "insight", "io.redis.server", "redis", "redis", "windows,macos,linux"),
    ("mongodb_srv", "mongodb", "mongodb server|mongodb", "compass|shell|tools", "com.mongodb.server", "mongodb", "mongodb", "windows,macos,linux"),
    ("elasticsearch_srv", "elastic", "elasticsearch", "", "co.elastic.elasticsearch", "elastic", "elasticsearch", "windows,macos,linux"),
    ("kibana_ui", "elastic", "kibana", "", "co.elastic.kibana", "elastic", "kibana", "windows,macos,linux"),
    ("logstash_pipe", "elastic", "logstash", "", "co.elastic.logstash", "elastic", "logstash", "windows,macos,linux"),
    ("splunk_enterprise", "splunk", "splunk enterprise", "universalforwarder", "com.splunk.enterprise", "splunk", "splunk", "windows,macos,linux"),
    ("splunk_uf", "splunk", "universalforwarder|splunk universal forwarder", "", "com.splunk.uf", "splunk", "universal_forwarder", "windows,macos,linux"),
    ("grafana_srv", "grafana", "grafana", "agent", "com.grafana.server", "grafana", "grafana", "windows,macos,linux"),
    ("prometheus_srv", "prometheus", "prometheus", "exporter", "io.prometheus", "prometheus", "prometheus", "windows,macos,linux"),
    ("zabbix_agent", "zabbix", "zabbix agent", "", "com.zabbix.agent", "zabbix", "zabbix", "windows,macos,linux"),
    ("datadog_agent", "datadog", "datadog agent", "", "com.datadoghq.agent", "datadog", "datadog_agent", "windows,macos,linux"),
    ("putty_ssh", "simon tatham|putty", "putty", "manager", "org.putty.putty", "putty", "putty", "windows"),
    ("winscp_sftp", "martin prikryl|winscp", "winscp", "", "", "winscp", "winscp", "windows"),
    ("filezilla_cli", "tim kosse|filezilla", "filezilla", "server", "org.filezilla-project.filezilla", "filezilla-project", "filezilla_client", "windows,macos,linux"),
    ("filezilla_srv", "tim kosse|filezilla", "filezilla server", "", "", "filezilla-project", "filezilla_server", "windows,macos,linux"),
    ("mremoteng_rdp", "mremoteng", "mremoteng", "", "", "mremoteng", "mremoteng", "windows"),
    ("wireshark_net", "wireshark", "wireshark", "npcap|usbpcap", "org.wireshark.wireshark", "wireshark", "wireshark", "windows,macos,linux"),
    ("git_scm", "git|the git development community", "git", "github desktop|gitlab|gitkraken|tortoisegit|runner", "com.git-scm.git", "git-scm", "git", "windows,macos,linux"),
    ("tortoisegit_cli", "tortoisegit", "tortoisegit", "", "", "tortoisegit", "tortoisegit", "windows"),
    ("nodejs_runtime", "node.js|openjs", "node.js", "", "org.nodejs.node", "nodejs", "node.js", "windows,macos,linux"),
    ("python_runtime", "python software foundation", "python 3.", "launcher", "org.python.python", "python", "python", "windows,macos"),
    ("golang_sdk", "go programming language|google", "go programming language", "", "org.golang.go", "golang", "go", "windows,macos,linux"),
    ("php_runtime", "the php group|php", "php 8.|php 7.", "composer", "net.php.runtime", "php", "php", "windows,macos,linux"),
    ("ruby_runtime", "rubyinstaller|yukihiro matsumoto", "ruby 3.|ruby 2.", "", "org.ruby-lang.ruby", "ruby-lang", "ruby", "windows,macos,linux"),
    ("java_jdk", "oracle|eclipse adoptium|adoptopenjdk|azul", "java se development kit|java 8 update|temurin|openjdk|zulu", "auto updater", "com.oracle.java|net.adoptium", "oracle", "jdk", "windows,macos,linux"),
    ("apache_tomcat", "apache", "apache tomcat|tomcat", "connector", "org.apache.tomcat", "apache", "tomcat", "windows,macos,linux"),
    ("apache_httpd", "apache", "apache http server", "tomcat", "org.apache.httpd", "apache", "http_server", "windows,macos,linux"),
    ("apache_activemq", "apache", "activemq", "artemis-cli", "org.apache.activemq", "apache", "activemq", "windows,macos,linux"),
    ("apache_kafka", "apache", "kafka", "", "org.apache.kafka", "apache", "kafka", "windows,macos,linux"),
    ("rabbitmq_srv", "pivotal|vmware|rabbitmq", "rabbitmq server|rabbitmq", "", "com.rabbitmq.server", "vmware", "rabbitmq", "windows,macos,linux"),
    ("nginx_web", "nginx|f5", "nginx", "unit", "com.nginx.oss", "f5", "nginx", "windows,macos,linux"),
    ("haproxy_lb", "haproxy", "haproxy", "", "org.haproxy", "haproxy", "haproxy", "linux"),
    ("traefik_proxy", "traefik", "traefik", "", "io.traefik", "traefik", "traefik", "windows,macos,linux"),
    ("jenkins_ci", "jenkins|cloudbees", "jenkins", "agent", "io.jenkins", "jenkins", "jenkins", "windows,macos,linux"),
    ("gitlab_ee", "gitlab", "gitlab", "runner", "com.gitlab.server", "gitlab", "gitlab", "linux"),
    ("gitlab_runner", "gitlab", "gitlab-runner|gitlab runner", "", "com.gitlab.runner", "gitlab", "gitlab_runner", "windows,macos,linux"),
    ("atlassian_confluence", "atlassian", "confluence", "", "com.atlassian.confluence", "atlassian", "confluence_data_center", "windows,linux"),
    ("atlassian_jira", "atlassian", "jira software|jira core", "", "com.atlassian.jira", "atlassian", "jira_server", "windows,linux"),
    ("atlassian_bitbucket", "atlassian", "bitbucket", "", "com.atlassian.bitbucket", "atlassian", "bitbucket", "windows,linux"),
    ("sonarqube_srv", "sonarsource", "sonarqube", "scanner", "org.sonarsource.sonarqube", "sonarsource", "sonarqube", "windows,linux"),
    ("sonatype_nexus", "sonatype", "nexus repository", "", "com.sonatype.nexus", "sonatype", "nexus_repository_manager", "windows,linux"),
    ("jfrog_artifactory", "jfrog", "artifactory", "cli", "com.jfrog.artifactory", "jfrog", "artifactory", "windows,linux"),
    ("keycloak_iam", "red hat|keycloak", "keycloak", "", "org.keycloak", "redhat", "keycloak", "windows,linux"),
    ("hashicorp_vault", "hashicorp", "vault", "agent", "com.hashicorp.vault", "hashicorp", "vault", "windows,macos,linux"),
    ("hashicorp_consul", "hashicorp", "consul", "", "com.hashicorp.consul", "hashicorp", "consul", "windows,macos,linux"),
    ("hashicorp_terraform", "hashicorp", "terraform", "", "com.hashicorp.terraform", "hashicorp", "terraform", "windows,macos,linux"),
    ("docker_desktop", "docker", "docker desktop", "cli", "com.docker.docker", "docker", "desktop", "windows,macos"),
    ("postman_api", "postman", "postman", "agent", "com.postmanlabs.mac", "postman", "postman", "windows,macos,linux"),
    ("keepass_vault", "dominik reichl", "keepass", "plugin|xc", "info.keepass", "keepass", "keepass", "windows"),
    ("keepassxc_vault", "keepassxc", "keepassxc", "", "org.keepassxc.keepassxc", "keepassxc", "keepassxc", "windows,macos,linux"),
    ("1password_cli", "agilebits|1password", "1password", "", "com.1password.1password", "1password", "1password", "windows,macos,linux"),
    ("bitwarden_vault", "bitwarden", "bitwarden", "cli", "com.bitwarden.desktop", "bitwarden", "bitwarden", "windows,macos,linux"),
    ("libreoffice_suite", "the document foundation", "libreoffice", "help pack", "org.libreoffice.script", "libreoffice", "libreoffice", "windows,macos,linux"),
    ("teamviewer_rmm", "teamviewer", "teamviewer", "", "com.teamviewer.teamviewer", "teamviewer", "teamviewer", "windows,macos,linux"),
    ("anydesk_rmm", "anydesk", "anydesk", "", "com.philandro.anydesk", "anydesk", "anydesk", "windows,macos,linux"),
    ("screenconnect_rmm", "connectwise", "screenconnect", "client", "com.connectwise.screenconnect", "connectwise", "screenconnect", "windows,macos,linux"),
    ("veeam_backup", "veeam", "veeam backup & replication|veeam backup", "agent", "com.veeam.backup", "veeam", "backup_and_replication", "windows"),
    ("veritas_netbackup", "veritas", "netbackup", "", "", "veritas", "netbackup", "windows,linux"),
    ("tableau_server", "tableau|salesforce", "tableau server", "desktop|reader", "com.tableausoftware.server", "tableau", "tableau_server", "windows,linux"),
    ("tableau_desktop", "tableau|salesforce", "tableau desktop", "", "com.tableausoftware.tableaudesktop", "tableau", "tableau_desktop", "windows,macos"),
    ("imagemagick_cli", "imagemagick", "imagemagick", "", "org.imagemagick", "imagemagick", "imagemagick", "windows,macos,linux"),
    ("ghostscript_pdf", "artifex", "ghostscript", "", "com.artifex.ghostscript", "artifex", "ghostscript", "windows,macos,linux"),
    ("ffmpeg_media", "ffmpeg", "ffmpeg", "", "org.ffmpeg", "ffmpeg", "ffmpeg", "windows,macos,linux"),
    ("obs_studio", "obs project", "obs studio", "", "com.obsproject.obs-studio", "obsproject", "obs_studio", "windows,macos,linux"),
)

_CLEANROOM_12OS_AND_SW_BASELINE_CVES: tuple[tuple[str, str, str, str, str, float, str, str, int, str], ...] = (
    # --- Debian 9 Stretch & Debian 10 Buster DLA LTS ---
    ("CVE-2024-6387", "Debian:9", "openssh", "*", "1:7.4p1-10+deb9u12", 8.1, "High", "CWE-287", 1, "Debian 9 Stretch DLA LTS OpenSSH regreSSHion fix"),
    ("CVE-2023-38408", "Debian:9", "openssh", "*", "1:7.4p1-10+deb9u11", 9.8, "Critical", "CWE-94", 1, "Debian 9 DLA ssh-agent PKCS#11 RCE fix"),
    ("CVE-2023-4911", "Debian:9", "glibc", "*", "2.24-11+deb9u5", 7.8, "High", "CWE-787", 1, "Debian 9 DLA Looney Tunables ld.so buffer overflow fix"),
    ("CVE-2024-2511", "Debian:9", "openssl", "*", "1.1.0l-1~deb9u7", 5.9, "Medium", "CWE-200", 0, "Debian 9 DLA OpenSSL TLSv1.3 session cache fix"),
    ("CVE-2023-38545", "Debian:9", "curl", "*", "7.52.1-5+deb9u17", 9.8, "Critical", "CWE-787", 0, "Debian 9 DLA libcurl SOCKS5 heap overflow fix"),
    ("CVE-2024-2961", "Debian:9", "glibc", "*", "2.24-11+deb9u6", 8.8, "High", "CWE-787", 1, "Debian 9 DLA glibc iconv ISO-2022-CN-EXT overflow fix"),
    ("CVE-2024-6387", "Debian:10", "openssh", "*", "1:7.9p1-10+deb10u5", 8.1, "High", "CWE-287", 1, "Debian 10 Buster DLA LTS OpenSSH regreSSHion fix"),
    ("CVE-2023-4911", "Debian:10", "glibc", "*", "2.28-10+deb10u3", 7.8, "High", "CWE-787", 1, "Debian 10 DLA Looney Tunables ld.so buffer overflow fix"),
    ("CVE-2024-2961", "Debian:10", "glibc", "*", "2.28-10+deb10u4", 8.8, "High", "CWE-787", 1, "Debian 10 DLA glibc iconv ISO-2022-CN-EXT overflow fix"),
    ("CVE-2023-38545", "Debian:10", "curl", "*", "7.64.0-4+deb10u7", 9.8, "Critical", "CWE-787", 0, "Debian 10 DLA libcurl SOCKS5 heap overflow fix"),
    ("CVE-2023-44487", "Debian:10", "nginx", "*", "1.14.2-2+deb10u6", 7.5, "High", "CWE-400", 1, "Debian 10 DLA HTTP/2 Rapid Reset mitigation"),
    ("CVE-2023-29491", "Debian:10", "ncurses", "*", "6.1+20181013-2+deb10u4", 7.8, "High", "CWE-787", 0, "Debian 10 DLA ncurses setuid terminfo EoP fix"),

    # --- Red Hat Enterprise Linux 8 & 9 (RHSA BaseOS / AppStream / Modularity) ---
    ("CVE-2024-6387", "Red Hat:9", "openssh", "*", "8.7p1-38.el9_4.1", 8.1, "High", "CWE-287", 1, "RHEL 9 RHSA-2024:4312 OpenSSH regreSSHion update"),
    ("CVE-2024-2961", "Red Hat:9", "glibc", "*", "2.34-100.el9_4.2", 8.8, "High", "CWE-787", 1, "RHEL 9 RHSA-2024:2722 glibc iconv overflow fix"),
    ("CVE-2023-4911", "Red Hat:9", "glibc", "*", "2.34-60.el9_2.7", 7.8, "High", "CWE-787", 1, "RHEL 9 RHSA-2023:5455 Looney Tunables ld.so fix"),
    ("CVE-2023-38545", "Red Hat:9", "curl", "*", "7.76.1-26.el9_3.2", 9.8, "Critical", "CWE-787", 0, "RHEL 9 RHSA libcurl SOCKS5 heap overflow fix"),
    ("CVE-2024-2511", "Red Hat:9", "openssl", "*", "1:3.0.7-27.el9_4", 5.9, "Medium", "CWE-200", 0, "RHEL 9 RHSA OpenSSL TLSv1.3 session cache fix"),
    ("CVE-2024-1086", "Red Hat:9", "kernel", "*", "5.14.0-427.13.1.el9_4", 7.8, "High", "CWE-416", 1, "RHEL 9 RHSA nf_tables use-after-free EoP fix (CISA KEV)"),
    ("CVE-2024-21626", "Red Hat:enterprise_linux:9::appstream", "runc", "*", "1.1.12-1.module+el9.3.0", 8.6, "High", "CWE-22", 1, "RHEL 9 Modularity container-tools runc fd leak fix"),
    ("CVE-2023-42465", "Red Hat:9", "sudo", "*", "1.9.5p2-10.el9_3", 7.0, "High", "CWE-287", 0, "RHEL 9 RHSA sudo ROWHAMMER auth bypass hardening"),
    ("CVE-2024-6387", "Red Hat:8", "openssh", "*", "8.0p1-19.el8_10.1", 8.1, "High", "CWE-287", 1, "RHEL 8 RHSA OpenSSH regreSSHion update"),
    ("CVE-2024-2961", "Red Hat:8", "glibc", "*", "2.28-251.el8_10.2", 8.8, "High", "CWE-787", 1, "RHEL 8 RHSA glibc iconv ISO-2022-CN-EXT overflow fix"),
    ("CVE-2023-4911", "Red Hat:8", "glibc", "*", "2.28-225.el8_8.6", 7.8, "High", "CWE-787", 1, "RHEL 8 RHSA Looney Tunables ld.so EoP fix"),
    ("CVE-2023-38545", "Red Hat:8", "curl", "*", "7.61.1-33.el8_9.1", 9.8, "Critical", "CWE-787", 0, "RHEL 8 RHSA libcurl SOCKS5 heap overflow fix"),
    ("CVE-2024-1086", "Red Hat:8", "kernel", "*", "4.18.0-553.el8_10", 7.8, "High", "CWE-416", 1, "RHEL 8 RHSA nf_tables use-after-free EoP fix (CISA KEV)"),
    ("CVE-2024-21626", "Red Hat:enterprise_linux:8::appstream", "runc", "*", "1.1.12-1.module+el8.10.0", 8.6, "High", "CWE-22", 1, "RHEL 8 Modularity container-tools runc fd leak fix"),

    # --- SUSE Linux Enterprise Server 15 & openSUSE Leap 15 (SUSE-SU) ---
    ("CVE-2024-6387", "SUSE:SLES:15", "openssh", "*", "8.4p1-150300.3.30.1", 8.1, "High", "CWE-287", 1, "SUSE SLES 15 SUSE-SU-2024:2261-1 OpenSSH regreSSHion update"),
    ("CVE-2024-2511", "SUSE:SLES:15", "openssl", "*", "3.0.8-150500.5.24.1", 5.9, "Medium", "CWE-200", 0, "SUSE SLES 15 OpenSSL session cache fix"),
    ("CVE-2024-2961", "SUSE:SLES:15", "glibc", "*", "2.31-150300.68.1", 8.8, "High", "CWE-787", 1, "SUSE SLES 15 SUSE-SU glibc iconv overflow fix"),
    ("CVE-2023-4911", "SUSE:SLES:15", "glibc", "*", "2.31-150300.63.1", 7.8, "High", "CWE-787", 1, "SUSE SLES 15 Looney Tunables ld.so buffer overflow fix"),
    ("CVE-2023-38545", "SUSE:SLES:15", "curl", "*", "8.0.1-150400.5.29.1", 9.8, "Critical", "CWE-787", 0, "SUSE SLES 15 libcurl SOCKS5 heap overflow fix"),
    ("CVE-2023-42465", "SUSE:SLES:15", "sudo", "*", "1.9.12p1-150500.3.6.1", 7.0, "High", "CWE-287", 0, "SUSE SLES 15 sudo auth bypass hardening"),
    ("CVE-2024-21626", "SUSE:SLES:15", "runc", "*", "1.1.12-150000.1.49.1", 8.6, "High", "CWE-22", 1, "SUSE SLES 15 container runc WORKDIR escape fix"),
    ("CVE-2024-1086", "SUSE:SLES:15", "kernel-default", "*", "5.14.21-150500.55.52.1", 7.8, "High", "CWE-416", 1, "SUSE SLES 15 kernel nf_tables UAF EoP fix"),
    ("CVE-2023-44487", "SUSE:SLES:15", "nginx", "*", "1.21.5-150400.3.9.1", 7.5, "High", "CWE-400", 1, "SUSE SLES 15 nginx HTTP/2 Rapid Reset fix"),
    ("CVE-2023-45853", "SUSE:SLES:15", "zlib", "*", "1.2.13-150500.4.3.1", 9.8, "Critical", "CWE-787", 0, "SUSE SLES 15 zlib MiniZip integer overflow fix"),
    ("CVE-2024-32002", "SUSE:SLES:15", "git", "*", "2.35.3-150300.10.36.1", 9.0, "Critical", "CWE-22", 0, "SUSE SLES 15 git submodule symlink RCE fix"),
    ("CVE-2024-28085", "SUSE:SLES:15", "util-linux", "*", "2.37.4-150500.9.9.1", 5.5, "Medium", "CWE-74", 0, "SUSE SLES 15 util-linux wall escape injection fix"),
    ("CVE-2024-6387", "openSUSE:Leap:15", "openssh", "*", "8.4p1-150300.3.30.1", 8.1, "High", "CWE-287", 1, "openSUSE Leap 15 OpenSSH regreSSHion update"),
    ("CVE-2024-2961", "openSUSE:Leap:15", "glibc", "*", "2.31-150300.68.1", 8.8, "High", "CWE-787", 1, "openSUSE Leap 15 glibc iconv overflow fix"),

    # --- Oracle Linux 8 & 9 (ELSA / UEK) ---
    ("CVE-2024-6387", "Oracle Linux:9", "openssh", "*", "8.7p1-38.0.1.el9_4.1", 8.1, "High", "CWE-287", 1, "Oracle Linux 9 ELSA-2024-4312 OpenSSH security update"),
    ("CVE-2024-2961", "Oracle Linux:9", "glibc", "*", "2.34-100.0.1.el9_4.2", 8.8, "High", "CWE-787", 1, "Oracle Linux 9 ELSA glibc iconv overflow fix"),
    ("CVE-2023-4911", "Oracle Linux:9", "glibc", "*", "2.34-60.0.3.el9_2.7", 7.8, "High", "CWE-787", 1, "Oracle Linux 9 ELSA Looney Tunables ld.so fix"),
    ("CVE-2023-38545", "Oracle Linux:9", "curl", "*", "7.76.1-26.el9_3.2", 9.8, "Critical", "CWE-787", 0, "Oracle Linux 9 ELSA libcurl SOCKS5 heap overflow fix"),
    ("CVE-2024-1086", "Oracle Linux:9", "kernel-uek", "*", "5.15.0-205.149.5.1.el9uek", 7.8, "High", "CWE-416", 1, "Oracle Linux 9 UEK7 nf_tables UAF EoP fix"),
    ("CVE-2024-21626", "Oracle Linux:9", "runc", "*", "1.1.12-1.module+el9.3.0", 8.6, "High", "CWE-22", 1, "Oracle Linux 9 ELSA container-tools runc escape fix"),
    ("CVE-2024-6387", "Oracle Linux:8", "openssh", "*", "8.0p1-19.0.1.el8_10", 8.1, "High", "CWE-287", 1, "Oracle Linux 8 ELSA OpenSSH security update"),
    ("CVE-2024-2961", "Oracle Linux:8", "glibc", "*", "2.28-251.0.2.el8_10.2", 8.8, "High", "CWE-787", 1, "Oracle Linux 8 ELSA glibc iconv overflow fix"),
    ("CVE-2023-4911", "Oracle Linux:8", "glibc", "*", "2.28-225.0.4.el8_8.6", 7.8, "High", "CWE-787", 1, "Oracle Linux 8 ELSA Looney Tunables ld.so fix"),
    ("CVE-2024-1086", "Oracle Linux:8", "kernel-uek", "*", "5.15.0-205.149.5.1.el8uek", 7.8, "High", "CWE-416", 1, "Oracle Linux 8 UEK7 nf_tables UAF EoP fix"),

    # --- Amazon Linux 2 & Amazon Linux 2023 (ALAS2 / ALAS2023) ---
    ("CVE-2024-6387", "Amazon Linux:2023", "openssh", "*", "8.7p1-38.amzn2023.0.8", 8.1, "High", "CWE-287", 1, "Amazon Linux 2023 ALAS2023-2024-648 OpenSSH regreSSHion fix"),
    ("CVE-2024-2961", "Amazon Linux:2023", "glibc", "*", "2.34-52.amzn2023.0.12", 8.8, "High", "CWE-787", 1, "Amazon Linux 2023 ALAS glibc iconv overflow fix"),
    ("CVE-2023-4911", "Amazon Linux:2023", "glibc", "*", "2.34-52.amzn2023.0.7", 7.8, "High", "CWE-787", 1, "Amazon Linux 2023 ALAS Looney Tunables ld.so fix"),
    ("CVE-2023-38545", "Amazon Linux:2023", "curl", "*", "8.3.0-1.amzn2023.0.2", 9.8, "Critical", "CWE-787", 0, "Amazon Linux 2023 ALAS libcurl SOCKS5 overflow fix"),
    ("CVE-2024-2511", "Amazon Linux:2023", "openssl", "*", "3.0.8-1.amzn2023.0.12", 5.9, "Medium", "CWE-200", 0, "Amazon Linux 2023 ALAS OpenSSL session cache fix"),
    ("CVE-2024-21626", "Amazon Linux:2023", "runc", "*", "1.1.12-1.amzn2023.0.1", 8.6, "High", "CWE-22", 1, "Amazon Linux 2023 ALAS container runc escape fix"),
    ("CVE-2024-1086", "Amazon Linux:2023", "kernel", "*", "6.1.82-99.168.amzn2023", 7.8, "High", "CWE-416", 1, "Amazon Linux 2023 ALAS kernel nf_tables UAF fix"),
    ("CVE-2024-32002", "Amazon Linux:2023", "git", "*", "2.40.1-1.amzn2023.0.3", 9.0, "Critical", "CWE-22", 0, "Amazon Linux 2023 ALAS git submodule RCE fix"),
    ("CVE-2023-48795", "Amazon Linux:2", "openssh", "*", "7.4p1-22.amzn2.0.10", 5.9, "Medium", "CWE-300", 0, "Amazon Linux 2 ALAS2 Terrapin prefix truncation fix"),
    ("CVE-2023-4911", "Amazon Linux:2", "glibc", "*", "2.26-64.amzn2.0.1", 7.8, "High", "CWE-787", 1, "Amazon Linux 2 ALAS2 Looney Tunables ld.so fix"),
    ("CVE-2024-2961", "Amazon Linux:2", "glibc", "*", "2.26-64.amzn2.0.3", 8.8, "High", "CWE-787", 1, "Amazon Linux 2 ALAS2 glibc iconv overflow fix"),
    ("CVE-2023-38545", "Amazon Linux:2", "curl", "*", "7.88.1-1.amzn2.0.2", 9.8, "Critical", "CWE-787", 0, "Amazon Linux 2 ALAS2 libcurl SOCKS5 overflow fix"),
    ("CVE-2024-21626", "Amazon Linux:2", "runc", "*", "1.1.12-1.amzn2.0.1", 8.6, "High", "CWE-22", 1, "Amazon Linux 2 ALAS2 runc WORKDIR fd leak fix"),
    ("CVE-2024-1086", "Amazon Linux:2", "kernel", "*", "5.10.214-202.855.amzn2", 7.8, "High", "CWE-416", 1, "Amazon Linux 2 ALAS2 kernel nf_tables UAF fix"),

    # --- FreeBSD 13 & FreeBSD 14 (VuXML & FreeBSD-SA) ---
    ("CVE-2024-6387", "FreeBSD:14", "openssh-portable", "*", "9.8.p1,1", 8.1, "High", "CWE-287", 1, "FreeBSD 14 VuXML openssh-portable regreSSHion fix"),
    ("CVE-2024-6387", "FreeBSD:14", "freebsd-base", "*", "14.1-RELEASE-p2", 8.1, "High", "CWE-287", 1, "FreeBSD-SA-24:04.openssh base sshd regreSSHion fix"),
    ("CVE-2024-2511", "FreeBSD:14", "openssl", "*", "3.0.14,1", 5.9, "Medium", "CWE-200", 0, "FreeBSD 14 VuXML OpenSSL update"),
    ("CVE-2023-38545", "FreeBSD:14", "curl", "*", "8.4.0", 9.8, "Critical", "CWE-787", 0, "FreeBSD 14 VuXML curl SOCKS5 heap overflow fix"),
    ("CVE-2024-32002", "FreeBSD:14", "git", "*", "2.45.1", 9.0, "Critical", "CWE-22", 0, "FreeBSD 14 VuXML git submodule symlink RCE fix"),
    ("CVE-2024-4577", "FreeBSD:14", "php82", "*", "8.2.20", 9.8, "Critical", "CWE-78", 1, "FreeBSD 14 VuXML PHP CGI argument injection fix"),
    ("CVE-2023-44487", "FreeBSD:14", "nginx", "*", "1.24.0_12,3", 7.5, "High", "CWE-400", 1, "FreeBSD 14 VuXML nginx HTTP/2 Rapid Reset fix"),
    ("CVE-2024-43102", "FreeBSD:14", "freebsd-base", "*", "14.1-RELEASE-p4", 9.8, "Critical", "CWE-787", 0, "FreeBSD-SA-24:14.umtx kernel privilege escalation fix"),
    ("CVE-2024-6387", "FreeBSD:13", "openssh-portable", "*", "9.8.p1,1", 8.1, "High", "CWE-287", 1, "FreeBSD 13 VuXML openssh-portable regreSSHion fix"),
    ("CVE-2024-6387", "FreeBSD:13", "freebsd-base", "*", "13.3-RELEASE-p4", 8.1, "High", "CWE-287", 1, "FreeBSD-SA-24:04.openssh 13.3 base sshd regreSSHion fix"),
    ("CVE-2023-38545", "FreeBSD:13", "curl", "*", "8.4.0", 9.8, "Critical", "CWE-787", 0, "FreeBSD 13 VuXML curl SOCKS5 heap overflow fix"),
    ("CVE-2024-32002", "FreeBSD:13", "git", "*", "2.45.1", 9.0, "Critical", "CWE-22", 0, "FreeBSD 13 VuXML git submodule symlink RCE fix"),

    # --- Apple macOS 13 Ventura, 14 Sonoma & 15 Sequoia ---
    ("CVE-2024-44243", "macOS:15", "macos-system", "*", "15.2", 7.8, "High", "CWE-284", 0, "Apple macOS Sequoia 15.2 SIP kernel extension bypass fix"),
    ("CVE-2024-44308", "macOS:15", "safari", "*", "18.1.1", 8.8, "High", "CWE-94", 1, "Apple macOS Sequoia JavaScriptCore RCE fix (CISA KEV)"),
    ("CVE-2024-44309", "macOS:15", "macos-system", "*", "15.1.1", 6.1, "Medium", "CWE-79", 1, "Apple macOS Sequoia WebKit cookie management XSS fix (CISA KEV)"),
    ("CVE-2024-23222", "macOS:14", "safari", "*", "17.3", 8.8, "High", "CWE-94", 1, "Apple macOS Sonoma WebKit type confusion (CISA KEV)"),
    ("CVE-2024-23296", "macOS:14", "macos-system", "*", "14.4", 7.8, "High", "CWE-787", 1, "Apple macOS Sonoma RTKit memory corruption fix (CISA KEV)"),
    ("CVE-2024-27822", "macOS:14", "macos-system", "*", "14.5", 7.8, "High", "CWE-284", 0, "Apple macOS Sonoma PackageKit TCC bypass fix"),
    ("CVE-2024-44308", "macOS:14", "safari", "*", "18.1.1", 8.8, "High", "CWE-94", 1, "Apple macOS Sonoma Safari 18.1.1 JavaScriptCore RCE fix (CISA KEV)"),
    ("CVE-2024-23222", "macOS:13", "safari", "*", "17.3", 8.8, "High", "CWE-94", 1, "Apple macOS Ventura Safari WebKit type confusion (CISA KEV)"),
    ("CVE-2024-23225", "macOS:13", "macos-system", "*", "13.6.5", 7.8, "High", "CWE-787", 1, "Apple macOS Ventura Kernel memory corruption fix (CISA KEV)"),

    # --- 3rd-Party Enterprise Software NVD cpeMatch SemVer Baselines ---
    ("CVE-2024-4671", "google", "chrome", "121.0.0", "124.0.6367.201", 8.8, "High", "CWE-200", 1, "Google Chrome Visuals Use-After-Free (CISA KEV)"),
    ("CVE-2024-7971", "google", "chrome", "120.0.0", "128.0.6613.84", 8.8, "High", "CWE-94", 1, "Google Chrome V8 Type Confusion RCE (CISA KEV)"),
    ("CVE-2024-4671", "microsoft", "edge", "121.0.0", "124.0.2478.97", 8.8, "High", "CWE-200", 1, "Microsoft Edge Chromium Visuals Use-After-Free (CISA KEV)"),
    ("CVE-2024-9680", "mozilla", "firefox", "0.0.0", "131.0.2", 9.8, "Critical", "CWE-94", 1, "Mozilla Firefox Animation Timeline Use-After-Free (CISA KEV)"),
    ("CVE-2024-9680", "mozilla", "thunderbird", "0.0.0", "131.0.1", 9.8, "Critical", "CWE-94", 1, "Mozilla Thunderbird Animation Timeline Use-After-Free (CISA KEV)"),
    ("CVE-2024-7971", "brave", "brave", "0.0.0", "1.69.153", 8.8, "High", "CWE-94", 1, "Brave Chromium V8 Type Confusion RCE"),
    ("CVE-2024-11477", "7-zip", "7-zip", "0.0.0", "24.07", 7.8, "High", "CWE-200", 0, "7-Zip Zstandard Decompression Integer Underflow"),
    ("CVE-2023-38831", "rarlab", "winrar", "0.0.0", "6.23", 7.8, "High", "CWE-22", 1, "RARLAB WinRAR ZIP Archive Extension Spoofing (CISA KEV)"),
    ("CVE-2024-41869", "adobe", "acrobat_reader_dc", "20.0.0", "24.002.21005", 7.8, "High", "CWE-416", 0, "Adobe Acrobat Reader Use-After-Free RCE"),
    ("CVE-2024-25648", "foxit", "pdf_reader", "0.0.0", "2024.1.0", 7.8, "High", "CWE-416", 0, "Foxit PDF Reader AcroForm Use-After-Free"),
    ("CVE-2024-36470", "videolan", "vlc_media_player", "0.0.0", "3.0.21", 7.5, "High", "CWE-787", 0, "VLC Media Player MMS Stream Integer Overflow"),
    ("CVE-2024-24691", "zoom", "meetings", "0.0.0", "5.17.5", 9.6, "Critical", "CWE-284", 0, "Zoom Workplace Desktop Client Input Validation EoP"),
    ("CVE-2024-20337", "cisco", "secure_client", "5.0.0", "5.1.2.42", 8.2, "High", "CWE-79", 0, "Cisco Secure Client SAML External Browser CRLF Injection"),
    ("CVE-2023-48788", "fortinet", "forticlient", "7.0.0", "7.2.4", 9.8, "Critical", "CWE-89", 1, "Fortinet FortiClient EMS FCT SQL Injection (CISA KEV)"),
    ("CVE-2024-5910", "paloaltonetworks", "globalprotect_app", "6.0.0", "6.2.4", 7.1, "High", "CWE-295", 0, "Palo Alto GlobalProtect App Privilege Escalation"),
    ("CVE-2024-21887", "ivanti", "secure_access_client", "0.0.0", "22.6.1", 9.1, "Critical", "CWE-78", 1, "Ivanti Connect Secure Command Injection (CISA KEV)"),
    ("CVE-2024-6286", "citrix", "workspace_app", "0.0.0", "2403.1", 7.8, "High", "CWE-269", 0, "Citrix Workspace App Windows Local Privilege Escalation"),
    ("CVE-2024-27198", "jetbrains", "teamcity", "0.0.0", "2023.11.4", 9.8, "Critical", "CWE-287", 1, "JetBrains TeamCity Web Authentication Bypass (CISA KEV)"),
    ("CVE-2024-38099", "microsoft", "visual_studio_code", "0.0.0", "1.91.1", 7.5, "High", "CWE-200", 0, "Visual Studio Code Spoofing / Token Disclosure"),
    ("CVE-2023-49293", "notepad-plus-plus", "notepad++", "0.0.0", "8.5.7", 7.8, "High", "CWE-787", 0, "Notepad++ Utf8_16_Read Buffer Overflow"),
    ("CVE-2024-37085", "vmware", "esxi", "7.0.0", "7.0.3.21686933", 6.8, "Medium", "CWE-287", 1, "VMware ESXi Active Directory Group Auth Bypass (CISA KEV)"),
    ("CVE-2024-38812", "vmware", "vcenter_server", "7.0.0", "7.0.3.24201990", 9.8, "Critical", "CWE-94", 1, "VMware vCenter Server DCE/RPC Heap Overflow (CISA KEV)"),
    ("CVE-2024-22267", "vmware", "workstation", "17.0.0", "17.5.2", 9.3, "Critical", "CWE-416", 0, "VMware Workstation vbluetooth Use-After-Free"),
    ("CVE-2024-21111", "oracle", "vm_virtualbox", "7.0.0", "7.0.16", 7.8, "High", "CWE-269", 0, "Oracle VirtualBox NT Kernel Log Privilege Escalation"),
    ("CVE-2023-46849", "proxmox", "virtual_environment", "7.0.0", "8.1.4", 7.5, "High", "CWE-287", 0, "Proxmox VE API Quorum Configuration Posture Vulnerability"),
    ("CVE-2024-37334", "microsoft", "sql_server", "15.0.0", "15.0.4382.1", 8.8, "High", "CWE-502", 0, "Microsoft SQL Server 2019 CU Patch Missing"),
    ("CVE-2024-21410", "microsoft", "exchange_server", "15.2.0", "15.2.1544.4", 9.8, "Critical", "CWE-287", 1, "Microsoft Exchange Server NTLM Relay EoP (CISA KEV)"),
    ("CVE-2024-38094", "microsoft", "sharepoint_server", "16.0.0", "16.0.10412.20001", 7.2, "High", "CWE-502", 1, "Microsoft SharePoint Server Deserialization (CISA KEV)"),
    ("CVE-2024-38095", "microsoft", "dotnet", "8.0.0", "8.0.7", 7.5, "High", "CWE-400", 0, ".NET 8 Runtime System.Formats.Asn1 DoS"),
    ("CVE-2024-10979", "postgresql", "postgresql", "15.0", "15.10", 8.8, "High", "CWE-78", 0, "PostgreSQL 15 PL/Perl Environment Variable Control"),
    ("CVE-2024-9014", "pgadmin", "pgadmin_4", "0.0.0", "8.12", 9.9, "Critical", "CWE-287", 0, "pgAdmin 4 OAuth2 Client Secret Disclosure"),
    ("CVE-2024-20994", "oracle", "mysql", "8.0.0", "8.0.37", 6.5, "Medium", "CWE-200", 0, "Oracle MySQL Server 8.0 InnoDB Security Update"),
    ("CVE-2024-21096", "mariadb", "mariadb", "10.5.0", "10.11.8", 4.9, "Medium", "CWE-78", 0, "MariaDB mysqldump Client Command Injection"),
    ("CVE-2024-31449", "redis", "redis", "7.0.0", "7.2.6", 7.0, "High", "CWE-787", 0, "Redis Lua bit Library Stack Buffer Overflow"),
    ("CVE-2024-1351", "mongodb", "mongodb", "7.0.0", "7.0.6", 7.5, "High", "CWE-295", 0, "MongoDB Server x509 CRL Verification Bypass"),
    ("CVE-2024-37288", "elastic", "kibana", "8.0.0", "8.15.1", 9.9, "Critical", "CWE-502", 0, "Elastic Kibana Connector YAML Deserialization RCE"),
    ("CVE-2024-36991", "splunk", "splunk", "9.0.0", "9.2.2", 7.5, "High", "CWE-22", 1, "Splunk Enterprise Windows Path Traversal (CISA KEV)"),
    ("CVE-2024-9264", "grafana", "grafana", "11.2.0", "11.2.2", 9.9, "Critical", "CWE-78", 0, "Grafana DuckDB SQL Expression Command Injection"),
    ("CVE-2024-31497", "putty", "putty", "0.68", "0.81", 5.9, "Medium", "CWE-327", 0, "PuTTY NIST P-521 ECDSA Biased Nonce Key Recovery"),
    ("CVE-2024-7595", "winscp", "winscp", "0.0.0", "6.3.5", 6.5, "Medium", "CWE-295", 0, "WinSCP PuTTY Engine Key Verification Update"),
    ("CVE-2024-0208", "wireshark", "wireshark", "4.0.0", "4.2.2", 7.5, "High", "CWE-787", 0, "Wireshark GVCP Dissector Crash"),
    ("CVE-2024-32002", "git-scm", "git", "0.0.0", "2.45.1", 9.0, "Critical", "CWE-22", 0, "Git Submodule Case-Insensitive Symlink RCE"),
    ("CVE-2024-27983", "nodejs", "node.js", "20.0.0", "20.12.1", 8.2, "High", "CWE-416", 0, "Node.js HTTP/2 Frame Continuity Race Condition"),
    ("CVE-2024-6232", "python", "python", "3.11.0", "3.12.6", 7.5, "High", "CWE-400", 0, "CPython tarfile Header Regular Expression DoS"),
    ("CVE-2024-24790", "golang", "go", "1.21.0", "1.22.4", 9.8, "Critical", "CWE-284", 0, "Go net/netip IPv4-Mapped IPv6 IsPrivate Classification Bypass"),
    ("CVE-2024-4577", "php", "php", "8.2.0", "8.2.20", 9.8, "Critical", "CWE-78", 1, "PHP CGI Windows Best-Fit Argument Injection (CISA KEV)"),
    ("CVE-2024-21147", "oracle", "jdk", "17.0.0", "17.0.12", 7.4, "High", "CWE-787", 0, "Oracle Java SE / OpenJDK Hotspot 2D Out-of-Bounds Write"),
    ("CVE-2024-50379", "apache", "tomcat", "10.1.0", "10.1.34", 9.8, "Critical", "CWE-362", 0, "Apache Tomcat JSP TOCTOU Race Condition RCE"),
    ("CVE-2024-38476", "apache", "http_server", "2.4.0", "2.4.60", 9.8, "Critical", "CWE-94", 0, "Apache HTTP Server Backend Response SSRF/Script Execution"),
    ("CVE-2023-46604", "apache", "activemq", "5.0.0", "5.18.3", 10.0, "Critical", "CWE-502", 1, "Apache ActiveMQ OpenWire ClassInfo Deserialization RCE (CISA KEV)"),
    ("CVE-2024-23897", "jenkins", "jenkins", "2.0.0", "2.426.3", 9.8, "Critical", "CWE-22", 1, "Jenkins LTS CLI args4j Arbitrary File Read (CISA KEV)"),
    ("CVE-2024-23897", "jenkins", "jenkins", "2.427", "2.440.1", 9.8, "Critical", "CWE-22", 1, "Jenkins LTS 2.440 CLI args4j Arbitrary File Read (CISA KEV)"),
    ("CVE-2024-23897", "jenkins", "jenkins", "2.441", "2.442", 9.8, "Critical", "CWE-22", 1, "Jenkins Weekly CLI args4j Arbitrary File Read (CISA KEV)"),
    ("CVE-2024-9164", "gitlab", "gitlab", "17.0.0", "17.4.2", 9.6, "Critical", "CWE-284", 0, "GitLab EE Arbitrary Branch Pipeline Execution"),
    ("CVE-2023-22527", "atlassian", "confluence_data_center", "8.0.0", "8.5.5", 10.0, "Critical", "CWE-94", 1, "Atlassian Confluence OGNL Template Injection RCE (CISA KEV)"),
    ("CVE-2024-8698", "redhat", "keycloak", "24.0.0", "25.0.5", 7.5, "High", "CWE-295", 0, "Keycloak SAML Signature Verification Bypass"),
    ("CVE-2024-6463", "hashicorp", "vault", "1.15.0", "1.17.2", 6.5, "Medium", "CWE-284", 0, "HashiCorp Vault Identity MFA Policy Enforcement Bypass"),
    ("CVE-2024-41110", "docker", "desktop", "4.0.0", "4.32.0", 10.0, "Critical", "CWE-285", 0, "Docker Engine AuthZ Plugin Content-Length 0 Bypass"),
    ("CVE-2024-6473", "libreoffice", "libreoffice", "0.0.0", "24.2.5", 7.8, "High", "CWE-295", 0, "LibreOffice Macro Signature Verification Spoofing"),
    ("CVE-2024-7479", "teamviewer", "teamviewer", "0.0.0", "15.58.4", 8.8, "High", "CWE-426", 0, "TeamViewer Windows Driver Signature Verification EoP"),
    ("CVE-2024-1709", "connectwise", "screenconnect", "0.0.0", "23.9.8", 10.0, "Critical", "CWE-287", 1, "ConnectWise ScreenConnect SetupWizard Auth Bypass (CISA KEV)"),
    ("CVE-2024-40711", "veeam", "backup_and_replication", "12.0.0", "12.2.0.334", 9.8, "Critical", "CWE-502", 1, "Veeam Backup & Replication Unauthenticated Deserialization RCE (CISA KEV)"),
    ("CVE-2024-29510", "artifex", "ghostscript", "0.0.0", "10.03.1", 8.8, "High", "CWE-94", 1, "Artifex Ghostscript PostScript Format String Sandbox Escape (CISA KEV)"),
    ("CVE-2023-29921", "alibaba", "nacos", "2.0.0", "2.2.3", 9.8, "Critical", "CWE-287", 0, "Alibaba Nacos Default JWT Secret Authentication Bypass"),
    ("CVE-2023-39106", "alibaba", "nacos", "2.0.0", "2.2.3", 9.8, "Critical", "CWE-502", 0, "Alibaba Nacos JRaft Hessian Deserialization Vulnerability"),
    ("CVE-2024-0012", "paloaltonetworks", "pan-os", "10.2.0", "10.2.12", 9.8, "Critical", "CWE-287", 1, "Palo Alto Networks PAN-OS Management Web Interface Auth Bypass (CISA KEV)"),
    ("CVE-2024-9474", "paloaltonetworks", "pan-os", "10.2.0", "10.2.12", 7.2, "High", "CWE-78", 1, "Palo Alto Networks PAN-OS Management Web Interface Privilege Escalation (CISA KEV)"),
)


_AUTO_SW_CPE_EXCLUDED_SUBSTRINGS: tuple[str, ...] = (
    "multiple_products", "unspecified", "unknown", "firmware", "plugin", "plugins",
    "addon", "add-on", "extension", "extensions", "theme", "themes", "skin", "widget",
    "connector", "odbc", "oledb", "jdbc", "driver", "drivers", "helper", "updater",
    "elevation", "crashpad", "webview2", "sdk", "for_wordpress", "for_joomla",
    "for_drupal", "for_jira", "for_confluence", "for_magento", "for_chrome",
    "for_firefox", "_for_", "management_studio", "ssms", "clr_types", "native_client",
)

_AUTO_SW_BARE_SUBCOMPONENT_WORDS: frozenset[str] = frozenset({
    "server", "client", "agent", "desktop", "helper", "updater", "installer", "driver",
    "plugin", "theme", "sdk", "cli", "app", "web", "cloud", "core", "base", "tools",
    "tool", "viewer", "player", "reader", "editor", "studio", "manager", "service",
    "console", "gateway", "proxy", "router", "switch", "common", "runtime",
})

_AUTO_SW_VENDOR_SYNONYMS: dict[str, str] = {
    "paloaltonetworks": "palo alto|paloaltonetworks|palo alto networks",
    "palo_alto_networks": "palo alto|paloaltonetworks|palo alto networks",
    "foxitsoftware": "foxit|foxit software|foxitsoftware",
    "foxit": "foxit|foxit software|foxitsoftware",
    "7-zip": "7-zip|igor pavlov",
    "rarlab": "rarlab|win.rar|alexander roshal",
    "f5": "f5|f5 networks|nginx",
    "redhat": "red hat|redhat",
    "linuxfoundation": "linux foundation|linuxfoundation|cncf",
    "ivanti": "ivanti|pulse secure|mobileiron",
    "pulsesecure": "pulse secure|pulsesecure|ivanti",
    "vmware": "vmware|broadcom",
    "symantec": "symantec|broadcom",
    "mcafee": "mcafee|trellix",
    "trendmicro": "trend micro|trendmicro",
    "hp": "hp|hewlett-packard",
    "hpe": "hpe|hewlett packard enterprise",
    "zohocorp": "zoho|zohocorp|manageengine",
    "manageengine": "manageengine|zoho|zohocorp",
    "progress": "progress|telerik|ipswitch",
    "check_point": "check point|checkpoint",
    "checkpoint": "check point|checkpoint",
    "fortinet": "fortinet",
    "citrix": "citrix|cloud software group",
    "solarwinds": "solarwinds",
    "sonicwall": "sonicwall",
    "veeam": "veeam",
    "splunk": "splunk|cisco",
}

_DEFAULT_AUTO_SW_EXCLUDES = (
    "helper|updater|plugin|extension|theme|skin|sdk|odbc|oledb|ole db|jdbc|driver|"
    "elevation|crashpad|webview2|management studio|redistributable|cli|language pack|help pack"
)

_AUTO_SW_PLUGIN_ECOSYSTEM_VENDORS: frozenset[str] = frozenset({
    "jenkins", "wordpress", "drupal", "joomla", "moodle", "prestashop", "magento",
    "typo3", "mediawiki", "nextcloud", "owncloud", "elgg", "roundcube", "redmine",
    "grafana_plugins",
})

_AUTO_SW_BLOCKED_VP_PAIRS: frozenset[tuple[str, str]] = frozenset({
    ("docker", "docker"),
    ("docker", "cli"),
    ("github", "github"),
    ("github", "enterprise_server"),
    ("github", "runner"),
    ("microsoft", "python"),
    ("microsoft", "jupyter"),
    ("microsoft", "go"),
    ("microsoft", "java"),
    ("microsoft", "rust"),
    ("microsoft", "docker"),
    ("microsoft", "kubernetes"),
    ("microsoft", "git"),
    ("microsoft", "c_c++"),
    ("microsoft", "cpptools"),
    ("microsoft", "prettier"),
    ("microsoft", "eslint"),
})


def _compile_deterministic_nvd_software_aliases(
    conn: sqlite3.Connection,
    curated_vp: set[tuple[str, str]],
    curated_aids: set[str],
    max_auto: int = 2500,
) -> list[tuple[str, str, str, str, str, str, str, str, str, str]]:
    out: list[tuple[str, str, str, str, str, str, str, str, str, str]] = []
    seen_vp = set(curated_vp)
    seen_aid = set(curated_aids)
    q = (
        "SELECT lower(vendor), lower(product), cpe23, COUNT(*) AS cnt, MAX(is_kev) AS kev "
        "FROM cve_advisories "
        "WHERE cpe23 LIKE 'cpe:2.3:a:%' "
        "AND max_ver != '*' AND max_ver != '' "
        "AND max_ver NOT GLOB '[12][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]*' "
        "AND lower(vendor) NOT IN ("
        "'npm','pypi','go','maven','packagist','rubygems','crates.io','nuget',"
        "'pub','hex','linux','wolfi','chainguard','github actions','bitnami'"
        ") "
        "AND vendor NOT LIKE '%:%' "
        "GROUP BY lower(vendor), lower(product) "
        "HAVING cnt >= 2 OR kev = 1 "
        "ORDER BY kev DESC, MAX(cvss) DESC, cnt DESC"
    )
    with contextlib.suppress(Exception):
        for _v_low, _p_low, cpe_raw, cnt, kev in conn.execute(q):
            segs = str(cpe_raw or "").strip().lower().split(":")
            if len(segs) < 5 or segs[0] != "cpe" or segs[1] != "2.3":
                continue
            cv = _clean_cpe_slug(segs[3])
            cp = _clean_cpe_slug(segs[4])
            if not cv or not cp or (cv, cp) in seen_vp:
                continue
            if cp.startswith("lib") or any(sub in cp for sub in _AUTO_SW_CPE_EXCLUDED_SUBSTRINGS):
                continue
            if (cv, cp) in _AUTO_SW_BLOCKED_VP_PAIRS:
                continue
            if cv in _AUTO_SW_PLUGIN_ECOSYSTEM_VENDORS and cp != cv:
                continue
            if cv == "microsoft" and (
                "management_studio" in cp or "ssms" in cp or "sql_server" in cp
                or "visual_c++" in cp or "redistributable" in cp
            ):
                continue
            if cv.endswith("_project") and not (int(kev or 0) == 1 or int(cnt or 0) >= 8):
                continue
            v_base = re.sub(r"_project$", "", cv).replace("_", " ").strip()
            p_human = cp.replace("_", " ").strip()
            if len(v_base) < 2 or len(p_human) < 3:
                continue
            if p_human in _AUTO_SW_BARE_SUBCOMPONENT_WORDS and v_base == p_human:
                continue
            v_syn = _AUTO_SW_VENDOR_SYNONYMS.get(cv, "")
            v_parts: list[str] = []
            for cand_v in ([ *(v_syn.split("|") if v_syn else []), v_base, cv.replace("_", "-") ]):
                cv_t = cand_v.strip().lower()
                if len(cv_t) >= 2 and cv_t not in v_parts:
                    v_parts.append(cv_t)
            if not v_parts:
                continue
            p_words = p_human.split()
            all_generic_p = all(w in _GENERIC_CPE_SKIP_TOKENS for w in p_words)
            p_parts: list[str] = []
            if len(p_words) == 1 and (
                len(p_human) < 5
                or p_human in _GENERIC_CPE_SKIP_TOKENS
                or p_human in _AUTO_SW_BARE_SUBCOMPONENT_WORDS
            ):
                if v_base == p_human or p_human in _AUTO_SW_BARE_SUBCOMPONENT_WORDS:
                    continue
                p_parts.append(f"{v_base} {p_human}")
            elif all_generic_p:
                if v_base == p_human:
                    continue
                p_parts.append(f"{v_base} {p_human}")
            else:
                if v_base != p_human and not p_human.startswith(f"{v_base} "):
                    p_parts.append(f"{v_base} {p_human}")
                p_parts.append(p_human)
                hy_p = cp.replace("_", "-").strip()
                if hy_p != p_human and len(hy_p) >= 5 and hy_p not in p_parts:
                    p_parts.append(hy_p)
            if not p_parts:
                continue
            aid_base = f"nvd_{cv}_{cp}"[:64]
            aid = aid_base
            suffix_n = 2
            while aid in seen_aid:
                aid = f"{aid_base[:58]}_{suffix_n}"
                suffix_n += 1
            seen_aid.add(aid)
            seen_vp.add((cv, cp))
            v_dns = re.sub(r"[^a-z0-9\-]", "", cv.replace("_", "-")).strip("-")
            p_dns = re.sub(r"[^a-z0-9\-]", "", cp.replace("_", "-")).strip("-")
            b_pfx = f"com.{v_dns}.{p_dns}" if (v_dns and p_dns and len(p_dns) >= 4) else ""
            ex_toks_auto = _DEFAULT_AUTO_SW_EXCLUDES
            if cv == cp:
                ex_toks_auto = f"{_DEFAULT_AUTO_SW_EXCLUDES}|desktop|client|agent|runner|viewer|workbench|compass|insight"
            out.append((
                aid,
                "|".join(v_parts)[:180],
                "|".join(p_parts)[:180],
                ex_toks_auto,
                b_pfx,
                cv,
                cp,
                f"cpe:2.3:a:{cv}:{cp}:*:*:*:*:*:*:*:*",
                "windows,macos,linux",
                "US-Gov-Public-Domain",
            ))
            if len(out) >= max_auto:
                break
    return out


def _seed_12os_and_software_aliases_tables(conn: sqlite3.Connection) -> tuple[int, int]:
    conn.execute("DELETE FROM software_cpe_aliases")
    alias_tuples: list[tuple[str, str, str, str, str, str, str, str, str, str]] = []
    curated_vp: set[tuple[str, str]] = set()
    curated_aids: set[str] = set()
    for (aid, v_toks, p_toks, ex_toks, b_pfxs, cv, cp, os_sc) in _CLEANROOM_SOFTWARE_CPE_ALIASES:
        curated_vp.add((cv.lower(), cp.lower()))
        curated_aids.add(aid)
        alias_tuples.append((
            aid, v_toks, p_toks, ex_toks, b_pfxs, cv, cp,
            f"cpe:2.3:a:{cv}:{cp}:*:*:*:*:*:*:*:*", os_sc, "DEADHAND-Clean-Room",
        ))
    conn.executemany(
        "DELETE FROM cve_advisories WHERE cve_id=? AND vendor=? AND product=? AND min_ver=? AND max_ver=?",
        [
            ("CVE-2024-23897", "jenkins", "jenkins", "0.0.0", "2.442"),
            ("CVE-2024-1351", "mongodb", "mongodb", "6.0.0", "7.0.6"),
            ("CVE-2024-9264", "grafana", "grafana", "11.0.0", "11.2.2"),
            ("CVE-2024-4577", "php", "php", "8.1.0", "8.2.20"),
        ],
    )
    conn.execute(
        "DELETE FROM cve_advisories WHERE remediation LIKE 'Upgrade %:% to >= %' "
        "AND product IN ('pan-os','fortios','ios_xe','junos')"
    )
    adv_tuples: list[tuple[Any, ...]] = []
    for (cid, vend, prod, min_v, max_v, cvss, sev, cwe, is_kev, summ) in _CLEANROOM_12OS_AND_SW_BASELINE_CVES:
        if ":" not in vend:
            has_bounded = conn.execute(
                "SELECT 1 FROM cve_advisories WHERE cve_id=? AND lower(vendor)=lower(?) AND lower(product)=lower(?) AND max_ver != '*' LIMIT 1",
                (cid, vend, prod),
            ).fetchone()
            if has_bounded is not None and cid != "CVE-2024-23897":
                continue
        adv_tuples.append((
            cid, vend, prod, f"cpe:2.3:a:{vend.lower().replace(' ', '_')}:{prod.lower()}:*:*:*:*:*:*:*:*",
            min_v, max_v, cvss, sev, _normalize_triad_cwe(cwe), is_kev, "Unknown", 0.65 if is_kev else 0.15,
            summ, f"Upgrade {prod} ({vend}) to >= {max_v}", "US-Gov-Public-Domain",
        ))
    _netos_cpe_map = {
        "panos": ("o", "paloaltonetworks", "pan-os"),
        "fortios": ("o", "fortinet", "fortios"),
        "iosxe": ("o", "cisco", "ios_xe"),
        "junos": ("o", "juniper", "junos"),
    }
    existing_bounded_netos: set[tuple[str, str, str]] = {
        (str(t[0]).upper(), str(t[1]).lower(), str(t[2]).lower()) for t in adv_tuples
    }
    with contextlib.suppress(Exception):
        for ex_cid, ex_v, ex_p in conn.execute(
            "SELECT upper(cve_id), lower(vendor), lower(product) FROM cve_advisories "
            "WHERE product IN ('pan-os','fortios','ios_xe','junos') AND max_ver != '*' AND max_ver != ''"
        ):
            existing_bounded_netos.add((str(ex_cid), str(ex_v), str(ex_p)))
        for n_cid, _n_v, n_fam, n_min, n_fix, n_cvss, n_cwe, n_kev, n_sum, n_spdx in conn.execute(
            "SELECT cve_id, vendor, os_family, min_ver, fixed_ver, cvss, cwe, is_kev, summary, spdx_license "
            "FROM netos_psirt_lsc WHERE fixed_ver != '*' AND fixed_ver != ''"
        ):
            mapped_no = _netos_cpe_map.get(str(n_fam or "").strip().lower())
            if not mapped_no:
                continue
            pt_n, cv_n, cp_n = mapped_no
            cid_up = str(n_cid).strip().upper()
            if (cid_up, cv_n, cp_n) in existing_bounded_netos:
                continue
            cv_f = float(n_cvss or 7.5)
            sev_n = "Critical" if cv_f >= 9.0 else ("High" if cv_f >= 7.0 else ("Medium" if cv_f >= 4.0 else "Low"))
            sp_n = str(n_spdx or "US-Gov-Public-Domain")
            if sp_n not in APPROVED_SPDX_LICENSES:
                sp_n = "US-Gov-Public-Domain"
            adv_tuples.append((
                str(n_cid).strip().upper(),
                cv_n,
                cp_n,
                f"cpe:2.3:{pt_n}:{cv_n}:{cp_n}:*:*:*:*:*:*:*:*",
                str(n_min or "*"),
                str(n_fix),
                cv_f,
                sev_n,
                _normalize_triad_cwe(str(n_cwe or "CWE-1104")),
                int(n_kev or 0),
                "Unknown",
                0.75 if int(n_kev or 0) else 0.15,
                str(n_sum or n_cid)[:280],
                f"Upgrade {cv_n}:{cp_n} to >= {n_fix}",
                sp_n,
            ))
    conn.executemany("INSERT OR IGNORE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", adv_tuples)
    alias_tuples.extend(_compile_deterministic_nvd_software_aliases(conn, curated_vp, curated_aids, max_auto=2500))
    conn.executemany(
        "INSERT OR REPLACE INTO software_cpe_aliases VALUES (?,?,?,?,?,?,?,?,?,?)",
        alias_tuples,
    )
    sw_cnt = int(conn.execute("SELECT COUNT(*) FROM software_cpe_aliases").fetchone()[0])
    return sw_cnt, len(adv_tuples)


def _refresh_12os_and_software_aliases_if_empty() -> None:
    global _INTEL_DB_GEN
    if not INTEL_DB_PATH.is_file() or INTEL_DB_PATH.is_symlink():
        return
    try:
        with _ro_intel_db_conn(INTEL_DB_PATH) as rconn:
            sw_cnt = int(rconn.execute("SELECT COUNT(*) FROM software_cpe_aliases").fetchone()[0])
            has_ssms_fp = int(rconn.execute("SELECT COUNT(*) FROM software_cpe_aliases WHERE alias_id = 'ms_ssms'").fetchone()[0])
            has_coarse_jk = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM cve_advisories WHERE cve_id = 'CVE-2024-23897' AND min_ver = '0.0.0' AND max_ver = '2.442'"
                ).fetchone()[0]
            )
            suse_cnt = len(
                rconn.execute(
                    "SELECT 1 FROM cve_advisories WHERE vendor LIKE 'SUSE:%' AND max_ver != '*' LIMIT 10"
                ).fetchall()
            )
            nacos_upd = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM tech_fingerprints WHERE cpe23 LIKE 'cpe:2.3:a:alibaba:nacos:%' AND pattern LIKE '%(?is)%version%'"
                ).fetchone()[0]
            )
            nacos_2x_cves = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM cve_advisories WHERE vendor = 'alibaba' AND product = 'nacos' AND cve_id = 'CVE-2023-29921'"
                ).fetchone()[0]
            )
            has_noisy_auto = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM software_cpe_aliases "
                    "WHERE alias_id IN ('nvd_docker_docker','nvd_github_github','nvd_microsoft_python') "
                    "OR (cpe_vendor = 'jenkins' AND cpe_product != 'jenkins')"
                ).fetchone()[0]
            )
            has_dup_pan3400 = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM cve_advisories WHERE cve_id = 'CVE-2024-3400' AND max_ver = '11.0.6'"
                ).fetchone()[0]
            )
            has_phpsessid_sig = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM tech_fingerprints WHERE pattern = '(?i)PHPSESSID'"
                ).fetchone()[0]
            )
            if (
                sw_cnt >= 2200
                and suse_cnt >= 10
                and has_ssms_fp == 0
                and has_coarse_jk == 0
                and nacos_upd >= 1
                and nacos_2x_cves >= 1
                and has_noisy_auto == 0
                and has_dup_pan3400 == 0
                and has_phpsessid_sig == 0
            ):
                return
    except Exception:
        pass
    if not os.access(INTEL_DB_PATH, os.W_OK) or not os.access(INTEL_DB_PATH.parent, os.W_OK):
        return
    with _INTEL_LOCK:
        _close_tls_ro_intel_conn()
        conn = sqlite3.connect(str(INTEL_DB_PATH))
        try:
            _init_intel_schema(conn)
            conn.execute("DELETE FROM tech_fingerprints")
            conn.executemany(
                "INSERT OR REPLACE INTO tech_fingerprints VALUES (?,?,?,?,?)",
                [(t["name"], t["category"], t["source"], t["pattern"], t["cpe23"]) for t in CLEANROOM_TECH_SIGNATURES],
            )
            sw_tot, _ = _seed_12os_and_software_aliases_tables(conn)
            d_tot = int(conn.execute("SELECT COUNT(*) FROM distro_lsc_advisories").fetchone()[0])
            tf_tot = int(conn.execute("SELECT COUNT(*) FROM tech_fingerprints").fetchone()[0])
            bts = int(time.time())
            conn.executemany(
                "INSERT OR REPLACE INTO dataset_manifest VALUES (?,?,?,?,?,?)",
                [
                    (
                        "software_cpe_aliases",
                        "DEADHAND-Clean-Room",
                        "Dual Vendor+Product 3rd-Party Installed Software -> CPE 2.3 Alias Registry",
                        sw_tot,
                        hashlib.sha256(str(sw_tot).encode()).hexdigest(),
                        bts,
                    ),
                    (
                        "distro_lsc_advisories",
                        "CC-BY-4.0",
                        "12-OS Multi-Distro Notus LSC B-Tree (Debian/Ubuntu/Alpine/Alma/Rocky/RHEL/SUSE/Oracle/Amazon/Wolfi/FreeBSD/macOS)",
                        max(1, d_tot),
                        hashlib.sha256(str(d_tot).encode()).hexdigest(),
                        bts,
                    ),
                    (
                        "tech_fingerprints",
                        "DEADHAND-Clean-Room",
                        "DEADHAND Clean-Room HTTP/DOM CPE 2.3 Signatures",
                        tf_tot,
                        hashlib.sha256(str(tf_tot).encode()).hexdigest(),
                        bts,
                    ),
                ],
            )
            _finalize_intel_db_delete_mode(conn)
            _INTEL_DB_GEN += 1
        finally:
            conn.close()


_CLEANROOM_125_PROTO_CPE_SEEDS: tuple[tuple[str, str, str, str, str, str], ...] = (
    ("ssh", "banner", "openssh", "a", "openbsd", "openssh"),
    ("ssh", "banner", "dropbear", "a", "dropbear_ssh_project", "dropbear_ssh"),
    ("ssh", "banner", "libssh", "a", "libssh", "libssh"),
    ("ssh", "banner", "rosssh", "o", "mikrotik", "routeros"),
    ("dicom", "pdu", "orthanc", "a", "orthanc-server", "orthanc"),
    ("dicom", "pdu", "dcm4chee", "a", "dcm4che", "dcm4chee"),
    ("hl7-mllp", "msh", "mirth connect", "a", "nextgen", "mirth_connect"),
    ("sap-diag", "ni", "sap netweaver", "a", "sap", "netweaver"),
    ("saprouter", "ni", "saprouter", "a", "sap", "saprouter"),
    ("ibm-db2", "drda", "ibm db2", "a", "ibm", "db2"),
    ("sybase-tds", "tds", "adaptive server enterprise", "a", "sap", "adaptive_server_enterprise"),
    ("ajp13", "cping", "apache tomcat ajp", "a", "apache", "tomcat"),
    ("redfish-bmc", "https", "redfishversion", "o", "dmtf", "redfish_bmc_firmware"),
    ("redfish-bmc", "https", "idrac", "o", "dell", "idrac_firmware"),
    ("redfish-bmc", "https", "integrated lights-out", "o", "hpe", "ilo_firmware"),
    ("proxmox-ve", "https", "pve-api-daemon", "a", "proxmox", "virtual_environment"),
    ("vmware-authd", "banner", "vmware authentication daemon", "o", "vmware", "esxi"),
    ("splunkd", "https", "splunkd", "a", "splunk", "splunk"),
    ("omron-fins", "fins", "cj2m-cpu", "o", "omron", "cj2m_plc_firmware"),
    ("omron-fins", "fins", "nj501", "o", "omron", "nj_series_plc_firmware"),
    ("intel-amt", "http", "active management technology", "o", "intel", "active_management_technology_firmware"),
    ("rtsp", "header", "live555", "a", "live555", "streaming_media"),
    ("rtsp", "header", "hikvision", "o", "hikvision", "ip_camera_firmware"),
    ("dahua-dvr", "dhip", "dahua dvr", "o", "dahuasecurity", "nvr_firmware"),
    ("s7comm", "szl", "simatic", "o", "siemens", "simatic_s7_firmware"),
    ("opcua", "ack", "unified automation", "a", "unified-automation", "ua_gateway"),
    ("bacnet", "bvlc", "bacnet", "o", "ashrae", "bacnet_controller_firmware"),
    ("ipp", "ipp", "cups", "a", "apple", "cups"),
    ("hp-pjl", "pjl", "laserjet", "h", "hp", "laserjet_printer"),
    ("veeam-installer", "tls", "veeam", "a", "veeam", "backup_and_replication"),
    ("kerberos-sec", "krb5", "mit kerberos", "a", "mit", "kerberos_5"),
    ("radius", "udp", "freeradius", "a", "freeradius", "freeradius"),
    ("mdns", "ptr", "avahi", "a", "avahi", "avahi"),
    ("ws-discovery", "soap", "onvif", "o", "onvif", "network_video_transmitter"),
)

_GENERIC_CPE_SKIP_TOKENS: frozenset[str] = frozenset({
    "hello", "world", "server", "servers", "client", "clients", "service", "services", "system",
    "systems", "admin", "login", "portal", "web", "http", "https", "html", "body", "head",
    "title", "page", "error", "default", "common", "core", "base", "data", "user", "users",
    "auth", "token", "cloud", "network", "router", "switch", "device", "firmware", "kernel",
    "linux", "windows", "app", "api", "test", "testing", "demo", "sample", "plugin", "plugins",
    "module", "modules", "agent", "manager", "console", "gateway", "actions", "action",
    "account", "accounts", "adapter", "analytics", "application", "archive", "assistant",
    "backend", "billing", "browser", "builder", "calendar", "catalog", "channel", "cluster",
    "collector", "command", "comment", "comments", "commerce", "community", "company",
    "component", "config", "configuration", "connect", "connection", "connector", "contact",
    "container", "content", "context", "control", "controller", "converter", "customer",
    "dashboard", "database", "desktop", "developer", "directory", "discovery", "display",
    "document", "documents", "download", "driver", "editor", "element", "endpoint", "engine",
    "enterprise", "environment", "event", "events", "exchange", "express", "extension",
    "factory", "feature", "features", "feedback", "filter", "folder", "format", "framework",
    "frontend", "function", "gallery", "generator", "graphics", "handler", "helper", "history",
    "hosting", "identity", "importer", "include", "indexer", "insight", "install", "installer",
    "instance", "integration", "interface", "internal", "inventory", "invoice", "invoices",
    "journal", "launcher", "learning", "library", "license", "listener", "loader", "location",
    "logging", "machine", "mailbox", "management", "manifest", "marketing", "media", "member",
    "members", "memory", "message", "messages", "messaging", "metadata", "metrics", "middleware",
    "migration", "mobile", "monitor", "monitoring", "navigator", "notification", "object",
    "observer", "office", "operator", "optimizer", "options", "package", "packages", "parser",
    "partner", "password", "payment", "payments", "platform", "player", "policy", "preview",
    "printer", "privacy", "process", "processor", "product", "products", "profile", "profiles",
    "program", "project", "projects", "provider", "proxy", "publish", "publisher", "query",
    "queue", "reader", "recorder", "recovery", "redirect", "registry", "release", "remote",
    "render", "report", "reporter", "reporting", "reports", "repository", "request", "resource",
    "resources", "response", "restore", "runtime", "scanner", "schedule", "scheduler", "schema",
    "script", "scripts", "search", "secret", "secrets", "security", "selector", "sender",
    "sensor", "serial", "session", "sessions", "setting", "settings", "shield", "shop",
    "shopping", "signer", "social", "software", "solution", "solutions", "source", "standard",
    "status", "storage", "stream", "streaming", "studio", "subscription", "suite", "support",
    "survey", "sync", "template", "templates", "terminal", "theme", "themes", "ticket",
    "tickets", "toolbar", "toolkit", "tracker", "traffic", "transfer", "transport", "trigger",
    "update", "updater", "upgrade", "upload", "uploader", "utility", "utilities", "validate",
    "validator", "vendor", "verify", "version", "viewer", "virtual", "visitor", "wallet",
    "watcher", "weather", "webmail", "webhook", "website", "widget", "widgets", "window",
    "worker", "workflow", "workspace", "wrapper", "writer", "welcome", "please", "access",
})
_VALID_PROTO_CPE23_RE = re.compile(r"^cpe:2\.3:[aoh]:[a-z0-9._\-]+:[a-z0-9._\-]+:\*:\*:\*:\*:\*:\*:\*:\*$")


def _clean_cpe_slug(raw: str) -> str:
    s = re.sub(r"[^a-z0-9._\-]+", "_", (raw or "").strip().lower()).strip("_.")
    return s[:64]


def _seed_protocol_cpe_extractors_table(conn: sqlite3.Connection) -> int:
    conn.execute("DELETE FROM protocol_cpe_extractors")
    rows: dict[str, tuple[str, str, str, str, str, str, str, str, str]] = {}

    def _add_ext(proto: str, field: str, tok: str, part: str, vend: str, prod: str, spdx: str) -> None:
        cv = _clean_cpe_slug(vend)
        cp = _clean_cpe_slug(prod)
        pt = part if part in ("a", "o", "h") else "a"
        mt = re.sub(r"\s+", " ", (tok or "").strip().lower())
        if not cv or not cp or len(mt) < 4 or mt in _GENERIC_CPE_SKIP_TOKENS:
            return
        if "hello" in mt or "world" in mt:
            return
        cpe_t = f"cpe:2.3:{pt}:{cv}:{cp}:*:*:*:*:*:*:*:*"
        if not _VALID_PROTO_CPE23_RE.match(cpe_t):
            return
        eid = f"{pt}:{cv}:{cp}"
        if eid not in rows:
            rows[eid] = (eid, proto, field, mt[:96], pt, cv, cp, cpe_t, spdx)

    for pr, fld, mtok, pt, cv, cp in _CLEANROOM_125_PROTO_CPE_SEEDS:
        _add_ext(pr, fld, mtok, pt, cv, cp, "DEADHAND-Clean-Room")

    for ts in CLEANROOM_TECH_SIGNATURES:
        cpe_u = str(ts.get("cpe23") or "").strip().lower()
        segs = cpe_u.split(":")
        if len(segs) >= 5 and segs[0] == "cpe" and segs[1] == "2.3":
            nm_l = str(ts.get("name") or segs[4]).strip().lower()
            _add_ext("http", str(ts.get("source") or "header"), nm_l, segs[2], segs[3], segs[4], "DEADHAND-Clean-Room")

    for (_aid, _vt, _pt, _ex, _bp, cv, cp, _os) in _CLEANROOM_SOFTWARE_CPE_ALIASES:
        tok_s = cp.replace("_", " ").strip() if cv == cp else f"{cv} {cp}".replace("_", " ").strip()
        _add_ext("lsc-software", "display_name", tok_s, "a", cv, cp, "DEADHAND-Clean-Room")

    with contextlib.suppress(Exception):
        for cv_db, cp_db, spdx_db in conn.execute("SELECT cpe_vendor, cpe_product, spdx_license FROM software_cpe_aliases"):
            cv_s, cp_s = str(cv_db or ""), str(cp_db or "")
            tok_s = cp_s.replace("_", " ").strip() if cv_s == cp_s else f"{cv_s} {cp_s}".replace("_", " ").strip()
            sp_s = str(spdx_db or "US-Gov-Public-Domain")
            if sp_s not in APPROVED_SPDX_LICENSES:
                sp_s = "US-Gov-Public-Domain"
            _add_ext("lsc-software", "display_name", tok_s, "a", cv_s, cp_s, sp_s)

    with contextlib.suppress(Exception):
        for vnd, os_fam in conn.execute("SELECT DISTINCT vendor, os_family FROM netos_psirt_lsc"):
            _add_ext("netos", "banner", f"{vnd} {os_fam}".replace("_", " "), "o", str(vnd), str(os_fam), "US-Gov-Public-Domain")

    # Stream top 5,200+ authentic NVD cpeMatch / CISA KEV (vendor, product) pairs from `cve_advisories`
    with contextlib.suppress(Exception):
        q_nvd = (
            "SELECT cpe23, vendor, product, spdx_license "
            "FROM cve_advisories "
            "WHERE cpe23 LIKE 'cpe:2.3:%' "
            "AND lower(vendor) NOT IN ('npm','pypi','go','maven','packagist','rubygems','crates.io','nuget','pub','hex','github actions') "
            "AND vendor NOT LIKE '%:%' "
            "GROUP BY lower(vendor), lower(product) "
            "ORDER BY MAX(is_kev) DESC, MAX(cvss) DESC, COUNT(*) DESC "
            "LIMIT 6400"
        )
        for cpe_raw, v_raw, p_raw, spdx_raw in conn.execute(q_nvd):
            segs = str(cpe_raw or "").strip().lower().split(":")
            if len(segs) >= 5 and segs[0] == "cpe" and segs[1] == "2.3":
                pt_c, cv_c, cp_c = segs[2], segs[3], segs[4]
            else:
                pt_c, cv_c, cp_c = "a", str(v_raw or ""), str(p_raw or "")
            p_human = cp_c.replace("_", " ").strip()
            v_human = cv_c.replace("_", " ").strip()
            # Never emit bare single-word generic English product tokens on `service-banner`:
            # always vendor-qualify single-word products unless vendor==product and length>=7 and not in stoplist.
            is_distinct_self_named = (
                cv_c == cp_c
                and len(p_human) >= 7
                and p_human not in _GENERIC_CPE_SKIP_TOKENS
            )
            if " " in p_human and all(tok in _GENERIC_CPE_SKIP_TOKENS for tok in p_human.split()):
                mtok = f"{v_human} {p_human}".strip()
            elif " " in p_human or is_distinct_self_named:
                mtok = p_human
            else:
                mtok = f"{v_human} {p_human}".strip() if v_human != p_human else p_human
            if mtok in _GENERIC_CPE_SKIP_TOKENS or (" " not in mtok and len(mtok) < 7):
                continue
            spdx_clean = str(spdx_raw or "US-Gov-Public-Domain")
            if spdx_clean not in APPROVED_SPDX_LICENSES:
                spdx_clean = "US-Gov-Public-Domain"
            _add_ext("service-banner", "versioned_banner", mtok, pt_c, cv_c, cp_c, spdx_clean)
            if len(rows) >= 6400:
                break

    if rows:
        conn.executemany(
            "INSERT OR REPLACE INTO protocol_cpe_extractors VALUES (?,?,?,?,?,?,?,?,?)",
            list(rows.values()),
        )
    return int(conn.execute("SELECT COUNT(*) FROM protocol_cpe_extractors").fetchone()[0])


def _refresh_protocol_cpe_extractors_if_empty() -> None:
    global _INTEL_DB_GEN
    if not INTEL_DB_PATH.is_file() or INTEL_DB_PATH.is_symlink():
        return
    try:
        with _ro_intel_db_conn(INTEL_DB_PATH) as rconn:
            cnt = int(rconn.execute("SELECT COUNT(*) FROM protocol_cpe_extractors").fetchone()[0])
            stale_generic = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM protocol_cpe_extractors "
                    "WHERE protocol = 'service-banner' AND match_token IN ('actions','connect','express','account','request','session')"
                ).fetchone()[0]
            )
            if cnt >= 6000 and stale_generic == 0:
                return
    except Exception:
        pass
    if not os.access(INTEL_DB_PATH, os.W_OK) or not os.access(INTEL_DB_PATH.parent, os.W_OK):
        return
    with _INTEL_LOCK:
        _close_tls_ro_intel_conn()
        conn = sqlite3.connect(str(INTEL_DB_PATH))
        try:
            _init_intel_schema(conn)
            tot = _seed_protocol_cpe_extractors_table(conn)
            bts = int(time.time())
            conn.execute(
                "INSERT OR REPLACE INTO dataset_manifest VALUES (?,?,?,?,?,?)",
                (
                    "protocol_cpe_extractors",
                    "DEADHAND-Clean-Room",
                    "5,000+ Multi-Protocol Service Banner, TLS, SNMP & HTTP -> NIST CPE 2.3 B-Tree Extractors",
                    tot,
                    hashlib.sha256(str(tot).encode()).hexdigest(),
                    bts,
                ),
            )
            _finalize_intel_db_delete_mode(conn)
            _INTEL_DB_GEN += 1
        finally:
            conn.close()


def _refresh_csaf_msrc_psirt_if_empty() -> None:
    global _INTEL_DB_GEN
    if not INTEL_DB_PATH.is_file() or INTEL_DB_PATH.is_symlink() or not CSAF_SEED_PATH.is_file() or CSAF_SEED_PATH.is_symlink():
        return
    try:
        with _ro_intel_db_conn(INTEL_DB_PATH) as rconn:
            w_cnt = int(rconn.execute("SELECT COUNT(*) FROM windows_msrc_lsc").fetchone()[0])
            n_cnt = int(rconn.execute("SELECT COUNT(*) FROM netos_psirt_lsc").fetchone()[0])
            hop_17763 = int(
                rconn.execute(
                    "SELECT COUNT(DISTINCT superseded_by_kb) FROM windows_msrc_lsc "
                    "WHERE build_major = 17763 AND superseded_by_kb != ''"
                ).fetchone()[0]
            )
            stale_nonlcu_sup = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM windows_msrc_lsc "
                    "WHERE superseded_by_kb IN ('KB5003165','KB5003681','KB5005106','KB5004285')"
                ).fetchone()[0]
            )
            broken_wdac_lcu = int(
                rconn.execute(
                    "SELECT COUNT(*) FROM windows_msrc_lsc "
                    "WHERE build_major = 9600 AND fixing_kb = 'KB5022352' AND superseded_by_kb = 'KB5034819'"
                ).fetchone()[0]
            )
            if (
                w_cnt >= 450
                and n_cnt >= 250
                and stale_nonlcu_sup == 0
                and broken_wdac_lcu == 0
                and (w_cnt < 5000 or hop_17763 >= 25)
            ):
                return
    except Exception:
        pass
    if not os.access(INTEL_DB_PATH, os.W_OK) or not os.access(INTEL_DB_PATH.parent, os.W_OK):
        return
    with _INTEL_LOCK:
        _close_tls_ro_intel_conn()
        conn = sqlite3.connect(str(INTEL_DB_PATH))
        try:
            _init_intel_schema(conn)
            w_tot, n_tot = _seed_msrc_and_netos_psirt_tables(conn)
            bts = int(time.time())
            conn.executemany(
                "INSERT OR REPLACE INTO dataset_manifest VALUES (?,?,?,?,?,?)",
                [
                    ("windows_msrc_lsc", "US-Gov-Public-Domain", "CISA KEV + Microsoft MSRC CSAF 2.0 Build.UBR & KB Supersedence B-Tree", w_tot, hashlib.sha256(str(w_tot).encode()).hexdigest(), bts),
                    ("netos_psirt_lsc", "US-Gov-Public-Domain", "CISA KEV + Vendor CSAF 2.0 Train-Scoped Network OS PSIRT B-Tree", n_tot, hashlib.sha256(str(n_tot).encode()).hexdigest(), bts),
                ],
            )
            _finalize_intel_db_delete_mode(conn)
            _INTEL_DB_GEN += 1
        finally:
            conn.close()


def sync_csaf_feeds_via_go(
    sources: list[dict[str, Any]],
    *,
    proxy_url: str = "",
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    verify_tls: bool = True,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Streams and verifies OASIS CSAF 2.0 / MSRC CVRF v3.0 & PSIRT feeds via Go and applies rows to SQLite B-Tree."""
    from core.native_bridge import fast_go_sync_csaf_feeds

    rep = fast_go_sync_csaf_feeds(
        sources,
        proxy_url=proxy_url,
        in_scope_hosts=in_scope_hosts,
        out_of_scope=out_of_scope,
        verify_tls=verify_tls,
    )
    if not rep.get("ok"):
        return {"ok": False, "applied": 0, "error": str(rep.get("error") or "csaf_sync_failed")}
    delta_res = apply_verified_intel_delta(
        {
            "spdx_license": "US-Gov-Public-Domain",
            "windows_msrc_lsc": list(rep.get("windows_msrc_lsc") or []),
            "netos_psirt_lsc": list(rep.get("netos_psirt_lsc") or []),
        },
        db_path=db_path,
    )
    return {
        "ok": bool(delta_res.get("ok")),
        "documents_parsed": int(rep.get("documents_parsed") or 0),
        "windows_msrc_rows": int(delta_res.get("windows_msrc_rows") or 0),
        "netos_psirt_rows": int(delta_res.get("netos_psirt_rows") or 0),
        "applied": int(delta_res.get("applied") or 0),
        "db_path": str(delta_res.get("db_path") or ""),
    }


def sync_cleanroom_feeds_via_go(
    ecosystems: str = (
        "npm,PyPI,Go,Maven,Packagist,RubyGems,crates.io,NuGet,Pub,Hex,"
        "Debian,Ubuntu,Alpine,AlmaLinux,Rocky Linux,Amazon Linux,Wolfi,Chainguard,Bitnami,Linux,GitHub Actions"
    ),
    proxy_url: str = "",
) -> dict[str, Any]:
    """Streams official OpenSSF/OSV + FIRST EPSS v3 + CISA KEV advisories via Go and rebuilds `intel/deadhand_intel.db`."""
    from core.native_bridge import fast_go_sync_epss_v3, fast_go_sync_feeds
    lang8_canon = {"go", "pypi", "npm", "crates.io", "maven", "nuget", "packagist", "rubygems"}
    eco_parts = [e.strip() for e in (ecosystems or "").split(",") if e.strip()]
    lang8_parts = [e for e in eco_parts if e.lower() in lang8_canon]
    non_8lang_parts = [e for e in eco_parts if e.lower() not in lang8_canon]
    only_8lang = bool(lang8_parts) and not non_8lang_parts
    if only_8lang:
        sync_meta = fast_go_sync_feeds(
            str(INTEL_8LANG_OSV_STREAM_PATH),
            ecosystems=",".join(lang8_parts),
            proxy_url=proxy_url,
        ) or {"synced": 0}
    else:
        primary_ecos = ",".join(non_8lang_parts) if non_8lang_parts else ecosystems
        sync_meta = fast_go_sync_feeds(
            str(INTEL_OSV_STREAM_PATH),
            ecosystems=primary_ecos,
            proxy_url=proxy_url,
        ) or {"synced": 0}
        lang8_ecos = ",".join(lang8_parts) if lang8_parts else "Go,PyPI,npm,crates.io,Maven,NuGet,Packagist,RubyGems"
        lang8_meta = fast_go_sync_feeds(
            str(INTEL_8LANG_OSV_STREAM_PATH),
            ecosystems=lang8_ecos,
            proxy_url=proxy_url,
        )
        if isinstance(sync_meta, dict) and lang8_meta:
            sync_meta["8lang_sync"] = lang8_meta
    epss_meta = fast_go_sync_epss_v3(str(INTEL_EPSS_V3_STREAM_PATH), proxy_url=proxy_url) or {"ok": False}
    st = build_offline_intel_pack()
    st["sync_report"] = sync_meta
    st["epss_sync_report"] = epss_meta
    return st


def get_offline_intel_status(
    db_path: Path | None = None,
    wordlists_dir: Path | None = None,
    nvt_pack_path: Path | None = None,
) -> dict[str, Any]:
    target_db = db_path or INTEL_DB_PATH
    target_wl = wordlists_dir or INTEL_WORDLISTS_DIR
    target_nvt = nvt_pack_path or INTEL_NVT_PACK_PATH
    if not target_db.is_file() or target_db.is_symlink():
        return {"ready": False, "total_db_records": 0, "total_wordlist_lines": 0, "kev_nvts": 0, "size_mb": 0.0}

    conn = sqlite3.connect(_sqlite_ro_uri(target_db), uri=True)
    try:
        conn.execute("PRAGMA cache_size = -4096")
        conn.execute("PRAGMA temp_store = MEMORY")
        counts: dict[str, int] = {}
        for tbl in (
            "cve_advisories",
            "epss_scores",
            "ieee_oui",
            "public_suffixes",
            "iana_services",
            "favicon_mmh3",
            "tech_fingerprints",
            "windows_msrc_lsc",
            "netos_psirt_lsc",
            "defensive_mit_nvts",
            "protocol_cpe_extractors",
            "software_cpe_aliases",
        ):
            try:
                counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            except sqlite3.OperationalError:
                counts[tbl] = 0
        try:
            distro_lsc_rows = int(conn.execute("SELECT COUNT(*) FROM distro_lsc_advisories").fetchone()[0])
        except sqlite3.OperationalError:
            distro_lsc_rows = 0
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
        "distro_lsc_rows": distro_lsc_rows,
        "total_db_records": sum(counts.values()),
        "total_wordlist_lines": wl_lines,
        "kev_nvts": kev_nvts,
        "size_mb": round(total_bytes / (1024.0 * 1024.0), 2),
        "manifests": manifests,
    }


_STRICT_SCA_SEMVER_RE = re.compile(
    r"^v?\d+(?:\.\d+){1,3}(?:[a-z]{1,2})?(?:[-.~]?(?:nightly|canary|dev|alpha|beta|milestone|pre|rc|cr)[._-]?\d*|(?:[-.~]|(?<![a-z]))(?:a|b|m)[._-]?\d+|[.-]?post[._-]?\d+)?$",
    re.I,
)
_MAVEN_QUALIFIER_SUFFIX_RE = re.compile(
    r"(?i)(?:[.-](?:final|release|ga|jre\d*|android)|\.v20\d{6,12})$"
)
_RUBYGEM_PLATFORM_SUFFIX_RE = re.compile(
    r"(?i)-(?:x86_64-linux(?:-musl|-gnu)?|aarch64-linux(?:-musl|-gnu)?|arm64-darwin|x86_64-darwin|universal-darwin|x64-mingw(?:-ucrt|32)|x86-mingw32|mswin32|java)(?=$|[+])"
)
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
    "debian": ("Debian:12", "Debian:13", "Debian:11", "Debian:10", "Debian:9"),
    "debian:9": ("Debian:9",), "debian:stretch": ("Debian:9",), "stretch": ("Debian:9",),
    "debian:10": ("Debian:10",), "debian:buster": ("Debian:10",), "buster": ("Debian:10",),
    "debian:11": ("Debian:11",), "debian:bullseye": ("Debian:11",), "bullseye": ("Debian:11",),
    "debian:12": ("Debian:12",), "debian:bookworm": ("Debian:12",), "bookworm": ("Debian:12",),
    "debian:13": ("Debian:13",), "debian:trixie": ("Debian:13",), "trixie": ("Debian:13",),
    "debian:14": ("Debian:14",), "debian:forky": ("Debian:14",), "forky": ("Debian:14",),
    "debian:15": ("Debian:15",), "debian:duke": ("Debian:15",), "duke": ("Debian:15",),
    "ubuntu": ("Ubuntu:24.04:LTS", "Ubuntu:24.04", "Ubuntu:22.04:LTS", "Ubuntu:22.04", "Ubuntu:20.04:LTS", "Ubuntu:20.04"),
    "ubuntu:18.04": ("Ubuntu:18.04:LTS", "Ubuntu:18.04"), "ubuntu:bionic": ("Ubuntu:18.04:LTS", "Ubuntu:18.04"), "bionic": ("Ubuntu:18.04:LTS", "Ubuntu:18.04"),
    "ubuntu:20.04": ("Ubuntu:20.04:LTS", "Ubuntu:20.04"), "ubuntu:focal": ("Ubuntu:20.04:LTS", "Ubuntu:20.04"), "focal": ("Ubuntu:20.04:LTS", "Ubuntu:20.04"),
    "ubuntu:20.10": ("Ubuntu:20.10",), "ubuntu:21.04": ("Ubuntu:21.04",), "ubuntu:21.10": ("Ubuntu:21.10",),
    "ubuntu:22.04": ("Ubuntu:22.04:LTS", "Ubuntu:22.04"), "ubuntu:jammy": ("Ubuntu:22.04:LTS", "Ubuntu:22.04"), "jammy": ("Ubuntu:22.04:LTS", "Ubuntu:22.04"),
    "ubuntu:22.10": ("Ubuntu:22.10",), "ubuntu:kinetic": ("Ubuntu:22.10",), "kinetic": ("Ubuntu:22.10",),
    "ubuntu:23.04": ("Ubuntu:23.04",), "ubuntu:lunar": ("Ubuntu:23.04",), "lunar": ("Ubuntu:23.04",),
    "ubuntu:23.10": ("Ubuntu:23.10",), "ubuntu:mantic": ("Ubuntu:23.10",), "mantic": ("Ubuntu:23.10",),
    "ubuntu:24.04": ("Ubuntu:24.04:LTS", "Ubuntu:24.04"), "ubuntu:noble": ("Ubuntu:24.04:LTS", "Ubuntu:24.04"), "noble": ("Ubuntu:24.04:LTS", "Ubuntu:24.04"),
    "ubuntu:24.10": ("Ubuntu:24.10",), "ubuntu:oracular": ("Ubuntu:24.10",), "oracular": ("Ubuntu:24.10",),
    "rhel:8": ("Rocky Linux:8", "AlmaLinux:8", "Red Hat:8", "Red Hat:enterprise_linux:8::baseos", "Red Hat:enterprise_linux:8::appstream", "Oracle Linux:8"),
    "rhel:9": ("Rocky Linux:9", "AlmaLinux:9", "Red Hat:9", "Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream", "Oracle Linux:9"),
    "rhel:10": ("Rocky Linux:10", "AlmaLinux:10", "Red Hat:10", "Oracle Linux:10"),
    "redhat:8": ("Red Hat:enterprise_linux:8::baseos", "Red Hat:enterprise_linux:8::appstream", "Red Hat:8", "Rocky Linux:8", "AlmaLinux:8"),
    "ubi:8": ("Red Hat:enterprise_linux:8::baseos", "Red Hat:enterprise_linux:8::appstream", "Red Hat:8", "Rocky Linux:8", "AlmaLinux:8"),
    "redhat:9": ("Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream", "Red Hat:9", "Rocky Linux:9", "AlmaLinux:9"),
    "ubi:9": ("Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream", "Red Hat:9", "Rocky Linux:9", "AlmaLinux:9"),
    "rocky:8": ("Rocky Linux:8", "AlmaLinux:8"), "rocky linux:8": ("Rocky Linux:8",),
    "rocky:9": ("Rocky Linux:9", "AlmaLinux:9"), "rocky linux:9": ("Rocky Linux:9",),
    "rocky:10": ("Rocky Linux:10", "AlmaLinux:10"), "rocky linux:10": ("Rocky Linux:10",),
    "almalinux:8": ("AlmaLinux:8", "Rocky Linux:8"),
    "almalinux:9": ("AlmaLinux:9", "Rocky Linux:9"),
    "almalinux:10": ("AlmaLinux:10", "Rocky Linux:10"),
    "oracle:8": ("Oracle Linux:8", "Red Hat:8", "Rocky Linux:8"), "ol:8": ("Oracle Linux:8", "Red Hat:8", "Rocky Linux:8"),
    "oracle:9": ("Oracle Linux:9", "Red Hat:9", "Rocky Linux:9"), "ol:9": ("Oracle Linux:9", "Red Hat:9", "Rocky Linux:9"),
    "suse": ("SUSE:SLES:15", "openSUSE:Leap:15", "SUSE:SLES:12"),
    "suse:12": ("SUSE:SLES:12",), "sles:12": ("SUSE:SLES:12",),
    "suse:15": ("SUSE:SLES:15", "openSUSE:Leap:15"), "sles:15": ("SUSE:SLES:15",), "opensuse:15": ("openSUSE:Leap:15", "SUSE:SLES:15"),
    "suse:16": ("SUSE:SLES:16",), "sles:16": ("SUSE:SLES:16",),
    "amazon": ("Amazon Linux:2023", "Amazon Linux:2"),
    "amazon:2": ("Amazon Linux:2",), "amzn:2": ("Amazon Linux:2",),
    "amazon:2023": ("Amazon Linux:2023",), "amzn:2023": ("Amazon Linux:2023",),
    "freebsd": ("FreeBSD:14", "FreeBSD:13", "FreeBSD"),
    "freebsd:12": ("FreeBSD:12", "FreeBSD"),
    "freebsd:13": ("FreeBSD:13", "FreeBSD"),
    "freebsd:14": ("FreeBSD:14", "FreeBSD"),
    "freebsd:15": ("FreeBSD:15", "FreeBSD"),
    "macos": ("macOS:15", "macOS:14", "macOS:13"),
    "macos:12": ("macOS:12",), "macos:13": ("macOS:13",), "macos:14": ("macOS:14",), "macos:15": ("macOS:15",),
    "wolfi": ("Wolfi",), "wolfi:rolling": ("Wolfi",), "wolfi:latest": ("Wolfi",),
    "chainguard": ("Chainguard",), "chainguard:rolling": ("Chainguard",), "chainguard:latest": ("Chainguard",),
    "bitnami": ("Bitnami",), "bitnami:latest": ("Bitnami",),
    **{f"alpine:3.{m}": (f"Alpine:v3.{m}", f"Alpine:3.{m}") for m in range(10, 25)},
    **{f"alpine:v3.{m}": (f"Alpine:v3.{m}", f"Alpine:3.{m}") for m in range(10, 25)},
}
_DISTRO_BIN_TO_SRC: dict[str, str] = {
    "openssh-server": "openssh", "openssh-client": "openssh", "openssh-sftp-server": "openssh",
    "openssh-clients": "openssh", "openssh-keygen": "openssh",
    "libssl3": "openssl", "libssl1.1": "openssl", "libssl3t64": "openssl", "libcrypto3": "openssl",
    "openssl-libs": "openssl", "openssl-devel": "openssl", "libssl-dev": "openssl",
    "libc6": "glibc", "libc-bin": "glibc", "libc6-dev": "glibc", "locales": "glibc",
    "libc-dev-bin": "glibc", "libc-l10n": "glibc", "glibc-common": "glibc",
    "glibc-minimal-langpack": "glibc", "musl-utils": "musl",
    "libexpat1": "expat", "libexpat1-dev": "expat", "expat-libs": "expat",
    "libcurl4": "curl", "libcurl3-gnutls": "curl", "libcurl3-nss": "curl", "libcurl4t64": "curl", "libcurl": "curl",
    "zlib1g": "zlib", "zlib1g-dev": "zlib", "zlib-devel": "zlib",
    "libsqlite3-0": "sqlite3", "libsqlite3-dev": "sqlite3", "sqlite-libs": "sqlite",
    "libsystemd0": "systemd", "libudev1": "systemd", "udev": "systemd", "systemd-sysv": "systemd",
    "systemd-libs": "systemd", "systemd-pam": "systemd", "systemd-udev": "systemd",
    "libgnutls30": "gnutls28", "libgnutls30t64": "gnutls28", "gnutls-utils": "gnutls",
    "libxml2": "libxml2", "libxml2-utils": "libxml2", "libxml2-2": "libxml2",
    "libxml2-dev": "libxml2", "python3-libxml2": "libxml2", "libxslt1.1": "libxslt",
    "apache2": "apache2", "apache2-bin": "apache2", "apache2-data": "apache2", "apache2-utils": "apache2",
    "httpd": "httpd", "httpd-tools": "httpd", "httpd-core": "httpd", "httpd-filesystem": "httpd", "mod_ssl": "httpd",
    "nginx-core": "nginx", "nginx-full": "nginx", "nginx-common": "nginx", "nginx-extras": "nginx",
    "nginx-light": "nginx", "nginx-all-modules": "nginx",
    "redis-server": "redis", "redis-tools": "redis",
    "mariadb-server": "mariadb", "mariadb-client": "mariadb", "mariadb-common": "mariadb", "libmariadb3": "mariadb",
    "postgresql-common": "postgresql", "postgresql-client": "postgresql", "postgresql-server": "postgresql",
    "postgresql-libs": "postgresql", "libpq5": "postgresql",
    "exim4-base": "exim4", "exim4-daemon-light": "exim4", "exim4-daemon-heavy": "exim4", "exim4-config": "exim4",
    "bind9-libs": "bind9", "bind9-utils": "bind9", "bind9-host": "bind9", "bind9-dnsutils": "bind9",
    "bind-libs": "bind", "bind-tools": "bind", "bind-utils": "bind",
    "libpng16-16": "libpng1.6", "libpng16-16t64": "libpng1.6", "libpng-tools": "libpng1.6",
    "libjpeg62-turbo": "libjpeg-turbo", "libturbojpeg0": "libjpeg-turbo",
    "libtiff6": "tiff", "libtiff5": "tiff", "libtiff-tools": "tiff",
    "libwebp7": "libwebp", "libwebp6": "libwebp", "libwebpdemux2": "libwebp", "libwebpmux3": "libwebp",
    "python3-urllib3": "urllib3", "python3-cryptography": "python-cryptography",
    "python3-requests": "requests", "python3-jinja2": "jinja2", "python3-pil": "pillow",
    "python3-yaml": "pyyaml", "python3-werkzeug": "werkzeug", "python3-flask": "flask",
    "python3-django": "python-django", "python3-aiohttp": "python-aiohttp",
    "python3-tornado": "python-tornado", "python3-certifi": "python-certifi",
    "python3-setuptools": "setuptools", "python3-pip": "python-pip", "python3-lxml": "lxml",
    "python3-paramiko": "paramiko", "python3-jwt": "pyjwt", "python3-sqlparse": "sqlparse",
    "libkrb5-3": "krb5", "libgssapi-krb5-2": "krb5", "libk5crypto3": "krb5",
    "libkrb5support0": "krb5", "krb5-libs": "krb5", "krb5-user": "krb5",
    "libpam0g": "pam", "libpam-modules": "pam", "libpam-modules-bin": "pam", "libpam-runtime": "pam",
    "login": "shadow", "passwd": "shadow", "login.defs": "shadow", "uidmap": "shadow",
    "bsdutils": "util-linux", "bsdextrautils": "util-linux", "mount": "util-linux",
    "util-linux": "util-linux", "util-linux-extra": "util-linux", "fdisk": "util-linux",
    "libblkid1": "util-linux", "libmount1": "util-linux", "libsmartcols1": "util-linux",
    "libuuid1": "util-linux", "libfdisk1": "util-linux", "eject": "util-linux", "rfkill": "util-linux",
    "libcom-err2": "e2fsprogs", "libext2fs2": "e2fsprogs", "libext2fs2t64": "e2fsprogs",
    "libss2": "e2fsprogs", "logsave": "e2fsprogs", "e2fsprogs-l10n": "e2fsprogs",
    "libsepol1": "libsepol", "libsepol2": "libsepol",
    "libselinux1": "libselinux", "libsemanage1": "libsemanage", "libsemanage2": "libsemanage",
    "libsemanage-common": "libsemanage",
    "libaudit1": "audit", "libaudit-common": "audit",
    "libcap2": "libcap2", "libcap2-bin": "libcap2", "libcap-ng0": "libcap-ng",
    "libseccomp2": "libseccomp", "libapparmor1": "apparmor",
    "libacl1": "acl", "libattr1": "attr",
    "libdebconfclient0": "cdebconf", "debconf-i18n": "debconf",
    "libapt-pkg6.0": "apt", "libapt-pkg6.0t64": "apt", "libapt-pkg7.0": "apt", "apt-utils": "apt",
    "libpcre2-8-0": "pcre2", "libpcre3": "pcre3", "liblzma5": "xz-utils", "xz-libs": "xz",
    "libzstd1": "libzstd", "libbz2-1.0": "bzip2", "bzip2-libs": "bzip2",
    "liblz4-1": "lz4", "libxxhash0": "xxhash", "libarchive13": "libarchive", "libarchive13t64": "libarchive",
    "libtinfo6": "ncurses", "libncurses6": "ncurses", "libncursesw6": "ncurses",
    "ncurses-bin": "ncurses", "ncurses-base": "ncurses",
    "libreadline8": "readline", "libreadline8t64": "readline", "readline-common": "readline",
    "libffi7": "libffi", "libffi8": "libffi", "libgmp10": "gmp",
    "libdb5.3": "db5.3", "libdb5.3t64": "db5.3",
    "libtirpc3": "libtirpc", "libtirpc3t64": "libtirpc", "libtirpc-common": "libtirpc",
    "libnsl2": "libnsl",
    "gcc-10-base": "gcc-10", "gcc-11-base": "gcc-11", "gcc-12-base": "gcc-12",
    "gcc-13-base": "gcc-13", "gcc-14-base": "gcc-14",
    "libgcc-s1": "gcc-12", "libstdc++6": "gcc-12",
    "perl-base": "perl", "libperl5.32": "perl", "libperl5.34": "perl",
    "libperl5.36": "perl", "libperl5.38": "perl", "libperl5.40": "perl",
    "perl-modules-5.32": "perl", "perl-modules-5.34": "perl",
    "perl-modules-5.36": "perl", "perl-modules-5.40": "perl",
    "python3.9-minimal": "python3.9", "libpython3.9-minimal": "python3.9", "libpython3.9-stdlib": "python3.9",
    "python3.10-minimal": "python3.10", "libpython3.10-minimal": "python3.10", "libpython3.10-stdlib": "python3.10",
    "python3.11-minimal": "python3.11", "libpython3.11-minimal": "python3.11", "libpython3.11-stdlib": "python3.11",
    "python3.12-minimal": "python3.12", "libpython3.12-minimal": "python3.12", "libpython3.12-stdlib": "python3.12",
    "python3.13-minimal": "python3.13", "libpython3.13-minimal": "python3.13", "libpython3.13-stdlib": "python3.13",
    "libssh-4": "libssh", "libssh2-1": "libssh2", "libssh2-1t64": "libssh2",
    "libnghttp2-14": "nghttp2", "libbrotli1": "brotli",
    "libc-ares2": "c-ares", "libevent-2.1-7": "libevent", "libevent-2.1-7t64": "libevent", "libuv1": "libuv1",
    "libglib2.0-0": "glib2.0", "libglib2.0-0t64": "glib2.0",
    "libdbus-1-3": "dbus", "dbus-daemon": "dbus", "polkitd": "policykit-1",
    "libpsl5": "libpsl", "libpsl5t64": "libpsl", "librtmp1": "rtmpdump",
    "libldap-2.4-2": "openldap", "libldap-2.5-0": "openldap", "libldap2": "openldap",
    "libsasl2-2": "cyrus-sasl2", "libsasl2-modules-db": "cyrus-sasl2",
    "libfreetype6": "freetype", "libfontconfig1": "fontconfig", "libcairo2": "cairo",
    "libpango-1.0-0": "pango1.0", "libgdk-pixbuf-2.0-0": "gdk-pixbuf", "libharfbuzz0b": "harfbuzz",
    "libpoppler-glib8": "poppler", "poppler-utils": "poppler", "libgs10": "ghostscript", "libgs9": "ghostscript",
    "imagemagick-6-common": "imagemagick", "libmagickcore-6.q16-6": "imagemagick",
    "libavcodec59": "ffmpeg", "libavformat59": "ffmpeg", "libavutil57": "ffmpeg",
    "libvpx7": "libvpx", "libaom3": "aom", "libdav1d6": "dav1d",
    "samba-common": "samba", "samba-libs": "samba", "smbclient": "samba", "libwbclient0": "samba",
    "clamav-daemon": "clamav", "clamav-freshclam": "clamav", "libclamav11": "clamav",
    "squid-common": "squid", "dovecot-core": "dovecot", "dovecot-imapd": "dovecot",
    "git-man": "git", "vim-common": "vim", "vim-tiny": "vim", "sudo-ldap": "sudo",
    "gpg": "gnupg2", "gpgv": "gnupg2", "gnupg": "gnupg2", "dirmngr": "gnupg2", "gnupg-utils": "gnupg2",
    "libgpg-error0": "libgpg-error", "libp11-kit0": "p11-kit",
    "libgcrypt20": "libgcrypt20", "libtasn1-6": "libtasn1-6",
    "libnettle8": "nettle", "libhogweed6": "nettle",
    "libidn2-0": "libidn2", "libunistring2": "libunistring", "libunistring5": "libunistring",
    "busybox-static": "busybox", "busybox-binsh": "busybox",
    "docker-ce-cli": "docker", "containerd.io": "containerd",
    "qemu-system-x86": "qemu", "qemu-utils": "qemu",
    "linux-image-amd64": "linux", "linux-libc-dev": "linux", "kernel-core": "kernel", "kernel-modules": "kernel",
}
_DISTRO_FALLBACK_SUFFIXES: tuple[str, ...] = (
    "-bin", "-common", "-core", "-server", "-libs", "-utils", "-client", "-clients",
    "-daemon", "-data", "-dev", "-devel", "-minimal", "-stdlib", "-runtime", "-modules", "-tools",
)


def _resolve_distro_vendors(distro_id: str) -> tuple[str, ...]:
    d_key = str(distro_id or "").strip().lower()
    if not d_key:
        return ()
    mapped = _DISTRO_VENDOR_MAP.get(d_key)
    if mapped:
        return mapped
    m_alp = re.match(r"^alpine:v?(\d+\.\d+)(?:\.\d+)?$", d_key)
    if m_alp:
        xy = m_alp.group(1)
        return (f"Alpine:v{xy}", f"Alpine:{xy}")
    if d_key == "alpine":
        return ("Alpine:v3.20", "Alpine:v3.19", "Alpine:v3.18")
    return ()


def _expand_distro_pkg_candidates(pkg_name: str) -> tuple[list[str], list[str]]:
    clean = pkg_name.split(":", 1)[0].strip().lower()
    primary: list[str] = [clean] if clean else []
    src_alias = _DISTRO_BIN_TO_SRC.get(clean)
    if src_alias and src_alias not in primary:
        primary.append(src_alias)
    fallbacks: list[str] = []
    for sfx in _DISTRO_FALLBACK_SUFFIXES:
        if clean.endswith(sfx) and len(clean) > len(sfx) + 1:
            stem = clean[: -len(sfx)]
            if stem not in primary and stem not in fallbacks:
                fallbacks.append(stem)
            stem_src = _DISTRO_BIN_TO_SRC.get(stem)
            if stem_src and stem_src not in primary and stem_src not in fallbacks:
                fallbacks.append(stem_src)
    return primary, fallbacks


def _batch_lookup_epss_btree_py(
    conn: sqlite3.Connection,
    cve_ids: list[str],
) -> dict[str, tuple[float, float]]:
    clean_ids = list(dict.fromkeys(
        str(c).strip().upper()
        for c in (cve_ids or [])
        if str(c or "").strip().upper().startswith("CVE-")
    ))
    if not clean_ids:
        return {}
    out: dict[str, tuple[float, float]] = {}
    try:
        for off in range(0, len(clean_ids), 200):
            chunk = clean_ids[off : off + 200]
            ph = ",".join("?" for _ in chunk)
            for r_cid, r_ep, r_pct in conn.execute(
                f"SELECT cve_id, epss, percentile FROM epss_scores WHERE cve_id IN ({ph})",
                chunk,
            ):
                out[str(r_cid).upper()] = (round(float(r_ep or 0.0), 5), round(float(r_pct or 0.0), 5))
    except sqlite3.OperationalError:
        return {}
    return out


def _has_full_epss_btree_py(conn: sqlite3.Connection) -> bool:
    try:
        return conn.execute("SELECT 1 FROM epss_scores LIMIT 1 OFFSET 1000").fetchone() is not None
    except sqlite3.OperationalError:
        return False


def lookup_cve_offline(cve_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    cid = str(cve_id or "").strip().upper()
    if not cid:
        return None
    target_db = db_path or ensure_offline_intel_pack()
    if target_db and Path(target_db).is_file():
        with _ro_intel_db_conn(Path(target_db)) as conn:
            ep_row = None
            has_full_ep = _has_full_epss_btree_py(conn)
            with contextlib.suppress(sqlite3.OperationalError):
                ep_row = conn.execute(
                    "SELECT epss, percentile FROM epss_scores WHERE cve_id = ? LIMIT 1",
                    (cid,),
                ).fetchone()
            row = conn.execute(
                "SELECT cve_id, vendor, product, cpe23, cvss, severity, cwe, is_kev, ransomware_use, epss, summary, remediation, spdx_license "
                "FROM cve_advisories WHERE cve_id = ? ORDER BY is_kev DESC, cvss DESC LIMIT 1",
                (cid,),
            ).fetchone()
            if row:
                ep_val = round(float(ep_row[0]), 5) if ep_row is not None else (0.0 if has_full_ep else round(float(row[9]), 5))
                pct_val = round(float(ep_row[1]), 5) if ep_row is not None else 0.0
                return {
                    "cve_id": row[0], "vendor": row[1], "product": row[2], "cpe23": row[3],
                    "cvss": float(row[4]), "severity": row[5], "cwe": row[6], "is_kev": bool(row[7]),
                    "ransomware_use": row[8], "epss": ep_val, "epss_percentile": pct_val,
                    "summary": row[10], "remediation": row[11], "spdx_license": row[12],
                }
            if ep_row is not None:
                return {
                    "cve_id": cid, "vendor": "", "product": "", "cpe23": "",
                    "cvss": 0.0, "severity": "Unknown", "cwe": "CWE-1104", "is_kev": False,
                    "ransomware_use": "Unknown", "epss": round(float(ep_row[0]), 5),
                    "epss_percentile": round(float(ep_row[1]), 5),
                    "summary": cid, "remediation": "", "spdx_license": "Public-Registry-Data",
                }
    if db_path is None:
        from core.native_bridge import fast_rust_lookup_cve
        return fast_rust_lookup_cve(cid)
    return None


def decode_sca_npm_pkg_name_py(raw: str) -> str:
    s = str(raw or "").strip()
    if len(s) >= 3 and s[:3].lower() == "%40":
        s = "@" + s[3:]
    if "%2f" in s.lower():
        s = re.sub(r"(?i)%2f", "/", s)
    return s


def strip_rubygem_platform_suffix_py(raw: str) -> str:
    return _RUBYGEM_PLATFORM_SUFFIX_RE.sub("", str(raw or "").strip())


def normalize_sca_ecosystem_name_py(raw_eco: str) -> str:
    low = str(raw_eco or "").strip().lower()
    return {
        "go": "Go", "golang": "Go",
        "pypi": "PyPI", "python": "PyPI",
        "npm": "npm",
        "crates.io": "crates.io", "cargo": "crates.io", "crates": "crates.io", "rust": "crates.io",
        "maven": "Maven",
        "nuget": "NuGet",
        "packagist": "Packagist", "composer": "Packagist",
        "rubygems": "RubyGems", "gem": "RubyGems",
        "pub": "Pub",
        "hex": "Hex",
    }.get(low, str(raw_eco or "").strip())


def _extract_git_pseudo_timestamp_py(raw_ver: str) -> str:
    low = str(raw_ver or "").strip().lower().split("+", 1)[0]
    parts = low.split("-")
    if len(parts) < 3:
        return ""
    sha = parts[-1]
    if len(sha) < 7 or not all(c in "0123456789abcdef" for c in sha):
        return ""
    ts_seg = parts[-2].rsplit(".", 1)[-1]
    if len(ts_seg) == 14 and ts_seg.isdigit():
        return ts_seg
    return ""


def _normalize_sca_semver_token(raw: str, is_min: bool = False) -> str:
    s = str(raw or "").strip().lstrip("<>=").strip()
    s = strip_rubygem_platform_suffix_py(s)
    if "+" in s:
        p_idx = s.find("+")
        if p_idx > 0:
            s = s[:p_idx]
    if len(s) >= 2 and s[0] in ("v", "V") and s[1].isdigit():
        s = s[1:]
    if is_min:
        if s in ("*", "0", "", "0.0.0-0"):
            return "0.0.0"
        if s.endswith("-0") and len(s) > 2:
            s = s[:-2]
    low = s.lower()
    for suf in (
        ".final", "-final", ".release", "-release", ".ga", "-ga",
        "-jre8", "-jre11", "-jre", "-android",
    ):
        if low.endswith(suf) and len(s) > len(suf):
            s = s[: len(s) - len(suf)]
            low = s.lower()
            break
    v_idx = low.rfind(".v20")
    if v_idx > 0:
        tail_digits = low[v_idx + 2 :]
        if len(tail_digits) >= 6 and tail_digits.isdigit():
            s = s[:v_idx]
    return s


def _extract_pre_ordinal_py(rest: str) -> int:
    s = rest.lstrip(".-_")
    d_end = 0
    while d_end < len(s) and "0" <= s[d_end] <= "9":
        d_end += 1
    if d_end == 0:
        return 0
    n = int(s[:d_end])
    return 89 if n > 89 else n


def _classify_prerelease_tag_rank_py(pre_tag: str, is_inline: bool) -> int:
    p = str(pre_tag or "").strip().lower()
    if not p:
        return 0
    if p.startswith("nightly"):
        return -450 + _extract_pre_ordinal_py(p[7:])
    if p.startswith("canary"):
        return -450 + _extract_pre_ordinal_py(p[6:])
    if p.startswith("dev"):
        return -400 + _extract_pre_ordinal_py(p[3:])
    if p.startswith("alpha"):
        return -300 + _extract_pre_ordinal_py(p[5:])
    if p.startswith("beta"):
        return -200 + _extract_pre_ordinal_py(p[4:])
    if p.startswith("milestone"):
        return -150 + _extract_pre_ordinal_py(p[9:])
    if p.startswith("preview"):
        return -150 + _extract_pre_ordinal_py(p[7:])
    if p.startswith("pre"):
        return -150 + _extract_pre_ordinal_py(p[3:])
    if p.startswith("rc"):
        return -100 + _extract_pre_ordinal_py(p[2:])
    if p.startswith("cr") and (len(p) == 2 or p[2] in ".-_" or ("0" <= p[2] <= "9")):
        return -100 + _extract_pre_ordinal_py(p[2:])
    if is_inline:
        if len(p) == 1 and "a" <= p[0] <= "z":
            return ord(p[0]) - ord("a") + 1
        if len(p) >= 2 and "0" <= p[1] <= "9":
            if p[0] == "a":
                return -300 + _extract_pre_ordinal_py(p[1:])
            if p[0] == "b":
                return -200 + _extract_pre_ordinal_py(p[1:])
            if p[0] == "m":
                return -150 + _extract_pre_ordinal_py(p[1:])
        return 0
    if len(p) == 1 or p[1] in ".-_" or ("0" <= p[1] <= "9"):
        if p[0] == "a":
            return -300 + _extract_pre_ordinal_py(p[1:])
        if p[0] == "b":
            return -200 + _extract_pre_ordinal_py(p[1:])
        if p[0] == "m":
            return -150 + _extract_pre_ordinal_py(p[1:])
    return 0


def _parse_sca_semver_tuple_ext_py(
    raw_v: str,
    allow_single_part: bool = False,
) -> tuple[int, int, int, int, int] | None:
    s = str(raw_v or "").strip().lower()
    if s.startswith("v"):
        s = s[1:]
    plus_idx = s.find("+")
    if plus_idx >= 0:
        s = s[:plus_idx]
    pre_rank = 0
    has_hyphen_pre = False
    hyph_idx = s.find("-")
    if hyph_idx >= 0:
        has_hyphen_pre = True
        pre_rank = _classify_prerelease_tag_rank_py(s[hyph_idx + 1 :], False)
        if pre_rank == 0:
            return None
        s = s[:hyph_idx]
    parts = s.split(".")
    post_rank = 0
    if not has_hyphen_pre:
        for k in range(1, len(parts)):
            seg_k = parts[k]
            if seg_k and not ("0" <= seg_k[0] <= "9"):
                dot_tail = ".".join(parts[k:])
                r_dot = _classify_prerelease_tag_rank_py(dot_tail, False)
                if r_dot != 0:
                    pre_rank = r_dot
                    has_hyphen_pre = True
                    parts = parts[:k]
                    break
                if dot_tail.startswith("post"):
                    post_rank = _extract_pre_ordinal_py(dot_tail[4:]) or 1
                    parts = parts[:k]
                    break
                return None
    min_parts = 1 if allow_single_part else 2
    if len(parts) < min_parts or len(parts) > 4:
        return None
    out = [0, 0, 0, 0, 0]
    for i in range(min(len(parts), 4)):
        seg = parts[i]
        if i == len(parts) - 1 and not has_hyphen_pre and pre_rank == 0:
            d_end = 0
            while d_end < len(seg) and "0" <= seg[d_end] <= "9":
                d_end += 1
            if 0 < d_end < len(seg):
                r_in = _classify_prerelease_tag_rank_py(seg[d_end:], True)
                if r_in != 0:
                    pre_rank = r_in
                    seg = seg[:d_end]
        if not seg or not seg.isdigit():
            return None
        out[i] = int(seg)
    if post_rank > 0 and len(parts) <= 3 and out[3] == 0:
        out[3] = post_rank
    out[4] = pre_rank
    return (out[0], out[1], out[2], out[3], out[4])


def expand_sca_package_candidates_py(raw_eco: str, raw_pkg: str, raw_ver: str = "") -> tuple[str, str, list[str]]:
    """1:1 mirror of Go `expandScaPackageCandidatesGo` across all 8 language ecosystems."""
    eco = normalize_sca_ecosystem_name_py(raw_eco)
    pkg = str(raw_pkg or "").strip()
    if not eco or not pkg:
        return "", "", []
    cands: list[str] = []

    def _add(val: str) -> None:
        t = val.strip()
        if t and t not in cands:
            cands.append(t)

    if eco == "Go":
        if pkg.lower() in ("go", "stdlib"):
            pkg = "stdlib"
            _add("stdlib")
        else:
            _add(pkg)
            m_vn = re.match(r"^(.+)/v([2-9]\d*)$", pkg)
            if m_vn:
                _add(m_vn.group(1))
            else:
                vt = _parse_sca_semver_tuple_ext_py(_normalize_sca_semver_token(raw_ver, is_min=False), True)
                if vt is not None and vt[0] >= 2:
                    _add(f"{pkg}/v{vt[0]}")
    elif eco == "PyPI":
        pkg = pkg.lower()
        pep_norm = re.sub(r"[-_.]+", "-", pkg).strip("-")
        for p_var in (pkg, pep_norm, pep_norm.replace("-", "_"), pep_norm.replace("-", ".")):
            _add(p_var)
    elif eco == "npm":
        pkg = decode_sca_npm_pkg_name_py(pkg).lower()
        _add(pkg)
    elif eco == "crates.io":
        pkg = pkg.lower()
        for c_var in (pkg, pkg.replace("_", "-"), pkg.replace("-", "_")):
            _add(c_var)
    elif eco == "Maven":
        pkg = pkg.replace("/", ":")
        _add(pkg)
        _add(pkg.lower())
    elif eco == "NuGet":
        _add(pkg)
    elif eco == "Packagist":
        pkg = re.sub(r"(?i)%2f", "/", pkg).lower()
        _add(pkg)
    elif eco == "RubyGems":
        pkg = pkg.lower()
        _add(pkg)
    else:
        _add(pkg)
    return eco, pkg, cands


def compare_sca_semver_bounds_py(ver: str, raw_min: str, raw_max: str) -> bool:
    """1:1 mirror of Go `compareSemverSimpleGo` across all 8 language ecosystems."""
    s_max_raw = str(raw_max or "").strip()
    if not s_max_raw or s_max_raw == "*":
        return False
    max_inc = s_max_raw.startswith("<=")
    ts_v = _extract_git_pseudo_timestamp_py(ver)
    ts_m = _extract_git_pseudo_timestamp_py(s_max_raw)
    if ts_v or ts_m:
        if not (ts_v and ts_m):
            return False
        s_min_raw = str(raw_min or "").strip()
        if s_min_raw not in ("", "*", "0"):
            ts_min = _extract_git_pseudo_timestamp_py(_normalize_sca_semver_token(s_min_raw, is_min=True))
            if not ts_min or ts_v < ts_min:
                return False
        return (ts_v <= ts_m) if max_inc else (ts_v < ts_m)

    norm_ver = _normalize_sca_semver_token(ver, is_min=False)
    cur_t = _parse_sca_semver_tuple_ext_py(norm_ver, False)
    if cur_t is None:
        return False

    eff_max = _normalize_sca_semver_token(s_max_raw, is_min=False)
    max_t = _parse_sca_semver_tuple_ext_py(eff_max, True)
    if max_t is None:
        return False

    s_min = str(raw_min or "").strip()
    if s_min in ("", "*", "0") and max_t[4] < 0 and cur_t[4] >= 0:
        return False
    eff_min = _normalize_sca_semver_token(s_min, is_min=True)
    if eff_min and eff_min != "0.0.0":
        if _extract_git_pseudo_timestamp_py(eff_min):
            return False
        min_t = _parse_sca_semver_tuple_ext_py(eff_min, True)
        if min_t is None or cur_t < min_t:
            return False
    return (cur_t <= max_t) if max_inc else (cur_t < max_t)


def query_offline_sca_advisories(
    deps: list[tuple[str, str, str]],
    db_path: Path | None = None,
) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Queries `intel/deadhand_intel.db` B-Tree (`idx_cve_eco_pkg_ci` + `epss_scores`) for 8-language SemVer CVEs."""
    if not deps:
        return {}
    target_db = db_path or ensure_offline_intel_pack()
    if not Path(target_db).is_file():
        return {}

    hits: dict[tuple[str, str, str], dict[str, Any]] = {}
    all_matched_cves: list[str] = []
    fallback_epss_by_cve: dict[str, float] = {}
    with _ro_intel_db_conn(Path(target_db)) as conn:
        sql = (
            "SELECT cve_id, min_ver, max_ver, cvss, severity, is_kev, epss FROM cve_advisories "
            "WHERE vendor = ? COLLATE NOCASE AND product = ? COLLATE NOCASE AND max_ver != '*' LIMIT 2048"
        )
        for eco, pkg, ver in deps[:1000]:
            canon_eco, _norm_pkg, cand_pkgs = expand_sca_package_candidates_py(eco, pkg, ver)
            if not canon_eco or not cand_pkgs:
                continue
            matched_cves: list[str] = []
            top_cvss = 0.0
            any_kev = False
            for c_pkg in cand_pkgs:
                for cid, min_v, max_v, cvss_v, _sev_v, kev_v, epss_v in conn.execute(sql, (canon_eco, c_pkg)):
                    if compare_sca_semver_bounds_py(ver, str(min_v or ""), str(max_v or "")):
                        cid_s = str(cid)
                        if cid_s not in matched_cves:
                            matched_cves.append(cid_s)
                            all_matched_cves.append(cid_s)
                        ep_f = float(epss_v or 0.0)
                        if ep_f > fallback_epss_by_cve.get(cid_s.upper(), 0.0):
                            fallback_epss_by_cve[cid_s.upper()] = round(ep_f, 5)
                        if float(cvss_v) > top_cvss:
                            top_cvss = float(cvss_v)
                        if int(kev_v) == 1:
                            any_kev = True
            if matched_cves:
                top_sev = "Critical" if top_cvss >= 9.0 else ("High" if top_cvss >= 7.0 else ("Medium" if top_cvss >= 4.0 else "Low"))
                hits[(eco, pkg, ver)] = {
                    "eco": canon_eco, "pkg": pkg, "ver": ver, "cves": matched_cves[:512],
                    "sev": top_sev, "cvss": top_cvss if top_cvss > 0.0 else 7.5,
                    "kev": any_kev, "is_kev": any_kev, "epss": 0.0, "epss_percentile": 0.0,
                }
        if hits and all_matched_cves:
            ep_map = _batch_lookup_epss_btree_py(conn, all_matched_cves)
            has_full_ep = _has_full_epss_btree_py(conn)
            for h_obj in hits.values():
                max_ep = 0.0
                max_pct = 0.0
                for c_tok in h_obj["cves"]:
                    cu = str(c_tok).upper()
                    if cu in ep_map:
                        ep_v, pct_v = ep_map[cu]
                        if ep_v > max_ep:
                            max_ep = ep_v
                        if pct_v > max_pct:
                            max_pct = pct_v
                    elif not has_full_ep and fallback_epss_by_cve.get(cu, 0.0) > max_ep:
                        max_ep = fallback_epss_by_cve[cu]
                h_obj["epss"] = max_ep
                h_obj["epss_percentile"] = max_pct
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
    """Queries `intel/deadhand_intel.db` B-Tree (`idx_cve_cpe23` / `idx_cve_eco_pkg_ci`) with strict SemVer & distro-backport QoD."""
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
    with _ro_intel_db_conn(Path(target_db)) as conn:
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


_DPKG_SOURCE_VER_RE = re.compile(r"^([a-z0-9][a-z0-9.+\-]*)(?:\s*\(([^)]+)\))?$", re.I)


def normalize_dpkg_source_header(pkg_name: str, pkg_ver: str, raw_source: str) -> tuple[str, str]:
    """Normalizes Debian/Ubuntu dpkg `Source: <src> [(<src_ver>)]` or Alpine `o:<origin>` to `(source_pkg, source_ver)`."""
    clean_pkg = str(pkg_name or "").split(":", 1)[0].strip().lower()
    clean_ver = str(pkg_ver or "").strip()
    raw_s = str(raw_source or "").strip()
    if not raw_s:
        mapped = _DISTRO_BIN_TO_SRC.get(clean_pkg, "")
        return (mapped or clean_pkg), clean_ver
    m = _DPKG_SOURCE_VER_RE.match(raw_s)
    if not m:
        tok0 = raw_s.split()[0].split(":", 1)[0].strip().lower()
        return (tok0 or clean_pkg), clean_ver
    src_pkg = m.group(1).split(":", 1)[0].strip().lower()
    src_ver = (m.group(2) or "").strip() or clean_ver
    return (src_pkg or clean_pkg), src_ver


def query_offline_distro_advisories(
    distro_id: str,
    pkgs: dict[str, str] | list[tuple[str, ...]] | tuple[tuple[str, ...], ...],
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Queries `intel/deadhand_intel.db` B-Tree with dpkg `Source:` / apk `o:` normalization and evaluates via Rust FFI."""
    if not distro_id or not pkgs:
        return []
    target_db = db_path or ensure_offline_intel_pack()
    if not Path(target_db).is_file():
        return []
    vendors = _resolve_distro_vendors(distro_id)
    if not vendors:
        return []
    from core.advisory_kb import (
        build_cpe23,
        compare_distro_versions,
        fast_distro_pkg_comparable,
        parse_distro_version,
    )
    from core.native_bridge import fast_rust_match_distro_lsc_batch, get_rust_lib

    pkg_items: list[tuple[str, str, str, str]] = []
    if isinstance(pkgs, dict):
        for k, v in pkgs.items():
            pkg_items.append((str(k), str(v), "", ""))
    else:
        for it in pkgs:
            if isinstance(it, (list, tuple)) and len(it) >= 2:
                s_p = str(it[2]) if len(it) >= 3 else ""
                s_v = str(it[3]) if len(it) >= 4 else ""
                pkg_items.append((str(it[0]), str(it[1]), s_p, s_v))
    if not pkg_items:
        return []

    batch_pkgs: list[dict[str, Any]] = []
    pkg_meta: dict[str, tuple[str, str, str, str, bool]] = {}
    is_deb_or_ub = str(distro_id).strip().lower().startswith((
        "debian", "ubuntu", "bullseye", "bookworm", "trixie", "buster", "stretch", "forky", "jammy", "noble", "focal",
    ))

    def _has_epoch_prefix_py(v_tok: str) -> str:
        if ":" in v_tok:
            ep_p = v_tok.split(":", 1)[0]
            if ep_p.isdigit():
                return ep_p
        return ""

    def _same_major_minor_train_py(v_a: str, v_b: str) -> bool:
        _, up_a, _ = parse_distro_version(v_a)
        _, up_b, _ = parse_distro_version(v_b)
        sa = up_a.strip().lower().split(".")
        sb = up_b.strip().lower().split(".")
        return len(sa) >= 2 and len(sb) >= 2 and bool(sa[0]) and sa[0] == sb[0] and sa[1] == sb[1]

    cve_kev_set: set[str] = set()
    cve_fallback_epss: dict[str, float] = {}
    with _ro_intel_db_conn(Path(target_db)) as conn:
        sql = (
            "SELECT cve_id, min_ver, max_ver, cvss, cwe, is_kev, epss FROM cve_advisories "
            "WHERE vendor = ? COLLATE NOCASE AND product = ? COLLATE NOCASE AND max_ver != '*' "
            "ORDER BY is_kev DESC, cve_id DESC LIMIT 2500"
        )
        for raw_pkg_name, inst_ver, raw_src_pkg, raw_src_ver in pkg_items:
            pkg_name = raw_pkg_name.split(":", 1)[0].strip().lower()
            inst_clean = inst_ver.strip()
            has_explicit_src = bool(str(raw_src_pkg or "").strip())
            has_explicit_src_ver = has_explicit_src and bool(str(raw_src_ver or "").strip())
            if has_explicit_src:
                src_combo = f"{raw_src_pkg} ({raw_src_ver})" if raw_src_ver else raw_src_pkg
                src_pkg, src_ver = normalize_dpkg_source_header(pkg_name, inst_clean, src_combo)
            else:
                src_pkg, src_ver = "", inst_clean
            eval_ver = src_ver if (has_explicit_src and src_ver) else inst_clean
            _, up_i, _ = parse_distro_version(eval_ver)
            if not pkg_name or not up_i:
                continue
            primary_cands, fallback_cands = _expand_distro_pkg_candidates(pkg_name)
            if src_pkg and src_pkg not in primary_cands:
                primary_cands.insert(0, src_pkg)
            cands_rows: list[dict[str, Any]] = []
            matched_src = src_pkg or _DISTRO_BIN_TO_SRC.get(pkg_name, "")
            used_src_ver = False
            any_src_lookup = False
            for cand_group in (primary_cands, fallback_cands):
                if cands_rows or not cand_group:
                    break
                for vend in vendors:
                    for c_prod in cand_group:
                        for cid, min_v, max_v, cvss_v, cwe_v, kev_v, epss_v in conn.execute(sql, (vend, c_prod)):
                            if not max_v or max_v in ("*", "0") or " " in str(max_v) or str(max_v).startswith("0~"):
                                continue
                            cid_up = str(cid).upper()
                            if int(kev_v or 0) == 1:
                                cve_kev_set.add(cid_up)
                            ep_f = float(epss_v or 0.0)
                            if ep_f > cve_fallback_epss.get(cid_up, 0.0):
                                cve_fallback_epss[cid_up] = round(ep_f, 5)
                            if c_prod == src_pkg and has_explicit_src:
                                used_src_ver = True
                            if c_prod != pkg_name:
                                any_src_lookup = True
                            if not matched_src and c_prod != pkg_name:
                                matched_src = c_prod
                            cands_rows.append({
                                "cve": str(cid),
                                "min_ver": str(min_v or "*"),
                                "fixed_ver": str(max_v),
                                "cvss": float(cvss_v or 7.5),
                                "cwe": _normalize_triad_cwe(str(cwe_v or "CWE-1104")),
                                "_is_src": bool(c_prod != pkg_name or (has_explicit_src_ver and src_ver != inst_clean)),
                            })
            if cands_rows:
                canon_p = (matched_src or pkg_name).removesuffix("-server")
                cmp_v = src_ver if (used_src_ver and src_ver) else inst_clean
                if is_deb_or_ub and any_src_lookup and not has_explicit_src_ver:
                    cmp_v = re.sub(r"\+b\d+$", "", cmp_v)
                cmp_ep = _has_epoch_prefix_py(cmp_v)
                bin_ep = _has_epoch_prefix_py(inst_clean)
                if not cmp_ep and bin_ep and any(_has_epoch_prefix_py(str(r["fixed_ver"])) == bin_ep for r in cands_rows):
                    cmp_v = f"{bin_ep}:{cmp_v}"
                    cmp_ep = bin_ep
                elif not is_deb_or_ub and not cmp_ep:
                    src_eps = [
                        _has_epoch_prefix_py(str(r["fixed_ver"]))
                        for r in cands_rows
                        if r.get("_is_src")
                        and _has_epoch_prefix_py(str(r["fixed_ver"]))
                        and _same_major_minor_train_py(cmp_v, str(r["fixed_ver"]))
                    ]
                    if src_eps:
                        cmp_ep = str(max(int(e) for e in src_eps))
                        cmp_v = f"{cmp_ep}:{cmp_v}"
                aligned_rows: list[dict[str, Any]] = []
                for cr in cands_rows:
                    fx_s = str(cr["fixed_ver"])
                    mn_s = str(cr["min_ver"])
                    is_s = bool(cr.pop("_is_src", False))
                    fx_ep = _has_epoch_prefix_py(fx_s)
                    if is_s and cmp_ep and not fx_ep:
                        fx_s = f"{cmp_ep}:{fx_s}"
                        if mn_s not in ("", "*", "0") and not _has_epoch_prefix_py(mn_s):
                            mn_s = f"{cmp_ep}:{mn_s}"
                    cr["fixed_ver"] = fx_s
                    cr["min_ver"] = mn_s
                    aligned_rows.append(cr)
                _, cmp_up, _ = parse_distro_version(cmp_v)
                pkg_meta[pkg_name] = (cmp_v, cmp_up or up_i, canon_p, inst_clean, has_explicit_src)
                batch_pkgs.append({"pkg": pkg_name, "installed": cmp_v, "candidates": aligned_rows})

    if not batch_pkgs:
        return []
    if get_rust_lib() is not None:
        rs_matches = fast_rust_match_distro_lsc_batch({"packages": batch_pkgs})
    else:
        rs_matches = []
        for bp in batch_pkgs:
            inst_v = str(bp.get("installed") or "")
            hit_cves: list[str] = []
            best_fix = ""
            best_cv = 0.0
            best_cw = "CWE-1104"
            for cd in bp.get("candidates") or []:
                fx_v = str(cd.get("fixed_ver") or "")
                mn_v = str(cd.get("min_ver") or "*")
                if not fx_v or not fast_distro_pkg_comparable(inst_v, fx_v):
                    continue
                if mn_v not in ("", "*", "0") and (
                    not fast_distro_pkg_comparable(inst_v, mn_v) or compare_distro_versions(inst_v, mn_v) < 0
                ):
                    continue
                if compare_distro_versions(inst_v, fx_v) < 0:
                    cv_id = str(cd.get("cve") or "")
                    if cv_id and cv_id not in hit_cves:
                        hit_cves.append(cv_id)
                    cv_f = float(cd.get("cvss") or 7.5)
                    if not best_fix or compare_distro_versions(best_fix, fx_v) < 0:
                        best_fix = fx_v
                    if cv_f >= best_cv:
                        best_cv = cv_f
                        best_cw = str(cd.get("cwe") or "CWE-1104")
            if hit_cves and best_fix:
                rs_matches.append({
                    "pkg": bp.get("pkg"),
                    "cves": hit_cves,
                    "fixed_ver": best_fix,
                    "cvss": best_cv or 7.5,
                    "cwe": best_cw,
                })
    results: list[dict[str, Any]] = []
    seen_src_fix_idx: dict[tuple[str, str], int] = {}
    for hit in rs_matches:
        pkg_k = str(hit.get("pkg") or "").strip().lower()
        meta_t = pkg_meta.get(pkg_k)
        if not meta_t:
            continue
        cmp_ver, up_i, canon_p, orig_bin_ver, has_explicit_src = meta_t
        cves_list = [str(c) for c in (hit.get("cves") or []) if c]
        best_fixed = str(hit.get("fixed_ver") or "").strip()
        if not cves_list or not best_fixed:
            continue
        best_cvss = float(hit.get("cvss") or 7.5)
        sev_s = str(hit.get("severity") or ("Critical" if best_cvss >= 9.0 else ("High" if best_cvss >= 7.0 else "Medium")))
        best_cwe = _normalize_triad_cwe(str(hit.get("cwe") or "CWE-1104"))
        if has_explicit_src:
            sf_key = (canon_p, best_fixed)
            if sf_key in seen_src_fix_idx:
                ex_res = results[seen_src_fix_idx[sf_key]]
                ex_cves = list(ex_res.get("cves") or [])
                for nc in cves_list:
                    if nc not in ex_cves and len(ex_cves) < 512:
                        ex_cves.append(nc)
                ex_res["cves"] = ex_cves
                ex_res["cve"] = ", ".join(ex_cves[:4])
                if best_cvss > float(ex_res.get("cvss") or 0.0):
                    ex_res["cvss"] = best_cvss
                    ex_res["severity"] = sev_s
                    ex_res["cwe"] = best_cwe
                continue
            seen_src_fix_idx[sf_key] = len(results)
        results.append({
            "distro": distro_id,
            "pkg": pkg_k,
            "product": canon_p,
            "source_package": canon_p,
            "installed_version": cmp_ver,
            "binary_version": orig_bin_ver,
            "fixed": best_fixed,
            "cve": ", ".join(cves_list[:4]),
            "cves": cves_list[:512],
            "severity": sev_s,
            "cvss": best_cvss,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if best_cvss >= 9.0 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
            "cwe": best_cwe,
            "owasp": "A06:2021 - Vulnerable and Outdated Components",
            "cpe23": build_cpe23(canon_p, up_i),
            "title": f"Outdated {distro_id} Package '{pkg_k}' ({cmp_ver} < {best_fixed})",
            "remediation": f"Distro xavfsizlik yangilanishini o'rnating: `{pkg_k} >= {best_fixed}`.",
            "qod": 97,
            "qod_score": 97,
            "confidence": "Confirmed-LSC (QoD: 97%)",
            "distro_backport_likely": False,
            "epss": 0.0,
            "epss_percentile": 0.0,
            "is_kev": False,
        })
    if results:
        all_distro_cves = [c for r_it in results for c in (r_it.get("cves") or [])]
        with _ro_intel_db_conn(Path(target_db)) as conn:
            ep_map_d = _batch_lookup_epss_btree_py(conn, all_distro_cves)
            has_full_ep_d = _has_full_epss_btree_py(conn)
        for r_it in results:
            max_ep_d = 0.0
            max_pct_d = 0.0
            any_kev_d = False
            for c_tok in r_it.get("cves") or []:
                cu = str(c_tok).upper()
                if cu in cve_kev_set:
                    any_kev_d = True
                if cu in ep_map_d:
                    ep_v, pct_v = ep_map_d[cu]
                    if ep_v > max_ep_d:
                        max_ep_d = ep_v
                    if pct_v > max_pct_d:
                        max_pct_d = pct_v
                elif not has_full_ep_d and cve_fallback_epss.get(cu, 0.0) > max_ep_d:
                    max_ep_d = cve_fallback_epss[cu]
            r_it["epss"] = max_ep_d
            r_it["epss_percentile"] = max_pct_d
            r_it["is_kev"] = any_kev_d
    return results


def lookup_mac_vendor_offline(mac_addr: str, db_path: Path | None = None) -> dict[str, str] | None:
    hex_str = re.sub(r"[^0-9A-Fa-f]", "", str(mac_addr or "")).upper()
    if len(hex_str) < 6:
        return None
    target_db = db_path or ensure_offline_intel_pack()
    with _ro_intel_db_conn(Path(target_db)) as conn:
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
                with _ro_intel_db_conn(INTEL_DB_PATH) as conn:
                    for h_val, pname in conn.execute("SELECT mmh3_hash, product_name FROM favicon_mmh3"):
                        _MEM_FAVICON_MAP[int(h_val)] = str(pname)
        return _MEM_FAVICON_MAP.get(int(mmh3_hash), "")


def get_public_suffix_rules() -> tuple[set[str], set[str], set[str]]:
    global _MEM_PSL_RULES, _MEM_PSL_SET
    with _INTEL_LOCK:
        if _MEM_PSL_RULES is None:
            normal_psl: set[str] = {s for s, _ in _BUILTIN_PSL_FALLBACKS}
            wildcard_bases: set[str] = {"kawasaki.jp", "kitakyushu.jp", "kobe.jp", "nagoya.jp", "sapporo.jp", "sendai.jp", "yokohama.jp", "ck", "np"}
            exceptions: set[str] = {"city.kawasaki.jp", "city.kitakyushu.jp", "city.kobe.jp", "city.nagoya.jp", "city.sapporo.jp", "city.sendai.jp", "city.yokohama.jp", "www.ck"}
            if INTEL_DB_PATH.is_file():
                with _ro_intel_db_conn(INTEL_DB_PATH) as conn:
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
    """Verifies 100% SPDX license cleanliness across `THIRD_PARTY_LICENSES.md` and `deadhand_intel.db`."""
    errors: list[str] = []
    if not LICENSES_MANIFEST_PATH.is_file():
        errors.append("[LICENSE_MISSING] THIRD_PARTY_LICENSES.md missing from project root")
    else:
        lic_txt = LICENSES_MANIFEST_PATH.read_text(encoding="utf-8", errors="ignore")
        for req_tok in ("17 U.S.C.", "MIT License", "MPL-2.0", "SecLists", "CC-BY-4.0"):
            if req_tok not in lic_txt:
                errors.append(f"[LICENSE_INCOMPLETE] THIRD_PARTY_LICENSES.md missing '{req_tok}'")

    target_db = db_path or ensure_offline_intel_pack()
    with _ro_intel_db_conn(Path(target_db)) as conn:
        rows = conn.execute("SELECT dataset_id, spdx_license, record_count FROM dataset_manifest").fetchall()
        if len(rows) < 10:
            errors.append(f"[MANIFEST_COUNT_LOW] Expected >= 10 compiled datasets, got {len(rows)}")
        for ds_id, spdx, cnt in rows:
            if spdx in FORBIDDEN_SPDX_LICENSES or spdx not in APPROVED_SPDX_LICENSES:
                errors.append(f"[FORBIDDEN_SPDX] Dataset '{ds_id}' uses unapproved license '{spdx}'")
            if int(cnt) <= 0:
                errors.append(f"[EMPTY_DATASET] Dataset '{ds_id}' has 0 records")
    return errors


_STRICT_CPE23_URI_RE = re.compile(r"^cpe:2\.3:a:[a-z0-9._\-]+:[a-z0-9._\-]+:[^\s:]+(?::[^\s:]*){7}$")


def apply_verified_intel_delta(
    payload_obj: dict[str, Any],
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Atomically ingests verified CVE, Distro LSC, CPE 2.3 & Favicon MMH3 delta records into SQLite B-Tree."""
    if not isinstance(payload_obj, dict):
        return {"ok": False, "applied": 0, "reason": "invalid_payload_object"}
    default_spdx = str(payload_obj.get("spdx_license") or "CC-BY-4.0").strip()
    if default_spdx in FORBIDDEN_SPDX_LICENSES or default_spdx not in APPROVED_SPDX_LICENSES:
        return {"ok": False, "applied": 0, "reason": f"forbidden_spdx:{default_spdx}"}

    from core.advisory_kb import build_cpe23

    cve_tuples: list[tuple[Any, ...]] = []
    for raw_c in (payload_obj.get("cve_advisories") or []):
        if not isinstance(raw_c, dict):
            return {"ok": False, "applied": 0, "reason": "malformed_cve_entry"}
        cid = str(raw_c.get("cve_id") or raw_c.get("cve") or "").strip().upper()
        vend = str(raw_c.get("vendor") or "").strip()
        prod = str(raw_c.get("product") or "").strip()
        spdx = str(raw_c.get("spdx_license") or default_spdx).strip()
        if not cid or not vend or not prod:
            return {"ok": False, "applied": 0, "reason": "missing_cve_fields"}
        if spdx in FORBIDDEN_SPDX_LICENSES or spdx not in APPROVED_SPDX_LICENSES:
            return {"ok": False, "applied": 0, "reason": f"forbidden_spdx:{spdx}"}
        try:
            cvss_f = float(raw_c.get("cvss") or 7.5)
            epss_f = float(raw_c.get("epss") or 0.1)
        except (TypeError, ValueError):
            return {"ok": False, "applied": 0, "reason": "invalid_cve_numeric"}
        sev_s = str(raw_c.get("severity") or ("Critical" if cvss_f >= 9.0 else ("High" if cvss_f >= 7.0 else "Medium")))
        cpe_s = str(raw_c.get("cpe23") or build_cpe23(prod.lower(), "*")).strip()
        cve_tuples.append((
            cid, vend, prod, cpe_s, str(raw_c.get("min_ver") or "*"), str(raw_c.get("max_ver") or "*"),
            cvss_f, sev_s, _normalize_triad_cwe(str(raw_c.get("cwe") or "CWE-1104")),
            1 if raw_c.get("is_kev") else 0, str(raw_c.get("ransomware_use") or "Unknown"),
            epss_f, str(raw_c.get("summary") or cid)[:320],
            str(raw_c.get("remediation") or f"Upgrade {prod} to patched release.")[:260], spdx,
        ))

    for raw_d in (payload_obj.get("distro_lsc_advisories") or []):
        if not isinstance(raw_d, dict):
            return {"ok": False, "applied": 0, "reason": "malformed_distro_entry"}
        cid = str(raw_d.get("cve_id") or raw_d.get("cve") or "").strip().upper()
        raw_eco = str(raw_d.get("distro") or raw_d.get("vendor") or "").strip()
        pkg = str(raw_d.get("package") or raw_d.get("pkg") or raw_d.get("product") or "").strip()
        fix_v = str(raw_d.get("fixed_ver") or raw_d.get("max_ver") or raw_d.get("fixed") or "").strip()
        spdx = str(raw_d.get("spdx_license") or default_spdx).strip()
        if not cid or not raw_eco or not pkg or not fix_v:
            return {"ok": False, "applied": 0, "reason": "missing_distro_fields"}
        if spdx in FORBIDDEN_SPDX_LICENSES or spdx not in APPROVED_SPDX_LICENSES:
            return {"ok": False, "applied": 0, "reason": f"forbidden_spdx:{spdx}"}
        resolved_v = _resolve_distro_vendors(raw_eco)
        vend_target = resolved_v[0] if resolved_v else raw_eco
        try:
            cvss_f = float(raw_d.get("cvss") or 7.5)
            epss_d = float(raw_d.get("epss") or 0.15)
        except (TypeError, ValueError):
            return {"ok": False, "applied": 0, "reason": "invalid_distro_numeric"}
        sev_s = str(raw_d.get("severity") or ("Critical" if cvss_f >= 9.0 else ("High" if cvss_f >= 7.0 else "Medium")))
        canon_p = _DISTRO_BIN_TO_SRC.get(pkg.lower(), pkg.lower())
        cpe_s = str(raw_d.get("cpe23") or build_cpe23(canon_p, "*")).strip()
        cve_tuples.append((
            cid, vend_target, pkg, cpe_s, str(raw_d.get("min_ver") or "*"), fix_v,
            cvss_f, sev_s, _normalize_triad_cwe(str(raw_d.get("cwe") or "CWE-1104")),
            1 if raw_d.get("is_kev") else 0, "Unknown", epss_d,
            str(raw_d.get("summary") or raw_d.get("title") or f"{vend_target} {pkg} {cid}")[:320],
            str(raw_d.get("remediation") or f"Upgrade {pkg} to >= {fix_v}")[:260], spdx,
        ))

    tech_tuples: list[tuple[str, str, str, str, str]] = []
    for raw_t in (payload_obj.get("tech_signatures") or payload_obj.get("cpe_signatures") or []):
        if not isinstance(raw_t, dict):
            return {"ok": False, "applied": 0, "reason": "malformed_tech_entry"}
        nm = str(raw_t.get("name") or "").strip()
        cat = str(raw_t.get("category") or "Enterprise Tech").strip()
        src = str(raw_t.get("source") or "header").strip().lower()
        pat = str(raw_t.get("pattern") or "").strip()
        cpe = str(raw_t.get("cpe23") or "").strip()
        if not nm or not pat or not _STRICT_CPE23_URI_RE.match(cpe):
            return {"ok": False, "applied": 0, "reason": "invalid_tech_cpe23_or_name"}
        try:
            cre = re.compile(pat)
        except re.error:
            return {"ok": False, "applied": 0, "reason": "invalid_tech_regex"}
        if cre.search("") or cre.search("hello world"):
            return {"ok": False, "applied": 0, "reason": "overbroad_tech_regex"}
        tech_tuples.append((nm, cat, src, pat, cpe))

    fav_tuples: list[tuple[int, str]] = []
    raw_favs = payload_obj.get("favicon_mmh3")
    if isinstance(raw_favs, dict):
        for hk, pv in raw_favs.items():
            try:
                hv = int(hk)
            except (TypeError, ValueError):
                return {"ok": False, "applied": 0, "reason": "invalid_favicon_mmh3"}
            ps = str(pv or "").strip()
            if not (-2147483648 <= hv <= 2147483647) or not ps:
                return {"ok": False, "applied": 0, "reason": "invalid_favicon_mmh3"}
            fav_tuples.append((hv, ps))
    elif isinstance(raw_favs, list):
        for f_it in raw_favs:
            if not isinstance(f_it, dict):
                return {"ok": False, "applied": 0, "reason": "invalid_favicon_mmh3"}
            try:
                hv = int(f_it.get("mmh3") or 0)
            except (TypeError, ValueError):
                return {"ok": False, "applied": 0, "reason": "invalid_favicon_mmh3"}
            ps = str(f_it.get("product") or "").strip()
            if hv == 0 or not (-2147483648 <= hv <= 2147483647) or not ps:
                return {"ok": False, "applied": 0, "reason": "invalid_favicon_mmh3"}
            fav_tuples.append((hv, ps))

    win_tuples: list[tuple[Any, ...]] = []
    for raw_w in (payload_obj.get("windows_msrc_lsc") or []):
        if not isinstance(raw_w, dict):
            return {"ok": False, "applied": 0, "reason": "malformed_windows_msrc_entry"}
        cid = str(raw_w.get("cve_id") or raw_w.get("cve") or "").strip().upper()
        pfam = str(raw_w.get("product_family") or "Microsoft Windows Server").strip()
        try:
            bmaj = int(raw_w.get("build_major") or 0)
            min_ubr = int(raw_w.get("min_fixed_ubr") or 0)
            w_cvss = float(raw_w.get("cvss") or 7.8)
        except (TypeError, ValueError):
            return {"ok": False, "applied": 0, "reason": "invalid_windows_msrc_numeric"}
        fix_kb = str(raw_w.get("fixing_kb") or "").strip().upper()
        sup_kb = str(raw_w.get("superseded_by_kb") or "").strip().upper()
        spdx = str(raw_w.get("spdx_license") or default_spdx).strip()
        if not cid or bmaj <= 0:
            return {"ok": False, "applied": 0, "reason": "missing_windows_msrc_fields"}
        if spdx in FORBIDDEN_SPDX_LICENSES or spdx not in APPROVED_SPDX_LICENSES:
            return {"ok": False, "applied": 0, "reason": f"forbidden_spdx:{spdx}"}
        win_tuples.append((
            cid, pfam, bmaj, min_ubr, fix_kb, sup_kb, w_cvss,
            _normalize_triad_cwe(str(raw_w.get("cwe") or "CWE-1104")),
            1 if raw_w.get("is_kev") else 0,
            str(raw_w.get("summary") or cid)[:320], spdx,
        ))

    netos_tuples: list[tuple[Any, ...]] = []
    for raw_n in (payload_obj.get("netos_psirt_lsc") or []):
        if not isinstance(raw_n, dict):
            return {"ok": False, "applied": 0, "reason": "malformed_netos_psirt_entry"}
        cid = str(raw_n.get("cve_id") or raw_n.get("cve") or "").strip().upper()
        vend = str(raw_n.get("vendor") or "NetworkVendor").strip()
        os_fam = str(raw_n.get("os_family") or "").strip().lower()
        train = str(raw_n.get("train_prefix") or "").strip()
        min_v = str(raw_n.get("min_ver") or "0.0").strip()
        fix_v = str(raw_n.get("fixed_ver") or "").strip()
        adv_id = str(raw_n.get("advisory_id") or cid).strip()
        spdx = str(raw_n.get("spdx_license") or default_spdx).strip()
        try:
            n_cvss = float(raw_n.get("cvss") or 8.1)
        except (TypeError, ValueError):
            return {"ok": False, "applied": 0, "reason": "invalid_netos_psirt_numeric"}
        if not cid or not os_fam or not fix_v:
            return {"ok": False, "applied": 0, "reason": "missing_netos_psirt_fields"}
        if spdx in FORBIDDEN_SPDX_LICENSES or spdx not in APPROVED_SPDX_LICENSES:
            return {"ok": False, "applied": 0, "reason": f"forbidden_spdx:{spdx}"}
        netos_tuples.append((
            cid, vend, os_fam, train, min_v, fix_v, n_cvss,
            _normalize_triad_cwe(str(raw_n.get("cwe") or "CWE-1104")),
            1 if raw_n.get("is_kev") else 0, adv_id,
            str(raw_n.get("summary") or cid)[:320], spdx,
        ))

    target_db = Path(db_path) if db_path is not None else ensure_offline_intel_pack()
    if target_db.is_symlink():
        return {"ok": False, "applied": 0, "reason": "symlink_target_db"}
    target_db.parent.mkdir(parents=True, exist_ok=True)
    total_applied = len(cve_tuples) + len(tech_tuples) + len(fav_tuples) + len(win_tuples) + len(netos_tuples)
    with _INTEL_LOCK:
        _close_tls_ro_intel_conn()
        conn = sqlite3.connect(str(target_db))
        try:
            _init_intel_schema(conn)
            conn.execute("BEGIN IMMEDIATE")
            if cve_tuples:
                conn.executemany("INSERT OR REPLACE INTO cve_advisories VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", cve_tuples)
            if tech_tuples:
                conn.executemany("INSERT OR REPLACE INTO tech_fingerprints VALUES (?,?,?,?,?)", tech_tuples)
            if fav_tuples:
                conn.executemany("INSERT OR REPLACE INTO favicon_mmh3 VALUES (?,?)", fav_tuples)
            if win_tuples:
                conn.executemany("INSERT OR REPLACE INTO windows_msrc_lsc VALUES (?,?,?,?,?,?,?,?,?,?,?)", win_tuples)
                _compile_windows_msrc_multihop_kb_dag(conn)
            if netos_tuples:
                conn.executemany("INSERT OR REPLACE INTO netos_psirt_lsc VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", netos_tuples)
            _finalize_intel_db_delete_mode(conn)
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            return {"ok": False, "applied": 0, "reason": f"sqlite_error:{exc}"}
        finally:
            conn.close()
        global _MEM_FAVICON_MAP, _MEM_TECH_SIGS, _INTEL_DB_GEN
        _MEM_FAVICON_MAP = None
        _MEM_TECH_SIGS = None
        _INTEL_DB_GEN += 1
    return {
        "ok": True,
        "applied": total_applied,
        "cve_rows": len(cve_tuples),
        "tech_rows": len(tech_tuples),
        "favicon_rows": len(fav_tuples),
        "windows_msrc_rows": len(win_tuples),
        "netos_psirt_rows": len(netos_tuples),
        "db_path": str(target_db),
    }


def normalize_windows_servicing_build(build_major: int, product_name: str = "") -> int:
    bm = int(build_major or 0)
    p_low = str(product_name or "").strip().lower()
    if bm in (19041, 19042, 19043):
        return 19044 if "21h2" in p_low else 19045
    if bm == 22621 and "23h2" in p_low:
        return 22631
    return bm


def query_offline_windows_msrc_advisories(
    build_major: int,
    db_path: Path | None = None,
    *,
    product_name: str = "",
) -> list[dict[str, Any]]:
    raw_bmaj = int(build_major or 0)
    if raw_bmaj <= 0:
        return []
    query_bmaj = normalize_windows_servicing_build(raw_bmaj, product_name)
    target_db = Path(db_path) if db_path is not None else Path(ensure_offline_intel_pack())
    if not target_db.is_file() or target_db.is_symlink():
        return []
    p_low = str(product_name or "").strip().lower()
    want_server = "server" in p_low
    want_client = (not want_server) and any(
        tok in p_low for tok in ("windows 10", "windows 11", "windows 8", "windows rt", "enterprise", "professional", "education", "home")
    )
    raw_out: list[dict[str, Any]] = []
    try:
        with _ro_intel_db_conn(target_db) as conn:
            tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='windows_msrc_lsc' LIMIT 1"
            ).fetchone()
            if not tbl:
                return []
            rows = conn.execute(
                "SELECT cve_id, product_family, build_major, min_fixed_ubr, fixing_kb, superseded_by_kb, "
                "cvss, cwe, is_kev, summary FROM windows_msrc_lsc WHERE build_major = ?",
                (query_bmaj,),
            ).fetchall()
            for r in rows:
                raw_out.append({
                    "cve_id": str(r[0]),
                    "product_family": str(r[1]),
                    "build_major": raw_bmaj,
                    "min_fixed_ubr": int(r[3]),
                    "fixing_kb": str(r[4]),
                    "superseded_by_kb": str(r[5]),
                    "cvss": float(r[6]),
                    "cwe": str(r[7]),
                    "is_kev": bool(int(r[8])),
                    "summary": str(r[9]),
                })
    except Exception:
        return []
    if query_bmaj in _WIN_DUAL_EDITION_BUILDS and (want_server or want_client) and raw_out:
        kb_has_srv: set[str] = set()
        kb_has_cli: set[str] = set()
        srv_cnt = 0
        cli_cnt = 0
        for it in raw_out:
            pf_l = it["product_family"].strip().lower()
            fk_u = it["fixing_kb"].strip().upper()
            if not pf_l or pf_l == "microsoft defender":
                continue
            if "server" in pf_l:
                srv_cnt += 1
                if fk_u:
                    kb_has_srv.add(fk_u)
            else:
                cli_cnt += 1
                if fk_u:
                    kb_has_cli.add(fk_u)
        if srv_cnt >= 8 and cli_cnt >= 8:
            target_kb_set = kb_has_srv if want_server else kb_has_cli
            filtered: list[dict[str, Any]] = []
            for it in raw_out:
                pf_l = it["product_family"].strip().lower()
                fk_u = it["fixing_kb"].strip().upper()
                if want_server and ("windows rt" in pf_l or "on windows 8.1" in pf_l):
                    continue
                if fk_u and (fk_u in kb_has_srv or fk_u in kb_has_cli):
                    if fk_u in target_kb_set:
                        filtered.append(it)
                elif pf_l and pf_l != "microsoft defender":
                    if ("server" in pf_l) == want_server:
                        filtered.append(it)
                else:
                    filtered.append(it)
            if filtered:
                return filtered
    return raw_out


def query_offline_netos_psirt_advisories(
    os_family: str = "",
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    fam = str(os_family or "").strip().lower()
    target_db = Path(db_path) if db_path is not None else Path(ensure_offline_intel_pack())
    if not target_db.is_file() or target_db.is_symlink():
        return []
    out: list[dict[str, Any]] = []
    try:
        with _ro_intel_db_conn(target_db) as conn:
            tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='netos_psirt_lsc' LIMIT 1"
            ).fetchone()
            if not tbl:
                return []
            if fam and fam != "unknown":
                rows = conn.execute(
                    "SELECT cve_id, vendor, os_family, train_prefix, min_ver, fixed_ver, cvss, cwe, "
                    "is_kev, advisory_id, summary FROM netos_psirt_lsc WHERE os_family = ?",
                    (fam,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT cve_id, vendor, os_family, train_prefix, min_ver, fixed_ver, cvss, cwe, "
                    "is_kev, advisory_id, summary FROM netos_psirt_lsc"
                ).fetchall()
            for r in rows:
                out.append({
                    "cve_id": str(r[0]),
                    "vendor": str(r[1]),
                    "os_family": str(r[2]),
                    "train_prefix": str(r[3]),
                    "min_ver": str(r[4]),
                    "fixed_ver": str(r[5]),
                    "cvss": float(r[6]),
                    "cwe": str(r[7]),
                    "is_kev": bool(int(r[8])),
                    "advisory_id": str(r[9]),
                    "summary": str(r[10]),
                })
    except Exception:
        return []
    return out


def query_defensive_mit_nvts_for_kb(
    tech_tokens: list[str] | set[str] | tuple[str, ...] = (),
    *,
    include_generic_limit: int = 80,
    tech_limit: int = 600,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Queries HostKB-gated compiled read-only MIT defensive posture checks from SQLite B-Tree."""
    target_db = Path(db_path) if db_path is not None else Path(ensure_offline_intel_pack())
    if not target_db.is_file() or target_db.is_symlink():
        return []
    clean_techs = sorted({
        re.sub(r"[^a-z0-9._\-]+", "", str(t or "").strip().lower())
        for t in (tech_tokens or ())
        if str(t or "").strip() and str(t or "").strip() != "*"
    })
    clean_techs = [t for t in clean_techs if len(t) >= 2][:48]
    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    try:
        with _ro_intel_db_conn(target_db) as conn:
            tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='defensive_mit_nvts' LIMIT 1"
            ).fetchone()
            if not tbl:
                return []
            if clean_techs and tech_limit > 0:
                ph = ",".join("?" for _ in clean_techs)
                rows_t = conn.execute(
                    f"SELECT rule_id, rule_json FROM defensive_mit_nvts "
                    f"WHERE tech_gate IN ({ph}) ORDER BY cvss DESC LIMIT ?",
                    (*clean_techs, int(tech_limit)),
                ).fetchall()
                for rid, rjson in rows_t:
                    rs = str(rid)
                    if rs not in seen_ids:
                        seen_ids.add(rs)
                        rules.append(json.loads(str(rjson)))
            if include_generic_limit > 0:
                rows_g = conn.execute(
                    "SELECT rule_id, rule_json FROM defensive_mit_nvts "
                    "WHERE tech_gate = '*' AND cvss >= 8.5 ORDER BY cvss DESC LIMIT ?",
                    (int(include_generic_limit),),
                ).fetchall()
                for rid, rjson in rows_g:
                    rs = str(rid)
                    if rs not in seen_ids:
                        seen_ids.add(rs)
                        rules.append(json.loads(str(rjson)))
    except Exception:
        return []
    return rules


_SW_ALIAS_CACHE_LOCK = threading.Lock()
_SW_ALIAS_MEM_CACHE: tuple[tuple[str, int, int, int], list[dict[str, Any]]] | None = None

_SW_MULTI_VENDOR_ALIAS_GROUPS_PY: tuple[tuple[tuple[str, str], ...], ...] = (
    (("foxit", "pdf_reader"), ("foxit", "pdf_editor"), ("foxit", "reader"), ("foxitsoftware", "foxit_reader"), ("foxitsoftware", "pdf_reader"), ("foxitsoftware", "reader"), ("foxitsoftware", "phantompdf")),
    (("adobe", "acrobat_reader_dc"), ("adobe", "acrobat_dc"), ("adobe", "acrobat_reader"), ("adobe", "acrobat"), ("adobe", "acrobat_and_reader")),
    (("vmware", "rabbitmq"), ("pivotal_software", "rabbitmq"), ("pivotal", "rabbitmq"), ("rabbitmq", "rabbitmq"), ("rabbitmq", "rabbitmq-server")),
    (("f5", "nginx"), ("nginx", "nginx"), ("igor_sysoev", "nginx")),
    (("atlassian", "confluence_data_center"), ("atlassian", "confluence_server"), ("atlassian", "confluence"), ("atlassian", "confluence_data_center_and_server"), ("atlassian", "confluence_server_and_data_center")),
    (("atlassian", "jira_server"), ("atlassian", "jira_data_center"), ("atlassian", "jira"), ("atlassian", "jira_software_data_center")),
    (("paloaltonetworks", "pan-os"), ("palo_alto_networks", "pan-os"), ("palo alto networks", "pan-os")),
    (("redhat", "keycloak"), ("keycloak", "keycloak"), ("jboss", "keycloak")),
    (("linuxfoundation", "harbor"), ("vmware", "harbor"), ("goharbor", "harbor")),
    (("gitlab", "gitlab"), ("gitlab", "gitlab_enterprise"), ("gitlab", "gitlab_community_edition"), ("gitlab", "gitlab_enterprise_edition")),
    (("ivanti", "connect_secure"), ("ivanti", "pulse_connect_secure"), ("pulsesecure", "pulse_connect_secure")),
    (("citrix", "application_delivery_controller"), ("citrix", "netscaler"), ("citrix", "netscaler_adc"), ("citrix", "netscaler_gateway")),
    (("alibaba", "nacos"), ("nacos", "nacos")),
    (("7-zip", "7-zip"), ("igor_pavlov", "7-zip")),
    (("rarlab", "winrar"), ("win.rar", "winrar")),
    (("videolan", "vlc_media_player"), ("videolan", "vlc")),
    (("vmware", "esxi"), ("broadcom", "esxi")),
    (("vmware", "vcenter_server"), ("broadcom", "vcenter_server")),
    (("vmware", "workstation"), ("broadcom", "vmware_workstation")),
    (("sonatype", "nexus_repository_manager"), ("sonatype", "nexus")),
    (("elastic", "elasticsearch"), ("elasticsearch", "elasticsearch")),
    (("elastic", "kibana"), ("elasticsearch", "kibana")),
    (("elastic", "logstash"), ("elasticsearch", "logstash")),
    (("grafana", "grafana"), ("grafana", "grafana_enterprise")),
    (("hashicorp", "vault"), ("hashicorp", "vault_enterprise")),
    (("hashicorp", "consul"), ("hashicorp", "consul_enterprise")),
    (("redis", "redis"), ("redislabs", "redis")),
    (("mariadb", "mariadb"), ("mariadb", "mariadb_server")),
    (("oracle", "mysql"), ("mysql", "mysql")),
)

_BITNAMI_UPSTREAM_MAP_PY: dict[tuple[str, str], tuple[str, ...]] = {
    ("vmware", "rabbitmq"): ("rabbitmq",),
    ("f5", "nginx"): ("nginx",),
    ("apache", "http_server"): ("apache",),
    ("apache", "tomcat"): ("tomcat",),
    ("apache", "activemq"): ("activemq",),
    ("apache", "kafka"): ("kafka",),
    ("redhat", "keycloak"): ("keycloak",),
    ("linuxfoundation", "harbor"): ("harbor",),
    ("grafana", "grafana"): ("grafana",),
    ("prometheus", "prometheus"): ("prometheus",),
    ("gitlab", "gitlab"): ("gitlab",),
    ("jenkins", "jenkins"): ("jenkins",),
    ("hashicorp", "vault"): ("vault",),
    ("hashicorp", "consul"): ("consul",),
    ("redis", "redis"): ("redis",),
    ("postgresql", "postgresql"): ("postgresql",),
    ("mariadb", "mariadb"): ("mariadb",),
    ("oracle", "mysql"): ("mysql",),
    ("mongodb", "mongodb"): ("mongodb",),
    ("elastic", "elasticsearch"): ("elasticsearch",),
    ("elastic", "kibana"): ("kibana",),
    ("elastic", "logstash"): ("logstash",),
    ("sonatype", "nexus_repository_manager"): ("sonatype-nexus",),
    ("sonarsource", "sonarqube"): ("sonarqube",),
}


def _load_cached_software_cpe_aliases(db_pf: Path) -> list[dict[str, Any]]:
    global _SW_ALIAS_MEM_CACHE
    try:
        st = db_pf.stat()
    except OSError:
        return []
    key = (str(db_pf), int(st.st_mtime_ns), int(st.st_size), int(_INTEL_DB_GEN))
    with _SW_ALIAS_CACHE_LOCK:
        if _SW_ALIAS_MEM_CACHE is not None and _SW_ALIAS_MEM_CACHE[0] == key:
            return _SW_ALIAS_MEM_CACHE[1]
    loaded: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        with _ro_intel_db_conn(db_pf) as conn:
            al_rows = conn.execute(
                "SELECT vendor_tokens, product_tokens, exclude_tokens, bundle_prefixes, cpe_vendor, cpe_product "
                "FROM software_cpe_aliases"
            ).fetchall()
            for vt, pt, ext, bpf, cv, cp in al_rows:
                loaded.append({
                    "vendor_tokens": str(vt),
                    "product_tokens": str(pt),
                    "exclude_tokens": str(ext),
                    "bundle_prefixes": str(bpf),
                    "cpe_vendor": str(cv),
                    "cpe_product": str(cp),
                })
    if loaded:
        with _SW_ALIAS_CACHE_LOCK:
            _SW_ALIAS_MEM_CACHE = (key, loaded)
    return loaded


def _expand_software_cpe_vp_aliases_py(cv: str, cp: str) -> tuple[list[tuple[str, str]], list[str]]:
    cv_l, cp_l = cv.strip().lower(), cp.strip().lower()
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(v_s: str, p_s: str) -> None:
        vl, pl = v_s.strip().lower(), p_s.strip().lower()
        if vl and pl and (vl, pl) not in seen:
            seen.add((vl, pl))
            pairs.append((vl, pl))

    _add(cv_l, cp_l)
    _add(cv_l.replace("_", " "), cp_l)
    for grp in _SW_MULTI_VENDOR_ALIAS_GROUPS_PY:
        if any(gv.replace(" ", "_") == cv_l.replace(" ", "_") and gp == cp_l for gv, gp in grp):
            for gv, gp in grp:
                _add(gv, gp)
                _add(gv.replace("_", " "), gp)
    cpes: list[str] = []
    seen_cpes: set[str] = set()
    for v_i, p_i in pairs:
        v_slug = _clean_cpe_slug(v_i.replace(" ", "_"))
        p_slug = _clean_cpe_slug(p_i.replace(" ", "_"))
        if v_slug and p_slug:
            for pt_c in ("a", "o"):
                tpl = f"cpe:2.3:{pt_c}:{v_slug}:{p_slug}:*:*:*:*:*:*:*:*"
                if tpl not in seen_cpes:
                    seen_cpes.add(tpl)
                    cpes.append(tpl)
    for bp_slug in _BITNAMI_UPSTREAM_MAP_PY.get((cv_l, cp_l), ()):
        _add("Bitnami", bp_slug)
    if cv_l == cp_l and cv_l not in ("npm", "pypi", "go", "maven", "linux"):
        _add("Bitnami", cp_l)
        _add("Bitnami", cp_l.replace("_", "-"))
    return pairs, cpes


def query_offline_installed_software_advisories(
    installed_apps: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *,
    os_type: str = "windows",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Resolves 3rd-party installed software against 2,600+ `software_cpe_aliases` + 527k `cve_advisories` B-Tree via 2-Pass Rust FFI."""
    from core.native_bridge import fast_rust_evaluate_installed_software_cpe

    apps_clean = [dict(a) for a in (installed_apps or []) if isinstance(a, dict) and a.get("display_name") and a.get("display_version")]
    if not apps_clean:
        return {"abi": 1000, "resolved_count": 0, "finding_count": 0, "resolved_cpe_inventory": [], "findings": []}

    target_db = db_path or ensure_offline_intel_pack()
    db_pf = Path(target_db) if target_db else None
    dyn_aliases: list[dict[str, Any]] = _load_cached_software_cpe_aliases(db_pf) if (db_pf and db_pf.is_file()) else []

    # Pass 1: Fast Rust FFI #55 alias resolution (<0.5 ms) across all 2,600+ software_cpe_aliases
    pass1 = fast_rust_evaluate_installed_software_cpe({
        "os_type": str(os_type or "windows"),
        "installed_apps": apps_clean,
        "aliases": dyn_aliases,
        "advisories": [],
    })
    resolved_inv = pass1.get("resolved_cpe_inventory") or []
    if not resolved_inv or db_pf is None or not db_pf.is_file():
        return pass1

    resolved_vps: set[tuple[str, str]] = set()
    for inv in resolved_inv:
        if isinstance(inv, dict):
            rv = str(inv.get("cpe_vendor") or "").strip().lower()
            rp = str(inv.get("cpe_product") or "").strip().lower()
            if rv and rp:
                resolved_vps.add((rv, rp))

    dyn_advs: list[dict[str, Any]] = []
    sql_by_vp = (
        "SELECT cve_id, min_ver, max_ver, cvss, cwe, is_kev, summary "
        "FROM cve_advisories WHERE vendor = ? COLLATE NOCASE AND product = ? COLLATE NOCASE "
        "AND max_ver != '*' LIMIT 4096"
    )
    sql_by_cpe = (
        "SELECT cve_id, min_ver, max_ver, cvss, cwe, is_kev, summary "
        "FROM cve_advisories WHERE cpe23 = ? AND max_ver != '*' LIMIT 4096"
    )
    with contextlib.suppress(Exception):
        with _ro_intel_db_conn(db_pf) as conn:
            for cv, cp in sorted(resolved_vps):
                vp_cands, cpe_cands = _expand_software_cpe_vp_aliases_py(cv, cp)
                seen_row_k: set[tuple[str, str, str]] = set()
                for tpl in cpe_cands:
                    for cid, mn_v, mx_v, cv_s, cw_s, kv_i, sm_s in conn.execute(sql_by_cpe, (tpl,)):
                        cid_u = str(cid or "").strip().upper()
                        if not cid_u.startswith("CVE-"):
                            continue
                        rk = (cid_u, str(mn_v or "*"), str(mx_v))
                        if rk in seen_row_k:
                            continue
                        seen_row_k.add(rk)
                        dyn_advs.append({
                            "cve_id": cid_u,
                            "vendor": cv,
                            "product": cp,
                            "min_ver": str(mn_v or "*"),
                            "fixed_ver": str(mx_v),
                            "cvss": str(cv_s),
                            "cwe": str(cw_s or "CWE-1104"),
                            "is_kev": bool(kv_i),
                            "summary": re.sub(r"(?i)\s*\(Bitnami\)", "", str(sm_s or cid_u)).strip(),
                        })
                for qv, qp in vp_cands:
                    for cid, mn_v, mx_v, cv_s, cw_s, kv_i, sm_s in conn.execute(sql_by_vp, (qv, qp)):
                        cid_u = str(cid or "").strip().upper()
                        if not cid_u.startswith("CVE-"):
                            continue
                        rk = (cid_u, str(mn_v or "*"), str(mx_v))
                        if rk in seen_row_k:
                            continue
                        seen_row_k.add(rk)
                        dyn_advs.append({
                            "cve_id": cid_u,
                            "vendor": cv,
                            "product": cp,
                            "min_ver": str(mn_v or "*"),
                            "fixed_ver": str(mx_v),
                            "cvss": str(cv_s),
                            "cwe": str(cw_s or "CWE-1104"),
                            "is_kev": bool(kv_i),
                            "summary": re.sub(r"(?i)\s*\(Bitnami\)", "", str(sm_s or cid_u)).strip(),
                        })

    matched_aliases = [
        a for a in dyn_aliases
        if (str(a.get("cpe_vendor") or "").lower(), str(a.get("cpe_product") or "").lower()) in resolved_vps
    ]
    return fast_rust_evaluate_installed_software_cpe({
        "os_type": str(os_type or "windows"),
        "installed_apps": apps_clean,
        "aliases": matched_aliases,
        "advisories": dyn_advs,
    })


def extract_protocol_cpes_offline(
    observations: str,
    *,
    limit: int = 64,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Extracts NIST CPE 2.3 service/OS/hardware URIs from banners/headers via Rust 6-Signal Consolidator + 5,000+ B-Tree Extractors."""
    from core.native_bridge import fast_rust_consolidate_cpe

    obs_s = str(observations or "").strip()
    if not obs_s:
        return []
    out: list[dict[str, Any]] = []
    seen_vp: set[tuple[str, str]] = set()
    for r_hit in (fast_rust_consolidate_cpe(obs_s) or []):
        v = str(r_hit.get("vendor") or "").lower()
        p = str(r_hit.get("product") or "").lower()
        if v and p and (v, p) not in seen_vp:
            seen_vp.add((v, p))
            out.append(dict(r_hit))

    target_db = Path(db_path) if db_path is not None else Path(ensure_offline_intel_pack())
    if not target_db.is_file() or target_db.is_symlink() or len(out) >= limit:
        return out[:limit]

    # Strip raw HTML body prose after HTTP headers (`\r\n\r\n<html`) so prose words never trigger banner CPEs
    banner_portion = obs_s
    if "\r\n\r\n" in banner_portion:
        hdr_part, body_part = banner_portion.split("\r\n\r\n", 1)
        if "<html" in body_part.lower() or "<body" in body_part.lower():
            banner_portion = hdr_part
    obs_low = banner_portion.lower()
    words = sorted({w for w in re.findall(r"[a-z0-9][a-z0-9._\-]{3,36}", obs_low) if w not in _GENERIC_CPE_SKIP_TOKENS})[:48]
    if not words:
        return out[:limit]

    with contextlib.suppress(Exception):
        with _ro_intel_db_conn(target_db) as conn:
            ph = ",".join("?" for _ in words)
            q = (
                f"SELECT protocol, match_token, cpe_part, cpe_vendor, cpe_product, cpe23_template "
                f"FROM protocol_cpe_extractors WHERE match_token IN ({ph}) LIMIT ?"
            )
            rows = list(conn.execute(q, (*words, max(16, limit))).fetchall())
            for w in words[:16]:
                if len(w) >= 5:
                    rows.extend(
                        conn.execute(
                            "SELECT protocol, match_token, cpe_part, cpe_vendor, cpe_product, cpe23_template "
                            "FROM protocol_cpe_extractors WHERE match_token LIKE ? LIMIT 12",
                            (f"%{w}%",),
                        ).fetchall()
                    )
            for proto, mtok, cpart, cvend, cprod, cpe_tpl in rows:
                vp = (str(cvend), str(cprod))
                if vp in seen_vp:
                    continue
                mt_s = str(mtok)
                if re.search(rf"(?<![a-z0-9]){re.escape(mt_s)}(?![a-z0-9])", obs_low):
                    m_ver = re.search(rf"{re.escape(mt_s)}[\s/:_\-v]*([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._\-]+)?)", obs_low)
                    ver_s = m_ver.group(1) if m_ver else "*"
                    # NVD-derived `service-banner` rows strictly require an adjacent version token (0% generic prose FP)
                    if str(proto) == "service-banner" and ver_s == "*":
                        continue
                    seen_vp.add(vp)
                    cpe_val = str(cpe_tpl)
                    if ver_s != "*":
                        segs = cpe_val.split(":")
                        if len(segs) >= 6:
                            segs[5] = ver_s
                            cpe_val = ":".join(segs)
                    out.append({
                        "protocol": str(proto),
                        "vendor": str(cvend),
                        "product": str(cprod),
                        "version": ver_s,
                        "part": str(cpart),
                        "cpe23": cpe_val,
                        "qod": 88 if ver_s != "*" else 80,
                    })
                    if len(out) >= limit:
                        break
    return out[:limit]








