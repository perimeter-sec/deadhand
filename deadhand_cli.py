#!/usr/bin/env python3
"""
DEADHAND Autonomous Headless CLI & CI/CD Security Runner (`deadhand_cli.py`)
==========================================================================
Executes the full 3-phase reconnaissance, NVT/AI/SCA/SAST verification,
attack-graph chaining, and SARIF 2.1.0 / CycloneDX 1.5 SBOM reporting pipeline
on headless Linux servers, SSH sessions, Docker containers, and CI/CD runners.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from agents import cli_orchestrator
from agents.recon_agent import DeadHandReconEngine, clear_virtual_host_ip_map
from agents.triage_chain_agent import DeadHandTriageEngine
from agents.vuln_agent import DeadHandVulnAuditor
from core.credentialed_auditor import run_credentialed_ssh_audit
from core.database import DatabaseManager
from core.i18n_catalog import SUPPORTED_LANGUAGE_CODES, get_ordered_languages, normalize_lang_code
from core.models import SCAN_PROFILES, get_scan_profile, resolve_default_state_db_path, resolve_writable_runtime_dir
from core.scope_guard import ScopeGuard

RUNTIME_DIR = resolve_writable_runtime_dir(BASE_DIR)
SEV_RANK = {"none": 99, "low": 1, "medium": 2, "high": 3, "critical": 4}
FIND_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DEADHAND Headless Enterprise Recon, NVT & SARIF/SBOM CLI v0.1.0")
    p.add_argument("-t", "--target", default="", help="Primary target domain, host, or URL (required unless --export-project/--retriage/--benchmark/--doctor/--intel-status/--rebuild-intel)")
    p.add_argument("--export-project", type=int, default=0, help="Re-generate HTML/SARIF/SBOM/JUnit/Compliance artifacts for an existing project ID without re-scanning")
    p.add_argument("--retriage", nargs="?", const="all", default="", help="Clean stale FPs, normalize DEADHAND-* tags, and re-run 7-Gate Triage & Attack Graph Chaining ('all' or project ID)")
    p.add_argument("--reevaluate-fleet", nargs="?", const="all", default="", help="Zero-traffic instant re-evaluation of cached mTLS fleet agent inventories ('all' or project ID)")
    p.add_argument("--benchmark", action="store_true", help="Run live 1 MB C++17 + Rust + Go native kernel throughput benchmark and exit")
    p.add_argument("--doctor", action="store_true", help="Verify C++17, Rust & Go kernels, UDS Daemon, Offline Threat Intel & Notus/CSAF LSC Pack, 2,355-NVT/681-CPE catalogs, 101 socket protocols, and 49/49 native capabilities")
    p.add_argument("--intel-status", action="store_true", help="Inspect Offline Threat Intelligence, SecLists & Clean-Room NVT Pack status and SPDX compliance")
    p.add_argument("--rebuild-intel", action="store_true", help="Compile/refresh intel/deadhand_intel.db, Go-indexed SecLists wordlists, and Clean-Room KEV NVTs")
    p.add_argument("--mcp-server", action="store_true", help="Launch local read-only JSON-RPC 2.0 MCP server on stdio via Go native engine")
    p.add_argument("--sync-feeds", nargs="?", const="auto", default="", help="Stream clean-room OSV/NVD advisories via Go native engine and rebuild intel DB")
    p.add_argument("--sync-db", nargs="?", const="auto", default="", help="Download & SHA-256 verify precompiled Threat-Intel SQLite B-Tree bundle (.sqlite.gz) without compilers")
    p.add_argument("--sync-db-sha256", default="", help="Optional expected 64-hex SHA-256 digest for --sync-db")
    p.add_argument("--allow-loopback-db-mirror", action="store_true", help="Allow loopback http://127.0.0.1 or file:// mirror URL for --sync-db")
    p.add_argument("--bundle-intel-db", default="", help="Package current intel/deadhand_intel.db into a SHA-256 manifested .sqlite.gz release bundle")
    p.add_argument("--sync-csaf", default="", help="Sync official OASIS CSAF 2.0 / MSRC CVRF v3.0 & PSIRT JSON file or HTTPS URL into intel/deadhand_intel.db")
    p.add_argument("--import-sarif", default="", help="Ingest external Semgrep/CodeQL/Trivy OASIS SARIF 2.1.0 report via 7-Gate Refuting Triage")
    p.add_argument("-n", "--name", default="", help="Project name (defaults to target host)")
    p.add_argument("--in-scope", default="", help="Comma/newline-separated in-scope rules")
    p.add_argument("--out-of-scope", default="", help="Comma/newline-separated out-of-scope rules")
    p.add_argument("--source-path", default="", help="Optional local source directory for White-Box SAST & SCA")
    p.add_argument("--since-git-ref", default="", help="Incremental CI/CD differential scan since Git ref (e.g. HEAD, HEAD~1, origin/main, base..target)")
    p.add_argument("--auth-a", default="", help="Primary Role-A header or Cookie")
    p.add_argument("--auth-b", default="", help="Secondary Role-B header for Multi-Role BOLA matrix")
    p.add_argument("--auth-admin", default="", help="Optional Admin header or Cookie for 4-Role Vertical BFLA matrix")
    p.add_argument("--auth-config", default="", help="Optional JSON file path for stateful login & barrier specs")
    p.add_argument("--bola-mode", choices=("readonly", "stateful-sandbox"), default="readonly", help="API BOLA lifecycle mode ('readonly' GET/GraphQL query default; 'stateful-sandbox' opt-in CRUD/BOPLA)")
    p.add_argument("--openapi-spec", default="", help="Optional OpenAPI 3.0/3.1 JSON/YAML file path for Resource->ID BOLA DAG")
    p.add_argument("--postman-spec", default="", help="Optional Postman v2.1 collection JSON path for Resource->ID BOLA DAG")
    p.add_argument("--proxy-har", default="", help="Optional :8088 Live Proxy HAR JSON path for observed ID BOLA DAG")
    p.add_argument("--proxy", default="", help="Outbound HTTP/SOCKS proxy URL")
    p.add_argument("--canary-listen", "--oast-listen", dest="canary_listen", nargs="?", const="127.0.0.1:0,0,0", default="", help="Optional air-gapped loopback/self-hosted egress callback listener (e.g. auto or 127.0.0.1:0,0,0)")
    p.add_argument("--ssh-audit", default="", help="Optional user@host[:port] for read-only SSH CIS/package audit")
    p.add_argument("--ssh-key", default="", help="Optional SSH private key path for --ssh-audit")
    p.add_argument("--profile", choices=("", *SCAN_PROFILES.keys()), default="", help="Enterprise scan profile preset")
    p.add_argument("--resume-project", type=int, default=0, help="Resume a PAUSED/interrupted project ID from SQLite WAL checkpoint")
    p.add_argument("--mode", choices=("full", "subdomains", "ports", "web_js"), default="full")
    p.add_argument("--no-cli", action="store_true", help="Disable external CLI binaries (100%% standalone Rust/Go/C++17/Python mode)")
    p.add_argument("--db", default=str(resolve_default_state_db_path(RUNTIME_DIR)), help="SQLite state DB path")
    p.add_argument("--db-url", default="", help="Optional SQLite WAL database DSN (e.g. sqlite:////abs/path/to/deadhand_state.db)")
    p.add_argument("--cis-level", choices=(0, 1, 2), type=int, default=0, help="CIS Benchmark evaluation level (1 or 2)")
    p.add_argument("--enroll-agent", default="", help="Enroll an outbound mTLS 1.3 + Ed25519-pinned fleet sensor ID")
    p.add_argument("--enroll-dir", default=str(RUNTIME_DIR / "workspaces" / "fleet_pki"), help="Directory for mTLS 1.3 fleet PKI bundle")
    p.add_argument("--ui", nargs="?", const="127.0.0.1:8480", default="", help="Launch cross-platform Browser Studio UI on loopback HOST:PORT (default 127.0.0.1:8480, zero GTK3/WebKit2 required)")
    p.add_argument("--ui-no-open", action="store_true", help="Do not auto-open the default web browser when starting --ui")
    p.add_argument("--ui-allow-remote", action="store_true", help="Explicitly allow non-loopback bind host for --ui")
    p.add_argument("--serve-https", default="", help="Launch Multi-User HTTPS Web-RBAC Control Plane on HOST:PORT (e.g. 127.0.0.1:8443)")
    p.add_argument("--bootstrap-user", default="", help="Bootstrap Web-RBAC principal ('username:password:Role', e.g. secadmin:Pass#2026!:Admin)")
    p.add_argument("--sla-report", type=int, default=0, help="Evaluate SLA compliance, MTTR, and Risk-Acceptance expiry for project ID")
    p.add_argument("--discover-alive", default="", help="Run Boreas multi-probe CIDR/subnet alive & identity discovery (comma-separated CIDRs/hosts)")
    p.add_argument("--asset-cmdb", nargs="?", const="all", default="", help="Inspect Asset-Centric CMDB inventory & cross-scan finding lifecycle ('all' or project ID)")
    p.add_argument("--audit-benchmark", default="", help="Evaluate 360-control CIS/DISA STIG posture ('<platform>:<config_or_json_path>', e.g. linux_os:/etc/ssh/sshd_config)")
    p.add_argument("--audit-manifest", default="", help="Run Unified 6-Layer Full-Spectrum Sieve from YAML/JSON manifest or target ('deadhand_cli.py audit <target|--manifest FILE>')")
    p.add_argument("--json", action="store_true", help="Emit structured JSON summary on stdout for unified audit mode")
    p.add_argument("--new-plugin", default="", help="Scaffold a schema-linked YAML v3 plugin template for a CVE or rule ID (e.g. CVE-2026-1001)")
    p.add_argument("--plugin-kind", choices=("http-nvt", "tcp-udp-wire", "host-lsc", "cloud-cspm", "sast-treesitter"), default="http-nvt", help="Open YAML Plugin SDK v3 kind for --new-plugin")
    p.add_argument("--plugin-out-dir", default="", help="Optional output directory for --new-plugin (defaults to plugins/)")
    p.add_argument("--validate-plugin", default="", help="Validate a YAML plugin file or directory against schema, Law 21/34, and 5-persona Soft-200 decoy fuzzer")
    p.add_argument("--test-plugin", default="", help="Execute a single YAML plugin file against --target")
    p.add_argument("--debug-wire", action="store_true", help="Include step-by-step HTTP status/header/body wire trace during --test-plugin")
    p.add_argument("--lang", choices=SUPPORTED_LANGUAGE_CODES, default=normalize_lang_code(None), help="Enterprise localization language (en, ru, fr, de, pt, ar, zh, ko, uz)")
    p.add_argument("--list-languages", action="store_true", help="Print the 9 supported enterprise UI & report languages and exit")
    p.add_argument("--export-cef", type=int, default=0, help="Export ArcSight CEF, RFC 5424 Syslog, and Jira v3 payloads for project ID")
    p.add_argument("--control-plane", default="", help="JSON config path to launch Go Multi-User HTTPS Web-RBAC Control Plane")
    p.add_argument("--reports-dir", default=str(RUNTIME_DIR / "reports"), help="Output directory for HTML/MD/SARIF/SBOM/JUnit")
    p.add_argument("--diff-project", type=int, default=0, help="Compare attack-surface & finding drift against baseline project ID")
    p.add_argument("--min-qod", type=int, default=0, help="Minimum QoD %% (e.g. 90) counted toward --fail-on CI exit gate")
    p.add_argument("--fail-on-drift", action="store_true", help="Return exit code 3 if new High/Critical drift is detected vs --diff-project")
    p.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none", help="CI/CD exit code 2 gate")
    return p


def _write_secure_file(pf: Path, data: bytes, mode: int = 0o600) -> None:
    import threading
    if pf.is_symlink() or (pf.parent.exists() and pf.parent.is_symlink()):
        raise RuntimeError(f"Refusing to write through symlink: {pf}")
    pf.parent.mkdir(parents=True, exist_ok=True)
    tmp_pf = pf.with_name(f".{pf.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_pf), flags, mode)
    fd_owned = True
    try:
        os.fchmod(fd, mode)
        fh = os.fdopen(fd, "wb")
        fd_owned = False
        with fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_pf, pf)
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _sanitize_cli_auth_header(raw_auth: str) -> tuple[str, str] | None:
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


def _redact_cli_proxy(raw_px: str) -> str:
    try:
        p = urllib.parse.urlsplit((raw_px or "").strip())
        if p.username or p.password or "@" in (p.netloc or ""):
            h_fmt = f"[{p.hostname}]" if (p.hostname and ":" in p.hostname) else (p.hostname or "proxy")
            try:
                pt = p.port
            except ValueError:
                pt = None
            netloc = f"***@{h_fmt}:{pt}" if pt else f"***@{h_fmt}"
            return urllib.parse.urlunsplit((p.scheme, netloc, p.path, "", ""))
    except Exception:
        return "<invalid-proxy-url>"
    return (raw_px or "").strip()


def _open_cli_db(args: argparse.Namespace) -> DatabaseManager:
    dsn = getattr(args, "db_url", "").strip()
    return DatabaseManager.from_dsn(dsn if dsn else args.db)


def _parse_all_or_pid(raw_val: str, flag_name: str) -> tuple[bool, int | None]:
    s = str(raw_val or "").strip()
    if s.lower() == "all":
        return True, None
    if s.isdigit() and int(s) > 0:
        return True, int(s)
    print(f"[ERR] {flag_name} requires 'all' or a positive integer project ID (got '{s}').", file=sys.stderr)
    return False, None


def _normalize_bootstrap_role(raw_role: str) -> str:
    r = str(raw_role or "").strip()
    aliases = {
        "admin": "OrgAdmin",
        "orgadmin": "OrgAdmin",
        "secops": "SecOpsEngineer",
        "secopsengineer": "SecOpsEngineer",
        "auditor": "ComplianceAuditor",
        "complianceauditor": "ComplianceAuditor",
        "executive": "ExecutiveReadOnly",
        "executivereadonly": "ExecutiveReadOnly",
    }
    return aliases.get(r.lower(), r)


def _enroll_mtls_fleet_agent(agent_id: str, enroll_dir_raw: str) -> dict:
    import datetime
    import hashlib
    import ipaddress
    import os
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    aid = str(agent_id or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{2,64}", aid):
        return {"ok": False, "error": "invalid_agent_id"}
    exp_enroll = Path(enroll_dir_raw).expanduser()
    if exp_enroll.is_symlink():
        return {"ok": False, "error": "symlink_enroll_dir"}
    out_dir = exp_enroll.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_crt_pf = out_dir / "ca.crt"
    ca_key_pf = out_dir / "ca.key"
    if ca_crt_pf.is_symlink() or ca_key_pf.is_symlink():
        return {"ok": False, "error": "symlink_ca_artifact"}
    if ca_crt_pf.is_file() and ca_key_pf.is_file():
        ca_cert = x509.load_pem_x509_certificate(ca_crt_pf.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_pf.read_bytes(), password=None)
        ca_name = ca_cert.subject
    else:
        ca_key = ed25519.Ed25519PrivateKey.generate()
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DEADHAND-Fleet-Root-CA")])
        ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(ca_ski, critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
            .sign(ca_key, algorithm=None)
        )
        _write_secure_file(ca_crt_pf, ca_cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
        _write_secure_file(
            ca_key_pf,
            ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            mode=0o600,
        )

    ca_aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    srv_crt_pf = out_dir / "server.crt"
    srv_key_pf = out_dir / "server.key"
    cli_crt_pf_chk = out_dir / f"{aid}.crt"
    cli_key_pf_chk = out_dir / f"{aid}.key"
    if srv_crt_pf.is_symlink() or srv_key_pf.is_symlink() or cli_crt_pf_chk.is_symlink() or cli_key_pf_chk.is_symlink():
        return {"ok": False, "error": "symlink_fleet_artifact"}
    if srv_crt_pf.is_file() and srv_key_pf.is_file():
        srv_cert = x509.load_pem_x509_certificate(srv_crt_pf.read_bytes())
        srv_pub_der = srv_cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    else:
        srv_key = ed25519.Ed25519PrivateKey.generate()
        srv_pub_der = srv_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fleet.deadhand.local")]))
            .issuer_name(ca_name)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
            .add_extension(ca_aki, critical=False)
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName("localhost"),
                    x509.DNSName("fleet.deadhand.local"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.IPAddress(ipaddress.ip_address("::1")),
                ]),
                critical=False,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, algorithm=None)
        )
        _write_secure_file(srv_crt_pf, srv_cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
        _write_secure_file(
            srv_key_pf,
            srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            mode=0o600,
        )

    spki_sha256 = hashlib.sha256(srv_pub_der).hexdigest()
    cli_key = ed25519.Ed25519PrivateKey.generate()
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, aid)]))
        .issuer_name(ca_name)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(cli_key.public_key()), critical=False)
        .add_extension(ca_aki, critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, algorithm=None)
    )
    cli_crt_pf = out_dir / f"{aid}.crt"
    cli_key_pf = out_dir / f"{aid}.key"
    _write_secure_file(cli_crt_pf, cli_cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
    _write_secure_file(
        cli_key_pf,
        cli_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        mode=0o600,
    )
    fp_sha256 = hashlib.sha256(cli_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    manifest = {
        "ok": True,
        "agent_id": aid,
        "ca_cert": str(ca_crt_pf),
        "server_cert": str(srv_crt_pf),
        "agent_cert": str(cli_crt_pf),
        "agent_key": str(cli_key_pf),
        "server_spki_sha256": spki_sha256,
        "agent_cert_fingerprint_sha256": fp_sha256,
    }
    man_pf = out_dir / f"{aid}_enrollment.json"
    _write_secure_file(man_pf, json.dumps(manifest, indent=2).encode("utf-8"), mode=0o600)
    return manifest


def _launch_bridged_control_plane(
    db: DatabaseManager,
    *,
    listen_addr: str = "",
    bootstrap_spec: str = "",
    config_arg: str = "",
) -> int:
    import os
    import secrets
    import signal
    from core.native_bridge import run_go_control_plane_server

    cp_dir = RUNTIME_DIR / "workspaces" / "control_plane_pki"
    cp_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cp_dir, 0o700)

    cfg_obj: dict = {}
    if config_arg.strip():
        c_trim = config_arg.strip()
        try:
            if c_trim.startswith("{"):
                parsed_cp = json.loads(c_trim)
            else:
                cp_pf = Path(c_trim)
                if cp_pf.is_symlink() or not cp_pf.is_file():
                    print(f"[ERR] --control-plane file not accessible: {c_trim}", file=sys.stderr)
                    return 1
                parsed_cp = json.loads(cp_pf.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[ERR] Invalid --control-plane JSON: {exc}", file=sys.stderr)
            return 1
        if not isinstance(parsed_cp, dict):
            print("[ERR] --control-plane JSON must be an object.", file=sys.stderr)
            return 1
        cfg_obj = parsed_cp

    state_pf = Path(str(cfg_obj.get("state_file") or (cp_dir / "control_plane_state.json")))
    if state_pf.is_symlink():
        print(f"[ERR] Refusing symlinked control-plane state file: {state_pf}", file=sys.stderr)
        return 1
    state_pf.parent.mkdir(parents=True, exist_ok=True)
    if state_pf.is_file() and not state_pf.is_symlink():
        try:
            db.sync_control_plane_state(json.loads(state_pf.read_text(encoding="utf-8")))
        except Exception:
            pass

    if bootstrap_spec.strip():
        parts = bootstrap_spec.strip().split(":")
        if len(parts) < 3:
            print("[ERR] --bootstrap-user requires 'username:password:Role'", file=sys.stderr)
            return 1
        b_user = parts[0].strip()
        b_role = _normalize_bootstrap_role(parts[-1])
        b_pass = ":".join(parts[1:-1])
        if not db.create_rbac_principal(b_user, b_role, b_pass):
            print(f"[ERR] Invalid RBAC principal or password (<8 chars) for role '{b_role}'.", file=sys.stderr)
            return 1

    hmac_pf = cp_dir / "audit_hmac.key"
    if hmac_pf.is_file() and not hmac_pf.is_symlink():
        audit_sec = hmac_pf.read_text(encoding="utf-8").strip()
    else:
        audit_sec = secrets.token_hex(32)
        _write_secure_file(hmac_pf, audit_sec.encode("utf-8"), mode=0o600)

    if not cfg_obj.get("server_cert") or not cfg_obj.get("server_key"):
        pki_bundle = _enroll_mtls_fleet_agent("control-plane-local", str(cp_dir))
        if not pki_bundle.get("ok") or not pki_bundle.get("server_cert"):
            print(f"[ERR] Control-plane TLS PKI enrollment failed: {pki_bundle.get('error', 'unknown')}", file=sys.stderr)
            return 1
        cfg_obj["server_cert"] = pki_bundle["server_cert"]
        cfg_obj["server_key"] = str(cp_dir / "server.key")

    exported = db.export_control_plane_state()
    tmp_pf = state_pf.with_name(state_pf.name + ".tmp")
    if tmp_pf.is_symlink() or state_pf.is_symlink():
        print(f"[ERR] Refusing symlinked control-plane state file: {state_pf}", file=sys.stderr)
        return 1
    _write_secure_file(tmp_pf, json.dumps(exported, indent=2, ensure_ascii=False).encode("utf-8"), mode=0o600)
    if state_pf.is_symlink():
        print(f"[ERR] Refusing symlinked control-plane state file: {state_pf}", file=sys.stderr)
        return 1
    os.replace(tmp_pf, state_pf)

    cfg_obj["listen_addr"] = listen_addr.strip() or str(cfg_obj.get("listen_addr") or "127.0.0.1:8443")
    cfg_obj["audit_secret"] = str(cfg_obj.get("audit_secret") or audit_sec)
    cfg_obj["studio_html_path"] = str(cfg_obj.get("studio_html_path") or (BASE_DIR / "ui" / "studio_app.html"))
    cfg_obj["state_file"] = str(state_pf)
    cfg_obj["principals"] = exported["principals"]

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _handle_stop_signal(_signum: int, _frame: object) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle_stop_signal)
    signal.signal(signal.SIGINT, _handle_stop_signal)
    try:
        return run_go_control_plane_server(cfg_obj)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        if state_pf.is_file() and not state_pf.is_symlink():
            try:
                db.sync_control_plane_state(json.loads(state_pf.read_text(encoding="utf-8")))
            except Exception:
                pass


def _extract_qod_pct(conf_str: str, title_str: str = "", qod_col: object = None) -> int:
    if qod_col is not None and str(qod_col).isdigit() and int(str(qod_col)) > 0:
        return int(str(qod_col))
    s = str(conf_str or "")
    m = re.search(r"QoD:\s*(\d+)%", s)
    if m:
        return int(m.group(1))
    if "[CONFIRMED]" in str(title_str or "") or "Confirmed" in s:
        return 95
    return 80 if s == "High" else 65


def _run_live_cpp_benchmark() -> int:
    from core.native_bridge import (
        fast_fnv1a64_ci,
        fast_js_token_mask,
        fast_mmh3_signed,
        fast_nvt_body_sig_mask,
        fast_sast_prefilter_mask,
        fast_secret_prefilter_mask,
        fast_structural_hash,
        fast_tech_fingerprint_mask,
        get_go_indexer_bin,
        get_native_lib,
        get_rust_lib,
    )
    lib = get_native_lib()
    rlib = get_rust_lib()
    gobin = get_go_indexer_bin()
    buf = (b"fetch('/api/v1/accounts'); el.innerHTML = x; " + b"AKIA" + b"1234567890ABCDEF " + b"sk-ant-" + b"api03-test0011223344556677889900\n") * 10000
    mb = len(buf) / (1024.0 * 1024.0)

    def _rate(fn, iters: int = 8) -> float:
        t0 = time.perf_counter()
        for _ in range(iters):
            fn(buf)
        return (mb * iters) / max(1e-6, time.perf_counter() - t0)

    r_mmh = _rate(fast_mmh3_signed)
    r_fnv = _rate(fast_fnv1a64_ci)
    r_sec = _rate(fast_secret_prefilter_mask)
    r_tok = _rate(fast_js_token_mask)
    r_nvt = _rate(fast_nvt_body_sig_mask)
    r_sast = _rate(fast_sast_prefilter_mask)
    r_tech = _rate(fast_tech_fingerprint_mask)
    r_str = _rate(fast_structural_hash, iters=4)
    print(f"DEADHAND v0.1.0 Polyglot Rust + Go + C++17 Kernel Benchmark (Cpp={lib is not None} | Rust={rlib is not None} | Go={gobin is not None})")
    print("=" * 80)
    print(f"  1. C++17 MurmurHash3 (Favicon/Asset Fingerprint) : {r_mmh:8.1f} MB/s")
    print(f"  2. C++17 FNV-1a64 Case-Insensitive Indexer       : {r_fnv:8.1f} MB/s")
    print(f"  3. C++17 Secret & AI Key Pre-Filter Mask         : {r_sec:8.1f} MB/s")
    print(f"  4. C++17 JS Route/Sink/SourceMap Token Scanner   : {r_tok:8.1f} MB/s")
    print(f"  5. C++17 NVT HTTP Body Signature Classifier      : {r_nvt:8.1f} MB/s")
    print(f"  6. Rust 6-Lang SAST Zero-Copy Byte Automaton     : {r_sast:8.1f} MB/s")
    print(f"  7. Rust Tech-Fingerprint HTTP/Cookie Automaton   : {r_tech:8.1f} MB/s")
    print(f"  8. C++17 Structural DOM/JSON Soft-200 Skeleton   : {r_str:8.1f} MB/s")
    print("=" * 80)
    return 0 if (lib is not None and rlib is not None and gobin is not None) else 1


def _run_doctor_diagnostics(db_path: str, db_url: str = "") -> int:
    import os as _os
    from core.advisory_kb import _CPE_VENDOR_PRODUCT
    from core.models import safe_yaml_load_fallback
    from core.native_bridge import (
        count_verified_rust_ffi_exports,
        fast_cpp_barrier_selftest,
        fast_go_daemon_ping,
        fast_go_selftest_sockets,
        fast_rust_scan_secrets_verified,
        get_go_indexer_bin,
        get_native_lib,
        get_rust_lib,
    )
    from core.nvt_declarative_engine import load_nvt_catalog, load_nvt_v3_enterprise_pack
    from core.protocol_verifiers import SUPPORTED_ACTIVE_PORTS, SUPPORTED_UDP_PORTS
    from core.sca_engine import OFFLINE_SCA_RULES, SUPPORTED_MANIFEST_NAMES
    from core.threat_intel_pack import (
        INTEL_OSV_STREAM_PATH,
        ensure_offline_intel_pack,
        get_offline_intel_status,
        verify_spdx_compliance,
    )

    cpp_ok = get_native_lib() is not None
    rlib_d = get_rust_lib()
    rust_ok = rlib_d is not None and (not hasattr(rlib_d, "deadhand_rust_kernel_selftest") or int(rlib_d.deadhand_rust_kernel_selftest()) >= 6)
    rust_ffi_ok, rust_ffi_exp = count_verified_rust_ffi_exports()
    go_ok = get_go_indexer_bin() is not None
    go_st = fast_go_selftest_sockets()
    go_wire_ok = int(go_st.get("checks_passed") or 0)
    go_wire_tot = max(25, int(go_st.get("checks_total") or 25))
    go_wire_all = bool(go_st.get("all_passed"))
    ping_obj = fast_go_daemon_ping(timeout_s=5.0)
    ipc_mode = str(ping_obj.get("ipc") or "")
    uid_ok = (
        (int(ping_obj.get("uid") or -1) == _os.getuid())
        if hasattr(_os, "getuid")
        else bool(ping_obj.get("ok", True))
    )
    peercred_ok = (
        ipc_mode in ("AF_UNIX_SO_PEERCRED", "AF_UNIX_LOCAL_PEERCRED", "LOOPBACK_TCP_TOKEN", "AF_UNIX_WIN32_TOKEN")
        and uid_ok
        and int(ping_obj.get("abi") or 0) >= 1000
    )
    ipc_lbl = "UDS_DAEMON_ACTIVE" if peercred_ok else "INACTIVE"
    peercred_lbl = "OK" if peercred_ok else "ERR"
    bar_ok_n, _ = fast_cpp_barrier_selftest(4, 500)
    ensure_offline_intel_pack()
    intel_st = get_offline_intel_status()
    spdx_errs = verify_spdx_compliance()
    nvt_list = load_nvt_catalog()
    nvt_v3_list = load_nvt_v3_enterprise_pack()
    tbl_st = intel_st.get("tables") or {}
    mit_nvts = int(tbl_st.get("defensive_mit_nvts") or 0)
    nvts = len(nvt_list) + len(nvt_v3_list) + mit_nvts
    circ_stubs = sum(
        1 for r in (nvt_list + nvt_v3_list)
        if any(str(k).strip().lower().startswith("cve/detected=") for k in ((r.get("mandatory_keys") or []) + (r.get("require_kb") or [])))
    )
    cpe_sigs = max(int(tbl_st.get("tech_fingerprints") or 0), len(_CPE_VENDOR_PRODUCT))
    fav_mmh3 = int(tbl_st.get("favicon_mmh3") or 0)
    win_msrc_rows = int(tbl_st.get("windows_msrc_lsc") or 0)
    netos_psirt_rows = int(tbl_st.get("netos_psirt_lsc") or 0)
    distro_rows = int(intel_st.get("distro_lsc_rows") or 0)
    sec_fmts = int((fast_rust_scan_secrets_verified("", "doctor.probe") or {}).get("supported_formats") or 0)
    tcp_n = len(SUPPORTED_ACTIVE_PORTS)
    udp_n = len(SUPPORTED_UDP_PORTS)
    sca_n = len(OFFLINE_SCA_RULES)
    _ = len(SUPPORTED_MANIFEST_NAMES)

    reg_pf = RUNTIME_DIR / "config" / "tools_registry.yaml"
    if not reg_pf.is_file():
        reg_pf = BASE_DIR / "config" / "tools_registry.yaml"
    reg_tools = (safe_yaml_load_fallback(reg_pf.read_text(encoding="utf-8")) or {}).get("tools") or [] if reg_pf.is_file() else []
    total_caps = len(reg_tools)
    builtin_caps = sum(
        1 for t in reg_tools
        if str(t.get("binary") or "").strip() in ("builtin", "native") or str(t.get("binary") or "").strip().startswith("native:")
    )
    ext_deps = max(0, total_caps - builtin_caps)

    try:
        db_chk = DatabaseManager.from_dsn(db_url.strip() if db_url.strip() else db_path)
    except RuntimeError as exc:
        print(f"[DB-FAIL-CLOSED] {exc}", file=sys.stderr)
        return 1
    projs = len(db_chk.get_projects())
    db_chk.close()
    print("DEADHAND v0.1.0 Sovereign Native Diagnostics (ABI=1000)")
    print(
        f"  [KERNELS] C++17=libdeadhand_accel.so (Barrier={bar_ok_n}/4) "
        f"| Rust=libdeadhand_rust_core.so (FFI={rust_ffi_ok}/{rust_ffi_exp}) "
        f"| Go=deadhand-intel-indexer (WireSelfTests={go_wire_ok}/{go_wire_tot} | Sockets={tcp_n} TCP + {udp_n} UDP = {tcp_n + udp_n})"
    )
    print(
        f"  [DAEMON]  IPC={ipc_lbl} | SO_PEERCRED={peercred_lbl} "
        f"| Socket={ping_obj.get('socket_addr', 'none')} | ABI={ping_obj.get('abi', 0)}"
    )
    print(
        f"  [INTEL]   IntelDB={intel_st['total_db_records']} rows | NotusLSC={distro_rows} rows "
        f"| WinMsrcLSC={win_msrc_rows} | NetOsPsirtLSC={netos_psirt_rows} "
        f"| CPE23={cpe_sigs} | FaviconMMH3={fav_mmh3} | AuthenticNVTs={nvts} | CircularStubs={circ_stubs} "
        f"| SecretFormats={sec_fmts} | BuiltinCaps={builtin_caps}/{total_caps} | ExternalScannerDeps={ext_deps}"
    )
    print(
        f"DEADHAND_DOCTOR_OK | Version=0.1.0 | CppKernel={cpp_ok} | RustKernel={rust_ok} | RustFFI={rust_ffi_ok} "
        f"| GoIndexer={go_ok} | GoWireSelfTests={go_wire_ok}/{go_wire_tot} | IPC={ipc_lbl} | SO_PEERCRED={peercred_lbl} "
        f"| SocketProtocols={tcp_n}TCP+{udp_n}UDP | NVTs={nvts} | CircularStubs={circ_stubs} | CPEs={cpe_sigs} "
        f"| FaviconMMH3={fav_mmh3} | NotusLSC={distro_rows} | WinMsrcLSC={win_msrc_rows} | NetOsPsirtLSC={netos_psirt_rows} "
        f"| SecretFormats={sec_fmts} | BuiltinCaps={builtin_caps}/{total_caps} | ExternalDeps={ext_deps} "
        f"| IntelDB={intel_st['total_db_records']} | Wordlists={intel_st['total_wordlist_lines']} "
        f"| PackMB={intel_st['size_mb']} | SPDX={'OK' if not spdx_errs else 'ERR'} "
        f"| ActivePorts={tcp_n} | SCARules={sca_n} | DBProjects={projs}"
    )
    min_distro_rows = 148000 if INTEL_OSV_STREAM_PATH.is_file() else 500
    return 0 if (
        cpp_ok and rust_ok and rust_ffi_ok >= 45 and go_ok and go_wire_all and go_wire_ok >= 25
        and peercred_ok and bool(intel_st.get("ready")) and bar_ok_n == 4
        and nvts >= 2295 and circ_stubs == 0 and cpe_sigs >= 681 and fav_mmh3 >= 540
        and distro_rows >= min_distro_rows and win_msrc_rows >= 450 and netos_psirt_rows >= 250
        and sec_fmts >= 157 and total_caps >= 49
        and builtin_caps == total_caps and ext_deps == 0 and tcp_n >= 83 and udp_n >= 9 and not spdx_errs
    ) else 1


def _normalize_audit_subcommand_argv(raw_argv: list[str]) -> list[str]:
    if not raw_argv or raw_argv[0] != "audit":
        return raw_argv
    rest = list(raw_argv[1:])
    if any(t in ("-h", "--help") for t in rest):
        return ["-h"]
    bool_flags = {
        "--json", "--no-cli", "--debug-wire", "--fail-on-drift",
        "--ui-no-open", "--ui-allow-remote", "--allow-loopback-db-mirror",
        "--benchmark", "--doctor", "--intel-status", "--rebuild-intel",
        "--mcp-server", "--list-languages",
    }
    out: list[str] = []
    has_manifest = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--manifest" and i + 1 < len(rest):
            out.extend(["--audit-manifest", rest[i + 1]])
            has_manifest = True
            i += 2
            continue
        if tok.startswith("--manifest="):
            out.append("--audit-manifest=" + tok.split("=", 1)[1])
            has_manifest = True
            i += 1
            continue
        if tok == "--audit-manifest" or tok.startswith("--audit-manifest="):
            has_manifest = True
            out.append(tok)
            if tok == "--audit-manifest" and i + 1 < len(rest):
                out.append(rest[i + 1])
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("-"):
            out.append(tok)
            if "=" not in tok and tok not in bool_flags and i + 1 < len(rest) and not rest[i + 1].startswith("-"):
                out.append(rest[i + 1])
                i += 2
                continue
            i += 1
            continue
        if not has_manifest:
            out.extend(["--audit-manifest", tok])
            has_manifest = True
        else:
            out.append(tok)
        i += 1
    return out


def main(argv: list[str] | None = None) -> int:
    import subprocess as _sp
    eff_argv = _normalize_audit_subcommand_argv(list(sys.argv[1:] if argv is None else argv))
    args = build_parser().parse_args(eff_argv)
    if args.list_languages:
        print(json.dumps({"default": "en", "languages": get_ordered_languages()}, indent=2, ensure_ascii=False))
        return 0
    if args.mcp_server:
        from core.native_bridge import get_go_indexer_bin
        gobin = get_go_indexer_bin()
        if gobin is None:
            print("[ERR] Go native indexer binary unavailable.", file=sys.stderr)
            return 1
        return _sp.call([str(gobin), "-mcp-server"])
    px_cli = (args.proxy or "").strip()
    if px_cli and not _is_valid_proxy_url(px_cli):
        print(f"[PROXY-FAIL-CLOSED] Unsupported or malformed --proxy URL: {_redact_cli_proxy(px_cli)}", file=sys.stderr)
        return 1
    if int(args.min_qod) < 0 or int(args.min_qod) > 100:
        print(f"[ERR] --min-qod must be between 0 and 100 (got {args.min_qod}).", file=sys.stderr)
        return 1
    if str(args.bundle_intel_db or "").strip():
        from core.native_bridge import fast_go_bundle_intel_db
        rep_bd = fast_go_bundle_intel_db(str(args.bundle_intel_db).strip())
        print(json.dumps(rep_bd, indent=2, ensure_ascii=False))
        return 0 if rep_bd.get("ok") else 1
    if str(args.sync_db or "").strip():
        from core.native_bridge import fast_go_sync_intel_db
        db_src_u = "" if args.sync_db == "auto" else str(args.sync_db).strip()
        rep_sd = fast_go_sync_intel_db(
            db_src_u,
            sha256_hex=str(args.sync_db_sha256 or "").strip(),
            proxy_url=px_cli,
            allow_loopback=bool(args.allow_loopback_db_mirror),
        )
        print(json.dumps(rep_sd, indent=2, ensure_ascii=False))
        return 0 if rep_sd.get("ok") else 1
    if args.sync_feeds:
        if args.sync_feeds == "auto":
            from core.threat_intel_pack import sync_cleanroom_feeds_via_go
            st_sf = sync_cleanroom_feeds_via_go(proxy_url=px_cli)
            print(json.dumps(st_sf, indent=2, ensure_ascii=False))
            return 0 if st_sf.get("ready") else 1
        sf_pf = Path(args.sync_feeds).expanduser()
        if sf_pf.is_symlink():
            print(json.dumps({"ok": False, "error": "symlink_feed_path_blocked"}), file=sys.stderr)
            return 1
        is_bundle_cand = (
            sf_pf.suffix.lower() == ".json"
            or Path(str(sf_pf) + ".sig").exists()
            or Path(str(sf_pf) + ".ed25519").exists()
        )
        if is_bundle_cand:
            if not sf_pf.is_file():
                print(json.dumps({"ok": False, "error": "signed_feed_bundle_not_found"}), file=sys.stderr)
                return 1
            from core.feed_updater import verify_and_apply_signed_feed_bundle
            rep_sig = verify_and_apply_signed_feed_bundle(sf_pf)
            print(json.dumps(rep_sig, indent=2, ensure_ascii=False))
            return 0 if rep_sig.get("ok") and rep_sig.get("verified") else 1
        from core.native_bridge import fast_go_sync_feeds
        rep_sf = fast_go_sync_feeds(str(sf_pf), proxy_url=px_cli)
        print(json.dumps(rep_sf or {"ok": False}, indent=2, ensure_ascii=False))
        return 0 if (isinstance(rep_sf, dict) and bool(rep_sf.get("ok", True))) else 1
    if args.sync_csaf.strip():
        from core.http_engine import is_unsafe_redirect_target
        from core.threat_intel_pack import sync_csaf_feeds_via_go
        cs_arg = args.sync_csaf.strip()
        if cs_arg.lower().startswith("https://"):
            cs_host = (urllib.parse.urlparse(cs_arg).hostname or "").strip()
            if not cs_host or is_unsafe_redirect_target(cs_arg, ScopeGuard(cs_host, ""), proxy_active=bool(px_cli)):
                print(json.dumps({"ok": False, "error": "unsafe_csaf_feed_url"}), file=sys.stderr)
                return 1
            sources_cs: list[dict] = [{"feed_url": cs_arg}]
        else:
            cs_pf = Path(cs_arg)
            if cs_pf.is_symlink() or not cs_pf.is_file():
                print(json.dumps({"ok": False, "error": "csaf_file_not_found"}), file=sys.stderr)
                return 1
            try:
                cs_doc = json.loads(cs_pf.read_text(encoding="utf-8"))
            except Exception:
                print(json.dumps({"ok": False, "error": "invalid_csaf_json"}), file=sys.stderr)
                return 1
            if not isinstance(cs_doc, dict):
                print(json.dumps({"ok": False, "error": "invalid_csaf_json"}), file=sys.stderr)
                return 1
            sources_cs = [{"inline_document": cs_doc}]
        rep_cs = sync_csaf_feeds_via_go(sources_cs, proxy_url=px_cli)
        print(json.dumps(rep_cs, indent=2, ensure_ascii=False))
        return 0 if rep_cs.get("ok") else 1
    if args.import_sarif:
        from core.compliance_exporter import ingest_external_sarif_report
        sarif_pf = Path(args.import_sarif.strip()).expanduser()
        if sarif_pf.is_symlink() or not sarif_pf.is_file():
            print(f"[ERR] SARIF file not found or symlink: {args.import_sarif}", file=sys.stderr)
            return 1
        try:
            sarif_doc = json.loads(sarif_pf.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[ERR] Invalid SARIF JSON: {exc}", file=sys.stderr)
            return 1
        if not isinstance(sarif_doc, dict) or not isinstance(sarif_doc.get("runs"), list):
            print("[ERR] Invalid SARIF 2.1.0 structure (missing 'runs' array).", file=sys.stderr)
            return 1
        try:
            db_imp = _open_cli_db(args)
        except RuntimeError as exc:
            print(f"[DB-FAIL-CLOSED] {exc}", file=sys.stderr)
            return 1
        if int(args.export_project) > 0:
            pid_imp = int(args.export_project)
            if not db_imp.get_project(pid_imp):
                db_imp.close()
                print(f"[ERR] Project ID {pid_imp} not found in DB.", file=sys.stderr)
                return 1
        else:
            imp_tgt = (args.target or "").strip() or "repo-audit.local"
            imp_scope = (args.in_scope or "").strip() or imp_tgt
            pid_imp = db_imp.create_project(
                args.name or "sarif-import", imp_tgt, imp_scope, args.out_of_scope, args.source_path
            )
        rep_imp = ingest_external_sarif_report(str(sarif_pf), db_imp, pid_imp)
        rep_imp["project_id"] = pid_imp
        print(json.dumps(rep_imp, indent=2, ensure_ascii=False))
        if not rep_imp.get("ok", True):
            db_imp.close()
            return 1
        if args.fail_on != "none":
            thresh_i = SEV_RANK[args.fail_on]
            finds_i = db_imp.get_project_bundle(pid_imp).get("findings", [])
            if any(
                FIND_RANK.get(str(f.get("severity") or ""), 0) >= thresh_i
                and _extract_qod_pct(str(f.get("confidence") or ""), str(f.get("title") or ""), f.get("qod_score")) >= int(args.min_qod)
                for f in finds_i if f.get("triage_status") not in ("False-Positive", "Remediated", "Risk-Accepted")
            ):
                db_imp.close()
                return 2
        db_imp.close()
        return 0
    if args.rebuild_intel:
        from core.threat_intel_pack import build_offline_intel_pack
        st = build_offline_intel_pack()
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0 if st.get("ready") else 1
    if args.intel_status:
        from core.threat_intel_pack import ensure_offline_intel_pack, get_offline_intel_status, verify_spdx_compliance
        ensure_offline_intel_pack()
        st = get_offline_intel_status()
        st["spdx_errors"] = verify_spdx_compliance()
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0 if (st.get("ready") and not st["spdx_errors"]) else 1
    if args.benchmark:
        return _run_live_cpp_benchmark()
    if args.doctor:
        try:
            return _run_doctor_diagnostics(args.db, args.db_url)
        except RuntimeError as exc:
            print(f"[DB-FAIL-CLOSED] {exc}", file=sys.stderr)
            return 1
    if str(args.new_plugin or "").strip():
        from core.plugin_sdk import scaffold_new_yaml_plugin

        try:
            out_info = scaffold_new_yaml_plugin(
                str(args.new_plugin).strip(),
                output_dir=str(args.plugin_out_dir).strip() or None,
                plugin_kind=str(args.plugin_kind or "http-nvt"),
            )
            print(json.dumps(out_info, indent=2, ensure_ascii=False))
            return 0
        except Exception as exc:
            print(f"[PLUGIN-SDK-ERR] {exc}", file=sys.stderr)
            return 1
    if str(args.validate_plugin or "").strip():
        from core.plugin_sdk import validate_plugin_target

        rep_v = validate_plugin_target(str(args.validate_plugin).strip(), run_decoy_fuzz=True)
        print(json.dumps(rep_v, indent=2, ensure_ascii=False))
        return 0 if rep_v.get("ok") else 1
    if str(args.test_plugin or "").strip():
        from core.plugin_sdk import test_plugin_against_target

        tgt_u = str(args.target or "").strip()
        if not tgt_u:
            print("[ERR] --test-plugin requires --target <http(s)://host[:port]>", file=sys.stderr)
            return 1
        rep_t = test_plugin_against_target(
            str(args.test_plugin).strip(),
            tgt_u,
            proxy_url=str(args.proxy or "").strip(),
            debug_wire=bool(args.debug_wire),
        )
        print(json.dumps(rep_t, indent=2, ensure_ascii=False))
        return 0 if rep_t.get("ok") else 1
    if str(args.ui or "").strip():
        from core.browser_studio_server import BrowserStudioServer

        bind_raw = str(args.ui).strip()
        if bind_raw.startswith("[") and "]:" in bind_raw:
            b_host, b_port_s = bind_raw.rsplit(":", 1)
            b_host = b_host.strip("[]")
        elif ":" in bind_raw:
            b_host, b_port_s = bind_raw.rsplit(":", 1)
        else:
            b_host, b_port_s = bind_raw, "8480"
        try:
            b_port = int(b_port_s)
        except ValueError:
            print(f"[ERR] Invalid --ui port: {b_port_s}", file=sys.stderr)
            return 1
        eff_db = args.db_url.strip() if args.db_url.strip() else args.db
        try:
            srv = BrowserStudioServer(
                host=b_host,
                port=b_port,
                allow_remote=bool(args.ui_allow_remote),
                db_path=eff_db,
                reports_dir=args.reports_dir,
                lang=args.lang,
            )
        except Exception as exc:
            print(f"[UI-FAIL-CLOSED] {exc}", file=sys.stderr)
            return 1
        print(f"[DEADHAND-STUDIO-UI] Listening on {srv.launch_url}", flush=True)
        srv.serve_forever(open_browser=not bool(args.ui_no_open))
        return 0
    if args.enroll_agent.strip():
        rep_enr = _enroll_mtls_fleet_agent(args.enroll_agent.strip(), args.enroll_dir)
        print(json.dumps(rep_enr, indent=2, ensure_ascii=False))
        return 0 if rep_enr.get("ok") else 1

    from core.compliance_exporter import redact_export_credentials

    def _log(msg: str) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] {redact_export_credentials(msg)}", flush=True)

    try:
        db = _open_cli_db(args)
    except RuntimeError as exc:
        print(f"[DB-FAIL-CLOSED] {exc}", file=sys.stderr)
        return 1
    try:
        return _run_main_with_db(args, db, px_cli, _log)
    finally:
        db.close()


def _run_main_with_db(args: argparse.Namespace, db: DatabaseManager, px_cli: str, _log: object) -> int:
    if args.control_plane.strip() or args.serve_https.strip():
        return _launch_bridged_control_plane(
            db,
            listen_addr=args.serve_https.strip(),
            bootstrap_spec=args.bootstrap_user.strip(),
            config_arg=args.control_plane.strip(),
        )
    triage = DeadHandTriageEngine(db, args.reports_dir, lang=args.lang)

    if args.sla_report > 0:
        from core.compliance_exporter import build_sla_executive_report
        if not db.get_project(int(args.sla_report)):
            print(f"[ERR] Project ID {args.sla_report} not found.", file=sys.stderr)
            return 1
        print(json.dumps(build_sla_executive_report(db, int(args.sla_report)), indent=2, ensure_ascii=False))
        return 0

    if str(args.audit_manifest or "").strip():
        from core.unified_sieve_orchestrator import run_unified_sieve_audit
        target_spec = str(args.audit_manifest).strip()
        p_chk = Path(target_spec).expanduser()
        if p_chk.is_symlink():
            print(json.dumps({"ok": False, "error": "symlink_manifest_blocked"}), file=sys.stderr)
            return 1
        default_rep = str(RUNTIME_DIR / "reports")
        exp_rep_dir = args.reports_dir if (not args.json or str(args.reports_dir) != default_rep) else None
        rep_sv = run_unified_sieve_audit(
            db,
            target_spec,
            bola_mode=str(args.bola_mode or "readonly"),
            proxy_url=px_cli,
            resume_project_id=int(args.resume_project or 0),
            reports_dir=exp_rep_dir,
        )
        print(json.dumps(rep_sv, indent=2, ensure_ascii=False))
        if not rep_sv.get("ok"):
            return 1
        if args.fail_on != "none":
            pid_sv = int(rep_sv.get("project_id") or 0)
            thresh_sv = SEV_RANK[args.fail_on]
            finds_sv = db.get_project_bundle(pid_sv).get("findings", []) if pid_sv > 0 else []
            if any(
                FIND_RANK.get(str(f.get("severity") or ""), 0) >= thresh_sv
                and _extract_qod_pct(str(f.get("confidence") or ""), str(f.get("title") or ""), f.get("qod_score")) >= int(args.min_qod)
                for f in finds_sv if f.get("triage_status") not in ("False-Positive", "Remediated", "Risk-Accepted")
            ):
                return 2
        return 0

    if args.discover_alive.strip():
        from core.native_bridge import fast_go_discover_subnet_alive
        tgts_da = [x.strip() for x in re.split(r"[,\n]+", args.discover_alive) if x.strip()]
        in_sc = [x.strip() for x in re.split(r"[,\n]+", args.in_scope) if x.strip()] or tgts_da
        out_sc = [x.strip() for x in re.split(r"[,\n]+", args.out_of_scope) if x.strip()]
        rep_da = fast_go_discover_subnet_alive(tgts_da, in_scope_hosts=in_sc, out_of_scope=out_sc, proxy_url=px_cli)
        print(json.dumps(rep_da, indent=2, ensure_ascii=False))
        return 0 if rep_da.get("ok") else 1

    if args.asset_cmdb:
        ok_c, c_pid = _parse_all_or_pid(args.asset_cmdb, "--asset-cmdb")
        if not ok_c:
            return 1
        if c_pid is not None and not db.get_project(c_pid):
            print(f"[ERR] Project ID {c_pid} not found.", file=sys.stderr)
            return 1
        assets_list = db.get_enterprise_assets_cmdb(c_pid)
        print(json.dumps({"ok": True, "asset_count": len(assets_list), "assets": assets_list}, indent=2, ensure_ascii=False))
        return 0

    if args.audit_benchmark.strip():
        from core.compliance_exporter import evaluate_declarative_cis_stig_posture
        spec_bm = args.audit_benchmark.strip()
        plat_bm, has_colon_bm, path_bm = spec_bm.partition(":")
        if not has_colon_bm and any(ch in plat_bm for ch in ("/", "\\", ".")):
            print(
                f"[ERR] --audit-benchmark requires '<platform>:<config_or_json_path>' (got '{spec_bm}').",
                file=sys.stderr,
            )
            return 1
        cfg_txt = ""
        kv_bm: dict = {}
        if has_colon_bm or path_bm:
            bm_pf = Path(path_bm.strip()).expanduser() if path_bm.strip() else None
            if bm_pf is None or bm_pf.is_symlink() or not bm_pf.is_file():
                print(f"[ERR] --audit-benchmark target file not found or symlink: '{path_bm}'", file=sys.stderr)
                return 1
            raw_bm = bm_pf.read_text(encoding="utf-8", errors="ignore")
            if path_bm.lower().endswith(".json"):
                try:
                    parsed_bm = json.loads(raw_bm)
                except Exception as exc:
                    print(f"[ERR] Invalid --audit-benchmark JSON: {exc}", file=sys.stderr)
                    return 1
                if not isinstance(parsed_bm, dict):
                    print("[ERR] --audit-benchmark JSON must be a key/value object.", file=sys.stderr)
                    return 1
                kv_bm = parsed_bm
            else:
                cfg_txt = raw_bm
        eff_cis_lv = int(args.cis_level) if int(args.cis_level) in (1, 2) else 2
        rep_bm = evaluate_declarative_cis_stig_posture(
            platform=plat_bm or "all",
            max_level=eff_cis_lv,
            kv_facts=kv_bm,
            config_text=cfg_txt,
        )
        if int(rep_bm.get("catalog_controls") or 0) <= 0:
            print(f"[ERR] Unknown --audit-benchmark platform '{plat_bm}' (0 controls matched).", file=sys.stderr)
            return 1
        print(json.dumps(rep_bm, indent=2, ensure_ascii=False))
        return 0 if rep_bm.get("ok") else 1

    if args.export_cef > 0:
        from core.compliance_exporter import build_cef_syslog_events, build_jira_v3_tickets
        if not db.get_project(int(args.export_cef)):
            print(f"[ERR] Project ID {args.export_cef} not found.", file=sys.stderr)
            return 1
        db.evaluate_project_sla_and_mttr(int(args.export_cef))
        bnd_cef = db.get_project_bundle(int(args.export_cef))
        print(json.dumps({
            "project_id": int(args.export_cef),
            "cef_syslog_events": build_cef_syslog_events(bnd_cef),
            "jira_v3_tickets": build_jira_v3_tickets(bnd_cef),
        }, indent=2, ensure_ascii=False))
        return 0

    if args.reevaluate_fleet:
        from core.credentialed_auditor import reevaluate_fleet_agents_zero_touch
        ok_fl, f_pid = _parse_all_or_pid(args.reevaluate_fleet, "--reevaluate-fleet")
        if not ok_fl:
            return 1
        if f_pid is not None and not db.get_project(f_pid):
            print(f"[ERR] Project ID {f_pid} not found.", file=sys.stderr)
            return 1
        rep_fl = reevaluate_fleet_agents_zero_touch(db, f_pid, log_fn=_log)
        print(json.dumps({"ok": True, **rep_fl}, indent=2, ensure_ascii=False))
        return 0

    if args.retriage:
        ok_rt, rt_pid_one = _parse_all_or_pid(args.retriage, "--retriage")
        if not ok_rt:
            return 1
        if rt_pid_one is not None:
            if not db.get_project(rt_pid_one):
                print(f"[ERR] Project ID {rt_pid_one} not found.", file=sys.stderr)
                return 1
            pids = [rt_pid_one]
        else:
            pids = [int(pr["id"]) for pr in db.get_projects()]
        total_stats = {"projects": 0, "removed_findings": 0, "removed_endpoints": 0, "normalized_agents": 0}
        for r_pid in pids:
            if not db.get_project(r_pid):
                continue
            st_r = db.retriage_and_clean_project(r_pid)
            if st_r.get("has_http_services"):
                from agents import surface_prober as _sp_rt
                _sp_rt.classify_auth_portals_and_schema(db, r_pid, lambda _m: None)
            triage.run_triage_and_chaining(r_pid, lambda _m: None)
            total_stats["projects"] += 1
            for k_s in ("removed_findings", "removed_endpoints", "normalized_agents"):
                total_stats[k_s] += int(st_r.get(k_s, 0))
        print(json.dumps({"ok": True, **total_stats}, indent=2, ensure_ascii=False))
        return 0

    if args.export_project > 0:
        pid = int(args.export_project)
        if not db.get_project(pid):
            print(f"[ERR] Project ID {pid} not found in DB.", file=sys.stderr)
            return 1
        if args.diff_project > 0 and not db.get_project(int(args.diff_project)):
            print(f"[ERR] Baseline --diff-project ID {args.diff_project} not found in DB.", file=sys.stderr)
            return 1
        triage.run_triage_and_chaining(pid, _log)
        rep = triage.generate_reports(pid)
        art = cli_orchestrator.export_project_artifacts(db, pid, reports_dir=args.reports_dir)
        if int(args.cis_level) in (1, 2):
            from core.compliance_exporter import build_cis_benchmark_report
            cis_rep_e = build_cis_benchmark_report(db.get_project_bundle(pid), level=int(args.cis_level))
            cis_pf_e = Path(args.reports_dir) / f"project_{pid}_cis_l{int(args.cis_level)}.json"
            _write_secure_file(cis_pf_e, json.dumps(cis_rep_e, indent=2, ensure_ascii=False).encode("utf-8"), mode=0o644)
            _log(f"[CIS LEVEL-{args.cis_level}] Score={cis_rep_e.get('compliance_pct', 100.0)}% -> {cis_pf_e}")
        _log(f"[EXPORT-ONLY COMPLETE] HTML: {rep['html_path']} | SARIF: {art['sarif_json']} | Compliance: {art['compliance_matrix_json']}")
        if args.diff_project > 0:
            from core.surface_diff_engine import compute_project_diff, format_diff_report_text
            diff_obj = compute_project_diff(
                db.get_project_bundle(args.diff_project),
                db.get_project_bundle(pid),
                min_qod=int(args.min_qod),
            )
            diff_pf_e = Path(args.reports_dir) / f"project_{pid}_vs_{args.diff_project}_drift.json"
            _write_secure_file(diff_pf_e, json.dumps(diff_obj, indent=2, ensure_ascii=False).encode("utf-8"), mode=0o644)
            _log("\n" + format_diff_report_text(diff_obj))
            if args.fail_on_drift and diff_obj["drift_level"] in ("CRITICAL_DRIFT", "HIGH_DRIFT"):
                return 3
        if args.fail_on != "none":
            db.evaluate_project_sla_and_mttr(pid)
            thresh = SEV_RANK[args.fail_on]
            finds = db.get_project_bundle(pid).get("findings", [])
            if any(
                FIND_RANK.get(str(f.get("severity") or ""), 0) >= thresh
                and _extract_qod_pct(str(f.get("confidence") or ""), str(f.get("title") or ""), f.get("qod_score")) >= int(args.min_qod)
                for f in finds if f.get("triage_status") not in ("False-Positive", "Remediated", "Risk-Accepted")
            ):
                return 2
        return 0

    clear_virtual_host_ip_map()
    if args.diff_project > 0 and not db.get_project(int(args.diff_project)):
        print(f"[ERR] Baseline --diff-project ID {args.diff_project} not found in DB.", file=sys.stderr)
        return 1
    if args.source_path.strip():
        sp_chk = Path(args.source_path.strip()).expanduser()
        if sp_chk.is_symlink() or not sp_chk.exists():
            print(f"[ERR] --source-path not found or symlink: {args.source_path}", file=sys.stderr)
            return 1
    if args.ssh_key.strip() and not args.ssh_key.lstrip().startswith("-----BEGIN "):
        kp_chk = Path(args.ssh_key.strip()).expanduser()
        if kp_chk.is_symlink() or not kp_chk.is_file():
            print(f"[ERR] --ssh-key file not found or symlink: {args.ssh_key}", file=sys.stderr)
            return 1
    auth_cfg_obj: dict = {}
    if args.auth_config.strip():
        cfg_pf = Path(args.auth_config.strip()).expanduser()
        if cfg_pf.is_symlink() or not cfg_pf.is_file():
            print(f"[ERR] --auth-config file not found or symlink: {args.auth_config}", file=sys.stderr)
            return 1
        try:
            parsed_ac = json.loads(cfg_pf.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[ERR] Invalid --auth-config JSON: {exc}", file=sys.stderr)
            return 1
        if not isinstance(parsed_ac, dict):
            print("[ERR] --auth-config JSON must be an object.", file=sys.stderr)
            return 1
        auth_cfg_obj = parsed_ac

    completed_phases: list[str] = []
    eff_lsc_target = args.ssh_audit.strip()
    eff_since_git_ref = args.since_git_ref.strip()
    skip_net_recon = False
    if args.resume_project > 0:
        pid = int(args.resume_project)
        proj_res = db.get_project(pid)
        if not proj_res:
            print(f"[ERR] Project ID {pid} not found for --resume-project.", file=sys.stderr)
            return 1
        res_pt = str(proj_res.get("primary_target") or "").strip().lower()
        res_notes = str(proj_res.get("notes") or "").strip()
        if res_notes.startswith("{"):
            try:
                notes_obj = json.loads(res_notes) or {}
                if isinstance(notes_obj, dict):
                    if not eff_lsc_target:
                        eff_lsc_target = str(notes_obj.get("lsc_target") or "").strip()
                    if not eff_since_git_ref:
                        eff_since_git_ref = str(notes_obj.get("since_git_ref") or "").strip()
            except Exception:
                pass
        skip_net_recon = res_pt in ("repo-audit.local", "oci-audit.local", "netos-audit.local") or eff_lsc_target.lower().startswith(("oci://", "oci-registry://"))
        ckpt = db.get_scan_checkpoint(pid)
        completed_phases = list(ckpt.get("completed_phases") or [])
        prof_id = args.profile.strip() or str(ckpt.get("scan_profile") or proj_res.get("scan_profile") or "external_easm")
        prof_spec = get_scan_profile(prof_id)
        eff_mode = str(prof_spec["recon_mode"]) if args.profile.strip() else (args.mode if args.mode != "full" else str(prof_spec["recon_mode"]))
        _log(f"[RESUME] Resuming Project #{pid} ({proj_res['name']}) | Profile={prof_spec['id']} | Completed={completed_phases}")
    else:
        raw_tgt = args.target.strip()
        norm_in_tgt, derived_lsc = ScopeGuard.classify_studio_target_and_lsc(raw_tgt or eff_lsc_target, args.source_path.strip())
        if derived_lsc and not eff_lsc_target:
            eff_lsc_target = derived_lsc
        target, default_in_sc = ScopeGuard.normalize_project_target(norm_in_tgt)
        if not target:
            print("[ERR] Invalid --target specified.", file=sys.stderr)
            return 1
        seed_u_cli = ScopeGuard.extract_seed_url(norm_in_tgt)
        seed_pq_cli = ScopeGuard.extract_seed_path_query(norm_in_tgt)
        skip_net_recon = target in ("repo-audit.local", "oci-audit.local", "netos-audit.local") or eff_lsc_target.lower().startswith(("oci://", "oci-registry://"))
        prof_id = args.profile.strip() or ("credentialed_compliance" if (skip_net_recon or eff_lsc_target) else "external_easm")
        prof_spec = get_scan_profile(prof_id)
        eff_mode = str(prof_spec["recon_mode"]) if args.profile.strip() else args.mode
        in_sc = args.in_scope.strip() or default_in_sc
        notes_meta_cli = {k: v for k, v in (("lsc_target", eff_lsc_target), ("since_git_ref", args.since_git_ref.strip()), ("seed_url", seed_u_cli)) if v}
        notes_cli = json.dumps(notes_meta_cli, ensure_ascii=False) if notes_meta_cli else ""
        def_nm_cli = f"{target}{seed_pq_cli.split('?', 1)[0][:48]}" if seed_pq_cli else target
        pid = db.create_project(args.name or def_nm_cli, target, in_sc, args.out_of_scope, args.source_path, notes=notes_cli, scan_profile=str(prof_spec["id"]))

    reg_pf = RUNTIME_DIR / "config" / "tools_registry.yaml"
    if not reg_pf.is_file():
        reg_pf = BASE_DIR / "config" / "tools_registry.yaml"
    recon = DeadHandReconEngine(db, str(reg_pf))
    recon.session.cookies.clear()
    parsed_cli_auth = _sanitize_cli_auth_header(args.auth_a)
    if parsed_cli_auth is not None:
        recon.session.headers[parsed_cli_auth[0]] = parsed_cli_auth[1]
    if px_cli:
        recon.session.proxies.update({"http": px_cli, "https": px_cli})
        if hasattr(recon, "osint_session"):
            recon.osint_session.proxies.update({"http": px_cli, "https": px_cli})

    vuln = DeadHandVulnAuditor(db, shared_session=recon.session)
    vuln.configure_context(
        primary_auth=args.auth_a,
        secondary_auth=args.auth_b,
        proxy_url=px_cli,
        admin_auth=args.auth_admin,
        admin_login=auth_cfg_obj.get("admin_login") if isinstance(auth_cfg_obj, dict) else None,
        role_a_login=auth_cfg_obj.get("role_a_login") if isinstance(auth_cfg_obj, dict) else None,
        role_b_login=auth_cfg_obj.get("role_b_login") if isinstance(auth_cfg_obj, dict) else None,
        race_candidates=auth_cfg_obj.get("race_candidates") if isinstance(auth_cfg_obj, dict) else None,
        admin_refresh=(auth_cfg_obj.get("admin_refresh") or auth_cfg_obj.get("admin_refresh_spec")) if isinstance(auth_cfg_obj, dict) else None,
        role_a_refresh=(auth_cfg_obj.get("role_a_refresh") or auth_cfg_obj.get("role_a_refresh_spec")) if isinstance(auth_cfg_obj, dict) else None,
        role_b_refresh=(auth_cfg_obj.get("role_b_refresh") or auth_cfg_obj.get("role_b_refresh_spec")) if isinstance(auth_cfg_obj, dict) else None,
        since_git_ref=eff_since_git_ref,
        canary_listen=args.canary_listen,
    )

    cur_phase = "init"
    try:
        eff_enable_cli = (not args.no_cli) and bool(prof_spec.get("enable_cli", True))
        active_override = recon.resolve_active_tool_ids(enable_cli=eff_enable_cli)
        if (not skip_net_recon) and bool(prof_spec.get("run_recon", True)) and "recon" not in completed_phases:
            cur_phase = "recon"
            db.save_scan_checkpoint(pid, cur_phase, completed_phases, scan_profile=str(prof_spec["id"]), status="RUNNING_RECON")
            recon.run_full_recon(
                pid,
                active_override,
                _log,
                recon_mode=eff_mode,
                resume_skip_completed=bool(int(args.resume_project or 0) > 0),
            )
            post_rec_st = str((db.get_project(pid) or {}).get("status") or "").strip().upper()
            if post_rec_st in ("SCOPE_BLOCKED", "ABORTED"):
                _log(f"[HALT] Razvedka pre-flight himoyasi tomonidan to'xtatildi ({post_rec_st}).")
                return 2
            completed_phases.append("recon")
            db.save_scan_checkpoint(pid, cur_phase, completed_phases, scan_profile=str(prof_spec["id"]), status="RECON_COMPLETED")
        if eff_lsc_target and "ssh_lsc" not in completed_phases:
            cur_phase = "ssh_lsc"
            run_credentialed_ssh_audit(
                db,
                pid,
                eff_lsc_target,
                _log,
                ssh_key=args.ssh_key.strip(),
                proxy_url=px_cli,
            )
            completed_phases.append("ssh_lsc")
            db.save_scan_checkpoint(pid, cur_phase, completed_phases, scan_profile=str(prof_spec["id"]), status="LSC_COMPLETED")
        if bool(prof_spec.get("run_vuln", True)) and "vuln" not in completed_phases:
            cur_phase = "vuln"
            db.save_scan_checkpoint(pid, cur_phase, completed_phases, scan_profile=str(prof_spec["id"]), status="RUNNING_VULN_AUDIT")
            vuln.run_assessment(
                pid,
                _log,
                enable_cli=eff_enable_cli,
                progress_fn=lambda f, m: _log(f"[PROGRESS {int(f * 100)}%] {m}"),
                active_dast=(not skip_net_recon) and bool(prof_spec.get("active_dast", True)),
                socket_audit=(not skip_net_recon) and bool(prof_spec.get("socket_audit", True)),
                active_tool_ids=active_override,
                resume_skip_completed=bool(int(args.resume_project or 0) > 0),
                since_git_ref=eff_since_git_ref,
            )
            completed_phases.append("vuln")
            db.save_scan_checkpoint(pid, cur_phase, completed_phases, scan_profile=str(prof_spec["id"]), status="VULN_AUDIT_COMPLETED")
        cur_phase = "triage"
        triage.run_triage_and_chaining(pid, _log)
        completed_phases.append("triage")
        db.save_scan_checkpoint(pid, "completed", completed_phases, scan_profile=str(prof_spec["id"]), status="AUDIT_READY_FOR_REPORT")
        rep = triage.generate_reports(pid)
        art = cli_orchestrator.export_project_artifacts(db, pid, reports_dir=args.reports_dir)
        if int(args.cis_level) in (1, 2):
            from core.compliance_exporter import build_cis_benchmark_report
            cis_rep = build_cis_benchmark_report(db.get_project_bundle(pid), level=int(args.cis_level))
            cis_pf = Path(args.reports_dir) / f"project_{pid}_cis_l{int(args.cis_level)}.json"
            _write_secure_file(cis_pf, json.dumps(cis_rep, indent=2, ensure_ascii=False).encode("utf-8"), mode=0o644)
            _log(f"[CIS LEVEL-{args.cis_level}] Score={cis_rep.get('compliance_pct', 100.0)}% -> {cis_pf}")
        _log(
            f"[COMPLETE] HTML: {rep['html_path']} | SARIF: {art['sarif_json']} "
            f"| SBOM: {art['cyclonedx_sbom_json']} | JUnit: {art['junit_xml']} | Compliance: {art['compliance_matrix_json']}"
        )
        if args.diff_project > 0:
            from core.surface_diff_engine import compute_project_diff, format_diff_report_text
            base_b = db.get_project_bundle(args.diff_project)
            curr_b = db.get_project_bundle(pid)
            diff_obj = compute_project_diff(base_b, curr_b, min_qod=int(args.min_qod))
            diff_path = Path(args.reports_dir) / f"project_{pid}_vs_{args.diff_project}_drift.json"
            _write_secure_file(diff_path, json.dumps(diff_obj, indent=2, ensure_ascii=False).encode("utf-8"), mode=0o644)
            _log("\n" + format_diff_report_text(diff_obj))
            if args.fail_on_drift and diff_obj["drift_level"] in ("CRITICAL_DRIFT", "HIGH_DRIFT"):
                return 3
    except KeyboardInterrupt:
        recon.abort_project(pid, _log)
        vuln.abort_project(pid)
        db.pause_project_scan(pid, current_phase=cur_phase, completed_phases=completed_phases, scan_profile=str(prof_spec["id"]))
        return 130

    if args.fail_on != "none":
        db.evaluate_project_sla_and_mttr(pid)
        thresh = SEV_RANK[args.fail_on]
        finds = db.get_project_bundle(pid).get("findings", [])
        if any(
            FIND_RANK.get(str(f.get("severity") or ""), 0) >= thresh
            and _extract_qod_pct(str(f.get("confidence") or ""), str(f.get("title") or ""), f.get("qod_score")) >= int(args.min_qod)
            for f in finds if f.get("triage_status") not in ("False-Positive", "Remediated", "Risk-Accepted")
        ):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
