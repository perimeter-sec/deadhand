# Changelog

All notable engineering changes to **SPECTRE** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres strictly to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html):
- **MAJOR** increments are reserved strictly for incompatible C-FFI ABI changes (`ABI > 1000`), breaking CLI flag removals, or incompatible SQLite state schema migrations. Arbitrary major-version jumps are prohibited.
- **MINOR** increments denote backward-compatible cross-platform runtimes, protocol verifiers, SAST/SCA capabilities, SDK commands, and Studio features.
- **PATCH** increments denote bug fixes, false-positive/false-negative calibrations, and threat-intelligence catalog refinements.

## [Unreleased]

## [24.3.0] - 2026-12-15

### Added
- **Cross-Platform Native Kernel Portability (`Linux`, `macOS`, `Windows`):** Portable C++17 `SpectrePoller` (`epoll` / `kqueue` / `WSAPoll`) and cross-platform Go `-engine-daemon` IPC (`SO_PEERCRED` on Linux, `0600` UDS + `LOCAL_PEERCRED`/token on macOS/BSD, and authenticated `127.0.0.1` loopback RPC on Windows).
- **GTK3-Free Universal Browser Studio (`spectre_cli.py --ui`):** Loopback HTTP/JSON Studio server (`127.0.0.1:8480`) with per-session CSPRNG CSRF token and `Origin` enforcement, rendering `ui/studio_app.html` identically in any modern browser across macOS, Windows, Linux, and SSH port-forwarding without requiring GTK3 or WebKit2.
- **Canonical `spectre_*` Entrypoints & State Resolution:** Added `spectre_studio.py`, `launch_spectre.sh`, `ui/spectre-icon.svg`, and `resolve_default_state_db_path()` defaulting fresh workspaces to `spectre_state.db` while seamlessly reading existing `apex_state.db` databases.
- **Zero-Root Distribution & Packaging:** Rootless multi-stage `Dockerfile` (`USER 65532:65532`), automated multi-OS prebuilt release workflow (`.github/workflows/release.yml`), Homebrew tap formula (`Formula/spectre.rb`), and checksum-verified user-space `install.sh`.
- **Compiler-Grade 6-Language AST, Basic-Block CFG & SSA Taint Engine:** Offline `core/native/Cargo.toml` + `rust_sast_ast_cfg_ssa.rs` handling generic type parameters, decorators, destructuring, SSA variable reassignment taint kill, early-return sanitizer/type guards, and fixed-point call-graph summaries, documented in `docs/SAST_ARCHITECTURE.md`.
- **Open YAML/NVT Plugin Authoring SDK & Schemas:** Published `schemas/spectre-plugin-v2.schema.json`, `schemas/spectre-nvt-v3.schema.json`, and `schemas/spectre-cis-stig.schema.json`, paired with `--new-plugin`, `--validate-plugin` (including automated Soft-200 SPA / Nginx / WAF decoy false-positive fuzzing), `--test-plugin`, `tools/nvt_sdk_generator.py`, and `.github/workflows/plugin-lint.yml`.
- **Public Reproducible Benchmarks & Split Documentation:** Added `benchmarks/` harness (`OWASP crAPI`, `OWASP Juice Shop`, multi-distro OCI backport images, SAST/VEX testbeds), live SVG/PNG visual walkthroughs in `docs/assets/`, streamlined `README.md`, and modular references under `docs/`.

## [24.2.0] - 2026-12-14

### Fixed
- **4-Pass Polyglot Zero-Trust Hardening:** Remediated edge cases across C++17 `EPOLLET` connection failure cleanup, RFC 6052/8215 NAT64 prefix classification, full AWS IMDSv6 (`fd00:ec2::/32`) blocking, and quote-aware HTML structural skeleton hashing.
- **Cross-Stack RFC 3986 IPv6 Authority Parity:** Unified bracketed `[ipv6]:port` normalization across Rust finding canonicalization, CIS benchmark scoring, Go Live Proxy CONNECT tunneling, WinRM/NetOS URI parsers, and Studio Repeater/Role-Diff deep links.
- **SemVer LTS & Multi-Distro Catalog Precision:** Split multi-branch LTS ranges for Jenkins (`CVE-2024-23897`), PAN-OS (`CVE-2024-3400`), Spring Framework (`CVE-2024-38816`), and Argo CD (`CVE-2024-31989`), and hardened SNMP PDU `error-status` verification.
- **Clean-Clone CI Guards:** Hardened `.github/workflows/ci.yml` and clean-checkout test assertions when gitignored local developer directories are absent.

## [24.1.0] - 2026-12-13

### Added
- **Strict SHA-256 `<script>` CSP:** Enforced cryptographic script-hash Content-Security-Policy with zero inline HTML event handlers across `ui/studio_app.html` and Go Web-RBAC Control Plane views.
- **Persistent mTLS 1.3 Fleet Ingest & Bridged RBAC Sync:** Added `-serve-fleet-ingest`, RFC 5280 `VERIFY_X509_STRICT` agent enrollment (`--enroll-agent`), bi-directional SQLite WAL <-> Web-RBAC lifecycle synchronization, and `2,002` sorted `.rodata` KEV/EOL records.

## [24.0.0] - 2026-12-12

### Added
- **9-Language Enterprise Localization:** SHA-256-verified localization (`en, ru, fr, de, pt, ar [RTL], zh, ko, uz`) across Desktop Studio, CLI, Web-RBAC Control Plane, and executive HTML/Markdown compliance reports.

## [23.0.0] - 2026-12-12

### Added
- **Declarative CIS Level-1/2 & DISA STIG Engine:** `360` controls across 10 platforms evaluated in Rust (`spectre_rust_evaluate_declarative_benchmarks_json`) plus Ed25519 dual-custody CIDR-scoped mTLS 1.3 Remote Zone Scanner Relay.

## [22.0.0] - 2026-12-12

### Added
- **Boreas Subnet Alive Discovery & 7-Tier Asset CMDB:** Multi-probe C++17/Go alive scanner (`--discover-alive`) paired with DHCP-resilient `Open -> Fixed -> Reopened` asset identity correlation (`--asset-cmdb`).

## [21.0.0] - 2026-12-12

### Added
- **Topological HostKB `Detect -> Gate -> Verify` NVT v3 Engine:** Compiler-free Rust DAG planner and Go multi-step wire executor (`60` enterprise DAG rules, `2,355` total authentic NVTs, `0` circular stubs) with `lsc/verified=true` banner suppression.

## [20.0.0] - 2026-12-12

### Added
- **OASIS CSAF 2.0, MSRC & PSIRT Feed Indexer:** Streaming advisory parser (`--sync-csaf`) populating indexed SQLite B-Trees for Windows `Build.UBR`/KB supersedence and Cisco/FortiOS/PAN-OS/Junos advisories.

## [19.0.0] - 2026-12-12

### Added
- **Pure-Go Credentialed Transports & AES-256-GCM Vault:** Native RFC 4253/8731 SSHv2, WinRM/SMB2-3 NTLMv2 SPNEGO PE `VS_FIXEDFILEINFO`, and SNMPv3 USM `authPriv` collectors.

## [18.0.0] - 2026-12-11

### Added
- **Multi-User HTTPS Web-RBAC Control Plane:** 4-role RBAC server (`--serve-https`), OIDC PKCE `S256` SSO, tamper-evident `HMAC-SHA256` audit chain, SLA/MTTR tracking, and signed SIEM CEF/Syslog/Jira emitters.
