# Changelog

All notable engineering changes to **SPECTRE** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres strictly to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html):
- **MAJOR** increments are reserved strictly for incompatible C-FFI ABI changes (`ABI > 1000`), breaking CLI flag removals, or incompatible SQLite state schema migrations. Arbitrary major-version jumps are prohibited.
- **MINOR** increments denote backward-compatible cross-platform runtimes, protocol verifiers, SAST/SCA capabilities, SDK commands, and Studio features.
- **PATCH** increments denote bug fixes, false-positive/false-negative calibrations, and threat-intelligence catalog refinements.

## [Unreleased]

## [24.3.0] - 2026-12-16

### Added
- **3-Layer Threat-Intel & Defensive MIT Plugin Compiler (`580,706` B-Tree Rows, `5,833` Verified NVTs):** Expanded `intel/spectre_intel.db` with `268,965` multi-distro Notus LSC advisories (`dpkg Source:` & `apk o:` origin normalized across Debian 10-13, Ubuntu LTS, Alpine, Alma, Rocky, RHEL, Wolfi), `81,908` US-Gov NVD 2.0 `cpeMatch` SemVer bounds, `44,054` Microsoft MSRC CVRF v3.0 `Build.UBR` & transitive `KB` supersedence entries, `694` train-scoped NetOS PSIRT entries, `1,560` CPE 2.3 detectors, and `3,478` read-only Defensive MIT posture checks verified at compile time against a 5-Persona Soft-200 Decoy Fuzzer (`0` FPs, `VmHWM < 60 MB`).
- **Real 8-Grammar `tree-sitter` CST, Basic-Block CFG, `CfgPhiNode` SSA & Tarjan SCC SAST Engine:** Integrated offline vendored `tree-sitter 0.24` and 8 compiled language grammars (`python`, `javascript`, `typescript`, `tsx`, `go`, `java`, `php`, `c_sharp`) in `core/native/rust_sast_ast_cfg_ssa.rs` and `rust_sast_interproc_graph.rs` (`0` `.unwrap()`/`.expect()`), adding join-point `CfgPhiNode` taint kills, `try/catch` & early-return dominator guards, and reverse-topological Tarjan SCC convergence.
- **Zero-Python `CGO_ENABLED=0` Standalone Go CLI (`spectre-core`) & Direct SQLite3 B-Tree Reader:** Added `core/native/go_standalone_cli.go` (`doctor`, `oci`, `scan`, `bola`) reading `SQLite format 3` B-Tree index/table pages directly via `io.ReaderAt` `O(log N)` seeks (`< 35 MB` RSS, `env PATH=""`) plus streaming `InspectOciArchiveGo` (`0 MB` temp disk).
- **Verified Container & Rootless User-Space Packaging:** Multi-stage `Dockerfile` (`rust:1.85.0-slim-bookworm` + `golang:1.22.10-bookworm` + rootless `debian:12.8-slim`, `USER 65532:65532`), POSIX symlink-safe `launch_spectre.sh`, `--prefix` / `--go-only` / `--from-release` `install.sh` tested in clean `ubuntu:24.04`, prebuilt `Formula/spectre.rb`, and multi-OS `.github/workflows/{ci,release}.yml`.
- **Cross-Platform Native Kernel Portability & Browser Studio (`--ui`):** Portable C++17 `SpectrePoller` (`epoll` / `kqueue` / `WSAPoll`), cross-platform Go `-engine-daemon`, and GTK3-free loopback Browser Studio (`127.0.0.1:8480`) with strict CSPRNG CSRF and `Origin` enforcement.
- **Open YAML v2 Plugin SDK & Head-to-Head Competitor Benchmarks:** Published JSON Schemas (`schemas/`), `--new-plugin` / `--validate-plugin` / `--test-plugin`, and reproducible Docker benchmarks (`benchmarks/run_real_external_benchmarks.py`) against Aqua Trivy, ProjectDiscovery Nuclei (`OWASP Juice Shop`), and Semgrep OSS in `docs/BENCHMARKS.md`.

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
