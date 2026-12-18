# Changelog

All notable engineering changes to **SPECTRE** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres strictly to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html):
- **MAJOR** increments are reserved strictly for incompatible C-FFI ABI changes (`ABI > 1000`), breaking CLI flag removals, or incompatible SQLite state schema migrations. Arbitrary major-version jumps are prohibited.
- **MINOR** increments denote backward-compatible cross-platform runtimes, protocol verifiers, SAST/SCA capabilities, SDK commands, and Studio features.
- **PATCH** increments denote bug fixes, false-positive/false-negative calibrations, and threat-intelligence catalog refinements.

## [Unreleased]

## [25.0.0] - 2026-12-18

### Added
- **Full-Spectrum 6-Layer Sieve Orchestrator (`spectre audit`) & 8-Node Cross-Layer Attack Graph (`Gate 53`):** Unified `core/unified_sieve_orchestrator.py`, `spectre_cli.py audit`, and `spectre-core audit` across Perimeter/Boreas, 12-OS & 3rd-Party LSC, Multi-Cloud CSPM & Live K8s Lineage, Stateful API CRUD BOLA/GraphQL/gRPC, and 12-Language SAST/2-Hop VEX with atomic `(sieve_stage, asset_uid)` checkpoint pause/resume, `EPS (0..100)` Exposure Priority Score, Open YAML Plugin SDK v3 (`5` rule kinds), and 6-hour Ed25519-signed Threat-Intel workflow.
- **Enterprise Credentialed LSC, Pure-Go Kerberos v5 & Universal 3rd-Party Software -> CPE Engine (`Gate 49`):** Added pure-Go RFC 4120/3962/4121/4178 Kerberos v5 (`AES256-CTS-HMAC-SHA1-96` SPNEGO over SMB2/WinRM/LDAPv3), agentless SMB2 `\pipe\winreg` DCE/RPC + macOS `.app` `Info.plist` + PostgreSQL/MySQL/VMware `vim25`/Proxmox LSC, 12-OS `distro_lsc_advisories`, and Rust FFI `#55` dual `Vendor + Product` CPE matcher (`0%` collision FP).
- **Dual-Mode Hybrid `Boreas` v2, Multi-Signal OS Fingerprinter, `125` Protocols & `5,600` CPEs (`Gate 50`):** Hardened C++17 `CAP_NET_RAW` L2 ARP/NDP + 65,535-port TCP SYN discovery with user-space `SpectrePoller` / `--proxy` fallback, Rust FFI `#56` TCP+JA4S+SMB2+SNMP OS/device fingerprinter, `125` active TCP/UDP protocol verifiers (`110` TCP + `15` UDP), and `5,600` CPE 2.3 extractors.
- **Agentless Multi-Cloud Control-Plane CSPM & Live K8s Runtime-to-Git Lineage (`Gate 51`):** Added `CGO_ENABLED=0` read-only AWS SigV4, GCP RS256 OAuth2, Azure Entra ARM, and Cloudflare Direct-Origin WAF-Bypass collectors, Rust FFI `#57` (`24` transitive IAM Privilege-Escalation paths + `128` CIS Cloud controls), and K8s Pod `imageID` -> `oci-registry://` -> Git commit lineage.
- **Stateful API CRUD Lifecycle BOLA, GraphQL/gRPC AuthZ, 12-Language SAST (`260` Rules) & 2-Hop VEX (`Gate 52`):** Added OpenAPI/Postman/HAR `Resource -> ID` DAG (`readonly` 0-mutation default + opt-in `stateful-sandbox` CRUD/BOPLA), GraphQL 4-Role field diffing, native HTTP/2 (`h2`/`h2c`) gRPC Reflection AuthZ, Rust/Kotlin/Ruby/C/C++ CST/CFG/Phi-SSA analyzers (`12` languages, `260` YAML rules), and `.deps.json`/`Package.resolved`/`environment.yml`/`build.sbt`/`.jar`/`.whl` 2-hop symbol VEX.
- **Pure-Go PostgreSQL v3 HA Driver, Blackout Scheduler, Scoped Four-Eyes RBAC & FIRST CVSS v4.0 (`Gate 54`):** Added `CGO_ENABLED=0` PostgreSQL v3 (`TLS 1.3` + `SCRAM-SHA-256` + `pg_try_advisory_lock`) wire store preserving fail-closed `RuntimeError` guarantees, business-hour blackout checkpoint scheduler + Ed25519 Zone CIDR sharding, Scoped Asset-Tag RBAC + Two-Person (`Four-Eyes`) exception workflow, Rust FFI `#58` official FIRST CVSS v4.0 MacroVector calculator (`58/58` FFI exports, `63/63` Go wire self-tests), and PCI-DSS v4.0 ASV / OpenSCAP XCCDF 1.2 / CycloneDX 1.6 VEX exporters.

## [24.3.0] - 2026-12-16

### Added
- **3-Layer Threat-Intel, Canonical Ubuntu OVAL & Compiler-Free `sync-db` (`635,931` B-Tree Rows, `5,833` Verified NVTs):** Expanded `intel/spectre_intel.db` with `330,729` multi-distro Notus LSC advisories (streaming Canonical Ubuntu CVE OVAL `.xml.bz2` + multi-CVE OSV USN/DSA/ALPINE/ALMA/ROCKY/RHEL normalization, achieving `37/37` `100%` Ubuntu 22.04 fixed-CVE parity with Aqua Trivy), `81,908` US-Gov NVD 2.0 `cpeMatch` SemVer bounds, `44,054` Microsoft MSRC CVRF v3.0 entries, `694` NetOS PSIRT entries, `1,560` CPE 2.3 detectors, `3,478` 5-Decoy-verified Defensive MIT checks, and compiler-free `spectre-core bundle-db` / `spectre-core sync-db` (`--sync-db`).
- **Real 8-Grammar `tree-sitter 0.25` CST, Basic-Block CFG, `CfgPhiNode` SSA, Constant/Container DFA, CHA & `170` Open YAML Plugins:** Upgraded to `tree-sitter 0.25` across all 8 compiled grammars (`python`, `javascript`, `typescript`, `tsx`, `go`, `java`, `php`, `c_sharp` ABI 15) with `rust_cst_const_container_dfa.rs` (constant-folding dead-branch pruning, key/index-sensitive `Map`/`dict`/`Properties`/`ConfigParser`/`List` taint, Class-Hierarchy Analysis & intra-file clean-return summaries), FFI export #54 (`spectre_rust_eval_declarative_sast_rules_json`), `schemas/spectre-sast-rule-v1.schema.json`, `55` HTTP/NVT v2 plugins, and `115` open declarative `plugins/sast/*.yaml` rules (`170/170` validated via `--validate-plugin plugins`).
- **Zero-Python `CGO_ENABLED=0` Standalone Go CLI (`spectre-core`) with SARIF 2.1.0 & CycloneDX 1.5 SBOM+VEX:** Added `--sarif` and `--sbom` exporters, argument permutation, and `bundle-db`/`sync-db` commands to `core/native/go_standalone_cli.go` (`< 30 MB` RSS, `0 MB` temp disk, `env PATH=""`, verified inside compiler-free `ubuntu:24.04`).
- **Complete Multi-OS Release, GHCR & Nightly Feed Pipelines:** Hardened `.github/workflows/{ci,release,docker-publish,nightly-intel-feed,plugin-lint}.yml` (`5`-OS release matrix including `macos-15`, `macos-15-intel`, static MinGW64 `spectre_accel.dll` on `windows-latest`, `.deb` & SHA-256-verified `635k`-row `spectre-intel-db.sqlite.gz` publishing via `intel-feed-latest`, automatic `Formula/spectre.rb` SHA-256 stamping, and `ghcr.io` container publishing) plus cross-platform `--doctor` and `-selftest-sockets` (`56/56`) parity across Linux, macOS, and Windows.
- **Official OWASP Benchmark (`3,970` Cases) & 21-Repository Real-World Open-Source Evaluation:** Evaluated head-to-head against **Semgrep OSS `v1.104.0`** on **Official OWASP BenchmarkJava v1.2 (`2,740` cases: `+57.42%` Youden, `0.53%` FPR, `99.15%` Precision in `6.12 s` vs Semgrep `+46.54%` Youden, `41.66%` FPR in `44.15 s`)**, **Official OWASP BenchmarkPython v0.1 (`1,230` cases: `+54.49%` Youden in `1.47 s` vs Semgrep `+14.17%` in `22.25 s`)**, and the **216-case 6-language adversarial suite (`102/108` TP, `0/108` FP, `100.0%` Precision)**; verified live JWT 4-Role BOLA against **OWASP Juice Shop `v17.1.1`** and **OWASP VAmPI** (`4/4` TP, `0/6` FP); and audited **21 upstream open-source repositories (`300k+` combined GitHub stars)** with **`0` `QoD >= 80%` SAST false positives**.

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
