# DEADHAND Polyglot Architecture Reference (`ABI v1000`)

## 1. System Overview

DEADHAND separates network I/O, lexical/AST static analysis, wire protocol verification, and user interfaces across four compiled/runtime boundaries so every subsystem uses the safest and fastest systems tool for its job without spawning third-party CLI scanners (`env PATH=""` ready).

```mermaid
flowchart LR
  UI["Studio UI (Browser --ui / GTK3 WebKit2)"] <-->|"JSON IPC / CSRF"| PY["Python Orchestrator & SQLite WAL"]
  CLI["Headless CI/CD CLI (deadhand_cli.py)"] --> PY
  PY <-->|"ctypes C-FFI (ABI 1000)"| RS["Rust Kernel (libdeadhand_rust_core, 58 exports)"]
  PY <-->|"ctypes C-FFI (ABI 1000)"| CPP["C++17 Kernel (libdeadhand_accel)"]
  PY <-->|"UDS SO_PEERCRED / LOCAL_PEERCRED / Loopback Token"| GO["Go Engine & Standalone CLI (deadhand-intel-indexer, 63 wire tests, CGO=0)"]
  AGENT["deadhand-agent (Static mTLS 1.3 Sensor)"] -->|"mTLS 1.3 + Ed25519 SPKI Pin"| GO
```

## 2. Four-Language Responsibility Matrix

| Kernel / Layer | Artifact | Responsibilities |
|---|---|---|
| **Rust (`ABI 1000`)** | `libdeadhand_rust_core.so` / `.dylib` / `.dll` (`58` exports + `12`-language Hybrid CST/CFG/Phi-SSA SAST) | Single canonical finding ingest funnel (`deadhand_rust_canonicalize_finding_json`), `12`-language Hybrid CST (`8` compiled `tree-sitter 0.25` C grammars: Python, JS, TS, TSX, Go, Java, PHP, C# + `4` pure-Rust recursive-descent compiler CST frontends in `rust_sast_4lang_cst_ssa.rs`: Rust, Kotlin, Ruby, C/C++) -> Basic-Block CFG -> join-point `CfgPhiNode` SSA + Constant/Container DFA -> Tarjan SCC inter-procedural SAST (`260` `plugins/sast/*.yaml` rules), `157`-format structural/CRC32/entropy secret verifier, 24+-format lockfile parser & 2-hop call-site symbol VEX reachability, JSON-AST Kubernetes/Compose/Helm/CI-CD/IaC auditor, `24`-path Cloud IAM Privilege-Escalation & `128`-rule CIS Cloud graph, `5,600`-extractor CPE 2.3 SemVer + Dual `Vendor+Product` `126`-App 3rd-Party Software LSC, Multi-Signal OS/Device Fingerprinter, 12-OS Notus + Windows MSRC + NetOS PSIRT LSC comparators, official FIRST CVSS v4.0 MacroVector calculator, `360`-control CIS/DISA STIG DSL, 7-gate refuting triage, and 8-node Cross-Layer Attack-Graph + `EPS (0..100)` synthesizer. |
| **Go (`ABI 1000`)** | `deadhand-intel-indexer` / `deadhand-core` (`63/63` wire self-tests, `CGO_ENABLED=0`) & `deadhand-agent` | Zero-Python standalone CLI (`doctor`, `audit`, `oci`, `scan`, `bola`) backed by a pure-Go `SQLite format 3` B-Tree `io.ReaderAt` page reader (`O(log N)` index seeks); persistent `-engine-daemon` holding unified `HostKB`, RFC 6298 `SRTT/RTTVAR` adaptive timeouts, and `non_simult_ports` semaphores; `127` (`112` TCP + `15` UDP) read-only socket, OT/ICS, Medical (`DICOM`/`HL7`), Printer, and AD/LDAPv3 ASN.1 BER verifiers; Pure-Go Kerberos v5 (`AES256-CTS-HMAC-SHA1-96` SPNEGO), SMB2 `\pipe\winreg` DCE/RPC, PostgreSQL/MySQL/VMware `vim25`/Proxmox LSC; Agentless AWS SigV4 / GCP RS256 / Azure ARM / Cloudflare CSPM; OpenAPI/Postman/HAR Stateful API CRUD BOLA/BOPLA + GraphQL 4-Role + Native `h2`/`h2c` gRPC Reflection AuthZ; Pure-Go PostgreSQL v3 (`TLS 1.3` + `SCRAM-SHA-256` + `pg_try_advisory_lock`) HA wire store; Blackout Window Scheduler & Ed25519 Zone CIDR Sharding; Scoped Asset-Tag & Four-Eyes Web-RBAC Control Plane; mTLS 1.3 Fleet Ingest; loopback proxy (`:8088`); and stdio MCP server. |
| **C++17 (`ABI 1000`)** | `libdeadhand_accel.so` / `.dylib` / `.dll` | Dual-Mode Hybrid `Boreas` v2 (`CAP_NET_RAW` L2 IPv4 ARP / IPv6 NDP + token-bucket 65,535-port Raw TCP SYN stack fingerprinter with automatic zero-raw-packet `DeadHandPoller` user-space fallback under `--proxy` or unprivileged runtimes), OpenSSL X.509/HMAC (`OPENSSL_cleanse`), Modified Z-Score Chronos latency variance & generation-guarded concurrency barrier, quote-aware HTML/JSON Soft-200 structural skeleton hashing, and `.rodata` `O(log N)` Favicon MMH3 & NVT binary-search shards. |
| **Python Control & UI** | `deadhand_cli.py`, `deadhand_studio.py`, `core/` | Unified `deadhand audit` 6-Layer Full-Spectrum Sieve orchestrator (`core/unified_sieve_orchestrator.py`) with atomic `(sieve_stage, asset_uid)` checkpoint pause/resume, Dual SQLite WAL / Pure-Go PostgreSQL v3 HA state store (`core/database.py`), `641k+`-row Offline Threat-Intel B-Tree (`intel/deadhand_intel.db`, `< 60 MB` RSS), Ed25519+SHA-256 6-hour signed feed pipeline, Open YAML Plugin SDK v3 (`5` rule kinds), SARIF 2.1.0 / CycloneDX 1.6 VEX / SPDX 2.3 / PCI-DSS v4.0 ASV / OpenSCAP XCCDF 1.2 XML exporters, and 9-language Browser/GTK3 Studio (`--ui`). |

## 3. Zero-False-Positive (`QoD >= 80%`) Engineering Guarantees

1. **Dual-Baseline Soft-200 & Catch-All Calibration:** Every HTTP surface and route probe takes two baselines on deterministic non-existent paths, enforcing `max(500, base_jitter * 4, int(base_len * 0.12))` plus `<title>` and structural DOM/JSON skeleton hash parity so SPA fallback shells and WAF block stubs produce `0%` false positives.
2. **Distro Backport & Local-Over-Banner Suppression:** Passive Debian/Ubuntu/RHEL banners are downgraded to `QoD: 60% [OS Distro Backport Possible]`, and once `lsc/verified=true` is established in `HostKB`, redundant banner-only CVE guesses are suppressed automatically.
3. **Fail-Closed Proxy & Wire-Level SSRF Pinning:** When `--proxy` (`http://`, `https://`, `socks5://`, `socks5h://`) is configured, every Go socket, HTTP batch, DNS query, and feed sync fails closed on proxy unavailability (`0%` direct-IP leak), while custom `DialContext` blocks cloud IMDSv4 (`169.254.169.254`), AWS IMDSv6 (`fd00:ec2::/32`), RFC 6052/8215 NAT64-wrapped internal IPs, and DNS rebinding.
