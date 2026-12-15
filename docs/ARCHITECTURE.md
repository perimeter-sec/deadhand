# SPECTRE Polyglot Architecture Reference (`ABI v1000`)

## 1. System Overview

SPECTRE separates network I/O, lexical/AST static analysis, wire protocol verification, and user interfaces across four compiled/runtime boundaries so every subsystem uses the safest and fastest systems tool for its job without spawning third-party CLI scanners (`env PATH=""` ready).

```mermaid
flowchart LR
  UI["Studio UI (Browser --ui / GTK3 WebKit2)"] <-->|"JSON IPC / CSRF"| PY["Python Orchestrator & SQLite WAL"]
  CLI["Headless CI/CD CLI (spectre_cli.py)"] --> PY
  PY <-->|"ctypes C-FFI (ABI 1000)"| RS["Rust Kernel (libspectre_rust_core, 53 exports)"]
  PY <-->|"ctypes C-FFI (ABI 1000)"| CPP["C++17 Kernel (libspectre_accel)"]
  PY <-->|"UDS SO_PEERCRED / LOCAL_PEERCRED / Loopback Token"| GO["Go Engine & Standalone CLI (spectre-intel-indexer, 56 wire tests, CGO=0)"]
  AGENT["spectre-agent (Static mTLS 1.3 Sensor)"] -->|"mTLS 1.3 + Ed25519 SPKI Pin"| GO
```

## 2. Four-Language Responsibility Matrix

| Kernel / Layer | Artifact | Responsibilities |
|---|---|---|
| **Rust (`ABI 1000`)** | `libspectre_rust_core.so` / `.dylib` / `.dll` (`53` exports + `8` `tree-sitter` grammar ABIs) | Single canonical finding ingest funnel (`spectre_rust_canonicalize_finding_json`), 8-grammar `tree-sitter` CST -> Basic-Block CFG -> join-point `CfgPhiNode` SSA -> Tarjan SCC inter-procedural SAST (`rust_sast_ast_cfg_ssa.rs`, `rust_sast_interproc_graph.rs`), `157`-format structural/CRC32/entropy secret verifier, 20-format lockfile parser & call-site symbol VEX reachability, JSON-AST Kubernetes/Compose/Helm/CI-CD/IaC auditor, 6-signal CPE 2.3 SemVer engine, Multi-Distro Notus + Windows MSRC + NetOS PSIRT LSC comparators, `HostKB` topological `Detect -> Gate -> Verify` NVT v3 DAG planner, 7-tier Asset CMDB identity correlator, `360`-control declarative CIS/DISA STIG DSL evaluator, 7-gate refuting triage, and multi-hop attack-graph chain synthesizer. |
| **Go (`ABI 1000`)** | `spectre-intel-indexer` / `spectre-core` (`56/56` wire self-tests, `CGO_ENABLED=0`) & `spectre-agent` | Zero-Python standalone CLI (`doctor`, `oci`, `scan`, `bola`) backed by a pure-Go `SQLite format 3` B-Tree `io.ReaderAt` page reader (`O(log N)` index seeks); persistent `-engine-daemon` holding unified `HostKB`, RFC 6298 `SRTT/RTTVAR` adaptive timeouts, and `non_simult_ports` semaphores; `101` (`91` TCP + `10` UDP) read-only socket, OT/ICS, Printer, and AD/LDAPv3 ASN.1 BER verifiers; extraction-free streaming `oci://` & `oci-registry://` (`zstd` + OverlayFS whiteout + `dpkg Source:` / `apk o:` origin LSC) container inspectors; pure-Go SSHv2, WinRM/SMB2-3 NTLMv2 PE `VS_FIXEDFILEINFO`, SNMPv3 USM & AES-256-GCM Vault; 4-Role stateful BOLA/AuthZ matrix; Defensive MIT YAML transpiler & 5-Decoy verifier; Multi-User HTTPS Web-RBAC Control Plane; mTLS 1.3 Fleet Ingest & Remote Zone Relay; loopback proxy (`127.0.0.1:8088`); and stdio MCP server. |
| **C++17 (`ABI 1000`)** | `libspectre_accel.so` / `.dylib` / `.dll` | Portable non-blocking `SpectrePoller` (`epoll` on Linux, `kqueue` on macOS/BSD, `WSAPoll` on Windows), `Boreas`-class multi-probe subnet alive & RTT scanner, OpenSSL X.509/HMAC (`OPENSSL_cleanse`), Modified Z-Score Chronos latency variance & generation-guarded concurrency barrier, quote-aware HTML/JSON Soft-200 structural skeleton hashing, and `.rodata` `O(log N)` Favicon MMH3 & NVT binary-search shards. |
| **Python Control & UI** | `spectre_cli.py`, `spectre_studio.py`, `core/` | Atomic `(wave_id, canonical_host)` checkpointed orchestration, concurrent per-thread read-only SQLite WAL Asset Graph & CMDB (`spectre_state.db`), `580k+`-row 3-Layer Offline Threat-Intel B-Tree (`intel/spectre_intel.db`, `< 60 MB` `VmHWM`), Ed25519+SHA-256 signed feed updater, Open YAML Plugin SDK (`core/plugin_sdk.py`), SARIF 2.1.0 (`codeFlows`) / CycloneDX 1.5 VEX / SPDX 2.3 exporters, cross-platform Browser Studio (`--ui`), and optional native Linux GTK3 + WebKit2 Studio shell. |

## 3. Zero-False-Positive (`QoD >= 80%`) Engineering Guarantees

1. **Dual-Baseline Soft-200 & Catch-All Calibration:** Every HTTP surface and route probe takes two baselines on deterministic non-existent paths, enforcing `max(500, base_jitter * 4, int(base_len * 0.12))` plus `<title>` and structural DOM/JSON skeleton hash parity so SPA fallback shells and WAF block stubs produce `0%` false positives.
2. **Distro Backport & Local-Over-Banner Suppression:** Passive Debian/Ubuntu/RHEL banners are downgraded to `QoD: 60% [OS Distro Backport Possible]`, and once `lsc/verified=true` is established in `HostKB`, redundant banner-only CVE guesses are suppressed automatically.
3. **Fail-Closed Proxy & Wire-Level SSRF Pinning:** When `--proxy` (`http://`, `https://`, `socks5://`, `socks5h://`) is configured, every Go socket, HTTP batch, DNS query, and feed sync fails closed on proxy unavailability (`0%` direct-IP leak), while custom `DialContext` blocks cloud IMDSv4 (`169.254.169.254`), AWS IMDSv6 (`fd00:ec2::/32`), RFC 6052/8215 NAT64-wrapped internal IPs, and DNS rebinding.
