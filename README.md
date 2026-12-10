<div align="center">

<img src="ui/apex-icon.svg" width="96" alt="SPECTRE" />

# SPECTRE

**Polyglot Application Security, External Attack Surface Management, Static Analysis & Compliance Engine**

[![CI](https://github.com/AmaQi701/spectre-recon/actions/workflows/ci.yml/badge.svg)](https://github.com/AmaQi701/spectre-recon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v18.0.0-0ea5e9)](https://github.com/AmaQi701/spectre-recon/releases)
[![Kernels](https://img.shields.io/badge/kernels-Rust%20%7C%20Go%20%7C%20C%2B%2B17%20(ABI%201000)-ef4444)](core/native/)
[![Platform](https://img.shields.io/badge/platform-Linux%20amd64%20(GTK3%20%2B%20CLI)-6366f1)](#installation-ubuntu--kali-linux--parrot-os--debian)
[![License](https://img.shields.io/badge/license-MIT-f59e0b)](LICENSE)

[Installation](#installation-ubuntu--kali-linux--parrot-os--debian) · [Architecture](#architecture) · [Subsystems](#subsystem-matrix) · [CLI Usage](#option-3-headless-server--cicd-cli-mode-spectre_clipy) · [Security Policy](SECURITY.md)

</div>

---

## Overview

**SPECTRE** (`spectre` / `spectre-cli` / `spectre-agent`, **v18.0.0** — *Project SOVEREIGN*) is a 100% self-contained, offline-capable Linux defensive security engineering platform uniting External Attack Surface Management (EASM), non-destructive network, OT/ICS/SCADA & Enterprise Printer wire verification (`101` protocols), ultra-light outbound mTLS 1.3 + Ed25519-pinned cross-platform fleet sensors (`Linux`, `Windows`, `Kubernetes DaemonSet`, `< 15 MB RSS`), Multi-User HTTPS Web-RBAC Control Plane (`4` RBAC roles, OIDC PKCE `S256` SSO, tamper-evident `HMAC-SHA256` audit chain, SLA/MTTR & timed Risk-Acceptance lifecycle, signed SIEM CEF/Syslog/Jira emitters), polyglot static analysis (SAST), symbol-aware software composition analysis (SCA/VEX), Infrastructure-as-Code (IaC) auditing, Notus + Windows MSRC + Enterprise Network OS Local Security Checks (LSC) with 0-traffic instant feed re-evaluation, and CIS Level-1/2 + 7-framework compliance reporting.

Over 76% of the codebase is implemented as compiled native kernels (**Rust**, **Go**, and **C++17**, `ABI v1000`) operating with **49/49 built-in native capabilities**, **0 Python `requests`, `bs4`, or `dnspython` imports**, and **0 external CLI scanner wrappers** (`env PATH=""` ready). The native kernels bridge via a persistent Abstract-UDS `SO_PEERCRED` engine daemon (`-engine-daemon`) to a concurrent **SQLite WAL** asset graph, an offline **WebKit2 + GTK3** desktop workstation, and a standalone headless CI/CD runner.

---

## Architecture

| Layer | Binary / Artifact | Responsibilities |
| :--- | :--- | :--- |
| **Rust Kernel** | `libspectre_rust_core.so` (`49` FFI exports) | Canonical finding ingest funnel, 6-language 4-hop field-sensitive & `async/await` inter-procedural SAST taint graph (`spectre_rust_analyze_cross_file_sast_json`) + reverse-import dependent CI graph expander (`spectre_rust_expand_changed_dependents_json`), `157`-format structural/CRC32/entropy secret verification kernel, 20-format lockfile parser & call-site symbol VEX reachability, JSON-AST Kubernetes/Helm/Compose/CI-CD/IaC auditor, 6-signal CPE 2.3 SemVer, Multi-Distro Notus LSC (`spectre_rust_match_distro_lsc_batch_json`), Windows MSRC `Build.UBR`/KB DAG + Network OS CIS/PSIRT LSC (`spectre_rust_evaluate_windows_lsc_json`, `spectre_rust_audit_netos_config_json`), 30-control CIS Level-1/2 Benchmark scorer (`spectre_rust_score_cis_benchmark_json`), Kahn Wave DAG, 7-gate refuting triage, and multi-hop attack-graph chain synthesizer. |
| **Go Engine** | `spectre-intel-indexer` (`44/44` wire self-tests) + `spectre-agent` (`mTLS 1.3`) | Persistent Abstract-UDS `SO_PEERCRED` `-engine-daemon` (`HostKB` + RFC 6298 `SRTT/RTTVAR` + `non_simult_ports` congestion scheduler), Multi-User HTTPS Web-RBAC Control Plane (`-serve-control-plane`), outbound mTLS 1.3 + Ed25519-pinned Fleet Ingest Server (`-serve-fleet-ingest`), read-only WinRM WS-Management (`-collect-windows-posture`) & PAN-OS/FortiOS/IOS-XE/JunOS (`-collect-netos-posture`) posture collectors, scoped HTTP exchange (`-http-exchange`), wire-level DNS batch resolver (`-query-dns-batch`), Dual-Baseline route cataloger (`-catalog-web-routes`), extraction-free OCI archive (`-inspect-oci-archive`) & streaming OCI v2/v1.1 Referrers/Cosign/`zstd` registry (`-inspect-oci-registry`) inspectors, read-only RFC 4511 BER LDAPv3 directory auditor (`-audit-ldap-posture`), pure-Go `.git` differential resolver (`-diff-git-workspace`), 2-phase port-agnostic TLS/service demux, Pure-Go TLS 1.0–1.3 & Live K8s API auditors, HTTP/2 BFS crawler, clustered Web-Posture & NVT batch runner, `30` stateful multi-step YAML NVT v2 plugins, 4-role BOLA/AuthZ + singleflight refresh, `101` TCP/UDP (`91` TCP + `10` UDP) socket verifiers, loopback proxy (`127.0.0.1:8088`), and stdio MCP server. |
| **C++17 Kernel** | `libspectre_accel.so` | Non-blocking Linux `epoll` TCP/CIDR prober, non-root UDP datagram prober, OpenSSL X.509/HMAC primitives (`OPENSSL_cleanse`), Modified Z-Score Chronos latency variance & generation-guarded concurrency barrier, structural DOM/JSON Soft-200 skeleton hashing, and `.rodata` `O(log N)` Favicon MMH3 & NVT lookup tables. |
| **Control & UI** | `apex_gtk_app.py` / `spectre_cli.py` | Atomic `(wave_id, canonical_host)` checkpointed phase orchestration, per-thread SQLite WAL read pool, offline Threat-Intel B-Tree (`315,600+` CVE/KEV/EPSS/OSV/OUI/PSL rows, `148,226` Multi-Distro Notus LSC rows, `402k+` MIT SecLists), Ed25519+SHA-256 compiler-free signed feed sync, OASIS SARIF 2.1.0 (`codeFlows`) & CycloneDX 1.5 VEX exporters, and CSP-hardened WebKit2 + GTK3 studio. |

---

## Subsystem Matrix

| Domain | Technical Specification |
| :--- | :--- |
| **Sovereign Zero-Wrapper Execution** | **49/49** built-in native capability slots (`0` external CLI scanner subprocesses), persistent Abstract-UDS `SO_PEERCRED` Go daemon, RFC-1123 & Mozilla PSL apex isolation, wire-level DNS-rebinding & cloud IMDS SSRF blocks, fail-closed `SOCKS5h` / `HTTP CONNECT` routing, and 6 scan profiles (`external_easm`, `passive_light`, `internal_lan`, `deep_web_dast`, `credentialed_compliance`, `enterprise_deep`). |
| **Network, OT/ICS, TLS & Socket Verifiers** | 2-phase dynamic TLS/cleartext protocol demultiplexing, Pure-Go TLS 1.0–1.3 cipher/ALPN/X.509 auditor, Live K8s API posture verifier, plus **101** (`91` TCP + `10` UDP) read-only protocol verifiers (`S7comm`, `EtherNet/IP CIP`, `OPC-UA`, `IEC 60870-5-104`, `DNP3` CRC-16, `BACnet/IP`, `Niagara Fox/FoxS`, `IPP`, `HP JetDirect PJL`, SSH Strict-KEX `CVE-2023-48795`, SMBv2/v3 signing, MS-ADTS LDAP RootDSE, Kerberos, NTLMSSP, Modbus MEI, IPMI Cipher-0, IKEv2, CoAP, Redis, Elastic, Kafka, Databases, Ollama/vLLM/Qdrant/Triton/Milvus/Temporal/Ray/MCP). |
| **Authentic NVT v3 & Multi-OS LSC** | **2,295** authentic KB-gated rules (`515` core enterprise posture checks + `30` stateful multi-step YAML v2 plugins + `1,750` extractor/SemVer-backed CISA KEV NVTs, **`0` circular `cve/detected=` stubs**), **`148,226`** Multi-Distro Notus LSC advisories (`Debian`, `Ubuntu`, `Alpine`, `Rocky`, `Alma`, `Wolfi`), Windows MSRC `Build.UBR`/KB Supersedence DAG + CIS Registry LSC, Cisco IOS-XE / FortiOS / PAN-OS / JunOS PSIRT + CIS Block-AST LSC, **`681`** CPE 2.3 signatures, and **`540`** Favicon MMH3 fingerprints. |
| **Polyglot SAST, Secrets & SourceMaps** | 4-hop field-sensitive (`this.state`/`self.ctx`), `async/await` & ORM raw-query-builder inter-procedural source-to-sink taint analysis across **Python, JavaScript, TypeScript, Go, Java, PHP, and C#** with `--since-git-ref` reverse-import differential CI mode and OASIS SARIF 2.1.0 `codeFlows` emission, **`157`-format** Rust in-memory structural/CRC32/entropy credential verifier, `.js.map` unpacking, constant-time cryptography checks, and fail-open config detection. |
| **Manifest, Binary & Container SCA** | **25** lockfile/manifest types (`npm`, `pnpm`, `yarn`, `bun`, `PyPI`, `uv`, `Poetry`, `Pipfile`, `Go`, `Maven`, `Gradle`, `Cargo`, `NuGet`, `Composer`, `Bundler`, `Pub`, `Mix`, `Swift`, `Conan`) with call-site symbol CycloneDX 1.5 VEX (`exploitable` vs `not_affected` / `code_not_reachable`), extraction-free OCI/Docker `.tar`/`.tar.gz` (`oci://`) & direct streaming OCI Distribution v2 registry (`oci-registry://`) layered whiteout LSC & SBOM inspection (Debian/Ubuntu/Alpine/Wolfi/RHEL9 `rpmdb.sqlite`, Python, Node, Composer, Ruby `.gemspec`, Spring Boot nested `BOOT-INF/lib/*.jar`, and Distroless Go/Rust ELF binaries), plus host rootfs SCA. |
| **Stateful AuthZ & BOLA Matrix** | 4-role differential capability matrix (`Admin`, `Role-A`, `Role-B`, `Guest`), singleflight OAuth2/JWT auto-refresh, Next.js Server Actions / tRPC / gRPC-Web authorization checks, and side-by-side LCS response diffing. |
| **Compliance & Remediation** | Deterministic read-only `curl`/`openssl`/`ldapsearch` reproducer and code patch snippet per finding, `1-Click Verify Fix` re-testing, **SARIF 2.1.0 (`codeFlows`)**, **CycloneDX 1.5 VEX SBOM**, **ISO/IEC 5962 SPDX 2.3 SBOM**, **JUnit XML**, EASM drift diffs, and **7 compliance mappings** (`OWASP Top 10:2021`, `OWASP API:2023`, `PCI-DSS v4.0`, `ISO/IEC 27001:2022`, `NIST CSF 2.0`, `SOC 2 TSC`, `MITRE ATT&CK v15`). |

---

## Project Structure

```text
spectre-recon/
├── apex_gtk_app.py               # Native Linux GTK3 + Offline WebKit2 Zinc-Obsidian Studio
├── spectre_cli.py                # Headless CI/CD CLI (--doctor, --benchmark, --since-git-ref, --export-project, --diff-project, --retriage)
├── launch_apex.sh                # Portable desktop launcher (WebKit2 DMABUF-safe GTK3 environment)
├── build_deb.sh                  # Debian (.deb) package builder (spectre_18.0.0_amd64.deb -> /opt/spectre)
├── install_apt_repo.sh           # RSA-4096 signed APT repository bootstrap script
├── THIRD_PARTY_LICENSES.md       # SPDX-compliant open-data & public-domain provenance manifest
├── ui/
│   ├── studio_app.html           # Offline CSP-hardened WebKit2 Studio UI (Verify Fix, Role Diff, SVG Topology)
│   ├── gtk_dark.css              # Native GTK3 Zinc-Obsidian chrome stylesheet
│   └── apex-icon.svg             # SPECTRE vector desktop icon
├── plugins/                      # 30 stateful multi-step YAML v2 posture plugins executed by Go runner
│   └── *.yaml
├── config/
│   ├── nvt_catalog.json          # 515 core declarative enterprise, AI/LLM, Zero-Trust & DB NVT rules
│   ├── advisory_catalog.json     # Multi-signal CPE 2.3 & SemVer advisory data snapshot
│   ├── sca_catalog.json          # Offline polyglot SCA advisory catalog
│   ├── intel_signatures.json     # 540 Favicon MMH3 & 681 CPE 2.3 header/cookie/DOM signatures
│   └── tools_registry.yaml       # 49/49 built-in native capability registry (0 external CLI wrappers)
├── core/
│   ├── native/
│   │   ├── spectre_rust_core.rs          # Rust FFI kernel (ABI v1000, 49 exports: Ingest, 4-Hop SAST, Diff Graph, 157-Secret, VEX, Notus/Win/NetOS LSC, CIS Scorer)
│   │   ├── rust_cpe_advisory_engine.rs   # Rust 6-signal CPE 2.3 & SemVer binary-search engine
│   │   ├── rust_kev_cve_part1..3.rs      # Rust .rodata CISA KEV & CVE O(log N) lookup shards
│   │   ├── spectre_intel_indexer.go      # Go concurrent engine (ABI v1000, 44/44 wire self-tests, UDS -engine-daemon, Web-RBAC, mTLS Fleet Ingest, MCP)
│   │   ├── cmd/spectre-agent/            # Static CGO_ENABLED=0 mTLS 1.3 + Ed25519-pinned Linux/Windows/K8s fleet LSC sensor (<15 MB RSS)
│   │   ├── go_control_plane_rbac.go      # Multi-User HTTPS Web-RBAC Control Plane (4 roles, OIDC PKCE S256, HMAC audit chain, SIEM CEF/Jira)
│   │   ├── go_fleet_ingest_server.go     # mTLS 1.3 + CRL + Ed25519-pinned fleet inventory receiver & delta queue
│   │   ├── go_engine_daemon.go           # Persistent Abstract-UDS SO_PEERCRED daemon, HostKB & RFC 6298 congestion scheduler
│   │   ├── go_service_demux.go           # Go 2-phase port-agnostic dynamic TLS & protocol demultiplexer
│   │   ├── go_plugin_runner_v2.go        # Go stateful multi-step YAML NVT v2 runner
│   │   ├── go_socket_verifiers*.go       # Go 101-protocol (91 TCP + 10 UDP) active socket, OT/ICS, Printer, TLS 1.0-1.3 & K8s verifiers
│   │   ├── go_stateful_auth_engine.go    # Go 4-role BOLA, singleflight token refresh & Next.js/tRPC/gRPC-Web verifier
│   │   ├── go_live_http_proxy.go         # Go loopback HTTP/HTTPS MITM proxy (127.0.0.1:8088 + ECDSA P-256 CA)
│   │   ├── spectre_accel.cpp             # C++17 epoll, secret prefilter, structural hash & OpenSSL HMAC
│   │   └── spectre_nvt_part1..2.cpp      # C++17 .rodata Favicon MMH3 & NVT binary-search shards
│   ├── native_bridge.py          # Auto-scaling Rust/Go/C++17 FFI & Abstract-UDS daemon RPC bridge
│   ├── threat_intel_pack.py      # Offline SQLite WAL Threat-Intel builder (315.6k+ records, 148.2k+ Notus LSC, 402k+ SecLists)
│   ├── remediation_cookbook.py   # 1-Click safe curl/openssl reproducers & ready-to-apply fix patches
│   ├── compliance_exporter.py    # SARIF 2.1.0 (codeFlows), CycloneDX 1.5 VEX, SPDX 2.3 SBOM, JUnit, CIS L1/L2, SLA/MTTR & 7-Framework exporter
│   └── database.py               # Per-thread read-only SQLite WAL (+PostgreSQL DSN adapter) Asset Graph & RBAC/SLA/Audit manager
├── agents/                       # 3-phase EASM, vulnerability posture & attack-graph orchestration
└── tests/
    ├── test_integrity_gate.py            # AST, schema, signature & deterministic runtime gate
    ├── test_local_benchmark.py           # Full loopback E2E multi-protocol & multi-language benchmark
    └── test_audit_remediation_suite.py   # 71-suite security, concurrency, FFI, Monorepo SAST/SCA, OCI/LDAP/WinRM/NetOS/OT-ICS/CIS/mTLS-Fleet/Web-RBAC & UI certification suite
```

---

## Installation (Ubuntu / Kali Linux / Parrot OS / Debian)

### Option 1: Official Signed APT Repository (`sudo apt install spectre`)

Register the official RSA-4096 signed SPECTRE APT repository once, then install or upgrade via `apt` on **Ubuntu (`22.04` / `24.04+`), Kali Linux (`kali-rolling`), Parrot OS (`5` / `6`), or Debian (`12+`)**:

```bash
sudo mkdir -p /usr/share/keyrings /etc/apt/sources.list.d && \
sudo curl -fsSL https://raw.githubusercontent.com/AmaQi701/spectre-recon/apt-repo/spectre-archive-keyring.gpg -o /usr/share/keyrings/spectre-archive-keyring.gpg && \
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/spectre-archive-keyring.gpg] https://raw.githubusercontent.com/AmaQi701/spectre-recon/apt-repo stable main" | sudo tee /etc/apt/sources.list.d/spectre.list > /dev/null && \
sudo apt update && sudo apt install -y spectre
```

Once registered, launching Desktop Studio or running headless CLI checks is a single command:

```bash
sudo apt install spectre
spectre              # Launch SPECTRE Desktop Studio (Offline WebKit2 + GTK3)
spectre-cli --doctor # Headless CLI & native kernel health check
```

### Option 2: Run Directly from Source

```bash
sudo apt update
sudo apt install -y python3 python3-gi python3-gi-cairo gir1.2-gtk-3.0 gir1.2-gdkpixbuf-2.0 gir1.2-webkit2-4.1 python3-yaml python3-cryptography g++ rustc golang-go libssl-dev ca-certificates openssh-client

git clone https://github.com/AmaQi701/spectre-recon.git
cd spectre-recon
./launch_apex.sh
```

### Option 3: Headless Server & CI/CD CLI Mode (`spectre_cli.py`)

```bash
# Verify Rust/Go/C++17 ABI v1000 kernels, UDS daemon, 2,295-NVT / 681-CPE catalogs, 101 socket protocols & 148k+ Notus LSC DB:
python3 spectre_cli.py --doctor
# Run live 1 MB polyglot native throughput micro-benchmark:
python3 spectre_cli.py --benchmark
# Start local read-only JSON-RPC 2.0 MCP server on stdio:
python3 spectre_cli.py --mcp-server
# Full headless enterprise scan with Scan Profile + CIS Level-2 Scoring + CI/CD QoD gate:
python3 spectre_cli.py --target example.org --profile enterprise_deep --mode full --cis-level 2 --fail-on high --min-qod 90
# Compare Attack-Surface & Vulnerability Drift vs Baseline Project #1:
python3 spectre_cli.py --target example.org --diff-project 1 --fail-on-drift
# Incremental CI/CD Pull-Request Differential SAST/SCA/IaC Gate (pure-Go .git + Rust 4-hop reverse-import graph):
python3 spectre_cli.py --source-path . --since-git-ref origin/main --fail-on high --min-qod 90
# Enroll mTLS 1.3 + Ed25519-pinned fleet sensor & launch Multi-User HTTPS Web-RBAC Control Plane:
python3 spectre_cli.py --enroll-agent srv-prod-01 --enroll-dir ./fleet-pki
python3 spectre_cli.py --serve-https 127.0.0.1:8443 --bootstrap-user secadmin:ChangeMe#2026!:Admin
# Fast offline artifact re-export (HTML v18.0.0 SVG, SARIF 2.1.0 codeFlows, CycloneDX 1.5 VEX, SPDX 2.3 SBOM, CIS L1/L2 & SLA Matrix):
python3 spectre_cli.py --export-project 1
```

### Option 4: Build `.deb` Package Locally

```bash
chmod +x build_deb.sh
./build_deb.sh
sudo apt install -y ./dist/spectre_18.0.0_amd64.deb
spectre
```

### Verification Suite

```bash
python3 tests/test_integrity_gate.py
python3 tests/test_local_benchmark.py
python3 tests/test_audit_remediation_suite.py
```

---

## Legal Disclaimer

This software is engineered strictly for **authorized defensive security assessments, enterprise AppSec/EASM auditing, SAST/SCA/IaC static analysis, and DevSecOps compliance verification**. Always obtain explicit written authorization (Rules of Engagement) before auditing any environment.

---

## Author

**AmaQi701** — Enterprise AppSec & Systems Security Engineer
