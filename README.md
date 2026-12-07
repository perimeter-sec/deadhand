<div align="center">

<img src="ui/apex-icon.svg" width="96" alt="SPECTRE" />

# SPECTRE

**Polyglot Application Security, External Attack Surface Management, Static Analysis & Compliance Engine**

[![CI](https://github.com/AmaQi701/spectre-recon/actions/workflows/ci.yml/badge.svg)](https://github.com/AmaQi701/spectre-recon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v11.0.0-0ea5e9)](https://github.com/AmaQi701/spectre-recon/releases)
[![Kernels](https://img.shields.io/badge/kernels-Rust%20%7C%20Go%20%7C%20C%2B%2B17%20(ABI%201000)-ef4444)](core/native/)
[![Platform](https://img.shields.io/badge/platform-Linux%20amd64%20(GTK3%20%2B%20CLI)-6366f1)](#installation-ubuntu--kali-linux--parrot-os--debian)
[![License](https://img.shields.io/badge/license-MIT-f59e0b)](LICENSE)

[Installation](#installation-ubuntu--kali-linux--parrot-os--debian) · [Architecture](#architecture) · [Subsystems](#subsystem-matrix) · [CLI Usage](#option-3-headless-server--cicd-cli-mode-spectre_clipy) · [Security Policy](SECURITY.md)

</div>

---

## Overview

**SPECTRE** (`spectre` / `spectre-cli`, **v11.0.0**) is an offline-capable Linux security engineering platform uniting External Attack Surface Management (EASM), non-destructive network and web posture verification, polyglot static analysis (SAST), software composition analysis (SCA/VEX), Infrastructure-as-Code (IaC) auditing, and multi-framework compliance reporting.

Over 76% of the codebase is implemented as compiled native kernels (**Rust**, **Go**, and **C++17**, `ABI v1000`) bridged to a concurrent **SQLite WAL** asset graph, an offline **WebKit2 + GTK3** desktop workstation, and a standalone headless CI/CD runner. Every active network check operates under strict RFC-1123/CIDR scope enforcement, dual-baseline Soft-200 jitter calibration, and fail-closed `SOCKS5h` / `HTTP CONNECT` proxy isolation without requiring external cloud API keys.

---

## Architecture

| Layer | Binary / Artifact | Responsibilities |
| :--- | :--- | :--- |
| **Rust Kernel** | `libspectre_rust_core.so` (`43` FFI exports) | Canonical finding ingest funnel, 6-language 2-pass cross-file inter-procedural SAST taint graph, 20-format lockfile parser & symbol-aware VEX reachability, JSON-AST Kubernetes/Helm/Compose/CI-CD/IaC auditor, 251-product CPE 2.3 SemVer & Debian/RPM Distro LSC engine, Kahn topological Wave DAG, 7-gate refuting triage, and multi-hop attack-graph chain synthesizer. |
| **Go Engine** | `spectre-intel-indexer` (`19/19` wire self-tests) | Standalone DNS/Wildcard/AXFR/X.509/ASN/VHost discovery, 2-phase port-agnostic TLS & protocol demultiplexer, HTTP/2 BFS crawler, clustered Web-Posture & NVT batch runner, stateful multi-step YAML NVT v2 runner, compiled binary/JAR/rootfs SCA cataloger, 4-role BOLA/AuthZ + singleflight token refresh + Next.js/tRPC/gRPC-Web verifier, 64-port TCP/UDP/AD/Kerberos socket verifier, loopback HTTP/TLS proxy (`127.0.0.1:8088`), and local stdio MCP server. |
| **C++17 Kernel** | `libspectre_accel.so` | Non-blocking Linux `epoll` TCP/CIDR prober, non-root UDP datagram prober, OpenSSL X.509/HMAC primitives (`OPENSSL_cleanse`), Modified Z-Score Chronos latency variance barrier, structural DOM/JSON Soft-200 skeleton hashing, and `.rodata` `O(log N)` Favicon MMH3 & NVT lookup tables. |
| **Control & UI** | `apex_gtk_app.py` / `spectre_cli.py` | Phase orchestration, per-thread read-only SQLite WAL connection pool, offline Threat-Intel B-Tree (`314k+` CVE/KEV/EPSS/OSV/OUI/PSL records, `402k+` MIT SecLists entries), OASIS SARIF 2.1.0 & CycloneDX 1.5 VEX exporters, and CSP-hardened WebKit2 + GTK3 desktop studio. |

---

## Subsystem Matrix

| Domain | Technical Specification |
| :--- | :--- |
| **Scope & Transport OPSEC** | RFC-1123 & Mozilla PSL apex isolation, IPv4/IPv6 CIDR matching, wire-level DNS-rebinding & cloud IMDS SSRF blocks, fail-closed `SOCKS5h` / `HTTP CONNECT` routing, and 6 scan profiles (`external_easm`, `passive_light`, `internal_lan`, `deep_web_dast`, `credentialed_compliance`, `enterprise_deep`). |
| **Network & Socket Verifiers** | 2-phase dynamic TLS/cleartext protocol demultiplexing across arbitrary ports plus **64** read-only TCP/UDP/TLS protocol verifiers (SSH KEXINIT, SMBv2/v3 signing, MS-ADTS LDAP RootDSE, Kerberos, NTLMSSP, Redis, Elastic, Kafka, MQTT, Databases, Docker/K8s, Ollama/vLLM/Qdrant/Ray/MCP). |
| **Declarative & YAML v2 NVTs** | **2,014** `key=regex` KB-gated rules (`250` core posture checks + `1,750` version-gated CISA KEV rules + `14` stateful multi-step YAML v2 plugins with cookie jars, regex/JSON/header extractors, and 5-segment SemVer comparators). |
| **Polyglot SAST & SourceMaps** | 2-pass cross-file inter-procedural source-to-sink taint analysis across **Python, JavaScript, TypeScript, Go, Java, PHP, and C#**, automatic `.js.map` unpacking, constant-time/sharp-edge cryptography checks, and fail-open configuration detection. |
| **Manifest, Binary & Container SCA** | **25** lockfile/manifest types (`npm`, `pnpm`, `yarn`, `bun`, `PyPI`, `uv`, `Poetry`, `Pipfile`, `Go`, `Maven`, `Gradle`, `Cargo`, `NuGet`, `Composer`, `Bundler`, `Pub`, `Mix`, `Swift`, `Conan`) plus compiled Go `.go.buildinfo`, Rust `.dep-v0`, Java `.jar`/uber-JAR, Distroless `dpkg/status.d`, and RHEL `rpmdb.sqlite` B-Tree inspection. |
| **Stateful AuthZ & BOLA Matrix** | 4-role differential capability matrix (`Admin`, `Role-A`, `Role-B`, `Guest`), singleflight OAuth2/JWT auto-refresh, Next.js Server Actions / tRPC / gRPC-Web authorization checks, and side-by-side LCS response diffing. |
| **Compliance & Remediation** | Deterministic read-only `curl`/`openssl` reproducer and code patch snippet per finding, `1-Click Verify Fix` re-testing, **SARIF 2.1.0**, **CycloneDX 1.5 VEX SBOM**, **JUnit XML**, EASM drift diffs, and **7 compliance mappings** (`OWASP Top 10:2021`, `OWASP API:2023`, `PCI-DSS v4.0`, `ISO/IEC 27001:2022`, `NIST CSF 2.0`, `SOC 2 TSC`, `MITRE ATT&CK v15`). |

---

## Project Structure

```text
spectre-recon/
├── apex_gtk_app.py               # Native Linux GTK3 + Offline WebKit2 Zinc-Obsidian Studio
├── spectre_cli.py                # Headless CI/CD CLI (--doctor, --benchmark, --export-project, --diff-project, --retriage)
├── launch_apex.sh                # Portable desktop launcher (WebKit2 DMABUF-safe GTK3 environment)
├── build_deb.sh                  # Debian (.deb) package builder (spectre_11.0.0_amd64.deb)
├── install_apt_repo.sh           # RSA-4096 signed APT repository bootstrap script
├── THIRD_PARTY_LICENSES.md       # SPDX-compliant open-data & public-domain provenance manifest
├── ui/
│   ├── studio_app.html           # Offline CSP-hardened WebKit2 Studio UI (Verify Fix, Role Diff, SVG Topology)
│   ├── gtk_dark.css              # Native GTK3 Zinc-Obsidian chrome stylesheet
│   └── apex-icon.svg             # SPECTRE vector desktop icon
├── plugins/                      # Stateful multi-step YAML v2 posture plugins executed by Go runner
│   └── *.yaml
├── config/
│   ├── nvt_catalog.json          # 250 core declarative enterprise, AI/LLM, Zero-Trust & DB NVT rules
│   ├── advisory_catalog.json     # 251-product CPE 2.3 & SemVer advisory data snapshot
│   ├── sca_catalog.json          # Offline polyglot SCA advisory catalog
│   ├── intel_signatures.json     # Favicon MMH3 & header/cookie technology signatures
│   └── tools_registry.yaml       # 49-tool external CLI & built-in engine registry
├── core/
│   ├── native/
│   │   ├── spectre_rust_core.rs          # Rust FFI kernel (ABI v1000, 43 exports: Ingest, Cross-File SAST, SCA VEX, IaC)
│   │   ├── rust_cpe_advisory_engine.rs   # Rust 251-product 6-signal CPE 2.3 & SemVer binary-search engine
│   │   ├── rust_kev_cve_part1..3.rs      # Rust .rodata CISA KEV & CVE O(log N) lookup shards
│   │   ├── spectre_intel_indexer.go      # Go concurrent engine (ABI v1000, 19/19 wire self-tests, MCP, SecLists)
│   │   ├── go_service_demux.go           # Go 2-phase port-agnostic dynamic TLS & protocol demultiplexer
│   │   ├── go_plugin_runner_v2.go        # Go stateful multi-step YAML NVT v2 runner
│   │   ├── go_socket_verifiers*.go       # Go 64-port active TCP/UDP/TLS/AD/Kerberos/NTLMSSP verifiers
│   │   ├── go_stateful_auth_engine.go    # Go 4-role BOLA, singleflight token refresh & Next.js/tRPC/gRPC-Web verifier
│   │   ├── go_live_http_proxy.go         # Go loopback HTTP/HTTPS MITM proxy (127.0.0.1:8088 + ECDSA P-256 CA)
│   │   ├── spectre_accel.cpp             # C++17 epoll, secret prefilter, structural hash & OpenSSL HMAC
│   │   └── spectre_nvt_part1..2.cpp      # C++17 .rodata Favicon MMH3 & NVT binary-search shards
│   ├── native_bridge.py          # Auto-scaling Rust/Go/C++17 FFI & stdin-JSON IPC bridge
│   ├── threat_intel_pack.py      # Offline SQLite WAL Threat-Intel builder (314k+ records, 402k+ SecLists)
│   ├── remediation_cookbook.py   # 1-Click safe curl/openssl reproducers & ready-to-apply fix patches
│   ├── compliance_exporter.py    # SARIF 2.1.0, CycloneDX 1.5 VEX, JUnit & 7-Framework (+MITRE v15) exporter
│   └── database.py               # Per-thread read-only SQLite WAL Asset Graph manager
├── agents/                       # 3-phase EASM, vulnerability posture & attack-graph orchestration
└── tests/
    ├── test_integrity_gate.py            # AST, schema, signature & deterministic runtime gate
    ├── test_local_benchmark.py           # Full loopback E2E multi-protocol & multi-language benchmark
    └── test_audit_remediation_suite.py   # 46-suite security, concurrency, FFI, SAST/SCA & UI regression suite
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
sudo apt install -y python3 python3-gi python3-gi-cairo gir1.2-gtk-3.0 gir1.2-gdkpixbuf-2.0 gir1.2-webkit2-4.1 python3-requests python3-yaml python3-dnspython python3-bs4 python3-cryptography g++ rustc golang-go libssl-dev nmap whois bind9-dnsutils curl ca-certificates

git clone https://github.com/AmaQi701/spectre-recon.git
cd spectre-recon
./launch_apex.sh
```

### Option 3: Headless Server & CI/CD CLI Mode (`spectre_cli.py`)

```bash
# Verify Rust/Go/C++17 ABI v1000 kernels, 2,014-NVT / 251-CPE catalogs, 64-port verifiers & Threat Intel DB:
python3 spectre_cli.py --doctor
# Run live 1 MB polyglot native throughput micro-benchmark:
python3 spectre_cli.py --benchmark
# Start local read-only JSON-RPC 2.0 MCP server on stdio:
python3 spectre_cli.py --mcp-server
# Full headless enterprise scan with Scan Profile + CI/CD QoD gate:
python3 spectre_cli.py --target example.org --profile enterprise_deep --mode full --fail-on high --min-qod 90
# Compare Attack-Surface & Vulnerability Drift vs Baseline Project #1:
python3 spectre_cli.py --target example.org --diff-project 1 --fail-on-drift
# Fast offline artifact re-export (HTML v11.0.0 SVG, SARIF 2.1.0, CycloneDX 1.5 VEX, 7-Framework Matrix):
python3 spectre_cli.py --export-project 1
```

### Option 4: Build `.deb` Package Locally

```bash
chmod +x build_deb.sh
./build_deb.sh
sudo apt install -y ./dist/spectre_11.0.0_amd64.deb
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
