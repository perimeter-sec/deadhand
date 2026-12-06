<div align="center">

<img src="ui/apex-icon.svg" width="105" alt="SPECTRE Logo" />

# SPECTRE (`spectre` / `spectre-recon`) v10.1.0

**Polyglot Rust + Go + C++17 + Python Enterprise AppSec, EASM & Compliance Workstation (`>76%` Compiled Native Systems Code, `ABI v1000`, `43` Rust FFI Exports, `19/19` Go Wire Self-Tests) — Offline WebKit2 + GTK3 Zinc-Obsidian Desktop Studio (`1-Click Verify Fix`, `Side-by-Side Role Diff` & Loopback `:8088` Live Proxy), `2,014` Declarative & Stateful Multi-Step YAML v2 NVTs, `251` NIST CPE 2.3 Products, `64` Active Socket Verifiers + 2-Phase Port-Agnostic TLS/Service Demux, `314k+` Offline Threat-Intel B-Tree, `402,249` MIT SecLists Entries, `25-Manifest` + Binary/Container SCA VEX, `6-Language` Cross-File Inter-Procedural SAST & `7-Framework` Compliance Platform**

[![Platform](https://img.shields.io/badge/Platform-Ubuntu%20%7C%20Kali%20%7C%20Debian-0ea5e9?style=for-the-badge&logo=linux)](https://github.com/AmaQi701/spectre-recon)
[![Engine](https://img.shields.io/badge/Native%20Code-Rust%20%2B%20Go%20%2B%20C%2B%2B17%20(%3E76%25)-ef4444?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![AI_Security](https://img.shields.io/badge/AI%20%26%20MCP%20Audit-Ollama%20%7C%20vLLM%20%7C%20Qdrant%20%7C%20MCP-8b5cf6?style=for-the-badge)](https://github.com/AmaQi701/spectre-recon)
[![GUI](https://img.shields.io/badge/Desktop%20Studio-Offline%20WebKit2%20%2B%20GTK3-6366f1?style=for-the-badge&logo=gnome)](https://gtk.org/)
[![License](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](LICENSE)

</div>

---

## Why SPECTRE v10.1.0 Over Legacy Scanners?

| Capability | **SPECTRE v10.1.0 (OSS)** | Nessus Pro | OpenVAS / Greenbone | Nuclei | Trivy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **100% Free & Open-Source** | **Yes (MIT)** | Paid Commercial | Yes | Yes | Yes |
| **Polyglot Rust + Go + C++17 Native Kernels (`>76%`)** | **Yes (`ABI v1000`, `43` FFI, `19/19` Self-Tests)** | Proprietary C/NASL | C / Rust / NASL | Go | Go |
| **AI/LLM, RAG Vector DB & MCP `tools/list` Audit** | **Built-in (`Ollama/vLLM/Qdrant/Chroma/Ray/MCP`)** | Partial | No | Community YAML | No |
| **Read-Only Socket Verifiers + Port-Agnostic Demux** | **64 Protocols + 2-Phase TLS/Service Demux** | Yes | Yes | Limited TCP | No |
| **KB-Gated Declarative & Stateful YAML v2 NVTs** | **2,014 Rules (`250 Core + 1,750 KEV + 14 YAML v2`)** | NASL Only | NASL Only | YAML | No |
| **Offline Threat-Intel B-Tree + MIT SecLists Pack** | **314,516 Records (`314,291+` Base) + 402,249 Wordlists** | Proprietary Feed | Community Feed | Separate | Separate |
| **6-Language 2-Pass Cross-File Inter-Procedural SAST** | **Py / JS / TS / Go / Java / PHP / C#** | No | No | No | No |
| **SourceMap (`.js.map`) Unpack -> White-Box SAST** | **Automatic** | No | No | No | No |
| **Polyglot Lockfile + Binary/Container SCA + VEX** | **25 Manifests (`20-Format` Rust) + `.go.buildinfo` / `.dep-v0` / `.jar` / `dpkg` / `rpmdb.sqlite`** | Basic | No | No | Yes |
| **Cloud/IaC & Agentic CI/CD JSON-AST Posture** | **Dockerfile, K8s, Helm, TF, Nginx, GHA/GitLab** | Compliance Only | No | Partial | Yes |
| **4-Role BOLA/AuthZ + Singleflight Token Refresh** | **Admin / Role-A / Role-B / Guest + Next.js/tRPC/gRPC-Web** | No | No | Manual | No |
| **1-Click Verify Fix + Side-by-Side Role Diff + Patch** | **Every Finding (`curl` Reproducer + Code Patch)** | No | No | curl Only | No |
| **Interactive Kill-Chain + 7 Compliance Frameworks** | **OWASP / API / PCI v4 / ISO / NIST CSF 2 / SOC 2 / MITRE v15** | Paid Add-on | Basic | Paid Cloud | Partial |
| **Offline WebKit2 + GTK3 Desktop Studio + CI CLI** | **Both Included (`:8088` Live Proxy + `6` Scan Profiles)** | Web UI | Web UI | CLI Only | CLI Only |

---

## Overview

**SPECTRE (`spectre` / `spectre-recon`)** is an enterprise Linux **Defensive Application Security, External Attack Surface Management (EASM), SAST/SCA/IaC Static Analysis, and Multi-Framework Compliance Platform** built for AppSec teams, DevSecOps pipelines, and authorized security auditors.

Instead of chaining brittle shell scripts or cloud-dependent wrappers, **SPECTRE v10.1.0** unifies three compiled native security kernels (**Rust `libspectre_rust_core.so`**, **Go `spectre-intel-indexer`**, and **C++17 `libspectre_accel.so`** — `>76%` native systems code, `ABI v1000`), a concurrent **SQLite WAL Asset Graph**, a deterministic **Knowledge-Base (`ScanContextKB`) Wave DAG Orchestrator**, **Dual-Baseline Soft-200 Jitter Calibration**, and an offline **WebKit2 + GTK3 Zinc-Obsidian Desktop Studio** alongside a standalone **CI/CD CLI**.

---

## Core Architecture

### 1. Strict Scope, Proxy OPSEC & 6 Scan Profiles (`core/scope_guard.py`, `core/models.py`)
- RFC-1123 hostname validation, Mozilla PSL multi-level apex resolution, IPv4/IPv6 CIDR matching, explicit Out-of-Scope blocking, wire-level DNS-rebinding/IMDS SSRF isolation, fail-closed `SOCKS5h` / `HTTP CONNECT` proxy routing, and **6 Scan Profiles** (`external_easm`, `passive_light`, `internal_lan`, `deep_web_dast`, `credentialed_compliance`, `enterprise_deep`).

### 2. Phase 1 — Native-Accelerated Multi-Stage EASM & Recon (`agents/recon_agent.py`)
- **DNS, TLS & Passive OSINT (`recon_stage12_native.py`, `go_osint_pivot_graph.go`):** Certificate Transparency, wildcard DNS pre-filtering, RFC-5936 AXFR checks, recursive SPF/DMARC/CAA evaluation, ASN/BGP correlation, and 49-tool arsenal orchestration.
- **2-Phase Port-Agnostic TLS/Service Demux & Surface Probing (`go_service_demux.go`, `go_recon_http_prober.go`):** C++17 `epoll` pre-flight, dynamic TLS vs cleartext protocol demultiplexing on arbitrary ports, HTTP/2 BFS crawling, Dual-Baseline Soft-200 & WAF detection, and non-root UDP checks (`53`, `123`, `161`, `500`, `1900`, `5353`).
- **SPA, SourceMap & Modern RPC Extraction (`rust_html_surface_lexer.rs`, `origin_and_spa.py`):** Zero-copy Rust HTML5/JS/SourceMap lexing, hex/unicode/Base64 string deobfuscation, Next.js RSC / tRPC / gRPC-Web / GraphQL route & DTO extraction, and Headless V8 DOM route discovery.

### 3. Phase 2 — Polyglot Rust / Go / C++17 (`ABI v1000`) & KB-Gated Posture Verification (`agents/vuln_agent.py`)
- **Compiled Native Kernels (`core/native/`, `core/native_bridge.py`):**
  - **Rust (`libspectre_rust_core.so`, `43` FFI exports):** Single Canonical Finding Ingest Funnel, 6-Language 2-Pass Cross-File Inter-Procedural SAST & Sharp-Edges, 20-Format Lockfile Parser & Call-Site Symbol-Aware SCA VEX, JSON-AST Kubernetes / Compose / Helm / GitHub Actions / GitLab CI / Terraform / Dockerfile / Nginx Auditor, 6-Signal `251`-Product CPE 2.3 Consolidator, Debian/RPM Distro LSC Comparator, Kahn Wave DAG, 7-Gate Refuting Triage, and Multi-Hop Attack-Graph Scorer & Chain Synthesizer.
  - **Go (`spectre-intel-indexer`, `19/19` wire self-tests):** 2-Phase Port-Agnostic TLS/Service Demux (`-classify-sockets`), Stateful Multi-Step YAML NVT v2 Engine (`go_plugin_runner_v2.go`), Clustered Web-Posture & Request-Clustered NVT Batch (`-run-web-posture-batch`, `-run-nvt-batch`), Compiled Binary & Container Rootfs SCA (`-scan-artifact-sca`), 4-Role BOLA/AuthZ + Singleflight OAuth2/JWT Refresh + Next.js/tRPC/gRPC-Web Verifier (`-verify-bola-live`), 64-Port Active Socket & AD/Kerberos/NTLMSSP Verifier, Loopback Live HTTP/MITM Proxy (`127.0.0.1:8088`), and JSON-RPC 2.0 MCP Server.
  - **C++17 (`libspectre_accel.so`):** Hardened Linux `epoll` TCP/CIDR prober, OpenSSL X.509/HMAC (`OPENSSL_cleanse`), Modified Z-Score Chronos Jitter Barrier, `spectre_structural_hash`, and `O(log N)` `.rodata` Favicon MMH3 & NVT binary-search tables.
- **`2,014` Declarative & Stateful Multi-Step YAML v2 NVTs (`core/nvt_declarative_engine.py`, `plugins/*.yaml`):** `250` Core Enterprise Rules + `1,750` `key=regex` KB-gated CISA KEV Rules + `14` Stateful Multi-Step YAML v2 plugins with per-origin cookie jar, typed regex/JSON/header extractors, and SemVer range comparators.
- **`25-Manifest` + Binary/Container SCA & `314k+` Offline Threat-Intel Pack (`core/sca_engine.py`, `core/threat_intel_pack.py`):** `25` supported manifest/lockfile filenames (`20-format` Rust parser across npm/pnpm/yarn/bun, PyPI/uv/Poetry/Pipfile, Go, Maven/Gradle, Cargo, NuGet, Packagist, RubyGems, Pub, Mix, Swift, Conan) plus compiled Go `.go.buildinfo`, Rust `.dep-v0`, Java `.jar`/Spring Boot uber-JARs, Distroless `dpkg/status.d/*`, and RHEL9 `rpmdb.sqlite` B-Tree inspection backed by `314,516` (`314,291+`) offline CVE/KEV/EPSS/OSV/OUI/PSL records and `402,249` MIT SecLists entries.
- **`6-Language` Cross-File SAST & `4-Role` BOLA/AuthZ Matrix (`core/sast_ast_engine.py`, `agents/schema_and_iam.py`):** 2-pass cross-file inter-procedural source-to-sink taint tracking across `Python`, `JS`, `TS`, `Go`, `Java`, `PHP`, and `C#`, plus `Admin / Role-A / Role-B / Guest` differential capability verification.

### 4. Phase 3 — Desktop Studio Re-Verification, Attack-Graph Chaining & 7-Framework Compliance (`apex_gtk_app.py`, `ui/studio_app.html`, `core/compliance_exporter.py`)
- **Offline WebKit2 + GTK3 Zinc-Obsidian Desktop Studio:** `1-Click Verify Fix` read-only remediation re-verification across HTTP, Socket, YAML v2, SAST, and Binary/Lockfile SCA findings, `Side-by-Side Role Diff` LCS viewer, `1-Click Copy Patch`, Interactive SVG Topology, and built-in `:8088` Live Proxy.
- **Automated DevSecOps Exports:** OASIS **SARIF 2.1.0**, **CycloneDX 1.5 VEX SBOM**, **JUnit XML**, Continuous **EASM Attack-Surface Drift**, and **7-Framework Compliance** (`OWASP Top 10:2021`, `OWASP API:2023`, `PCI-DSS v4.0`, `ISO/IEC 27001:2022`, `NIST CSF 2.0`, `AICPA SOC 2 TSC`, `MITRE ATT&CK Enterprise v15`).

---

## Project Structure

```text
spectre-recon/
├── apex_gtk_app.py               # Native Linux GTK3 + Offline WebKit2 Zinc-Obsidian Studio
├── spectre_cli.py                # Headless CI/CD CLI (--doctor, --benchmark, --export-project, --diff-project, --retriage)
├── launch_apex.sh                # Portable desktop launcher (WebKit2 DMABUF-safe GTK3 environment)
├── build_deb.sh                  # Debian (.deb) package builder (spectre_10.1.0_amd64.deb)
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
├── agents/                       # Autonomous 3-phase EASM, Vulnerability Posture & Attack-Graph agents
└── tests/
    ├── test_integrity_gate.py            # AST, schema, signature & deterministic runtime gate
    ├── test_local_benchmark.py           # Full loopback E2E multi-protocol & multi-language benchmark
    └── test_audit_remediation_suite.py   # 43-suite P0-P3 security, concurrency, FFI, SAST/SCA & UI regression suite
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
# Fast offline artifact re-export (HTML v10.1.0 SVG, SARIF 2.1.0, CycloneDX 1.5 VEX, 7-Framework Matrix):
python3 spectre_cli.py --export-project 1
```

### Option 4: Build `.deb` Package Locally

```bash
chmod +x build_deb.sh
./build_deb.sh
sudo apt install -y ./dist/spectre_10.1.0_amd64.deb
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
