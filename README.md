<div align="center">

<img src="ui/spectre-icon.svg" width="88" alt="SPECTRE" />

# SPECTRE

**Zero-False-Positive Polyglot AppSec, Stateful 4-Role BOLA, Extraction-Free Container LSC & 101-Protocol Posture Engine**

[![CI](https://github.com/AmaQi701/spectre-recon/actions/workflows/ci.yml/badge.svg)](https://github.com/AmaQi701/spectre-recon/actions/workflows/ci.yml)
[![Plugin Lint](https://github.com/AmaQi701/spectre-recon/actions/workflows/plugin-lint.yml/badge.svg)](https://github.com/AmaQi701/spectre-recon/actions/workflows/plugin-lint.yml)
[![Release](https://img.shields.io/badge/release-v24.3.0-0ea5e9)](https://github.com/AmaQi701/spectre-recon/releases)
[![Kernels](https://img.shields.io/badge/kernels-Rust%20%7C%20Go%20%7C%20C%2B%2B17%20(ABI%201000)-ef4444)](docs/ARCHITECTURE.md)
[![OS](https://img.shields.io/badge/OS-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Docker-6366f1)](#10-second-zero-root-quickstart)
[![License](https://img.shields.io/badge/license-MIT-f59e0b)](LICENSE)

[Quickstart](#10-second-zero-root-quickstart) · [Why SPECTRE](#three-focused-wedges) · [Benchmarks](docs/BENCHMARKS.md) · [Plugin SDK](docs/PLUGIN_SDK.md) · [SAST Engine](docs/SAST_ARCHITECTURE.md) · [Architecture](docs/ARCHITECTURE.md) · [CLI Reference](docs/CLI_REFERENCE.md)

<img src="docs/assets/spectre-cli-quickstart.svg" width="860" alt="SPECTRE CLI Quickstart" />

</div>

## Three Focused Wedges

SPECTRE (`spectre` / `spectre-cli`, **v24.3.0**) is an offline-capable defensive security verifier written in **Rust, Go, C++17, and Python** (`0` external CLI scanner wrappers, `env PATH=""` ready). Instead of flooding teams with unverified banner guesses or Soft-200 SPA noise, SPECTRE focuses on three concrete verification problems:

1. **Stateful 4-Role API BOLA & Dual-Baseline Posture Verification:** Replays authenticated API traffic across `Admin`, `Role-A`, `Role-B`, and `Guest` principals with singleflight OAuth2/JWT refresh and structural DOM/JSON Soft-200 calibration (`0.0%` false-positive rate across SPA catch-all decoys).
2. **Zero-Extraction OCI Container LSC & 101-Protocol Wire Auditing:** Streams `oci://` archives and `oci-registry://` layers (`gzip`/`zstd`, whiteouts, Debian/Ubuntu/Alpine/RHEL9 `Notus` LSC) in memory with `0 MB` disk extraction, alongside `101` read-only TCP/UDP protocol verifiers (`TLS 1.0-1.3`, `SSHv2`, `SMBv2/3`, `LDAPv3`, `S7comm`, `OPC-UA`, `DNP3`, `Modbus`, `Redis`, `Kafka`, `Ollama/vLLM/MCP`).
3. **Air-Gapped 6-Language AST/CFG/SSA SAST & Call-Site Symbol VEX:** Traces 4-hop cross-file taint flows across TypeScript/JS, Python, Go, Java, PHP, and C# with generic type normalization, SSA reassignment kills, early-return dominator guard suppression, `--since-git-ref` differential PR gating, and call-site CycloneDX 1.5 VEX reachability.

| Studio Findings & QoD Triage | 4-Role BOLA Cross-Tenant Diff | Correlated Attack-Graph Chains |
| :---: | :---: | :---: |
| <img src="docs/assets/studio-overview.png" width="280" alt="SPECTRE Studio Overview" /> | <img src="docs/assets/studio-bola-diff.png" width="280" alt="SPECTRE 4-Role BOLA Diff" /> | <img src="docs/assets/studio-attack-graph.png" width="280" alt="SPECTRE Attack Graph" /> |

## 10-Second Zero-Root Quickstart

### 1. Docker / OCI Container (Linux, macOS, Windows — Zero Dependencies)

```bash
docker run --rm ghcr.io/amaqi701/spectre-recon:24.3.0 --doctor
docker run --rm -v "$PWD:/src:ro" ghcr.io/amaqi701/spectre-recon:24.3.0 --source-path /src --fail-on high --min-qod 90
```

### 2. Rootless User-Space Install or Homebrew (`~/.local/bin`, No `sudo`)

```bash
# macOS (Apple Silicon / Intel) & Linuxbrew:
brew install AmaQi701/tap/spectre && spectre --doctor

# Rootless user-space install from source or prebuilt tarball into ~/.local:
git clone https://github.com/AmaQi701/spectre-recon.git && cd spectre-recon
./install.sh --prefix "$HOME/.local"
spectre --doctor
```

### 3. Universal Browser Studio (`--ui`) or Native Linux GTK3 Studio

```bash
# Cross-platform loopback Browser Studio (Linux, macOS, Windows, WSL2 — no GTK3 required):
python3 spectre_cli.py --ui

# Native Linux WebKit2 + GTK3 Desktop Studio:
python3 spectre_studio.py
```

<details>
<summary><strong>Signed Debian / Ubuntu / Kali Linux / Parrot OS APT Repository (Optional System Install)</strong></summary>

```bash
TMP_KEY="$(mktemp)" && \
curl -fsSL https://raw.githubusercontent.com/AmaQi701/spectre-recon/apt-repo/spectre-archive-keyring.gpg -o "${TMP_KEY}" && \
test "$(gpg --batch --with-colons --import-options show-only --import "${TMP_KEY}" 2>/dev/null | awk -F: '/^pub:/ {p++} /^fpr:/ {f=$10; fc++} END {if (p==1 && fc==1) print f}')" = "857C548B09816E8F5805738FEB5AECA2606308DF" && \
sudo install -d -m 0755 /usr/share/keyrings /etc/apt/sources.list.d && \
sudo install -m 0644 "${TMP_KEY}" /usr/share/keyrings/spectre-archive-keyring.gpg && \
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/spectre-archive-keyring.gpg] https://raw.githubusercontent.com/AmaQi701/spectre-recon/apt-repo stable main" | sudo tee /etc/apt/sources.list.d/spectre.list > /dev/null && \
sudo apt update && sudo apt install -y spectre
```

</details>

## Core Workflows

```bash
# Differential Pull-Request SAST + Call-Site VEX + IaC CI Gate (SARIF 2.1.0 codeFlows):
python3 spectre_cli.py --source-path . --since-git-ref origin/main --fail-on high --min-qod 90

# Authorized External/Internal Posture Audit + CIS Level-2 Benchmark Scoring:
python3 spectre_cli.py --target example.org --profile enterprise_deep --cis-level 2 --fail-on high

# Extraction-Free OCI Container LSC & Declarative CIS/DISA STIG Evaluation:
python3 spectre_cli.py --target oci://./app-image.tar --mode full
python3 spectre_cli.py --audit-benchmark linux_os:/etc/ssh/sshd_config

# Author, Fuzz Against 5 Soft-200 Decoy Personas & Wire-Debug Open YAML v2 Plugins:
python3 spectre_cli.py --new-plugin CVE-2026-1001 --plugin-out plugins/custom_check.yaml
python3 spectre_cli.py --validate-plugin plugins/custom_check.yaml
python3 spectre_cli.py --test-plugin plugins/custom_check.yaml --target https://staging.example.org --debug-wire
```

## Engineering Comparison & Honest Trade-Offs

| Capability | SPECTRE (`v24.3.0`) | ProjectDiscovery Nuclei | Aqua Trivy | Semgrep OSS |
| :--- | :--- | :--- | :--- | :--- |
| **Soft-200 SPA Decoy Calibration** | Built-in Dual-Baseline + Structural Skeleton Hash | Manual template `negative-words` | N/A | N/A |
| **Stateful 4-Role API BOLA Diffing** | Native `Admin/Role-A/Role-B/Guest` + LCS Diff | Single-session HTTP templates | N/A | N/A |
| **Container Image LSC Auditing** | Zero-extraction streaming `tar`/`zstd` (`< 150 MB` RSS) | N/A | Layer cache extraction | N/A |
| **Cross-File SAST & Call-Site VEX** | 4-Hop 6-Lang AST/CFG/SSA + Symbol VEX (`100%` offline) | N/A | Lockfile SCA (no cross-file SAST) | 30+ langs (Pro required for cross-file) |
| **Community Template Volume** | `2,355` curated high-QoD rules + Open YAML v2 SDK | `9,000+` community YAML templates | Comprehensive OS/lang DB | `3,000+` AST pattern rules |

Need `9,000+` community recon templates or `30+` language SAST grammars (`Rust`/`Swift`/`Kotlin`)? Pair **Nuclei** or **Semgrep** alongside SPECTRE — see [Benchmarks & Known Limitations](docs/BENCHMARKS.md) for measured precision, recall, RSS, and honest boundaries.

## Documentation & Community

- **[Architecture & Native ABI v1000](docs/ARCHITECTURE.md)** — Rust (`53` FFI exports), Go (`55/55` wire self-tests), C++17 (`SpectrePoller`), and SQLite WAL schema.
- **[SAST AST/CFG/SSA Design](docs/SAST_ARCHITECTURE.md)** — 6-language taint propagation, dominator guards, and soundness trade-offs.
- **[Open YAML v2 Plugin SDK](docs/PLUGIN_SDK.md)** — JSON Schemas (`schemas/`), OASIS CSAF 2.0 generator, and Soft-200 decoy fuzzer.
- **[CLI & Control-Plane Reference](docs/CLI_REFERENCE.md)** · **[Reproducible Benchmarks](docs/BENCHMARKS.md)** · **[Changelog](CHANGELOG.md)** · **[Contributing](CONTRIBUTING.md)** · **[Security Policy](SECURITY.md)**

## Legal Disclaimer

Engineered strictly for **authorized defensive security assessments, AppSec/EASM posture verification, SAST/SCA/IaC static analysis, and DevSecOps compliance auditing**. Obtain explicit written authorization before auditing any target.
