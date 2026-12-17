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

<img src="docs/assets/spectre-live-demo.gif" width="860" alt="SPECTRE Live CLI, Container LSC, 4-Role BOLA & Studio Demo" />

</div>

## Three Focused Wedges

SPECTRE (`spectre` / `spectre-core` / `spectre-cli`, **v24.3.0**) is an offline-capable defensive security verifier written in **Rust, Go, C++17, and Python** (`0` external CLI scanner wrappers, `env PATH=""` ready, `635,931`-row Threat-Intel SQLite B-Tree, `5,833` verified high-QoD checks). Instead of flooding teams with unverified banner guesses or Soft-200 SPA noise, SPECTRE focuses on three concrete verification problems:

1. **Stateful 4-Role API BOLA & Dual-Baseline Posture Verification:** Replays authenticated API traffic across `Admin`, `Role-A`, `Role-B`, and `Guest` principals (including nested JSON entity envelopes & REST slug collections, verified live on **OWASP Juice Shop** & **OWASP VAmPI** JWT endpoints: `4/4` TP, `0/6` FP) with singleflight OAuth2/JWT refresh and structural Soft-200 calibration (`0.0%` FP across 5 Soft-200 decoy personas).
2. **Zero-Extraction, Zero-Compiler OCI Container LSC & 101-Protocol Wire Auditing:** Standalone `CGO_ENABLED=0` static Go binary (`spectre-core`) reads `intel/spectre_intel.db` (`SQLite format 3` B-Tree pages via pure-Go `io.ReaderAt` `O(log N)` index seeks), updates feeds without compilers via `spectre-core sync-db`, exports OASIS **SARIF 2.1.0** (`--sarif`) & **CycloneDX 1.5 SBOM+VEX** (`--sbom`), and streams `oci://` archives & registries across `330,729` Notus/Canonical-OVAL distro advisories (**`37/37` `100%` Ubuntu 22.04 fixed-CVE parity with Aqua Trivy** in `< 30 MB` RSS and `0 MB` temp disk) alongside `101` read-only TCP/UDP protocol verifiers.
3. **Air-Gapped 8-Grammar `tree-sitter 0.25` CST/CFG/`CfgPhiNode`-SSA + DFA SAST & `170` Open YAML Plugins:** Parses TypeScript, TSX, JavaScript, Python, Go, Java, PHP, and C# into concrete syntax trees with constant-folding dead-branch pruning, key/index-sensitive container taint, CHA helper summaries, and `115` open `plugins/sast/*.yaml` rules — achieving **`99.15%` Precision (`FPR = 0.53%`, `Youden = +57.42%` in `6.1 s` vs Semgrep OSS `+46.54%`, `FPR = 41.66%` in `44.2 s`) on Official OWASP BenchmarkJava v1.2 (`2,740` cases)**, **`+54.49%` Youden (`15.1x` faster than Semgrep OSS `+14.17%`) on OWASP BenchmarkPython v0.1 (`1,230` cases)**, and **`0` `QoD >= 80%` SAST false positives across `21` production open-source repositories (`300k+` GitHub stars)**.

| Studio Findings & QoD Triage | 4-Role BOLA Cross-Tenant Diff | Correlated Attack-Graph Chains |
| :---: | :---: | :---: |
| <img src="docs/assets/studio-overview.png" width="280" alt="SPECTRE Studio Overview" /> | <img src="docs/assets/studio-bola-diff.png" width="280" alt="SPECTRE 4-Role BOLA Diff" /> | <img src="docs/assets/studio-attack-graph.png" width="280" alt="SPECTRE Attack Graph" /> |

## 10-Second Zero-Root Quickstart

### 1. Precompiled Binary + Threat-Intel DB Install (Zero Compilers, Zero Root)

```bash
# Install precompiled release binaries + verified 635k-row spectre_intel.db into ~/.local (no gcc/cargo/go needed):
curl -fsSL https://raw.githubusercontent.com/AmaQi701/spectre-recon/main/install.sh | bash -s -- --from-release --prefix "$HOME/.local"
spectre-core doctor
spectre-core sync-db
spectre-core oci ./app-image.tar --sarif container.sarif --sbom container.cdx.json
```

### 2. Docker / OCI Container or Homebrew (Linux, macOS, Windows)

```bash
docker run --rm ghcr.io/amaqi701/spectre-recon:24.3.0 --doctor
docker run --rm -v "$PWD:/src:ro" ghcr.io/amaqi701/spectre-recon:24.3.0 --source-path /src --fail-on high --min-qod 90

# macOS (Apple Silicon / Intel) & Linuxbrew:
brew install AmaQi701/tap/spectre && spectre --doctor
```

### 3. Universal Browser Studio (`--ui`) or Native Linux GTK3 Studio

```bash
# Cross-platform loopback Browser Studio (Linux, macOS, Windows, WSL2 — no GTK3 required):
python3 spectre_studio.py --browser

# Native Linux WebKit2 + GTK3 Desktop Studio (auto-falls back to --ui on headless systems):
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
# Differential Pull-Request SAST (8-Grammar tree-sitter + plugins/sast/*.yaml) + Call-Site VEX Gate:
python3 spectre_cli.py --source-path . --since-git-ref origin/main --fail-on high --min-qod 90

# Standalone Go Zero-Python BOLA & Posture Verification with SARIF 2.1.0 Export:
spectre-core bola --url https://api.staging.example.org/v1/orgs/101/invoices \
  --auth-a "Authorization: Bearer $JWT_A" --auth-b "Authorization: Bearer $JWT_B" --sarif bola.sarif

# Validate All 55 HTTP/NVT v2 Plugins (5 Soft-200 Decoys) & 115 Open YAML tree-sitter SAST Rules (170 Total):
python3 spectre_cli.py --validate-plugin plugins
```

## Engineering Comparison & Honest Trade-Offs

| Capability | SPECTRE (`v24.3.0`) | ProjectDiscovery Nuclei | Aqua Trivy | Semgrep OSS |
| :--- | :--- | :--- | :--- | :--- |
| **Soft-200 SPA Decoy Calibration** | Dual-Baseline + Skeleton Hash (`0` FP across 5 decoys) | Manual template `negative-words` | N/A | N/A |
| **Stateful 4-Role API BOLA Diffing** | Live JWT `Admin/Role-A/Role-B/Guest` (`4/4` TP, `0/6` FP) | Single-session HTTP templates | N/A | N/A |
| **Container Image LSC Auditing** | `CGO=0` streaming `tar`/`zstd` (`37/37` Ubuntu 22.04 CVEs, `~27 MB` RSS, `0 MB` disk) | N/A | Broadest OS/lang DB (`~700 MB` DB + layer cache) | N/A |
| **Cross-File SAST & Dominator CFG** | 8-Grammar `tree-sitter 0.25` + DFA (`OWASP Java 2,740`: `+57.4%` J, `0.53%` FPR; `Python 1,230`: `+54.5%` J; `21` OSS repos: `0` FP) | N/A | Lockfile SCA (no cross-file SAST) | `30+` langs (`OWASP Java`: `+46.5%` J, `41.7%` FPR; `Python`: `+14.2%` J; Pro for cross-file) |
| **Threat-Intel & Rule Volume** | `5,833` checks + `170` open YAML plugins (`55` HTTP + `115` SAST) + `635,931` Threat-Intel B-Tree rows | `9,000+` community YAML templates | Comprehensive live OS/lang DB | `3,000+` AST pattern rules |

Need `9,000+` community recon templates, Chainguard/Wolfi/Amazon-Linux OS advisory feeds, or `30+` language SAST grammars (`Rust`/`Swift`/`Kotlin`)? Pair **Nuclei**, **Trivy**, or **Semgrep** alongside SPECTRE — see [Head-to-Head Benchmarks & Real OSS Battle-Tests](docs/BENCHMARKS.md) for un-inflated Docker measurements, image `sha256` digests, and honest trade-offs.

## Documentation & Community

- **[Architecture & Native ABI v1000](docs/ARCHITECTURE.md)** — Rust (`54` FFI exports + `8` `tree-sitter` grammar ABIs), Go (`56/56` wire self-tests, `CGO=0`), C++17 (`SpectrePoller`), and SQLite WAL schema.
- **[SAST `tree-sitter` CST/CFG/Phi-SSA Design](docs/SAST_ARCHITECTURE.md)** — 8-grammar CST lowering, `CfgPhiNode` SSA, `try/catch` & early-return dominator guards, Tarjan SCC, and soundness boundaries.
- **[Open YAML HTTP & `tree-sitter` SAST Plugin SDK](docs/PLUGIN_SDK.md)** — JSON Schemas (`schemas/`), `plugins/sast/*.yaml` rule authoring, OASIS CSAF 2.0 generator, and decoy fuzzers.
- **[CLI & Control-Plane Reference](docs/CLI_REFERENCE.md)** · **[Reproducible Benchmarks](docs/BENCHMARKS.md)** · **[Changelog](CHANGELOG.md)** · **[Contributing](CONTRIBUTING.md)** · **[Security Policy](SECURITY.md)**

## Legal Disclaimer

Engineered strictly for **authorized defensive security assessments, AppSec/EASM posture verification, SAST/SCA/IaC static analysis, and DevSecOps compliance auditing**. Obtain explicit written authorization before auditing any target.
