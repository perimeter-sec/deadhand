<div align="center">

<img src="ui/deadhand-icon.svg" width="88" alt="DEADHAND" />

# DEADHAND

**Zero-False-Positive Unified 6-Layer Exposure Platform: 12-OS & 3rd-Party LSC, Cloud CSPM, Stateful API BOLA, 12-Language SAST & 127-Protocol Posture Engine**

[![CI](https://github.com/perimeter-sec/deadhand/actions/workflows/ci.yml/badge.svg)](https://github.com/perimeter-sec/deadhand/actions/workflows/ci.yml)
[![Plugin Lint](https://github.com/perimeter-sec/deadhand/actions/workflows/plugin-lint.yml/badge.svg)](https://github.com/perimeter-sec/deadhand/actions/workflows/plugin-lint.yml)
[![Release](https://img.shields.io/badge/release-v0.1.0-0ea5e9)](https://github.com/perimeter-sec/deadhand/releases)
[![Kernels](https://img.shields.io/badge/kernels-Rust%20%7C%20Go%20%7C%20C%2B%2B17%20(ABI%201000)-ef4444)](docs/ARCHITECTURE.md)
[![OS](https://img.shields.io/badge/OS-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Docker-6366f1)](#10-second-zero-root-quickstart)
[![License](https://img.shields.io/badge/license-MIT-f59e0b)](LICENSE)

[Quickstart](#10-second-zero-root-quickstart) · [Why DEADHAND](#three-focused-wedges) · [Benchmarks](docs/BENCHMARKS.md) · [Plugin SDK](docs/PLUGIN_SDK.md) · [SAST Engine](docs/SAST_ARCHITECTURE.md) · [Architecture](docs/ARCHITECTURE.md) · [CLI Reference](docs/CLI_REFERENCE.md)

<img src="docs/assets/deadhand-live-demo.gif" width="860" alt="DEADHAND Live CLI, Container LSC, 4-Role BOLA & Studio Demo" />

</div>

## Three Focused Wedges

DEADHAND (`deadhand` / `deadhand-core` / `deadhand-cli`, **v0.1.0**) is an offline-capable defensive security verifier written in **Rust, Go, C++17, and Python** (`0` external CLI scanner wrappers, `env PATH=""` ready, `641,681`-row Threat-Intel SQLite B-Tree, `5,858` verified high-QoD checks, official FIRST **CVSS v4.0** scoring, and dual SQLite WAL / pure-Go **PostgreSQL v3 HA** storage). Run `deadhand audit <target | --manifest deadhand.yaml>` to pass an entire stack through all 6 defensive verification layers:

1. **Stateful 4-Role API CRUD BOLA/BOPLA, GraphQL, gRPC & Cloud CSPM:** Replays authenticated API traffic from OpenAPI 3.1, Postman, or HAR specs across `Admin`, `Role-A`, `Role-B`, and `Guest` (`readonly` zero-mutation default or `--bola-mode stateful-sandbox` with auto-cleanup; `4/4` TP, `0/6` FP on live **OWASP Juice Shop** & **OWASP VAmPI**) alongside 4-role GraphQL field diffing, native `h2`/`h2c` gRPC Reflection AuthZ, live Kubernetes pod->OCI->Git lineage, and zero-SDK AWS SigV4 / GCP RS256 / Azure ARM / Cloudflare CSPM (`24` IAM privilege-escalation paths + `128` CIS Cloud controls).
2. **12-OS & `126`-App Agentless LSC, Zero-Extraction OCI & 127-Protocol Wire Auditing:** Standalone `CGO_ENABLED=0` static Go binary (`deadhand-core`) reads `intel/deadhand_intel.db` (`SQLite format 3` B-Tree `io.ReaderAt` `O(log N)` seeks), updates signed Ed25519+SHA-256 feeds without compilers, audits hosts via Pure-Go **SSHv2**, **Kerberos v5 (`AES256-CTS` `PA-ETYPE-INFO2` SPNEGO)**, **SMB2 `\pipe\winreg` DCE/RPC**, **PostgreSQL/MySQL/VMware `vim25`/Proxmox**, and streams `oci://` containers across `330,814` 12-OS Notus advisories (**`37/37` `100%` Ubuntu 22.04 fixed-CVE parity with Aqua Trivy** in `< 30 MB` RSS) plus `127` (`112` TCP + `15` UDP) read-only protocol verifiers and C++17 Dual-Mode `Boreas` v2 discovery.
3. **Air-Gapped 12-Language Hybrid CST/CFG/`CfgPhiNode`-SSA + DFA SAST, `260` Open YAML Rules & 2-Hop VEX:** Combines `8` compiled `tree-sitter 0.25` C grammars (TypeScript, TSX, JavaScript, Python, Go, Java, PHP, C#) with `4` pure-Rust recursive-descent compiler CST/CFG/Phi-SSA frontends (Rust, Kotlin, Ruby, C/C++), `260` open `plugins/sast/*.yaml` rules, and 2-hop transitive call-site SCA VEX — achieving **`99.15%` Precision (`FPR = 0.53%`, `Youden = +57.42%` in `6.1 s` vs Semgrep OSS `+46.54%`, `FPR = 41.66%` in `44.2 s`) on Official OWASP BenchmarkJava v1.2 (`2,740` cases)**, **`+54.49%` Youden (`15.1x` faster than Semgrep OSS `+14.17%`) on OWASP BenchmarkPython v0.1 (`1,230` cases)**, and **`0` `QoD >= 80%` SAST false positives across `21` production open-source repositories (`300k+` GitHub stars)**.

| Studio Findings & QoD Triage | 4-Role BOLA Cross-Tenant Diff | Correlated Attack-Graph Chains |
| :---: | :---: | :---: |
| <img src="docs/assets/studio-overview.png" width="280" alt="DEADHAND Studio Overview" /> | <img src="docs/assets/studio-bola-diff.png" width="280" alt="DEADHAND 4-Role BOLA Diff" /> | <img src="docs/assets/studio-attack-graph.png" width="280" alt="DEADHAND Attack Graph" /> |

## 10-Second Zero-Root Quickstart

### 1. Precompiled Binary + Threat-Intel DB Install (Zero Compilers, Zero Root)

```bash
# Install precompiled release binaries + verified 641k-row deadhand_intel.db into ~/.local (no gcc/cargo/go needed):
curl -fsSL https://raw.githubusercontent.com/perimeter-sec/deadhand/main/install.sh | bash -s -- --from-release --prefix "$HOME/.local"
deadhand-core doctor
deadhand-core sync-db
deadhand-core oci ./app-image.tar --sarif container.sarif --sbom container.cdx.json
```

### 2. Docker / OCI Container or Homebrew (Linux, macOS, Windows)

```bash
docker run --rm ghcr.io/perimeter-sec/deadhand:0.1.0 --doctor
docker run --rm -v "$PWD:/src:ro" ghcr.io/perimeter-sec/deadhand:0.1.0 --source-path /src --fail-on high --min-qod 90

# macOS (Apple Silicon / Intel) & Linuxbrew:
brew install perimeter-sec/tap/deadhand && deadhand --doctor
```

### 3. Universal Browser Studio (`--ui`) or Native Linux GTK3 Studio

```bash
# Cross-platform loopback Browser Studio (Linux, macOS, Windows, WSL2 — no GTK3 required):
python3 deadhand_studio.py --browser

# Native Linux WebKit2 + GTK3 Desktop Studio (auto-falls back to --ui on headless systems):
python3 deadhand_studio.py
```

<details>
<summary><strong>Signed Debian / Ubuntu / Kali Linux / Parrot OS APT Repository (Optional System Install)</strong></summary>

```bash
TMP_KEY="$(mktemp)" && \
curl -fsSL https://raw.githubusercontent.com/perimeter-sec/deadhand/apt-repo/deadhand-archive-keyring.gpg -o "${TMP_KEY}" && \
test "$(gpg --batch --with-colons --import-options show-only --import "${TMP_KEY}" 2>/dev/null | awk -F: '/^pub:/ {p++} /^fpr:/ {f=$10; fc++} END {if (p==1 && fc==1) print f}')" = "857C548B09816E8F5805738FEB5AECA2606308DF" && \
sudo install -d -m 0755 /usr/share/keyrings /etc/apt/sources.list.d && \
sudo install -m 0644 "${TMP_KEY}" /usr/share/keyrings/deadhand-archive-keyring.gpg && \
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/deadhand-archive-keyring.gpg] https://raw.githubusercontent.com/perimeter-sec/deadhand/apt-repo stable main" | sudo tee /etc/apt/sources.list.d/deadhand.list > /dev/null && \
sudo apt update && sudo apt install -y deadhand
```

</details>

## Core Workflows

```bash
# Unified 6-Layer Full-Spectrum Sieve Audit (auto-classifies URL, CIDR, oci://, repo, or declarative deadhand.yaml):
python3 deadhand_cli.py audit --manifest deadhand.yaml --bola-mode readonly --json

# Differential Pull-Request SAST (12-Language Hybrid tree-sitter + Rust CST, 260 YAML rules) + 2-Hop VEX Gate:
python3 deadhand_cli.py --source-path . --since-git-ref origin/main --fail-on high --min-qod 90

# Standalone Go Zero-Python BOLA & Posture Verification with SARIF 2.1.0 Export:
deadhand-core bola --url https://api.staging.example.org/v1/orgs/101/invoices \
  --role-a "Authorization: Bearer $JWT_A" --role-b "Authorization: Bearer $JWT_B" --sarif bola.sarif

# Validate All 55 HTTP/NVT v2 Plugins (5 Soft-200 Decoys) & 260 Open YAML 12-Language SAST Rules (315 Total):
python3 deadhand_cli.py --validate-plugin plugins
```

## Engineering Comparison & Honest Trade-Offs

| Capability | DEADHAND (`v0.1.0`) | ProjectDiscovery Nuclei | Aqua Trivy | Semgrep OSS |
| :--- | :--- | :--- | :--- | :--- |
| **Soft-200 SPA Decoy Calibration** | Dual-Baseline + Skeleton Hash (`0` FP across 5 decoys) | Manual template `negative-words` | N/A | N/A |
| **Stateful 4-Role API BOLA Diffing** | Live JWT `Admin/Role-A/Role-B/Guest` (`4/4` TP, `0/6` FP) | Single-session HTTP templates | N/A | N/A |
| **Container Image LSC Auditing** | `CGO=0` streaming `tar`/`zstd` (`37/37` Ubuntu 22.04 CVEs, `~27 MB` RSS, `0 MB` disk) | N/A | Broadest OS/lang DB (`~700 MB` DB + layer cache) | N/A |
| **Cross-File SAST & Dominator CFG** | 12-Lang Hybrid (`8` `tree-sitter 0.25` + `4` Rust CSTs, `260` YAML; `OWASP Java`: `+66.6%` J, `0.98%` FPR; `Python`: `+54.5%` J; `Juliet Java`: `0.00%` FPR) | N/A | Lockfile SCA (no cross-file SAST) | `30+` langs (`OWASP Java`: `+46.5%` J, `41.7%` FPR; `Python`: `+14.2%` J; Pro for cross-file) |
| **Threat-Intel & Rule Volume** | `5,858` checks + `315` open YAML plugins (`55` HTTP + `260` SAST) + `641,681` Threat-Intel B-Tree rows (`12`-OS LSC, `127` protocols) | `9,000+` community YAML templates | Comprehensive live OS/lang DB | `3,000+` AST pattern rules |

Need `9,000+` community recon templates, esoteric mainframe/BSD sub-feeds, or `30+` language SAST grammars (`Swift`/`Elixir`/`Scala`)? Pair **Nuclei**, **Trivy**, or **Semgrep** alongside DEADHAND — see [Head-to-Head Benchmarks & Real OSS Battle-Tests](docs/BENCHMARKS.md) for un-inflated Docker measurements, image `sha256` digests, and honest trade-offs.

## Documentation & Community

- **[Architecture & Native ABI v1000](docs/ARCHITECTURE.md)** — Rust (`58` FFI exports + `12`-language hybrid CST/CFG/Phi-SSA SAST), Go (`63/63` wire self-tests, `CGO=0`), C++17 (`Boreas` v2 & `DeadHandPoller`), and SQLite WAL / PostgreSQL v3 HA schema.
- **[SAST Hybrid `tree-sitter` & Rust CST/CFG/Phi-SSA Design](docs/SAST_ARCHITECTURE.md)** — 8 `tree-sitter 0.25` C grammars + 4 pure-Rust compiler CSTs, `CfgPhiNode` SSA, dominator guards, Tarjan SCC, and soundness boundaries.
- **[Open YAML Plugin SDK v3 (`5` Rule Kinds)](docs/PLUGIN_SDK.md)** — JSON Schemas (`schemas/`), `plugins/sast/*.yaml` rule authoring, OASIS CSAF 2.0 generator, and 5-persona decoy fuzzers.
- **[CLI & Control-Plane Reference](docs/CLI_REFERENCE.md)** · **[Reproducible Benchmarks](docs/BENCHMARKS.md)** · **[Changelog](CHANGELOG.md)** · **[Contributing](CONTRIBUTING.md)** · **[Security Policy](SECURITY.md)**

## Legal Disclaimer

Engineered strictly for **authorized defensive security assessments, AppSec/EASM posture verification, SAST/SCA/IaC static analysis, and DevSecOps compliance auditing**. Obtain explicit written authorization before auditing any target.
