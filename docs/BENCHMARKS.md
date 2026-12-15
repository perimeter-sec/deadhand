# Reproducible Head-to-Head Competitor, Precision, Recall & Memory Benchmarks (`v24.3.0`)

Every metric in this document is produced by deterministic scripts tracked in [`benchmarks/`](../benchmarks/) (`evaluate_precision_recall.py` and `run_real_external_benchmarks.py`) against pinned Docker image `sha256` digests. Numbers are reported without artificial inflation — including exact trade-offs where Aqua Trivy, ProjectDiscovery Nuclei, or Semgrep OSS have broader coverage.

## 1. Reproduce Every Benchmark Locally

```bash
# Fast offline 4-domain kernel regression & 1 MB throughput micro-benchmark (< 5s, zero internet):
./benchmarks/run_public_benchmarks.sh
python3 benchmarks/evaluate_precision_recall.py --json

# Full live Docker head-to-head competitor benchmark (Aqua Trivy + OWASP Juice Shop/Nuclei + Semgrep OSS):
./benchmarks/run_public_benchmarks.sh --external-competitors
```

## 2. Battleground 1 — Container LSC: Aqua Trivy `v0.58.1` vs SPECTRE `CGO_ENABLED=0` `oci://`

- **Competitor Image:** `aquasec/trivy:0.58.1` (`sha256:ab70a02200597efa04748f210f793936eb647cbcdb0ea69cc30b226d6f5a22c7`, pre-warmed `~700 MB` `trivy.db` cache with `--skip-db-update`).
- **SPECTRE Mode:** `env PATH="" ./core/native/spectre-intel-indexer oci --json <image.tar>` (zero Python, direct `SQLite format 3` B-Tree `io.ReaderAt` `O(log N)` index seeks, `dpkg Source:` & `apk o:` origin normalized, streaming `.tar` reader).

| Image (`sha256` Prefix) | Archive | SPECTRE Findings (Distinct CVEs) | SPECTRE Time / Peak RSS / Temp Disk | Trivy Fixed CVEs (Unfixed Noise) | Trivy Time (Warm Cache) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `debian:11.6` (`0a78ed641b76`) | `52.5 MB` | `9` src pkgs (`21` CVEs, `100%` in Trivy fixed) | `849.4 ms` / **`25.6 MB`** / **`0 MB`** | `104` binary×CVE (`225` unfixed) | `539.7 ms` |
| `debian:11` (`6f519a814403`, patched `11.11`) | `55.1 MB` | **`0` pkgs (`0` backport FP)** | `663.8 ms` / **`25.2 MB`** / **`0 MB`** | **`0` fixed** (`225` unfixed) | `428.1 ms` |
| `ubuntu:22.04` (`b000e69a50ff`) | `30.6 MB` | `0` pkgs (`0` CVEs in offline snapshot) | `508.3 ms` / **`27.1 MB`** / **`0 MB`** | `37` fixed (`27` unfixed) | `337.6 ms` |
| `alpine:3.18` (`de0eb0b3f2a4`) | `3.4 MB` | **`0` pkgs (`0` FP)** | **`73.4 ms`** / **`16.4 MB`** / **`0 MB`** | **`0` fixed** (`0` unfixed) | `336.1 ms` |
| `python:3.9-slim` (`2d97f6910b16`) | `45.0 MB` | `3` src pkgs (`9` CVEs, `100%` in Trivy fixed) | `805.5 ms` / **`26.4 MB`** / **`0 MB`** | `157` binary×CVE (`84` unfixed) | `470.9 ms` |

**Honest Interpretation:**
- **0% Backport False Positives & Zero Disk Extraction:** On patched `debian:11` (`11.11`) and `alpine:3.18`, SPECTRE matches Trivy's `0` fixed-CVE ground truth (`0%` backport FP) without flooding CI logs with `225` unactionable `will_not_fix` CVEs, while running in `16.4-27.1 MB` OS peak RSS and `0 bytes` of temporary disk extraction (`CGO_ENABLED=0`, no `700 MB` runtime DB download).
- **Where Trivy Wins on Recall:** Trivy reports binary-package×CVE pairs from a continuously pushed OCI vulnerability DB (`trivy-db:2`), catching newer point-release `USN-*` / `DLA-*` advisories on `ubuntu:22.04` and `python:3.9-slim` that postdate SPECTRE's bundled offline OSV snapshot unless `--sync-feeds` / `--sync-csaf` is run regularly.

## 3. Battleground 2 — Live OWASP Juice Shop, 5 Soft-200 Decoys & 4-Role BOLA (Nuclei vs SPECTRE)

- **Target Container:** `bkimminich/juice-shop:v17.1.1` (`sha256:9e437b456e444ff001d1663e4f6f05c796fe02f1058dd2651d6791a15b43dfeb`).
- **Competitor Binary:** ProjectDiscovery `Nuclei v3.11.1` (`715` templates in `http/exposures/`).

| Evaluation Workload | SPECTRE (`v24.3.0`) | ProjectDiscovery Nuclei (`v3.11.1`) |
| :--- | :---: | :---: |
| **OWASP Juice Shop Confirmed Non-Info Exposures** | **`1`** (`Exposed Prometheus Telemetry /metrics`) | **`1`** non-info (`2` total hits) |
| **5 Soft-200 Decoy Personas (`SPA`, `Cloudflare 200`, `SSO`, `JSON 404`, `Nginx 200`)** | **`0` FPs** (across `5,833` active checks) | **`0` non-info FPs** |
| **Stateful 4-Role Multi-Tenant BOLA (`Admin / Role-A / Role-B / Guest`)** | **`2/2` TP (`100%`), `0/2` FP (`0%`)** | Not Supported (`N/A`) |
| **Total Wall-Clock Execution Time** | **`1,862.4 ms`** | `25,142.2 ms` (`13.5x` slower) |

## 4. Battleground 3 — Multi-File 6-Language SAST: Semgrep OSS `v1.104.0` vs SPECTRE `tree-sitter`

- **Competitor Container:** `semgrep/semgrep:1.104.0` (`sha256:74935f447159a10cf36c6521fc30f1b3a0930c8083aa11b2852fa8c2a00c2871`, `--config p/default`).
- **Corpus:** `14` labeled cases across TypeScript, Python, Go, Java, PHP, and C# (`8` true vulnerabilities including 3-file TypeScript nested-generic SQLi and dynamic `getattr` reflection; `6` adversarial dominator/Phi-SSA traps).

| Engine | TP (`/8`) | FP (`/6`) | TN (`/6`) | FN (`/8`) | Precision | Recall | Wall Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **SPECTRE `tree-sitter` CST + CFG + `CfgPhiNode` SSA + Tarjan SCC** | **`7`** | **`0`** | **`6`** | `1` | **`100.0%`** | **`87.5%`** | **`13.64 ms`** |
| **Semgrep OSS (`--config p/default`)** | **`7`** | `3` | `3` | `1` | `70.0%` | **`87.5%`** | `7,924.13 ms` |

**Case-by-Case Architectural Divergence:**
- **Cross-File Taint (`tp1_ts_3file_generic_sql`):** SPECTRE traces `req.query` destructuring across `ctrl.ts -> svc.ts -> repo.ts` into `db.query<Record<string, unknown>>(...)` (`TP`); Semgrep OSS misses cross-file taint without Semgrep Pro (`FN`).
- **Dynamic Runtime Reflection (`tp8_py_dynamic_getattr_reflection`):** Semgrep's single-file rule flags `runner = getattr(cursor, 'exe' + 'cute'); runner(q)` (`TP`); SPECTRE intentionally refrains from speculative string-concatenated reflection resolution (`FN`).
- **Dominator & SSA Traps (`tn2`, `tn5`, `tn6`):** Semgrep OSS produces `3` false positives on Go `if _, err := strconv.Atoi(raw); err != nil { return }`, Java `try { Integer.parseInt(id); } catch (NumberFormatException e) { return; }`, and Python SSA constant overwrite `sql = 'SELECT 1'`; SPECTRE's Basic-Block CFG dominator kills and `CfgPhiNode`/SSA tracking produce **`0` false positives**.

## 5. Real Open-Source Framework Battle-Test (5 Upstream Repositories, `1.66M+` CST Nodes)

| Upstream Repository | Language | Commit | Files / CST Parse Errors | Scan Latency | High-QoD (`>= 85`) SAST FPs | Call-Site VEX SCA Result |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `honojs/hono` | TypeScript / TSX | `aa9467b` | `0` CST errors | `1,729.1 ms` | **`0`** | Separates reachable root deps (`QoD 98%`) from benchmark lockfiles (`QoD 62%`) |
| `pallets/flask` | Python | `49943b5` | `0` CST errors | `272.9 ms` | **`0`** | Flags pinned `werkzeug==2.3.3` & `jinja2==3.1.2` in `examples/celery/requirements.txt` |
| `gin-gonic/gin` | Go | `c46982b` | `0` CST errors | `507.0 ms` | **`0`** | `x/net` marked `VEX: affected`, unused `x/crypto` path marked `not_affected` |
| `google/gson` | Java | `e44a74a` | `0` CST errors | `751.5 ms` | **`0`** | `0` false positives |
| `slimphp/Slim` | PHP | `ace1fdc` | `0` CST errors | `179.4 ms` | **`0`** | Dev-only `php_codesniffer` & optional `slim/psr7` downgraded (`VEX: not_affected`) |

## 6. Deterministic Kernel Regression & 1 MB Throughput (`--benchmark`)

- **4-Domain Regression Suite (`evaluate_precision_recall.py`):** `13/13` TP, `0/16` FP (`100.0%` regression baseline) in `~590 ms`, Peak RSS `< 58 MB` (Law 23 ceiling: `< 150 MB`).
- **1 MB Single-Core Native Kernel Throughput (`ABI v1000`):** C++17 Soft-200 Structural Skeleton Hash `198,623.6 MB/s` · C++17 MurmurHash3 `3,701.3 MB/s` · C++17 NVT `.rodata` Classifier `1,953.1 MB/s` · Rust SAST Byte Automaton `1,665.1 MB/s` · C++17 FNV-1a64 `1,028.6 MB/s` · C++17 Secret Pre-Filter `863.1 MB/s`.
