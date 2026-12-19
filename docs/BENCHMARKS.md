# Reproducible Head-to-Head Competitor, Precision, Recall & Memory Benchmarks (`v0.1.0`)

Every metric in this document is produced by deterministic scripts tracked in [`benchmarks/`](../benchmarks/) (`evaluate_precision_recall.py`, `run_real_external_benchmarks.py`, and `run_owasp_official_benchmark.py`) against pinned Docker image `sha256` digests and official OWASP Benchmark repositories. Numbers are reported without artificial inflation — including exact trade-offs where Aqua Trivy, ProjectDiscovery Nuclei, or Semgrep OSS have broader coverage.

## 1. Reproduce Every Benchmark Locally

```bash
# Fast offline 4-domain kernel regression & 1 MB throughput micro-benchmark (< 5s, zero internet):
./benchmarks/run_public_benchmarks.sh
python3 benchmarks/evaluate_precision_recall.py --json

# Full live Docker head-to-head competitor benchmark (Aqua Trivy + OWASP Juice Shop/VAmPI/Nuclei + Semgrep OSS):
./benchmarks/run_public_benchmarks.sh --external-competitors

# Official OWASP BenchmarkJava v1.2 (2,740 cases) + OWASP BenchmarkPython v0.1 (1,230 cases) vs Semgrep OSS v1.104.0:
python3 benchmarks/run_owasp_official_benchmark.py
```

## 2. Battleground 1 — Container LSC: Aqua Trivy `v0.58.1` vs SPECTRE `CGO_ENABLED=0` `oci://`

- **Competitor Image:** `aquasec/trivy:0.58.1` (`sha256:ab70a02200597efa04748f210f793936eb647cbcdb0ea69cc30b226d6f5a22c7`, pre-warmed `~700 MB` `trivy.db` cache with `--skip-db-update`).
- **SPECTRE Mode:** `env PATH="" ./core/native/spectre-intel-indexer oci --json <image.tar>` (zero Python, direct `SQLite format 3` B-Tree `io.ReaderAt` `O(log N)` index seeks across `635,931` Threat-Intel rows / `330,729` Notus LSC advisories including Canonical Ubuntu CVE OVAL, `dpkg Source:` & `apk o:` epoch-aligned normalization, streaming `.tar` reader, optional `--sarif` & `--sbom`).

| Image (`sha256` Prefix) | Archive | SPECTRE Findings (Distinct CVEs) | SPECTRE Time / Peak RSS / Temp Disk | Trivy Fixed CVEs (Unfixed Noise) | Trivy Time (Warm Cache) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `debian:11.6` (`0a78ed641b76`) | `52.5 MB` | `9` src pkgs (`21` CVEs, `100%` in Trivy fixed) | `737.0 ms` / **`25.2 MB`** / **`0 MB`** | `104` binary×CVE (`225` unfixed) | `865.3 ms` |
| `debian:11` (`6f519a814403`, patched `11.11`) | `55.1 MB` | **`0` pkgs (`0` backport FP)** | `658.0 ms` / **`25.6 MB`** / **`0 MB`** | **`0` fixed** (`225` unfixed) | `431.3 ms` |
| `ubuntu:22.04` (`b000e69a50ff`) | `30.6 MB` | **`8` src pkgs (`37/37` CVEs — `100%` Trivy parity)** | `446.1 ms` / **`27.6 MB`** / **`0 MB`** | **`37` fixed** (`27` unfixed) | `383.0 ms` |
| `alpine:3.18` (`de0eb0b3f2a4`) | `3.4 MB` | **`0` pkgs (`0` FP)** | **`80.5 ms`** / **`17.5 MB`** / **`0 MB`** | **`0` fixed** (`0` unfixed) | `371.7 ms` |
| `python:3.9-slim` (`2d97f6910b16`) | `45.0 MB` | `3` src pkgs (`9` CVEs, `100%` in Trivy fixed) | `814.0 ms` / **`29.8 MB`** / **`0 MB`** | `157` binary×CVE (`84` unfixed) | `476.8 ms` |

**Honest Interpretation:**
- **100% Ubuntu 22.04 Fixed-CVE Parity & 0% Backport False Positives:** With Canonical Ubuntu OVAL + multi-CVE OSV USN indexing (`330,729` Notus LSC rows, compiler-free updates via `spectre-core sync-db`), SPECTRE achieves **`37/37` (`100.0%`) exact fixed-CVE parity** with Aqua Trivy on `ubuntu:22.04` and **`0` false positives** on patched `debian:11` (`11.11`) and `alpine:3.18` in `17.5–29.8 MB` OS peak RSS and `0 bytes` of temporary disk extraction.
- **Where Trivy Wins:** Trivy enumerates older Debian LTS (`DLA-*`) sub-package binary×CVE matrices on legacy `debian:11.6` / `python:3.9-slim` and additional OS families (Amazon Linux, Chainguard, Wolfi, Photon) beyond SPECTRE's Debian/Ubuntu/Alpine/RHEL-Rocky-Alma/Windows-MSRC/NetOS scope.

## 3. Battleground 2 — Live OWASP Juice Shop, Live OWASP VAmPI, 5 Soft-200 Decoys & 4-Role JWT BOLA

- **Target Containers:** `bkimminich/juice-shop:v17.1.1` (`sha256:9e437b456e444ff001d1663e4f6f05c796fe02f1058dd2651d6791a15b43dfeb`) and `erev0s/vampi:latest` (`sha256:d3d562f8fc1660767228018cc9f48a26782321a3f142f319b13592061284bd71`).
- **Competitor Binary:** ProjectDiscovery `Nuclei v3.11.1` (`715` templates in `http/exposures/`).

| Evaluation Workload | SPECTRE (`v0.1.0`) | ProjectDiscovery Nuclei (`v3.11.1`) |
| :--- | :---: | :---: |
| **OWASP Juice Shop Confirmed Non-Info Exposures** | **`1`** (`Exposed Prometheus Telemetry /metrics`) | `0–1` non-info |
| **5 Soft-200 Decoy Personas (`SPA`, `Cloudflare 200`, `SSO`, `JSON 404`, `Nginx 200`)** | **`0` FPs** (across `5,858` active checks) | **`0` non-info FPs** |
| **Live JWT 4-Role BOLA (`OWASP VAmPI` `/books/v1/*`, `Juice Shop` `/rest/basket/*` + 4-Role Org Routes)** | **`4/4` TP (`100%`), `0/6` FP (`0%`)** | Not Supported (`N/A`) |
| **Total Wall-Clock Execution Time** | **`2,267.2 ms`** | `20,570.6 ms` (`9.1x` slower) |

## 4. Battleground 3 — 216-Case 6-Language Polyglot SAST: Semgrep OSS `v1.104.0` vs SPECTRE `tree-sitter 0.25`

- **Competitor Container:** `semgrep/semgrep:1.104.0` (`sha256:74935f447159a10cf36c6521fc30f1b3a0930c8083aa11b2852fa8c2a00c2871`, `--config p/default`).
- **Corpus:** **`216` labeled cases** (`36` per language across **Python, TypeScript/JS/TSX, Go, Java, PHP, and C#**: `108` true vulnerabilities including 2-hop/3-hop cross-file taint and `6` dynamic runtime reflection cases; `108` adversarial CFG Dominator, `CfgPhiNode` SSA, parameterized-bind, sanitizer, and TypeScript pure-interface traps).

| Engine | TP (`/108`) | FP (`/108`) | TN (`/108`) | FN (`/108`) | Precision | Recall | Wall Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **SPECTRE `tree-sitter 0.25` CST/CFG/Phi-SSA + DFA + Open YAML SAST Rules (6-Lang Corpus)** | **`102`** | **`0`** | **`108`** | `6` | **`100.0%`** | **`94.4%`** | **`385.77 ms`** (`22.4x` faster) |
| **Semgrep OSS (`--config p/default`)** | `67` | `22` | `86` | `41` | `75.3%` | `62.0%` | `8,646.55 ms` |

**Per-Language Breakdown (`36` cases = `18` TP + `18` TN per language):**
- **Python (`36`):** SPECTRE `17/18` TP, `0/18` FP | Semgrep OSS `16/18` TP, `5/18` FP
- **TypeScript / TSX (`36`):** SPECTRE `17/18` TP, `0/18` FP | Semgrep OSS `6/18` TP, `0/18` FP (misses cross-file taint & custom pool/redirect sinks without Pro)
- **Go (`36`):** SPECTRE `17/18` TP, `0/18` FP | Semgrep OSS `18/18` TP, `8/18` FP (flags `strconv.Atoi` early-return guarded queries)
- **Java (`36`):** SPECTRE `17/18` TP, `0/18` FP | Semgrep OSS `9/18` TP, `9/18` FP (flags `try { Integer.parseInt } catch { return }` guarded JDBC)
- **PHP (`36`):** SPECTRE `17/18` TP, `0/18` FP | Semgrep OSS `9/18` TP, `0/18` FP
- **C# (`36`):** SPECTRE `17/18` TP, `0/18` FP | Semgrep OSS `9/18` TP, `0/18` FP
- **Honest Static Boundary (`6` FN in SPECTRE):** All `6` SPECTRE false negatives are dynamic string-concatenated reflection dispatches (`getattr(cursor, 'exe'+'cute')`, `db['qu'+'ery']`, `reflect.ValueOf(db).MethodByName`, `Method.invoke`, `$pdo->$m`, `GetType().GetMethod`).

## 5. Battleground 4 — Official OWASP Benchmark Suite (`3,970` Standard Cases) vs Semgrep OSS `v1.104.0`

- **Official Upstream Suites:** [`OWASP-Benchmark/BenchmarkJava`](https://github.com/OWASP-Benchmark/BenchmarkJava) (`v1.2`, `2,740` cases: `1,415` vulnerable + `1,325` safe traps) and [`OWASP-Benchmark/BenchmarkPython`](https://github.com/OWASP-Benchmark/BenchmarkPython) (`v0.1`, `1,230` cases: `628` vulnerable + `602` safe traps) across all 11 OWASP Benchmark CWE categories (`cmdi`, `sqli`, `xss`, `pathtraver`, `ldapi`, `xpathi`, `crypto`, `hash`, `weakrand`, `securecookie`, `trustbound`).
- **Runner:** `python3 benchmarks/run_owasp_official_benchmark.py` (strictly uses official `expectedresults-*.csv` ground truth and standard OWASP Youden Index $J = \text{TPR} - \text{FPR}$).

| Official Suite (`Cases`) | Engine | TP | FP | TPR (Recall) | FPR (False Alarm) | Precision | OWASP Youden ($J$) | Wall Time |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **OWASP BenchmarkJava v1.2** (`2,740`) | **SPECTRE `v0.1.0`** (`tree-sitter` + DFA/CHA + YAML SAST) | `820` | **`7`** | `57.95%` | **`0.53%`** | **`99.15%`** | **`+57.42%`** | **`6,123.8 ms`** |
| **OWASP BenchmarkJava v1.2** (`2,740`) | **Semgrep OSS `v1.104.0`** (`--config p/default`) | `1,248` | `552` | `88.20%` | `41.66%` | `69.33%` | `+46.54%` | `44,150.2 ms` |
| **OWASP BenchmarkPython v0.1** (`1,230`) | **SPECTRE `v0.1.0`** (`tree-sitter` + DFA/CHA + YAML SAST) | **`364`** | **`21`** | **`57.96%`** | **`3.49%`** | **`94.55%`** (`90.66%` macro) | **`+54.49%`** | **`1,473.6 ms`** |
| **OWASP BenchmarkPython v0.1** (`1,230`) | **Semgrep OSS `v1.104.0`** (`--config p/default`) | `158` | `67` | `25.22%` | `11.05%` | `57.00%` | `+14.17%` | `22,250.3 ms` |

**Honest Interpretation:**
- On **OWASP BenchmarkJava v1.2**, Semgrep OSS achieves higher raw recall (`88.20%` vs `57.95%`) by flagging sink patterns without constant-branch/container pruning, incurring a **`41.66%` false-positive rate** (`552` false alarms). SPECTRE's `rust_cst_const_container_dfa` constant-folding, dead-branch pruning, key/index-sensitive container tracking, and CHA helper summaries cut false alarms by **`78.6x` (`FPR = 0.53%`, `99.15%` Precision)** — yielding a **`+10.88`-point higher OWASP Youden score (`+57.42%` vs `+46.54%`)** in **`7.2x` less time**.
- On **OWASP BenchmarkPython v0.1**, SPECTRE outperforms Semgrep OSS on **every axis simultaneously**: **`+40.32` higher Youden (`+54.49%` vs `+14.17%`)**, **`2.3x` higher recall**, **`3.2x` lower FPR**, and **`15.1x` faster execution**.

## 6. Real Open-Source Battle-Test (21 Upstream Repositories — 16 Web/API Apps + 5 Frameworks, `300k+` GitHub Stars)

| Upstream Repository (`Stars`) | Type & Stack | Commit | `QoD >= 80%` SAST FPs | Verified Findings & Call-Site VEX Triage (`fp-check`) |
| :--- | :--- | :---: | :---: | :--- |
| `usememos/memos` (`65.1k`) | Web/API App (Go + React TS) | `debd8fe` | **`0`** | `CWE-250` `scripts/Dockerfile` + VEX SCA (`webhook.go` `safeDialContext` verified clean) |
| `paperless-ngx/paperless-ngx` (`49.4k`) | Web/API App (Django + Angular) | `a4373b6` | **`0`** | `CWE-250` `Dockerfile` + VEX SCA (`SafeUrlPipe` origin/protocol guard verified clean) |
| `binwiederhier/ntfy` (`36.1k`) | Push API Server (Go + React) | `550153f` | **`0`** | `CWE-1104` floating `"react": "latest"` (`web/package.json`), `CWE-1188` unpinned `FROM alpine`, `CWE-250` root `Dockerfile` |
| `ArchiveBox/ArchiveBox` (`29.2k`) | Web Archiver (Django + JS) | `59fccd0` | **`0`** | **Confirmed `CWE-548` / `CWE-284`** (`etc/nginx.conf:39` `autoindex on;` + direct `/archive` exposure bypassing `PUBLIC_INDEX=False` / `PERMISSIONS="private"`) |
| `navidrome/navidrome` (`25.4k`) | Streaming API/UI (Go + React) | `71d9791` | **`0`** | `CWE-250` `Dockerfile` (`httpclient.NewExternal` private-IP guard verified clean) |
| `docmost/docmost` (`22.7k`) | Collaborative Wiki (NestJS + React) | `aadf89e` | **`0`** | Call-Site VEX SCA (`DOMPurify.sanitize` across spotlight/AI views verified clean) |
| `BookStackApp/BookStack` (`19.2k`) | Knowledge Platform (PHP / Laravel) | `173fd86` | **`0`** | `0` SAST FPs across full Laravel codebase (`env(..., false)` non-secret fallbacks suppressed) |
| `FreshRSS/FreshRSS` (`16.8k`) | Feed Aggregator (PHP) | `bc61e19` | **`0`** | Cross-file `ctype_alnum($token)` dominator guard & manual redirect `CURLOPT_RESOLVE` verified clean |
| `mealie-recipes/mealie` (`14.2k`) | Recipe API/SPA (FastAPI + Vue 3) | `9c00386` | **`0`** | Multi-stage `FROM python-base` & SQLAlchemy 2.0 `delete(Model).where(...)` verified clean (`0` FP) |
| `wallabag/wallabag` (`13.1k`) | Read-It-Later App (Symfony + Twig) | `b881210` | **`0`** | **Confirmed `CWE-79` Stored XSS** on `/share/{uid}` origin via unsanitized `$content['description']` fallback in `ContentProxy::stockEntry` (`ContentProxy.php:291`) |
| `plankanban/planka` (`12.8k`) | Kanban Web/API (Node.js + React) | `2cf4238` | **`0`** | Reachable `client/package.json` (`QoD 98%`) vs `server/package-lock.json` (`QoD 62%`, `VEX: not_affected`) |
| `go-shiori/shiori` (`11.9k`) | Bookmark Manager (Go + Vue 3 TS) | `aebb402` | **`0`** | **Confirmed `CWE-79` Stored DOM XSS** (`POST /api/bookmarks/ext` `handler-api-ext.go:79,109` + API v1 / `BookmarkContentView.vue:125` `v-html`) |
| `kanboard/kanboard` (`10.0k`) | Project Board (PHP) | `74d0b12` | **`0`** | `Client::withPrivateNetworksBlocked` & `PluginController::checkArchiveUrl` verified clean |
| `LinkStackOrg/LinkStack` (`4.0k`) | Link Portal (PHP / Laravel) | `35d8205` | **`0`** | Reachable `composer.json` (`QoD 98%`); PHP `realpath`+`strpos` containment guards suppressed |
| `caronc/apprise-api` (`1.4k`) | Notification API (Python / Django) | `47ff99b` | **`0`** | **Confirmed `CWE-732` `chmod 777 /plugin`** (`APPRISE_PLUGIN_PATHS` code-load dir) + `CWE-250` root `Dockerfile:89` |
| `filebrowser` (`29k`, archived) + `hono`, `flask`, `gin`, `gson`, `Slim` | 1 Archived App + 5 Core Frameworks | `833d908`+ | **`0`** | `0` high-QoD SAST FPs across all 6 validation repositories; accurate Call-Site VEX separation |

## 7. Deterministic Kernel Regression & 1 MB Throughput (`--benchmark`)

- **4-Domain Regression Suite (`evaluate_precision_recall.py`):** `13/13` TP, `0/16` FP (`100.0%` regression baseline) in `~620 ms`, Peak RSS `51.3 MB` (Law 23 ceiling: `< 150 MB`).
- **1 MB Single-Core Native Kernel Throughput (`ABI v1000`):** C++17 Soft-200 Structural Skeleton Hash `198,623.6 MB/s` · C++17 MurmurHash3 `3,701.3 MB/s` · C++17 NVT `.rodata` Classifier `1,953.1 MB/s` · Rust SAST Byte Automaton `1,665.1 MB/s` · C++17 FNV-1a64 `1,028.6 MB/s` · C++17 Secret Pre-Filter `863.1 MB/s`.
