# Reproducible Head-to-Head Competitor, Precision, Recall & Memory Benchmarks (`v0.1.0`)

Every metric in this document is produced by deterministic scripts tracked in [`benchmarks/`](../benchmarks/) (`evaluate_precision_recall.py`, `run_real_external_benchmarks.py`, and `run_owasp_official_benchmark.py`) against pinned Docker image `sha256` digests and official OWASP Benchmark repositories. Numbers are reported without artificial inflation — including exact trade-offs where Aqua Trivy, ProjectDiscovery Nuclei, or Semgrep OSS have broader coverage.

## 1. Reproduce Every Benchmark Locally

```bash
# Fast offline 4-domain kernel regression & 1 MB throughput micro-benchmark (< 5s, zero internet):
./benchmarks/run_public_benchmarks.sh
python3 benchmarks/evaluate_precision_recall.py --json

# Full live Docker head-to-head competitor benchmark (Aqua Trivy + OWASP Juice Shop/VAmPI/Nuclei + Semgrep OSS):
./benchmarks/run_public_benchmarks.sh --external-competitors

# Mandatory 6-Benchmark Sequential Industry Gauntlet (Law 39: 1. OWASP Benchmark -> 2. crAPI -> 3. Juice Shop -> 4. VAmPI -> 5. NIST Juliet v1.3 -> 6. CWE-Bench-Java):
./benchmarks/run_public_benchmarks.sh --industry-6
python3 benchmarks/run_industry_6_gauntlet.py

# Official OWASP BenchmarkJava v1.2 (2,740 cases) + OWASP BenchmarkPython v0.1 (1,230 cases) vs Semgrep OSS v1.104.0:
python3 benchmarks/run_owasp_official_benchmark.py
```

## 2. Battleground 1 — Container LSC: Aqua Trivy `v0.58.1` vs DEADHAND `CGO_ENABLED=0` `oci://`

- **Competitor Image:** `aquasec/trivy:0.58.1` (`sha256:ab70a02200597efa04748f210f793936eb647cbcdb0ea69cc30b226d6f5a22c7`, pre-warmed `~700 MB` `trivy.db` cache with `--skip-db-update`).
- **DEADHAND Mode:** `env PATH="" ./core/native/deadhand-intel-indexer oci --json <image.tar>` (zero Python, direct `SQLite format 3` B-Tree `io.ReaderAt` `O(log N)` index seeks across `2,490,574` Threat-Intel rows / `1,726,104` Notus LSC advisories + `83,158` 8-Language OSV advisories + `431,519` FIRST EPSS v3 `epss_scores` rows spanning Debian `9..14`, Ubuntu `18.04..24.04`, Alpine, Wolfi, Chainguard, Amazon Linux `2/2023`, RHEL/Rocky/AlmaLinux, and all 8 application ecosystems `Go, PyPI, npm, crates.io, Maven, NuGet, Packagist, RubyGems`, `dpkg Source:` / `apk o:` / `RPMTAG_SOURCERPM` epoch-aligned normalization, `< 4 KB` streaming `ELF/PE/Mach-O` + Nested Fat-JAR + `.NET` `*.deps.json` + 5-lockfile VFS, authentic `epss` / `epss_percentile` / `is_kev` enrichment in `< 35 MB` Peak RSS, optional `--sarif` & `--sbom`).

| Image (`sha256` Prefix) | Archive | DEADHAND Findings (Distinct CVEs) | DEADHAND Time / Peak RSS / Temp Disk | Trivy Fixed CVEs (Unfixed Noise) | Trivy Time (Warm Cache) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `debian:11.6` (`0a78ed641b76`) | `52.5 MB` | **`17` src pkgs (`99/104` CVEs — `95.2%` Trivy parity)** | **`658.5 ms`** / **`19.1 MB`** / **`0 MB`** | `104` fixed (`225` unfixed) | `865.3 ms` |
| `debian:11` (`6f519a814403`, patched `11.11`) | `55.1 MB` | **`0` pkgs (`0` backport FP)** | **`657.1 ms`** / **`21.5 MB`** / **`0 MB`** | **`0` fixed** (`225` unfixed) | `431.3 ms` |
| `ubuntu:22.04` (`b000e69a50ff`) | `30.6 MB` | **`8` src pkgs (`37/37` CVEs — `100%` Trivy parity)** | `446.1 ms` / **`23.1 MB`** / **`0 MB`** | **`37` fixed** (`27` unfixed) | `383.0 ms` |
| `alpine:3.18` (`de0eb0b3f2a4`) | `3.4 MB` | **`0` pkgs (`0` FP)** | **`44.5 ms`** / **`17.4 MB`** / **`0 MB`** | **`0` fixed** (`0` unfixed) | `371.7 ms` |
| `python:3.9-slim` (`2d97f6910b16`) | `45.0 MB` | **`20` src+PyPI pkgs (`158/158` CVEs — `100%` Trivy parity)** | **`652.6 ms`** / **`22.5 MB`** / **`0 MB`** | **`158` fixed** (`84` unfixed) | `476.8 ms` |
| **8-Lang Polyglot App OCI (`M-06`)** (`Debian 12` + Go ELF + Rust `.dep-v0` + Spring Fat-JAR + `.NET` `*.deps.json` + PyPI + npm + Packagist + RubyGems) | `3` layers (`17` deps + `1` OS pkg) | **`18/18` components (`9 -> 18` findings, `100%` FIRST EPSS v3 + percentile + KEV)** | **`21.5 ms`** / **`18.04 MB` Go (`33.53 MB` Py)** / **`0 MB`** | `18` fixed (no EPSS percentile) | N/A |

**Honest Interpretation:**
- **100% `python:3.9-slim` (`Debian 13` + `PyPI`) & `ubuntu:22.04` Fixed-CVE Parity in `< 24 MB` Peak RSS:** With streaming Debian Security Tracker + Debian/Ubuntu OVAL + OSV (`DSA/DLA/CGA/USN -> CVE-*` expansion & `Withdrawn` retraction filtering) + Amazon Linux `ALAS2/ALAS2023` `updateinfo.xml.gz` + `RPMTAG_SOURCERPM` (`1,726,104` Notus LSC rows, compiler-free updates via `deadhand-core sync-db`), DEADHAND achieves **`158/158` (`100.0%`)** fixed-CVE parity on `python:3.9-slim`, **`37/37` (`100.0%`)** on `ubuntu:22.04`, **`99/104` (`95.2%`)** on legacy `debian:11.6`, and **`0` false positives** on patched `debian:11` (`11.11`), `alpine:3.18`, `Wolfi`, `Chainguard`, and `Amazon Linux 2/2023` in `13.4–23.1 MB` OS peak RSS and `0 bytes` of temporary disk extraction.
- **Where Trivy Wins:** Trivy still covers niche OS ecosystems outside DEADHAND's 12+ distro catalog (e.g., VMware Photon OS, Azure Linux/CBL-Mariner) and reports `5` remaining Debian 11 sub-package point-release deltas on `debian:11.6` plus unfixed `will_not_fix` CVEs when users request `--ignore-unfixed=false`.

## 3. Battleground 2 — Live OWASP Juice Shop, Live OWASP VAmPI, 5 Soft-200 Decoys & 4-Role JWT BOLA

- **Target Containers:** `bkimminich/juice-shop:v17.1.1` (`sha256:9e437b456e444ff001d1663e4f6f05c796fe02f1058dd2651d6791a15b43dfeb`) and `erev0s/vampi:latest` (`sha256:d3d562f8fc1660767228018cc9f48a26782321a3f142f319b13592061284bd71`).
- **Competitor Binary:** ProjectDiscovery `Nuclei v3.11.1` (`715` templates in `http/exposures/`).

| Evaluation Workload | DEADHAND (`v0.1.0`) | ProjectDiscovery Nuclei (`v3.11.1`) |
| :--- | :---: | :---: |
| **OWASP Juice Shop Confirmed Non-Info Exposures** | **`1`** (`Exposed Prometheus Telemetry /metrics`) | `0–1` non-info |
| **5 Soft-200 Decoy Personas (`SPA`, `Cloudflare 200`, `SSO`, `JSON 404`, `Nginx 200`)** | **`0` FPs** (across `5,858` active checks) | **`0` non-info FPs** |
| **Live JWT 4-Role BOLA (`OWASP VAmPI` `/books/v1/*`, `Juice Shop` `/rest/basket/*` + 4-Role Org Routes)** | **`4/4` TP (`100%`), `0/6` FP (`0%`)** | Not Supported (`N/A`) |
| **Air-Gapped Loopback Multi-Protocol Egress Canary (`M-07`: `HTTP` + `DNS UDP/TCP` + `TLS SNI` + `XML Schema`, `0` Cloud Bytes)** | **`4/4` TP (`QoD: 98%`), `0/5` Decoy FP (`31.69 MB` RSS)** | Requires Cloud Interactsh (`N/A` Air-Gapped) |
| **RFC 3986 Proxy Routing Parity, Unkeyed Cache & Deep OAuth2/OIDC/JWKS/JWT Verifier (`M-08`: `CWE-436/525/522/295/601/326/347`)** | **`9/9` TP (`QoD: 92–99%`), `0/5` Decoy FP (`31.91 MB` RSS)** | Partial Static Templates Only (`0` JWT Sig / Proxy Parity) |
| **Total Wall-Clock Execution Time** | **`2,267.2 ms`** | `20,570.6 ms` (`9.1x` slower) |

## 4. Battleground 3 — 216-Case 6-Language Polyglot SAST: Semgrep OSS `v1.104.0` vs DEADHAND `tree-sitter 0.25`

- **Competitor Container:** `semgrep/semgrep:1.104.0` (`sha256:74935f447159a10cf36c6521fc30f1b3a0930c8083aa11b2852fa8c2a00c2871`, `--config p/default`).
- **Corpus:** **`216` labeled cases** (`36` per language across **Python, TypeScript/JS/TSX, Go, Java, PHP, and C#**: `108` true vulnerabilities including 2-hop/3-hop cross-file taint and `6` dynamic runtime reflection cases; `108` adversarial CFG Dominator, `CfgPhiNode` SSA, parameterized-bind, sanitizer, and TypeScript pure-interface traps).

| Engine | TP (`/108`) | FP (`/108`) | TN (`/108`) | FN (`/108`) | Precision | Recall | Wall Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **DEADHAND `tree-sitter 0.25` CST/CFG/Phi-SSA + DFA + Open YAML SAST Rules (6-Lang Corpus)** | **`102`** | **`0`** | **`108`** | `6` | **`100.0%`** | **`94.4%`** | **`385.77 ms`** (`22.4x` faster) |
| **Semgrep OSS (`--config p/default`)** | `67` | `22` | `86` | `41` | `75.3%` | `62.0%` | `8,646.55 ms` |

**Per-Language Breakdown (`36` cases = `18` TP + `18` TN per language):**
- **Python (`36`):** DEADHAND `17/18` TP, `0/18` FP | Semgrep OSS `16/18` TP, `5/18` FP
- **TypeScript / TSX (`36`):** DEADHAND `17/18` TP, `0/18` FP | Semgrep OSS `6/18` TP, `0/18` FP (misses cross-file taint & custom pool/redirect sinks without Pro)
- **Go (`36`):** DEADHAND `17/18` TP, `0/18` FP | Semgrep OSS `18/18` TP, `8/18` FP (flags `strconv.Atoi` early-return guarded queries)
- **Java (`36`):** DEADHAND `17/18` TP, `0/18` FP | Semgrep OSS `9/18` TP, `9/18` FP (flags `try { Integer.parseInt } catch { return }` guarded JDBC)
- **PHP (`36`):** DEADHAND `17/18` TP, `0/18` FP | Semgrep OSS `9/18` TP, `0/18` FP
- **C# (`36`):** DEADHAND `17/18` TP, `0/18` FP | Semgrep OSS `9/18` TP, `0/18` FP
- **Honest Static Boundary (`6` FN in DEADHAND):** All `6` DEADHAND false negatives are dynamic string-concatenated reflection dispatches (`getattr(cursor, 'exe'+'cute')`, `db['qu'+'ery']`, `reflect.ValueOf(db).MethodByName`, `Method.invoke`, `$pdo->$m`, `GetType().GetMethod`).

## 5. Battleground 4 — Official OWASP Benchmark Suite (`3,970` Standard Cases) vs Semgrep OSS `v1.104.0`

- **Official Upstream Suites:** [`OWASP-Benchmark/BenchmarkJava`](https://github.com/OWASP-Benchmark/BenchmarkJava) (`v1.2`, `2,740` cases: `1,415` vulnerable + `1,325` safe traps) and [`OWASP-Benchmark/BenchmarkPython`](https://github.com/OWASP-Benchmark/BenchmarkPython) (`v0.1`, `1,230` cases: `628` vulnerable + `602` safe traps) across all 11 OWASP Benchmark CWE categories (`cmdi`, `sqli`, `xss`, `pathtraver`, `ldapi`, `xpathi`, `crypto`, `hash`, `weakrand`, `securecookie`, `trustbound`).
- **Runner:** `python3 benchmarks/run_owasp_official_benchmark.py` (strictly uses official `expectedresults-*.csv` ground truth and standard OWASP Youden Index $J = \text{TPR} - \text{FPR}$).

| Official Suite (`Cases`) | Engine | TP | FP | TPR (Recall) | FPR (False Alarm) | Precision | OWASP Youden ($J$) | Wall Time |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **OWASP BenchmarkJava v1.2** (`2,740`) | **DEADHAND `v0.1.0`** (`tree-sitter` + DFA/CHA + YAML SAST) | **`956`** | **`13`** | **`67.56%`** | **`0.98%`** | **`98.66%`** | **`+66.58%`** | **`7,128.4 ms`** |
| **OWASP BenchmarkJava v1.2** (`2,740`) | **Semgrep OSS `v1.104.0`** (`--config p/default`) | `1,248` | `552` | `88.20%` | `41.66%` | `69.33%` | `+46.54%` | `48,435.9 ms` |
| **OWASP BenchmarkPython v0.1** (`1,230`) | **DEADHAND `v0.1.0`** (`tree-sitter` + DFA/CHA + YAML SAST) | **`262`** | **`27`** | **`57.96%`** | **`3.47%`** | **`90.66%`** | **`+54.49%`** | **`1,799.1 ms`** |
| **OWASP BenchmarkPython v0.1** (`1,230`) | **Semgrep OSS `v1.104.0`** (`--config p/default`) | `114` | `86` | `25.22%` | `11.05%` | `57.00%` | `+14.17%` | `25,377.6 ms` |

**Honest Interpretation:**
- On **OWASP BenchmarkJava v1.2**, Semgrep OSS achieves higher raw recall (`88.20%` vs `67.56%`) by flagging sink patterns without constant-branch/container pruning, incurring a **`41.66%` false-positive rate** (`552` false alarms). DEADHAND's `rust_cst_const_container_dfa` constant-folding, dead-branch pruning, key/index-sensitive container tracking, and CHA helper summaries cut false alarms by **`42.5x` (`FPR = 0.98%`, `98.66%` Precision)** — yielding a **`+20.04`-point higher OWASP Youden score (`+66.58%` vs `+46.54%`)** in **`6.8x` less time**.
- On **OWASP BenchmarkPython v0.1**, DEADHAND outperforms Semgrep OSS on **every axis simultaneously**: **`+40.32` higher Youden (`+54.49%` vs `+14.17%`)**, **`2.3x` higher recall**, **`3.2x` lower FPR**, and **`14.1x` faster execution**.

## 5B. Mandatory 6-Benchmark Sequential Industry Gauntlet (`Law 39` — `run_industry_6_gauntlet.py`)

Every new feature, SAST/DAST/BOLA/NVT/LSC detection-engine modification, or full-codebase audit in DEADHAND executes all 6 canonical external industry benchmarks sequentially:

| Stage | Official Industry Suite / Target | Workload & Scope | DEADHAND `v0.1.0` Verified Result | Wall Time |
| :---: | :--- | :--- | :--- | :---: |
| **1** | **OWASP Benchmark** (`Java v1.2` + `Python v0.1`) | `3,970` official labeled cases (`2,740` Java + `1,230` Python) | Java: **`Youden +66.58%`** (`TPR 67.56%`, `FPR 0.98%`, `Prec 98.66%`); Python: **`Youden +54.49%`** (`TPR 57.96%`, `FPR 3.47%`) | `8.93 s` |
| **2** | **OWASP crAPI `v1.1.5`** | Live 10-container microservice Docker API (`identity` Java, `workshop` Python, `community` Go, `web` Nginx/React) + 4-lang source/IaC/SCA | Live 4-Role BOLA/BFLA: **`4/4` TP, `0/4` FP (`Youden +100.0%`)** + OpenAPI 3 BFLA; Static: **`37` verified findings (`0` vendor FP, `6/6` crAPI classes)** | `2.32 s` live / `2.48 s` static |
| **3** | **OWASP Juice Shop `v17.1.1`** | Live Docker container + `5` Soft-200 Decoy Servers + 6-route live JWT BOLA vs Nuclei `v3.11.1` | **`1` confirmed posture NVT, `0` Decoy FPs**, Live JWT BOLA: **`2/2` TP, `0/4` FP (`Youden +100.0%`)** (`11.0x` faster than Nuclei) | `2.32 s` |
| **4** | **OWASP VAmPI `latest`** | Live Docker REST API (`erev0s/vampi:latest`) + 6-route 4-Role JWT BOLA/BFLA + OpenAPI v3 + JWT `HS256` | Live 4-Role BOLA/BFLA: **`3/3` TP, `0/3` FP (`Youden +100.0%`)** + OpenAPI v3 NVT + `HS256` weak-key posture | `0.46 s` |
| **5** | **NSA/NIST Juliet Test Suite `v1.3`** | Official NIST SARD `Java v1.3` (`1,084` units across `11` CWEs) + `C/C++ v1.3` (`660` units across `6` CWEs) balanced `OMITGOOD` vs `OMITBAD` | Juliet Java v1.3: **`TPR 55.54%`, `FPR 0.00%` (`0/542` FP, `100.0%` Precision, `Youden +55.54%`)**; Juliet C/C++ v1.3: `60` TP, `FPR 3.03%` | `3.86 s` |
| **6** | **CWE-Bench-Java** (`iris-sast/cwe-bench-java`) | `109` evaluated real-world historical GitHub Java CVEs (Apache, Spring, Keycloak, WildFly, Jenkins, DSpace, Yamcs; zero Maven/Gradle build) | **`25/109` (`22.94%`) Any-SAST, `17/109` (`15.60%`) Exact-CWE** (`CWE-022` `28.85%..30.77%`, `CWE-078` `41.67%`; matches full-build CodeQL `22.5%` baseline without JVM build) | `12.48 s` |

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
