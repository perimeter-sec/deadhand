# Reproducible Precision, Recall, Throughput & Memory Benchmarks

Every metric published in this document is produced by deterministic scripts tracked in [`benchmarks/`](../benchmarks/) that you can execute locally in under 5 seconds without external internet access or cloud credentials.

## 1. Run the Benchmark Suite Yourself

```bash
# Run the 4-domain labeled Precision / Recall / Peak-RSS evaluation + 1 MB kernel throughput test:
./benchmarks/run_public_benchmarks.sh

# Emit machine-readable JSON for CI regression tracking:
python3 benchmarks/evaluate_precision_recall.py --json

# Optional: launch local loopback Docker Compose targets (OWASP Juice Shop + OpenAPI multi-tenant mock):
./benchmarks/run_public_benchmarks.sh --with-docker-targets
```

## 2. Measured End-to-End Verification Precision, Recall & Peak RSS

Measured via [`benchmarks/evaluate_precision_recall.py`](../benchmarks/evaluate_precision_recall.py) across `29` labeled ground-truth cases (`13` true vulnerabilities and `16` adversarial false-positive traps):

| Verification Suite | Kernel | TP | FP | TN | FN | Precision | Recall | FP Rate | Wall Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Stateful 4-Role BOLA & Soft-200 Decoys** | Go | 2 | 0 | 6 | 0 | `100.0%` | `100.0%` | `0.0%` | `575.5 ms` |
| **6-Lang AST/CFG/SSA SAST & Dominator Guards** | Rust | 6 | 0 | 4 | 0 | `100.0%` | `100.0%` | `0.0%` | `3.8 ms` |
| **Call-Site Symbol VEX Reachability** | Rust | 3 | 0 | 3 | 0 | `100.0%` | `100.0%` | `0.0%` | `0.1 ms` |
| **Zero-Extraction OCI Whiteout & Backport LSC** | Go + Rust | 2 | 0 | 3 | 0 | `100.0%` | `100.0%` | `0.0%` | `12.1 ms` |
| **Aggregate Total** | **Rust + Go** | **13** | **0** | **16** | **0** | **`100.0%`** | **`100.0%`** | **`0.0%`** | **`591.6 ms`** |

- **Measured Peak Process RSS:** `46.32 MB` (enforced ceiling: `< 150.0 MB` per Law 23).
- **OCI Disk Extraction Footprint:** `0 bytes` written to temporary disk (`tar`/`gzip`/`zstd` layers and `.wh.` whiteouts streamed in memory).

### What the Adversarial False-Positive Traps Test

- **5 Soft-200 Web Decoy Personas:** All `30` YAML v2 posture plugins are executed live against a React SPA catch-all router (`200 OK` HTML), a Cloudflare WAF interstitial (`200 OK`), an OIDC SSO login wall (`200 OK`), and a JSON `{"status":404}` soft-404 responder (`200 OK`).
- **Multi-Tenant AuthZ Isolation vs Public Endpoints:** Verifies that `fast_go_verify_bola_live` flags cross-tenant `Role-B` read access to `Role-A` records (`CWE-639`) while staying silent on properly isolated `403` endpoints and public catalog endpoints where `Guest == Role-A == Role-B`.
- **CFG Dominator Early-Return Guards & SSA Reassignment Kills:** Verifies that strict allowlist early-return guards (`if (!/^[0-9]+$/.test(id)) return null;`, Go `if _, err := strconv.Atoi(idStr); err != nil { return }`), Java `PreparedStatement` bind parameters, and SSA constant reassignments (`cmd = 'uptime'`) suppress false positives without losing recall on 3-file TypeScript generic calls (`db.query<Record<string, unknown>>(...)`).
- **OCI Layer Whiteouts & Debian Security Backports:** Verifies that a vulnerable package deleted in an upper container layer (`.wh.pyyaml-5.3.1.dist-info`) and a patched Debian security revision (`2.5.0-1+deb12u1`) produce zero stale alerts.

## 3. Native Kernel Micro-Benchmark (`python3 spectre_cli.py --benchmark`)

Measured on a single Linux x86_64 core over a 1 MB buffer (`ABI v1000`):

| Native Kernel Stage | Language | Measured Throughput |
| :--- | :---: | :---: |
| MurmurHash3 Asset & Favicon Fingerprinter | C++17 | `3,751.8 MB/s` |
| NVT HTTP Body Signature Classifier (`.rodata`) | C++17 | `1,987.0 MB/s` |
| 6-Language SAST Zero-Copy Byte Automaton | Rust | `1,636.1 MB/s` |
| Case-Insensitive FNV-1a64 Token Indexer | C++17 | `1,031.8 MB/s` |
| Secret & AI Credential Pre-Filter Mask | C++17 | `855.3 MB/s` |
| JS Route / Sink / SourceMap Token Scanner | C++17 | `838.3 MB/s` |
| HTTP Header & Cookie CPE 2.3 Automaton | Rust | `565.5 MB/s` |
| Structural DOM/JSON Soft-200 Skeleton Hash | C++17 | `197,170.8 MB/s` |

## 4. Known Limitations & When to Use Another Tool

Trustworthy security engineering requires stating clearly what an engine **does not** do:

1. **6 Supported SAST Languages (Not 30+):** SPECTRE's offline AST/CFG/SSA taint engine analyzes **Python, JavaScript/TypeScript, Go, Java, PHP, and C#**. It does not analyze Rust, C/C++, Swift, Kotlin, Ruby, or Solidity source code. For C/C++ memory-safety dataflow or 30+ language pattern rules, use **CodeQL** or **Semgrep**.
2. **4-Hop Call-Graph Bound & Dynamic Reflection:** Inter-procedural SAST propagation is bounded to **4 cross-file hops** and resolves explicit module imports and field assignments (`this.state` / `self.ctx`). Taint flowing through runtime reflection (`Method.invoke`, `getattr`), dependency-injection containers, or external message brokers (`Kafka`/`RabbitMQ` producer-to-consumer hops) is not tracked statically.
3. **Zero-Browser Lexical SPA Discovery vs Headless DOM Execution:** SPECTRE deliberately ships zero headless Chromium subprocesses to maintain `< 150 MB` RSS and air-gapped portability. While the Rust HTML5/JS/Webpack/Vite chunk lexer and `.js.map` unpacker recover static SPA API routes, heavily obfuscated WebAssembly or runtime-computed client routes require routing an interactive browser session through SPECTRE's built-in loopback proxy (`127.0.0.1:8088`).
4. **Curated High-QoD Rule Pack vs Broad Recon Template Libraries:** SPECTRE ships `2,355` curated rules where every check must satisfy `QoD >= 80%` (SemVer extractor, protocol handshake, or Dual-Baseline proof). If your engagement requires broad bug-bounty reconnaissance across `9,000+` community templates, pair **ProjectDiscovery Nuclei** for wide discovery and **SPECTRE** for zero-FP verification, 4-role BOLA diffing, and container/host LSC auditing.
