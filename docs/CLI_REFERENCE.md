# DEADHAND CLI & CI/CD Reference (`deadhand-core` & `deadhand_cli.py`)

## 1. Zero-Python Static Go CLI (`deadhand-core` / `deadhand`, `CGO_ENABLED=0`)

Operate extraction-free OCI container LSC, 127-protocol socket posture checks, Defensive MIT YAML NVTs, and 4-Role BOLA diffing with **zero Python, GTK, or C++ runtime dependencies** via direct `SQLite format 3` B-Tree `io.ReaderAt` page seeks (`< 35 MB` RSS):

```bash
# Verify standalone CGO_ENABLED=0 binary & direct SQLite3 B-Tree index health (runs with env PATH="")
deadhand-core doctor
deadhand-core doctor --json

# Extraction-free container image LSC audit (dpkg Source: & apk o: origin normalized, 0 MB temp disk)
deadhand-core oci ./app-image.tar
deadhand-core oci oci-registry://ghcr.io/org/service:1.2.0 --json

# Read-only 127-protocol TCP/UDP posture & HostKB-gated web NVT check
deadhand-core scan https://staging.example.org --ports 22,80,443,6379 --json

# Standalone Role-A vs Role-B cross-tenant BOLA differential check
deadhand-core bola --url https://api.example.org/v2/orgs/101/invoices \
  --role-a "Authorization: Bearer <TOKEN_ROLE_A>" \
  --role-b "Authorization: Bearer <TOKEN_ROLE_B>" --json
```

## 2. Full Polyglot Diagnostics & Studio UI (`deadhand_cli.py`)

```bash
# Verify compiled Rust tree-sitter + Go + C++17 kernels, UDS daemon, 5,858 NVTs & 641k+ Threat-Intel DB
python3 deadhand_cli.py --doctor

# Run 1 MB native C++17 + Rust + Go throughput micro-benchmark
python3 deadhand_cli.py --benchmark

# Launch cross-platform Browser Studio UI on 127.0.0.1:8480 (macOS, Windows, Linux, SSH tunnel)
python3 deadhand_cli.py --ui
python3 deadhand_cli.py --ui 127.0.0.1:9090 --lang uz
```

## 3. Infrastructure, Container & Web/API Verification

```bash
# Full enterprise EASM, 127-protocol socket demux, NVT v3 DAG & CIS Level-2 scoring
python3 deadhand_cli.py --target example.org --profile enterprise_deep --cis-level 2 --fail-on high --min-qod 90

# Multi-Role Stateful BOLA / BFLA differential verification
python3 deadhand_cli.py --target https://api.example.org \
  --profile deep_web_dast \
  --auth-a "Authorization: Bearer <TOKEN_USER_A>" \
  --auth-b "Authorization: Bearer <TOKEN_USER_B>" \
  --auth-admin "Authorization: Bearer <TOKEN_ADMIN>"

# Extraction-free OCI tarball or remote OCI Registry v2 container LSC & SBOM inspection
python3 deadhand_cli.py --target oci:///path/to/image.tar
python3 deadhand_cli.py --target oci-registry://ghcr.io/org/service:1.2.0

# Boreas multi-probe subnet alive discovery & DHCP-resilient Asset CMDB inspection
python3 deadhand_cli.py --discover-alive 10.20.30.0/24
python3 deadhand_cli.py --asset-cmdb all

# Evaluate 360-control declarative CIS Level-1/2 & DISA STIG benchmarks
python3 deadhand_cli.py --audit-benchmark linux_os:/etc/ssh/sshd_config
```

## 4. White-Box SAST, Call-Site VEX SCA & Differential Pull-Request Gate

```bash
# Full repository 12-language Hybrid CST/CFG/Phi-SSA SAST (260 rules), 25-manifest 2-hop VEX SCA, IaC & secret verification
python3 deadhand_cli.py --source-path /path/to/repo --fail-on high --min-qod 90

# Fast incremental PR gate scanning only changed files + 4-hop reverse-import dependents (0 git subprocesses)
python3 deadhand_cli.py --source-path . --since-git-ref origin/main --fail-on high --min-qod 90

# Compare attack-surface & vulnerability drift against baseline project #1
python3 deadhand_cli.py --target example.org --diff-project 1 --fail-on-drift
```

## 5. Open YAML Plugin Authoring SDK

```bash
# Scaffold a schema-linked YAML v2 plugin in plugins/
python3 deadhand_cli.py --new-plugin CVE-2026-1001

# Lint a single plugin or full directory against schema, Law 21/34 & 5-persona Soft-200 decoy fuzzer
python3 deadhand_cli.py --validate-plugin plugins/custom_cve_2026_1001_posture.yaml
python3 deadhand_cli.py --validate-plugin plugins

# Execute a single plugin against an authorized target with step-by-step HTTP wire trace
python3 deadhand_cli.py --test-plugin plugins/grafana_health_semver_posture.yaml --target http://127.0.0.1:3000 --debug-wire
```

## 6. CI/CD Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Scan or validation succeeded with no policy threshold breach |
| `1` | Invalid CLI argument, fail-closed proxy/DB error, or failed `--doctor` / `--validate-plugin` check |
| `2` | Verified finding (`>= --min-qod`) met or exceeded `--fail-on` severity gate |
| `3` | New High or Critical attack-surface/finding drift detected (`--fail-on-drift`) |
| `130` | Clean `SIGINT` interruption with atomic SQLite WAL checkpoint saved (`--resume-project <ID>`) |
