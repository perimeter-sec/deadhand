# SPECTRE CLI & CI/CD Reference (`spectre_cli.py`)

## 1. Quick Diagnostics & Studio UI

```bash
# Verify compiled Rust/Go/C++17 kernels, UDS/loopback daemon, 101 socket verifiers & Threat-Intel DB
python3 spectre_cli.py --doctor

# Run 1 MB native C++17 + Rust + Go throughput micro-benchmark
python3 spectre_cli.py --benchmark

# Launch cross-platform Browser Studio UI on 127.0.0.1:8480 (macOS, Windows, Linux, SSH tunnel)
python3 spectre_cli.py --ui
python3 spectre_cli.py --ui 127.0.0.1:9090 --lang uz
```

## 2. Infrastructure, Container & Web/API Verification

```bash
# Full enterprise EASM, 101-protocol socket demux, NVT v3 DAG & CIS Level-2 scoring
python3 spectre_cli.py --target example.org --profile enterprise_deep --cis-level 2 --fail-on high --min-qod 90

# Multi-Role Stateful BOLA / BFLA differential verification
python3 spectre_cli.py --target https://api.example.org \
  --profile deep_web_dast \
  --auth-a "Authorization: Bearer <TOKEN_USER_A>" \
  --auth-b "Authorization: Bearer <TOKEN_USER_B>" \
  --auth-admin "Authorization: Bearer <TOKEN_ADMIN>"

# Extraction-free OCI tarball or remote OCI Registry v2 container LSC & SBOM inspection
python3 spectre_cli.py --target oci:///path/to/image.tar
python3 spectre_cli.py --target oci-registry://ghcr.io/org/service:1.2.0

# Boreas multi-probe subnet alive discovery & DHCP-resilient Asset CMDB inspection
python3 spectre_cli.py --discover-alive 10.20.30.0/24
python3 spectre_cli.py --asset-cmdb all

# Evaluate 360-control declarative CIS Level-1/2 & DISA STIG benchmarks
python3 spectre_cli.py --audit-benchmark linux_os:/etc/ssh/sshd_config
```

## 3. White-Box SAST, Call-Site VEX SCA & Differential Pull-Request Gate

```bash
# Full repository 6-language AST/CFG/SSA SAST, 25-manifest VEX SCA, IaC & secret verification
python3 spectre_cli.py --source-path /path/to/repo --fail-on high --min-qod 90

# Fast incremental PR gate scanning only changed files + 4-hop reverse-import dependents (0 git subprocesses)
python3 spectre_cli.py --source-path . --since-git-ref origin/main --fail-on high --min-qod 90

# Compare attack-surface & vulnerability drift against baseline project #1
python3 spectre_cli.py --target example.org --diff-project 1 --fail-on-drift
```

## 4. Open YAML Plugin Authoring SDK

```bash
# Scaffold a schema-linked YAML v2 plugin in plugins/
python3 spectre_cli.py --new-plugin CVE-2026-1001

# Lint a single plugin or full directory against schema, Law 21/34 & 5-persona Soft-200 decoy fuzzer
python3 spectre_cli.py --validate-plugin plugins/custom_cve_2026_1001_posture.yaml
python3 spectre_cli.py --validate-plugin plugins

# Execute a single plugin against an authorized target with step-by-step HTTP wire trace
python3 spectre_cli.py --test-plugin plugins/grafana_health_semver_posture.yaml --target http://127.0.0.1:3000 --debug-wire
```

## 5. CI/CD Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Scan or validation succeeded with no policy threshold breach |
| `1` | Invalid CLI argument, fail-closed proxy/DB error, or failed `--doctor` / `--validate-plugin` check |
| `2` | Verified finding (`>= --min-qod`) met or exceeded `--fail-on` severity gate |
| `3` | New High or Critical attack-surface/finding drift detected (`--fail-on-drift`) |
| `130` | Clean `SIGINT` interruption with atomic SQLite WAL checkpoint saved (`--resume-project <ID>`) |
