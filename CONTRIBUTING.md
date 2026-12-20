# Contributing to DEADHAND

Contributions to protocol verifiers, YAML v2 / NVT v3 rules, CIS/DISA STIG benchmarks, SAST taint rules, and cross-platform packaging are welcome.

## 1. Core Engineering Standards

1. **Strictly Defensive & Read-Only:** DEADHAND is an authorized defensive posture, static analysis, and compliance verification platform. Destructive payloads, state-mutating exploits, or brute-force modules are rejected.
2. **Zero False Positives (`QoD >= 80%`):** Every HTTP or API check must include concrete structural/content matchers or SemVer extractors and pass the 5-persona Soft-200 decoy fuzzer (`python3 deadhand_cli.py --validate-plugin plugins`).
3. **Zero External CLI Wrappers:** Network, protocol, container, and static analyzers live natively in Go (`core/native/*.go`), Rust (`core/native/*.rs`), and C++17 (`core/native/*.cpp`). Do not add `subprocess` wrappers around external scanner binaries or Python `requests`/`bs4`/`dnspython` dependencies.
4. **Memory & Boundary Safety:**
   - Rust FFI exports (`#[no_mangle] pub extern "C" fn`) must check `.is_null()`, wrap execution in `catch_unwind`, and use zero `.unwrap()` / `.expect()` calls.
   - C++17 code must compile cleanly with `-Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong -std=c++17` and cleanse sensitive key material with `OPENSSL_cleanse`.
   - Go modules must pass `go vet .` and honor `proxy_url` fail-closed routing.
5. **Semantic Versioning 2.0.0 & Weekly Sunday Release Cadence:** Daily commits and pull requests to `main` must leave the active `0.1.x` version string unchanged and document user-visible additions, fixes, and security hardening under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md). Official version releases (`v0.1.0` -> `v0.1.1` -> `v0.1.2`, sequential `+0.0.1` increments) are cut weekly on **Sundays**.

## 2. Local Verification Before Opening a Pull Request

```bash
# 1. Validate all YAML plugins against schema and Soft-200 decoy fuzzer
python3 deadhand_cli.py --validate-plugin plugins

# 2. Verify standalone native kernel diagnostics (even with empty PATH)
env PATH="" /usr/bin/python3 deadhand_cli.py --doctor

# 3. Run AST integrity, loopback benchmark, and regression suites
python3 tests/test_integrity_gate.py
python3 tests/test_local_benchmark.py
python3 tests/test_audit_remediation_suite.py
```
