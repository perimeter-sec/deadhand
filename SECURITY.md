# Security Policy

## Supported Versions

Security fixes and advisory updates are maintained on the current `0.1.x` release track (with daily fixes landing on `main`, 6-hour signed Threat-Intel feed updates, and weekly Sunday `+0.0.1` patch releases distributed via GitHub Releases, GHCR, Homebrew, and the RSA-4096 signed APT repository `apt-repo`).

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

If you identify a memory-safety defect in the native C++17 or Rust FFI kernels (`core/native/`), a SSRF / DNS-rebinding / proxy-bypass issue in `ScopeGuard` or the Go transport layer, a DOM XSS / WebKit2 sandbox issue in `ui/studio_app.html`, or a dependency supply-chain issue:

1. **Do not open a public GitHub issue** containing proof-of-concept details prior to remediation.
2. Report the vulnerability privately via [GitHub Private Vulnerability Reporting](https://github.com/perimeter-sec/deadhand/security/advisories/new).
3. Include affected component paths, reproduction steps on a local loopback fixture, and impact classification (`CWE` / `CVSS v3.1`).

Reports are triaged within 72 hours, and verified fixes are released with regression tests in `tests/test_audit_remediation_suite.py` and rebuilt signed `.deb` packages.

## Operational Scope & Responsible Use

DEADHAND is engineered strictly for **authorized defensive application security auditing, external attack surface management (EASM), static/composition analysis (SAST/SCA/IaC), and DevSecOps compliance verification**. All network verifiers enforce read-only protocol handshakes, strict RFC-1123 / CIDR scope boundaries, and fail-closed proxy routing.
