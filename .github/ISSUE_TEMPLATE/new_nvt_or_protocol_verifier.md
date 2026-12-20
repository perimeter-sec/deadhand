---
name: New YAML v2 Plugin, NVT v3 Rule, or Protocol Verifier
about: Propose or contribute a zero-false-positive posture plugin or wire protocol verifier
title: "[Rule/Verifier] <Service or CVE-ID>: <Short Posture Description>"
labels: ["enhancement", "good first issue", "plugin-sdk"]
---

## Target Software, Protocol, or Advisory

- **Vendor / Product / Protocol:** (e.g., `Grafana`, `Valkey`, `OPC-UA`, `CVE-2026-XXXX`)
- **Affected Versions / CPE 2.3:** (e.g., `cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*`, `< 11.4.1`)
- **CWE & OWASP Category:** (e.g., `CWE-306`, `A05:2021 - Security Misconfiguration`)

## Non-Destructive Verification Logic (QoD >= 80%)

Describe how DEADHAND can deterministically verify this posture issue without mutating target state or triggering Soft-200 SPA false positives:

1. **Pre-Flight `HostKB` Gate (`mandatory_keys` / `required_ports`):**
2. **Read-Only Wire Request (`GET` / `HEAD` / `OPTIONS` or TCP/UDP handshake):**
3. **Deterministic Proof Extractor (`match_all`, JSON/Regex SemVer extractor, or protocol banner struct):**
4. **Soft-200 & Backport Exclusion (`excluded_keys`, `negative_words`, Debian/RHEL LSC suppression):**

## Validation Checklist (For Pull Requests)

```bash
python3 deadhand_cli.py --new-plugin CVE-2026-XXXX --plugin-out plugins/my_check.yaml
python3 deadhand_cli.py --validate-plugin plugins/my_check.yaml
```

- [ ] `--validate-plugin` passes JSON Schema validation and scores `0` false positives across all 5 Soft-200 decoy personas.
- [ ] Includes a safe read-only `curl` / `openssl` reproducer and concrete remediation guidance.
