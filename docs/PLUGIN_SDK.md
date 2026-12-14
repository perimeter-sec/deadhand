# SPECTRE Open YAML & NVT v3 Plugin Authoring SDK

SPECTRE makes authoring deterministic, zero-false-positive (`0%` Soft-200 FP) vulnerability and posture checks a **3-minute workflow** with full VS Code / JetBrains auto-completion and built-in decoy fuzzing.

## 1. JSON Schemas & IDE Auto-Completion

Point your editor's YAML/JSON language server at the schemas in [`schemas/`](../schemas/):

- `schemas/spectre-plugin-v2.schema.json` — Stateful multi-step YAML v2 plugins (`plugins/*.yaml`)
- `schemas/spectre-nvt-v3.schema.json` — Topological `HostKB` `Detect -> Gate -> Verify` NVT v3 rules (`config/nvt_v3_enterprise_pack.json`)
- `schemas/spectre-cis-stig.schema.json` — Declarative CIS Level-1/2 & DISA STIG controls (`config/cis_stig_declarative_pack.json`)

Every scaffolded YAML plugin automatically includes:

```yaml
# yaml-language-server: $schema=../schemas/spectre-plugin-v2.schema.json
```

## 2. Three-Step Authoring Workflow

### Step 1: Scaffold a New Plugin

```bash
python3 spectre_cli.py --new-plugin CVE-2026-4100
```

This creates `plugins/custom_cve_2026_4100_posture.yaml` pre-populated with SPDX metadata, `mandatory_keys` `HostKB` gating, JSON/regex version extraction, SemVer bounds, and remediation fields.

### Step 2: Validate Against Schema & 5-Persona Soft-200 Decoy Fuzzer

```bash
python3 spectre_cli.py --validate-plugin plugins/custom_cve_2026_4100_posture.yaml
```

`--validate-plugin` enforces:
1. Strict schema types, read-only HTTP methods (`GET`, `HEAD`, `POST`, `OPTIONS`), and valid regex syntax;
2. Zero `'Info'` noise (`Law 7`) and zero circular `cve/detected=` placeholder stubs (`Law 34`);
3. Complete `Law 21` Triad coverage (safe read-only reproducer, remediation patch, and MITRE ATT&CK v15 / NIST CSF 2.0 crosswalk);
4. **Live Go Runner Execution against 5 Adversarial Decoys** (`React SPA Soft-200`, `Nginx Default Welcome`, `Cloudflare 403 Block`, `Generic JSON Health {"version":null}`, and `Hosting Panel Parking Page`) — failing immediately if any decoy produces a false positive.

### Step 3: Live Wire-Trace Testing

```bash
python3 spectre_cli.py --test-plugin plugins/custom_cve_2026_4100_posture.yaml \
  --target http://127.0.0.1:8080 --debug-wire
```

## 3. Generating Plugins from Official OASIS CSAF 2.0 Advisories

To bootstrap YAML v2 rules from vendor OASIS CSAF 2.0 JSON advisories:

```bash
python3 tools/nvt_sdk_generator.py --from-csaf advisory.csaf.json --out-dir /tmp/generated_plugins
```
