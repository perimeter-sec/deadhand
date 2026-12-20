# DEADHAND Open YAML & NVT v3 Plugin Authoring SDK

DEADHAND makes authoring deterministic, zero-false-positive (`0%` Soft-200 FP) vulnerability and posture checks a **3-minute workflow** with full VS Code / JetBrains auto-completion and built-in decoy fuzzing.

## 1. JSON Schemas & IDE Auto-Completion

Point your editor's YAML/JSON language server at the schemas in [`schemas/`](../schemas/):

- `schemas/deadhand-plugin-v3.schema.json` — Unified Open YAML Plugin SDK v3 (`http-nvt`, `tcp-udp-wire`, `host-lsc`, `cloud-cspm`, `sast-treesitter`)
- `schemas/deadhand-plugin-v2.schema.json` — Stateful multi-step YAML v2 plugins (`plugins/*.yaml`)
- `schemas/deadhand-sast-rule-v1.schema.json` — Declarative 12-language hybrid (`8` `tree-sitter` + `4` pure-Rust CST) CFG/Phi-SSA SAST rules (`plugins/sast/*.yaml`, `260` rules)
- `schemas/deadhand-nvt-v3.schema.json` — Topological `HostKB` `Detect -> Gate -> Verify` NVT v3 rules (`config/nvt_v3_enterprise_pack.json`)
- `schemas/deadhand-cis-stig.schema.json` — Declarative CIS Level-1/2 & DISA STIG controls (`config/cis_stig_declarative_pack.json`)

Every scaffolded YAML plugin automatically includes:

```yaml
# yaml-language-server: $schema=../schemas/deadhand-plugin-v2.schema.json
```

## 2. Three-Step Authoring Workflow

### Step 1: Scaffold a New Plugin

```bash
python3 deadhand_cli.py --new-plugin CVE-2026-4100
```

This creates `plugins/custom_cve_2026_4100_posture.yaml` pre-populated with SPDX metadata, `mandatory_keys` `HostKB` gating, JSON/regex version extraction, SemVer bounds, and remediation fields.

### Step 2: Validate Against Schema & 5-Persona Soft-200 Decoy Fuzzer

```bash
python3 deadhand_cli.py --validate-plugin plugins/custom_cve_2026_4100_posture.yaml
```

`--validate-plugin` enforces:
1. Strict schema types, read-only HTTP methods (`GET`, `HEAD`, `POST`, `OPTIONS`), and valid regex syntax;
2. Zero `'Info'` noise (`Law 7`) and zero circular `cve/detected=` placeholder stubs (`Law 34`);
3. Complete `Law 21` Triad coverage (safe read-only reproducer, remediation patch, and MITRE ATT&CK v15 / NIST CSF 2.0 crosswalk);
4. **Live Go Runner Execution against 5 Adversarial Decoys** (`React SPA Soft-200`, `Nginx Default Welcome`, `Cloudflare 403 Block`, `Generic JSON Health {"version":null}`, and `Hosting Panel Parking Page`) — failing immediately if any decoy produces a false positive.

### Step 3: Live Wire-Trace Testing

```bash
python3 deadhand_cli.py --test-plugin plugins/custom_cve_2026_4100_posture.yaml \
  --target http://127.0.0.1:8080 --debug-wire
```

## 3. Generating Plugins from Official OASIS CSAF 2.0 Advisories

To bootstrap YAML v2 rules from vendor OASIS CSAF 2.0 JSON advisories:

```bash
python3 tools/nvt_sdk_generator.py --from-csaf advisory.csaf.json --out-dir /tmp/generated_plugins
```

## 4. Authoring Open YAML `tree-sitter` SAST Rules (`plugins/sast/*.yaml`)

Drop any `kind: sast-taint-v1` YAML rule into `plugins/sast/` to evaluate custom sinks, sources, and sanitizers over DEADHAND's 12-language hybrid Rust SAST engine (`8` compiled `tree-sitter 0.25` C grammars + `4` pure-Rust compiler CSTs, Basic-Block CFG dominator kills, and `CfgPhiNode` SSA) — **zero Rust recompilation required**:

```yaml
# yaml-language-server: $schema=../../schemas/deadhand-sast-rule-v1.schema.json
id: SAST-CUSTOM-GRAPHQL-SQL
kind: sast-taint-v1
title: TypeScript GraphQL Resolver Unparameterized SQL Query (CWE-89)
category: Injection / Data-Flow (SAST)
severity: Critical
cvss: 9.1
cwe: CWE-89
owasp: A03:2021
qod: 95
languages: [typescript, javascript]
mode: taint
callees: [pool.query, db.query]
sources: [args., ctx.req.query]
param_sources: true
sanitizers: [parseInt, Number]
tainted_arg_indices: [0]
require_single_arg: true
remediation: "Use parameterized placeholders (`pool.query('SELECT ... WHERE id = $1', [id])`)."
test_cases:
  true_positive:
    language: typescript
    code: |
      export function resolveTenant(pool: any, slug: string) {
        return pool.query(`SELECT id FROM tenants WHERE slug = '${slug}'`);
      }
  true_negative:
    language: typescript
    code: |
      export function resolveTenantSafe(pool: any, slug: string) {
        return pool.query('SELECT id FROM tenants WHERE slug = $1', [slug]);
      }
```

Validate all `55` HTTP/NVT v2 plugins and `260` 12-language SAST rules (`315` total open YAML plugins) in one command:

```bash
python3 deadhand_cli.py --validate-plugin plugins
```
