---
name: False Positive, Soundness Gap, or Runtime Bug Report
about: Report a false positive (QoD violation), SAST/VEX recall gap, or cross-platform issue
title: "[Bug/FP] <Subsystem>: <Concise Summary>"
labels: ["bug", "triage-qod"]
---

## Classification

- **Issue Type:** `False Positive` / `False Negative (Recall Gap)` / `Native Kernel / CLI Bug` / `Browser Studio UI`
- **DEADHAND Version & OS:** (run `python3 deadhand_cli.py --doctor` and paste the 1-line summary)
- **Subsystem:** (`4-Role BOLA` / `YAML v2 Plugin` / `127-Protocol Socket` / `Rust 12-Lang Hybrid CST-CFG-SSA SAST` / `OCI Container LSC` / `Studio UI`)

## Minimal Reproducer (Sanitized — Never Paste Live Domains or Secrets)

Provide a minimal sanitized code snippet, mock HTTP response header/body, or `benchmarks/evaluate_precision_recall.py` test case reproducing the issue:

```text
# Paste minimal sanitized reproducer here (use example.org for hostnames)
```

## Observed vs Expected Behavior

- **Observed Output (`rule_id`, `cwe`, `qod_score`):**
- **Expected Output & Architectural Reason:**
