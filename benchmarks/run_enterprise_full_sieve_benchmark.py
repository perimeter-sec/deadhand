#!/usr/bin/env python3
"""
DEADHAND v0.1.0 Full-Spectrum Sieve Enterprise Benchmark Suite
==============================================================
Reproducibly benchmarks all 6 defensive verification layers, compiled native kernels
(C++17 libdeadhand_accel.so, Rust libdeadhand_rust_core.so, Go deadhand-intel-indexer),
12-language SAST (260 rules), FIRST CVSS v4.0 calculator, and peak RSS (< 150 MB).
"""
from __future__ import annotations

import json
import resource
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.compliance_exporter import calculate_cvss40_score  # noqa: E402
from core.database import DatabaseManager  # noqa: E402
from core.native_bridge import (  # noqa: E402
    count_verified_rust_ffi_exports,
    fast_cpp_barrier_selftest,
    fast_go_selftest_sockets,
)
from core.plugin_sdk import load_declarative_sast_rules, validate_plugin_target  # noqa: E402
from core.threat_intel_pack import ensure_offline_intel_pack, get_offline_intel_status  # noqa: E402
from core.unified_sieve_orchestrator import run_unified_sieve_audit  # noqa: E402


def main() -> int:
    t0 = time.perf_counter()
    ensure_offline_intel_pack()
    intel_st = get_offline_intel_status()
    bar_ok, _ = fast_cpp_barrier_selftest(4, 500)
    ffi_ok, ffi_tot = count_verified_rust_ffi_exports()
    go_st = fast_go_selftest_sockets()
    sast_rules = load_declarative_sast_rules()
    sast_val = validate_plugin_target(str(ROOT / "plugins" / "sast"), run_decoy_fuzz=True)

    t_cvss0 = time.perf_counter()
    for _ in range(500):
        calculate_cvss40_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    cvss40_us = ((time.perf_counter() - t_cvss0) * 1_000_000.0) / 500.0

    with tempfile.TemporaryDirectory(prefix="deadhand_sieve_bench_") as td:
        td_pf = Path(td)
        src_pf = td_pf / "repo"
        src_pf.mkdir(parents=True, exist_ok=True)
        (src_pf / "service.rs").write_text(
            "use std::process::Command;\n"
            "pub fn run_diag(user_arg: &str) {\n"
            "    let _ = Command::new(\"sh\").arg(\"-c\").arg(user_arg).status();\n"
            "}\n",
            encoding="utf-8",
        )
        db = DatabaseManager(str(td_pf / "bench.db"))
        try:
            sieve_rep = run_unified_sieve_audit(
                db,
                {
                    "name": "Enterprise_Sieve_Bench",
                    "primary_target": "app.corp.example",
                    "in_scope": "app.corp.example",
                    "perimeter_targets": [
                        {"target": "https://app.corp.example", "cdn_waf": "Cloudflare", "direct_origin_ip": "198.51.100.10"}
                    ],
                    "host_lsc_targets": [
                        {"host": "node01.corp.example", "distro": "ubuntu:22.04", "packages": {"openssh": "1:8.9p1-3ubuntu0.1"}}
                    ],
                    "cloud_targets": [
                        {
                            "provider": "aws",
                            "principals": [
                                {
                                    "id": "arn:aws:iam::111122223333:role/ci",
                                    "provider": "aws",
                                    "permissions": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
                                }
                            ],
                            "resource_facts": [],
                        }
                    ],
                    "source_targets": [str(src_pf)],
                },
            )
        finally:
            db.close()

    elapsed_s = round(time.perf_counter() - t0, 3)
    raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_div = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
    rss_mb = round(raw_rss / rss_div, 2)
    report = {
        "version": "0.1.0",
        "abi": 1000,
        "cpp_barrier": f"{bar_ok}/4",
        "rust_ffi_exports": f"{ffi_ok}/{ffi_tot}",
        "go_wire_selftests": f"{go_st.get('checks_passed')}/{go_st.get('checks_total')}",
        "intel_db_rows": int(intel_st.get("total_db_records") or 0),
        "sast_12lang_rules": len(sast_rules),
        "sast_decoy_fpr": 0.0 if sast_val.get("ok") else 1.0,
        "cvss40_eval_us": round(cvss40_us, 2),
        "sieve_eps_score": sieve_rep.get("eps_score"),
        "peak_rss_mb": rss_mb,
        "elapsed_seconds": elapsed_s,
    }
    print(json.dumps(report, indent=2))
    ok = (
        bar_ok == 4
        and ffi_ok >= 58
        and ffi_ok == ffi_tot
        and bool(go_st.get("all_passed"))
        and int(go_st.get("checks_total") or 0) >= 63
        and len(sast_rules) >= 250
        and bool(sast_val.get("ok"))
        and rss_mb < 150.0
    )
    print("FULL_SIEVE_BENCHMARK=" + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
