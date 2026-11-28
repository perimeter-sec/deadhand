"""
Unit & Integration Tests for SPECTRE OpenVAS + Nessus + Multi-Cloud Synthesis
=============================================================================
Verifies:
1. Rust Notus `.ksplice` / `.fips` / `@module:stream` LSC guard & Debian `forky/duke` codename detection.
2. GVMD-style OS-family Boolean AND CPE context gating (`host_os_hint`).
3. Go Clustered YAML Plugin `excluded_keys` & `required_ports` pre-flight gating.
4. Go Multi-Cloud S3 `AccessControlPolicy` (`WRITE` ACL), Azure Blob `<EnumerationResults>`, and GCP IAM `allUsers`.
5. Rust Heuristic Secret Entropy & Placeholder/UUID suppressor (`fast_is_authentic_secret`).
6. HTTP `429/503` Adaptive RPS Throttler & OpenVAS `mean + 3 * std_dev` RTT timeout calibration.
7. Tenable APA-superior `Crown Jewel` ACR & Threat-BT VPR Priority Scorer + Law 21 `T1530` triad.
"""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.advisory_kb import (
    detect_distro_family,
    evaluate_distro_package_advisory,
    match_version_advisories,
)
from core.compliance_exporter import map_finding_compliance_controls
from core.http_engine import RateLimitedHttpEngine
from core.native_bridge import (
    fast_distro_pkg_comparable,
    fast_go_audit_cloud_posture,
    fast_go_run_yaml_plugins,
    fast_is_authentic_secret,
    fast_rust_score_attack_graph,
    fast_threat_bt_score,
)
from core.remediation_cookbook import build_fix_patch_snippet, build_safe_reproducer


class TestOpenVasNessusTitanUpgrades(unittest.TestCase):
    def test_notus_rpm_exceptions_and_debian_codenames(self) -> None:
        self.assertTrue(fast_distro_pkg_comparable("8.7p1-38.el9_4", "8.7p1-38.el9_4.1"))
        self.assertFalse(fast_distro_pkg_comparable("5.15.0-200.ksplice1.el9", "5.15.0-205.el9"))
        self.assertFalse(fast_distro_pkg_comparable("3.0.7-27.el9.fips", "3.0.7-28.el9"))
        self.assertFalse(fast_distro_pkg_comparable("18.19.0-1.el9@nodejs:18", "20.11.0-1.el9@nodejs:20"))
        self.assertTrue(fast_distro_pkg_comparable("18.19.0-1.el9@nodejs:18", "18.20.2-1.el9@nodejs:18"))
        self.assertEqual(detect_distro_family("ID=debian\nVERSION_CODENAME=forky\n"), "debian:14")
        self.assertEqual(detect_distro_family("ID=debian\nVERSION_CODENAME=duke\n"), "debian:15")
        self.assertEqual(detect_distro_family('ID="ol"\nVERSION_ID="9.4"\n'), "rhel:9")

        # RHEL 9 .fips openssh package must NOT trigger standard non-fips advisory false positive
        fp_fips = evaluate_distro_package_advisory(
            'ID="rhel"\nVERSION_ID="9.4"\n',
            "openssh-server 8.7p1-34.el9.fips\n",
        )
        self.assertEqual(fp_fips, [])

    def test_gvmd_os_family_boolean_and_gating(self) -> None:
        self.assertEqual(match_version_advisories("Server: Microsoft-IIS/7.5", host_os_hint="Ubuntu Linux"), [])
        win_hits = match_version_advisories("Server: Microsoft-IIS/7.5", host_os_hint="Windows Server")
        self.assertTrue(len(win_hits) >= 1)
        self.assertEqual(match_version_advisories("220 mail ESMTP Exim 4.96", host_os_hint="Microsoft-IIS Windows"), [])
        lx_hits = match_version_advisories("220 mail ESMTP Exim 4.96", host_os_hint="Debian Linux")
        self.assertTrue(len(lx_hits) >= 1)

    def test_go_yaml_plugin_excluded_keys_and_required_ports(self) -> None:
        with tempfile.TemporaryDirectory() as tmpd:
            p_file = pathlib.Path(tmpd) / "test_rule.yaml"
            p_file.write_text(
                "id: YAML-NVT-TEST-EXCL\n"
                "title: Test Origin Check\n"
                "severity: High\n"
                "cvss: 7.5\n"
                "cwe: CWE-200\n"
                "path: /actuator/env\n"
                "status: 200\n"
                "required_ports: [8443]\n"
                "mandatory_keys: [http/server=nginx]\n"
                "excluded_keys: [cdn/waf=cloudflare]\n"
                "match_all: [propertySources]\n",
                encoding="utf-8",
            )
            rep_blocked_waf = fast_go_run_yaml_plugins(
                "http://127.0.0.1:9",
                tmpd,
                kb_hints="http/server=nginx;cdn/waf=Cloudflare;ports/tcp=8443",
                timeout_ms=500,
            )
            self.assertIsNotNone(rep_blocked_waf)
            self.assertEqual(rep_blocked_waf.get("eligible_rules"), 0)

            rep_blocked_port = fast_go_run_yaml_plugins(
                "http://127.0.0.1:9",
                tmpd,
                kb_hints="http/server=nginx;ports/tcp=80,443",
                timeout_ms=500,
            )
            self.assertEqual(rep_blocked_port.get("eligible_rules"), 0)

            rep_eligible = fast_go_run_yaml_plugins(
                "http://127.0.0.1:9",
                tmpd,
                kb_hints="http/server=nginx;ports/tcp=443,8443",
                timeout_ms=400,
            )
            self.assertEqual(rep_eligible.get("eligible_rules"), 1)

    def test_multi_cloud_s3_acl_azure_blob_and_gcp_iam(self) -> None:
        items = [
            {
                "asset": "https://leaky.s3.amazonaws.com/?acl",
                "kind": "bucket_xml",
                "content": (
                    "<AccessControlPolicy><AccessControlList><Grant>"
                    "<Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>"
                    "<Permission>WRITE</Permission></Grant></AccessControlList></AccessControlPolicy>"
                ),
            },
            {
                "asset": "https://corp.blob.core.windows.net/backups?restype=container&comp=list",
                "kind": "bucket_xml",
                "content": "<EnumerationResults><Blobs><Blob><Name>db.sql</Name></Blob></Blobs></EnumerationResults>",
            },
            {
                "asset": "https://empty.blob.core.windows.net/backups?restype=container&comp=list",
                "kind": "bucket_xml",
                "content": "<EnumerationResults><Blobs /></EnumerationResults>",
            },
            {
                "asset": "gcp-iam-policy.json",
                "kind": "iam_json",
                "content": '{"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}',
            },
        ]
        res = fast_go_audit_cloud_posture(items)
        rule_ids = {r["rule_id"] for r in res}
        self.assertEqual(
            rule_ids,
            {"CLOUD_BUCKET_PUBLIC_WRITE_ACL", "CLOUD_AZURE_BLOB_PUBLIC_CONTAINER", "CLOUD_GCP_IAM_PUBLIC_BINDING"},
        )

    def test_secret_entropy_and_adaptive_http_throttler(self) -> None:
        self.assertTrue(fast_is_authentic_secret("ghp_A9kLmN2pQrS7tUvW4xYz8BcEXAMPLEXXXXXX"))
        self.assertTrue(fast_is_authentic_secret("payme_key = 'K9mP2xR8vL4nQ7wZ1bC5'"))
        self.assertFalse(fast_is_authentic_secret("AKIAIOSFODNN7EXAMPLE"))
        self.assertFalse(fast_is_authentic_secret("550e8400-e29b-41d4-a716-446655440000"))
        self.assertFalse(fast_is_authentic_secret("payme_key = 'your_secret_key_here'"))

        eng = RateLimitedHttpEngine(max_rps_per_host=20.0)
        orig = "https://rate.example.org"
        eng._rtt_stats[orig] = (5, 0.25, 0.013)
        conn_t, read_t = eng.get_adaptive_timeout(orig, default_read=5.0)
        self.assertLess(read_t, 2.5)
        self.assertGreaterEqual(conn_t, 1.2)

    def test_crown_jewel_acr_threat_bt_and_law21_cloud_triad(self) -> None:
        ag = fast_rust_score_attack_graph("sso.example.org\t9.1\t1\t88.0\t1\t1\t0\t1\t0\t0\t1\n")
        self.assertEqual(len(ag), 1)
        self.assertTrue(ag[0]["is_crown_jewel"])
        self.assertGreaterEqual(ag[0]["acr"], 9)
        self.assertGreaterEqual(ag[0]["vpr_score"], 9.5)
        self.assertLess(fast_threat_bt_score(5.0, False, 0.01, 60, 3), 5.0)

        f_cloud = {
            "title": "[CONFIRMED] Cloud Bucket Public Write Acl (https://leaky.s3.amazonaws.com/?acl)",
            "category": "Cloud Storage / ACL Misconfiguration",
            "cwe": "CWE-732",
            "asset": "https://leaky.s3.amazonaws.com/?acl",
        }
        self.assertIn("curl", build_safe_reproducer(f_cloud))
        self.assertIn("put-public-access-block", build_fix_patch_snippet(f_cloud))
        ctrls = map_finding_compliance_controls(f_cloud)
        self.assertIn("T1530", ctrls["mitre_attack_v15"])
        self.assertIn("NIST CSF 2.0", ctrls["nist_csf_2"])


if __name__ == "__main__":
    unittest.main()
