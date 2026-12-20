// DEADHAND Rust Declarative CIS Level-1 / Level-2 Enterprise Benchmark Scoring Kernel (ABI v1000)
// SPDX-License-Identifier: MIT
// Memory-safe, zero-dependency compliance scorer evaluating 30 CIS Level-1 & Level-2 controls across:
//   - Linux Server (SSH, /etc/shadow, /var/run/docker.sock, Strict-KEX, Notus package patching)
//   - Windows Server (SMBv1, LM/NTLMv1, LSA RunAsPPL, RDP NLA, WDigest, SMB/LDAP Signing, MSRC UBR)
//   - Enterprise Network OS (Cleartext HTTP/Telnet, WAN Mgmt ACL, SNMPv1/v2c, Strong Crypto, PSIRT)
//   - Kubernetes & Containers (Anonymous API, Privileged/Capabilities, Fail-Open Webhooks, Non-Root/Cosign)
//   - OT / ICS / SCADA & Printers (Purdue Level 1/2 Segmentation on 102/502/1911/2404/4840/20000/44818/47808, IPP/PJL)
//   - Web, TLS & Secret Hygiene (TLS 1.2/1.3, X.509 Validity, HSTS/CSP, Session Cookies, Hardcoded Secrets)

use std::collections::HashMap;

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

fn j_esc(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' | '\r' | '\t' => s.push(' '),
            c if (c as u32) >= 0x20 => s.push(c),
            _ => {}
        }
    }
    s
}

struct CisControlSpec {
    id: &'static str,
    domain: &'static str,
    level: u8,
    title: &'static str,
    cwe_matches: &'static [&'static str],
    title_keywords: &'static [&'static str],
    ot_ports: &'static [u32],
}

const CIS_BENCHMARK_CATALOG: &[CisControlSpec] = &[
    // Domain 1: CIS Linux Server Benchmark (5 controls)
    CisControlSpec {
        id: "CIS-LNX-5.2.8",
        domain: "cis_linux_server",
        level: 1,
        title: "Ensure SSH PermitEmptyPasswords is disabled",
        cwe_matches: &[],
        title_keywords: &["permitemptypasswords"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-LNX-5.2.10",
        domain: "cis_linux_server",
        level: 1,
        title: "Ensure SSH root password login is disabled",
        cwe_matches: &[],
        title_keywords: &["permitrootlogin", "direct root login over ssh"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-LNX-5.2.14",
        domain: "cis_linux_server",
        level: 2,
        title: "Ensure strong SSH KEX/Cipher algorithms and Strict-KEX (CVE-2023-48795)",
        cwe_matches: &[],
        title_keywords: &["weak / legacy ssh", "strict-kex", "legacy ssh protocol v1"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-LNX-6.1.3",
        domain: "cis_linux_server",
        level: 1,
        title: "Ensure permissions on /etc/shadow, /etc/passwd, and /var/run/docker.sock are restricted",
        cwe_matches: &[],
        title_keywords: &["/etc/shadow", "/etc/passwd", "docker.sock", "docker daemon api"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-LNX-1.9",
        domain: "cis_linux_server",
        level: 1,
        title: "Ensure Linux distribution security backports and package updates are installed",
        cwe_matches: &[],
        title_keywords: &["authenticated package audit"],
        ot_ports: &[],
    },
    // Domain 2: CIS Microsoft Windows Server Benchmark (7 controls)
    CisControlSpec {
        id: "CIS-WIN-18.4.1",
        domain: "cis_windows_server",
        level: 1,
        title: "Ensure SMBv1 protocol is completely disabled in Windows Registry",
        cwe_matches: &[],
        title_keywords: &["legacy smbv1", "smbv1"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WIN-2.3.11.7",
        domain: "cis_windows_server",
        level: 1,
        title: "Ensure LAN Manager authentication level enforces NTLMv2 only (LmCompatibilityLevel >= 5)",
        cwe_matches: &[],
        title_keywords: &["lmcompatibilitylevel", "weak lm / ntlmv1"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WIN-18.9.47",
        domain: "cis_windows_server",
        level: 2,
        title: "Ensure Windows LSA Protection (RunAsPPL=1) and WDigest memory protection are enabled",
        cwe_matches: &[],
        title_keywords: &["runasppl", "wdigest cleartext", "uselogoncredential"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WIN-18.10.57",
        domain: "cis_windows_server",
        level: 1,
        title: "Ensure Remote Desktop Services requires Network Level Authentication (NLA)",
        cwe_matches: &[],
        title_keywords: &["network level authentication", "userauthentication"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WIN-18.10.92",
        domain: "cis_windows_server",
        level: 1,
        title: "Ensure Windows Installer AlwaysInstallElevated and UAC bypasses are disabled",
        cwe_matches: &[],
        title_keywords: &["alwaysinstallelevated", "enablelua=0", "limitblankpassworduse"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WIN-2.3.8.1",
        domain: "cis_windows_server",
        level: 1,
        title: "Ensure Microsoft SMB Server and Active Directory LDAP packet signing are required",
        cwe_matches: &["CWE-300"],
        title_keywords: &["smb signing", "requiresecuritysignature", "ldapserverintegrity"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WIN-18.9.108",
        domain: "cis_windows_server",
        level: 1,
        title: "Ensure Microsoft MSRC cumulative security updates (Build.UBR) are current",
        cwe_matches: &[],
        title_keywords: &["windows msrc patch audit", "missing cumulative"],
        ot_ports: &[],
    },
    // Domain 3: CIS Enterprise Network OS Benchmark (5 controls)
    CisControlSpec {
        id: "CIS-NET-1.1.1",
        domain: "cis_network_os",
        level: 1,
        title: "Ensure cleartext Telnet and unencrypted HTTP management planes are disabled",
        cwe_matches: &[],
        title_keywords: &[
            "cleartext telnet",
            "unencrypted http management",
            "unencrypted http/telnet",
            "unencrypted j-web",
            "cleartext administrative access",
        ],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-NET-2.1.2",
        domain: "cis_network_os",
        level: 1,
        title: "Ensure default or ACL-unrestricted SNMPv1/v2c community strings are disabled",
        cwe_matches: &[],
        title_keywords: &["snmpv2c default", "snmp community", "snmpv1/v2c community"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-NET-2.1.4",
        domain: "cis_network_os",
        level: 1,
        title: "Ensure WAN management plane exposure and missing Permitted-IP/Trusthost ACLs are prevented",
        cwe_matches: &[],
        title_keywords: &["exposed on wan interface", "missing permitted-ip"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-NET-1.2.3",
        domain: "cis_network_os",
        level: 2,
        title: "Ensure strong device cryptography and scrypt/Type-9 password hashing on routers/firewalls",
        cwe_matches: &[],
        title_keywords: &["strong-crypto disabled", "unencrypted password storage posture", "weak ipsec cryptography"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-NET-3.1.1",
        domain: "cis_network_os",
        level: 1,
        title: "Ensure Network OS firmware train is patched against vendor PSIRT advisories",
        cwe_matches: &[],
        title_keywords: &["network os psirt audit"],
        ot_ports: &[],
    },
    // Domain 4: CIS Kubernetes & OCI Container Benchmark (5 controls)
    CisControlSpec {
        id: "CIS-K8S-1.2.1",
        domain: "cis_kubernetes_oci",
        level: 1,
        title: "Ensure Kubernetes API Server and Kubelet disable anonymous authentication",
        cwe_matches: &[],
        title_keywords: &["anonymous kubernetes api", "unauthenticated kubernetes kubelet", "kubelet read-only"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-K8S-5.2.1",
        domain: "cis_kubernetes_oci",
        level: 1,
        title: "Ensure containers do not run as privileged or share host PID/Network namespaces",
        cwe_matches: &[],
        title_keywords: &[
            "privileged container",
            "privileged: true",
            "privileged pod",
            "privileged mode",
            "host network/pid namespace",
        ],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-K8S-5.2.6",
        domain: "cis_kubernetes_oci",
        level: 2,
        title: "Ensure container Seccomp/AppArmor profiles and dangerous Linux capabilities are restricted",
        cwe_matches: &[],
        title_keywords: &["seccomp", "dangerous linux capabilities", "high-risk linux capabilities", "ebpf"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-K8S-1.2.9",
        domain: "cis_kubernetes_oci",
        level: 2,
        title: "Ensure Kubernetes Admission Webhooks enforce failurePolicy=Fail",
        cwe_matches: &[],
        title_keywords: &["failurepolicy=ignore", "admission webhook"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-OCI-4.1",
        domain: "cis_kubernetes_oci",
        level: 2,
        title: "Ensure OCI container images specify non-root USER and verified Cosign/SBOM provenance",
        cwe_matches: &[],
        title_keywords: &["dockerfile runs as root", "runs as root user", "cis docker 4.1", "unsigned oci", "cosign", "vulnerable oci dependency"],
        ot_ports: &[],
    },
    // Domain 5: CIS / ISA-62443 OT, ICS, SCADA & Enterprise Printer Benchmark (3 controls)
    CisControlSpec {
        id: "CIS-OT-3.1.1",
        domain: "cis_ot_ics_printer",
        level: 1,
        title: "Ensure industrial PLC/SCADA protocols (S7comm, Modbus, EtherNet/IP, OPC-UA, DNP3, IEC-104, BACnet) are segmented in OT DMZ",
        cwe_matches: &[],
        title_keywords: &[
            "ot / ics protocol exposure",
            "s7comm",
            "modbus/tcp",
            "ethernet/ip",
            "opc-ua",
            "iec 60870-5-104",
            "dnp3",
            "bacnet/ip",
            "niagara fox",
        ],
        ot_ports: &[102, 502, 1911, 2404, 4840, 20000, 44818, 47808],
    },
    CisControlSpec {
        id: "CIS-OT-3.2.4",
        domain: "cis_ot_ics_printer",
        level: 2,
        title: "Ensure Enterprise Printers enforce authenticated IPPS (TCP/631) and restrict raw PJL (TCP/9100)",
        cwe_matches: &[],
        title_keywords: &["unauthenticated ipp network printer", "jetdirect pjl", "enterprise printer / iot exposure"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-OT-3.3.2",
        domain: "cis_ot_ics_printer",
        level: 2,
        title: "Ensure Out-of-Band BMC/IPMI interfaces disable RAKP Cipher-0 and isolate UDP/623",
        cwe_matches: &[],
        title_keywords: &["ipmi v2.0 bmc", "cipher-0"],
        ot_ports: &[],
    },
    // Domain 6: CIS Web, TLS & Secret Hygiene Benchmark (5 controls)
    CisControlSpec {
        id: "CIS-WEB-4.1.1",
        domain: "cis_web_tls_crypto",
        level: 1,
        title: "Ensure TLS 1.2/1.3 only (zero SSLv3/TLSv1.0/TLSv1.1) and valid non-expired X.509 certificates",
        cwe_matches: &["CWE-298", "CWE-326"],
        title_keywords: &["deprecated tls", "expired x.509"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WEB-4.1.4",
        domain: "cis_web_tls_crypto",
        level: 2,
        title: "Ensure HSTS, Content-Security-Policy, and anti-framing headers are enforced",
        cwe_matches: &["CWE-1021", "CWE-693"],
        title_keywords: &["strict-transport-security", "content-security-policy", "clickjacking"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WEB-4.2.1",
        domain: "cis_web_tls_crypto",
        level: 2,
        title: "Ensure authenticated session cookies enforce HttpOnly, Secure, and SameSite attributes",
        cwe_matches: &["CWE-614", "CWE-1004"],
        title_keywords: &["session cookie missing"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WEB-5.1.1",
        domain: "cis_web_tls_crypto",
        level: 1,
        title: "Ensure zero hardcoded API keys, private keys, or cloud credentials in source or JS assets",
        cwe_matches: &[],
        title_keywords: &["verified credential exposure", "hardcoded secret exposure", "hardcoded credential"],
        ot_ports: &[],
    },
    CisControlSpec {
        id: "CIS-WEB-5.2.2",
        domain: "cis_web_tls_crypto",
        level: 2,
        title: "Ensure backend data stores and AI/MCP runtimes require authentication",
        cwe_matches: &[],
        title_keywords: &["unauthenticated backend data store", "unauthenticated mcp", "unauthenticated ollama"],
        ot_ports: &[],
    },
];

fn parse_u32_field(v: Option<&JsonVal>, default_v: u32) -> u32 {
    v.and_then(|x| x.as_str())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(default_v)
}

fn grade_for_pct(pct: f64) -> &'static str {
    if pct >= 98.0 {
        "A+"
    } else if pct >= 90.0 {
        "A"
    } else if pct >= 80.0 {
        "B"
    } else if pct >= 70.0 {
        "C"
    } else if pct >= 60.0 {
        "D"
    } else {
        "F"
    }
}

pub fn score_cis_benchmark_json(raw_json: &str) -> String {
    let Some((ast, _)) = parse_j_val(raw_json.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"ok\":false,\"total_controls\":0,\"passed_controls\":0,\"failed_controls\":0,\"pass_pct\":0.0,\"grade\":\"F\",\"controls\":[]}".to_string();
    };
    if ast.as_obj().is_none() {
        return "{\"abi\":1000,\"ok\":false,\"total_controls\":0,\"passed_controls\":0,\"failed_controls\":0,\"pass_pct\":0.0,\"grade\":\"F\",\"controls\":[]}".to_string();
    }

    let max_level_u = parse_u32_field(ast.get("level"), 2);
    let max_level: u8 = if max_level_u <= 1 { 1 } else { 2 };

    struct ActiveFinding {
        title_cat_low: String,
        cwe_up: String,
        asset: String,
    }

    let mut active_findings: Vec<ActiveFinding> = Vec::new();
    if let Some(f_arr) = ast.get("findings").and_then(|v| v.as_arr()) {
        for f in f_arr {
            let triage = f.get("triage_status").and_then(|v| v.as_str()).unwrap_or("Open").trim();
            if triage.eq_ignore_ascii_case("False-Positive") || triage.eq_ignore_ascii_case("Remediated") {
                continue;
            }
            let sev = f.get("severity").and_then(|v| v.as_str()).unwrap_or("Medium").trim();
            if sev.eq_ignore_ascii_case("Info") || sev.eq_ignore_ascii_case("Informational") {
                continue;
            }
            let conf = f.get("confidence").and_then(|v| v.as_str()).unwrap_or("");
            if conf.contains("OS Distro Backport Possible") || conf.contains("Passive Shodan Cache") {
                continue;
            }
            let title = f.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let cat = f.get("category").and_then(|v| v.as_str()).unwrap_or("");
            let cwe = f.get("cwe").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
            let asset = f.get("asset").and_then(|v| v.as_str()).unwrap_or("target").trim().to_string();
            active_findings.push(ActiveFinding {
                title_cat_low: format!("{} | {}", title.to_ascii_lowercase(), cat.to_ascii_lowercase()),
                cwe_up: cwe,
                asset,
            });
        }
    }

    let mut open_ports: Vec<(u32, String)> = Vec::new();
    if let Some(p_arr) = ast.get("ports").and_then(|v| v.as_arr()) {
        for p in p_arr {
            let p_src = p.get("source").and_then(|v| v.as_str()).unwrap_or("").trim();
            if p_src.eq_ignore_ascii_case("shodan_internetdb") {
                continue;
            }
            let pnum = parse_u32_field(p.get("port"), 0);
            if pnum > 0 {
                let h = p.get("host").and_then(|v| v.as_str()).unwrap_or("host").trim();
                let h_clean = h.trim_matches(|c| c == '[' || c == ']');
                let hp = if h_clean.contains(':') {
                    format!("[{}]:{}", h_clean, pnum)
                } else {
                    format!("{}:{}", h_clean, pnum)
                };
                open_ports.push((pnum, hp));
            }
        }
    }

    let mut total_controls = 0u32;
    let mut passed_controls = 0u32;
    let mut failed_controls = 0u32;
    let mut domain_totals: HashMap<&'static str, (u32, u32)> = HashMap::new();
    let mut controls_json: Vec<String> = Vec::new();

    for ctrl in CIS_BENCHMARK_CATALOG {
        if ctrl.level > max_level {
            continue;
        }
        total_controls += 1;
        let mut matched_assets: Vec<String> = Vec::new();

        for af in &active_findings {
            let cwe_hit = !af.cwe_up.is_empty()
                && ctrl.cwe_matches.iter().any(|&c| c == af.cwe_up);
            let kw_hit = ctrl
                .title_keywords
                .iter()
                .any(|&kw| af.title_cat_low.contains(kw));
            if (cwe_hit || kw_hit) && matched_assets.len() < 5 && !matched_assets.contains(&af.asset) {
                matched_assets.push(af.asset.clone());
            }
        }

        if !ctrl.ot_ports.is_empty() {
            for (pnum, hp_lbl) in &open_ports {
                if ctrl.ot_ports.contains(pnum) && matched_assets.len() < 5 && !matched_assets.contains(hp_lbl) {
                    matched_assets.push(hp_lbl.clone());
                }
            }
        }

        let d_entry = domain_totals.entry(ctrl.domain).or_insert((0, 0));
        d_entry.1 += 1;
        let status_s = if matched_assets.is_empty() {
            passed_controls += 1;
            d_entry.0 += 1;
            "PASS"
        } else {
            failed_controls += 1;
            "FAIL"
        };

        let assets_joined = matched_assets
            .iter()
            .map(|a| format!("\"{}\"", j_esc(a)))
            .collect::<Vec<String>>()
            .join(",");

        controls_json.push(format!(
            concat!(
                "{{\"id\":\"{}\",\"domain\":\"{}\",\"level\":{},\"status\":\"{}\",",
                "\"title\":\"{}\",\"affected_assets\":[{}]}}"
            ),
            ctrl.id,
            ctrl.domain,
            ctrl.level,
            status_s,
            j_esc(ctrl.title),
            assets_joined
        ));
    }

    let pass_pct = if total_controls > 0 {
        ((passed_controls as f64) * 1000.0 / (total_controls as f64)).round() / 10.0
    } else {
        100.0
    };
    let grade = grade_for_pct(pass_pct);

    let ordered_domains = [
        "cis_linux_server",
        "cis_windows_server",
        "cis_network_os",
        "cis_kubernetes_oci",
        "cis_ot_ics_printer",
        "cis_web_tls_crypto",
    ];
    let mut dom_parts: Vec<String> = Vec::new();
    for dm in ordered_domains {
        let (p_cnt, t_cnt) = domain_totals.get(dm).copied().unwrap_or((0, 0));
        let d_pct = if t_cnt > 0 {
            ((p_cnt as f64) * 1000.0 / (t_cnt as f64)).round() / 10.0
        } else {
            100.0
        };
        dom_parts.push(format!(
            "\"{}\":{{\"passed\":{},\"total\":{},\"pass_pct\":{:.1}}}",
            dm, p_cnt, t_cnt, d_pct
        ));
    }

    format!(
        concat!(
            "{{\"abi\":1000,\"ok\":true,\"level\":{},\"total_controls\":{},",
            "\"passed_controls\":{},\"failed_controls\":{},\"pass_pct\":{:.1},",
            "\"grade\":\"{}\",\"domains\":{{{}}},\"controls\":[{}]}}"
        ),
        max_level,
        total_controls,
        passed_controls,
        failed_controls,
        pass_pct,
        grade,
        dom_parts.join(","),
        controls_json.join(",")
    )
}
