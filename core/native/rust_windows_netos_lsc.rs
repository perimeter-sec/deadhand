// DEADHAND Rust Windows MSRC (Build.UBR / KB Supersedence) & Network OS CIS/PSIRT LSC Kernel (ABI v1000)
// SPDX-License-Identifier: MIT
// 100% Clean-Room memory-safe evaluator for:
//   1. Microsoft Windows & Windows Server Build.UBR + Transitive KB Supersedence DAG + CIS Registry Posture
//   2. Cisco IOS/IOS-XE/NX-OS, Fortinet FortiOS, Palo Alto PAN-OS & Juniper JunOS Train-Scoped PSIRT & Block-AST CIS Hardening

use std::collections::{HashMap, HashSet, VecDeque};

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

struct WinMsrcBaselineRule {
    cve: &'static str,
    build_major: u32,
    min_fixed_ubr: u32,
    fixing_kb: &'static str,
    cvss: f64,
    cwe: &'static str,
    is_kev: bool,
    title: &'static str,
}

const WIN_KNOWN_KB_UBR: &[(u32, &str, u32)] = &[
    // Windows Server 2016 (14393)
    (14393, "KB5041773", 7259),
    (14393, "KB5044293", 7428),
    (14393, "KB5046612", 7515),
    (14393, "KB5048652", 7606),
    (14393, "KB5050013", 7699),
    // Windows Server 2019 (17763)
    (17763, "KB5009557", 2452),
    (17763, "KB5034768", 5458),
    (17763, "KB5041578", 6189),
    (17763, "KB5044277", 6414),
    (17763, "KB5046615", 6532),
    (17763, "KB5048685", 6659),
    (17763, "KB5050008", 6775),
    // Windows 10 22H2 (19045)
    (19045, "KB5034763", 4046),
    (19045, "KB5041580", 4780),
    (19045, "KB5044273", 5011),
    (19045, "KB5046613", 5131),
    (19045, "KB5048652", 5247),
    // Windows Server 2022 (20348)
    (20348, "KB5009555", 469),
    (20348, "KB5022291", 1487),
    (20348, "KB5034770", 2322),
    (20348, "KB5036894", 2402),
    (20348, "KB5041575", 2655),
    (20348, "KB5044281", 2762),
    (20348, "KB5046616", 2849),
    (20348, "KB5048661", 2966),
    (20348, "KB5049983", 3091),
    (20348, "KB5051979", 3207),
    // Windows 11 22H2 / 23H2 (22621 / 22631)
    (22621, "KB5022303", 1105),
    (22621, "KB5034765", 3155),
    (22621, "KB5041585", 4037),
    (22621, "KB5044285", 4317),
    (22621, "KB5046633", 4460),
    (22621, "KB5048685", 4602),
    (22631, "KB5034765", 3155),
    (22631, "KB5041585", 4037),
    (22631, "KB5044285", 4317),
    (22631, "KB5046633", 4460),
    (22631, "KB5048685", 4602),
    // Windows Server 2025 / Windows 11 24H2 (26100)
    (26100, "KB5041571", 1457),
    (26100, "KB5044284", 2033),
    (26100, "KB5046617", 2314),
    (26100, "KB5048667", 2605),
];

const WINDOWS_MSRC_BASELINE: &[WinMsrcBaselineRule] = &[
    // CVE-2024-38063: Windows TCP/IP IPv6 Packet Processing Remote Code Execution (CISA KEV)
    WinMsrcBaselineRule {
        cve: "CVE-2024-38063", build_major: 14393, min_fixed_ubr: 7259, fixing_kb: "KB5041773",
        cvss: 9.8, cwe: "CWE-190", is_kev: true, title: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-38063", build_major: 17763, min_fixed_ubr: 6189, fixing_kb: "KB5041578",
        cvss: 9.8, cwe: "CWE-190", is_kev: true, title: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-38063", build_major: 19045, min_fixed_ubr: 4780, fixing_kb: "KB5041580",
        cvss: 9.8, cwe: "CWE-190", is_kev: true, title: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-38063", build_major: 20348, min_fixed_ubr: 2655, fixing_kb: "KB5041575",
        cvss: 9.8, cwe: "CWE-190", is_kev: true, title: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-38063", build_major: 22621, min_fixed_ubr: 4037, fixing_kb: "KB5041585",
        cvss: 9.8, cwe: "CWE-190", is_kev: true, title: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-38063", build_major: 22631, min_fixed_ubr: 4037, fixing_kb: "KB5041585",
        cvss: 9.8, cwe: "CWE-190", is_kev: true, title: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update",
    },
    // CVE-2024-43572: Microsoft Management Console Untrusted MSC Posture (CISA KEV)
    WinMsrcBaselineRule {
        cve: "CVE-2024-43572", build_major: 14393, min_fixed_ubr: 7428, fixing_kb: "KB5044293",
        cvss: 7.8, cwe: "CWE-94", is_kev: true, title: "Windows Management Console (MMC) Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43572", build_major: 17763, min_fixed_ubr: 6414, fixing_kb: "KB5044277",
        cvss: 7.8, cwe: "CWE-94", is_kev: true, title: "Windows Management Console (MMC) Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43572", build_major: 19045, min_fixed_ubr: 5011, fixing_kb: "KB5044273",
        cvss: 7.8, cwe: "CWE-94", is_kev: true, title: "Windows Management Console (MMC) Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43572", build_major: 20348, min_fixed_ubr: 2762, fixing_kb: "KB5044281",
        cvss: 7.8, cwe: "CWE-94", is_kev: true, title: "Windows Management Console (MMC) Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43572", build_major: 22621, min_fixed_ubr: 4317, fixing_kb: "KB5044285",
        cvss: 7.8, cwe: "CWE-94", is_kev: true, title: "Windows Management Console (MMC) Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43572", build_major: 22631, min_fixed_ubr: 4317, fixing_kb: "KB5044285",
        cvss: 7.8, cwe: "CWE-94", is_kev: true, title: "Windows Management Console (MMC) Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43572", build_major: 26100, min_fixed_ubr: 2033, fixing_kb: "KB5044284",
        cvss: 7.8, cwe: "CWE-94", is_kev: true, title: "Windows Management Console (MMC) Missing Cumulative Update",
    },
    // CVE-2024-43451: Windows NTLM Hash Disclosure Posture (CISA KEV)
    WinMsrcBaselineRule {
        cve: "CVE-2024-43451", build_major: 14393, min_fixed_ubr: 7515, fixing_kb: "KB5046612",
        cvss: 6.5, cwe: "CWE-200", is_kev: true, title: "Windows NTLM Authentication Stack Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43451", build_major: 17763, min_fixed_ubr: 6532, fixing_kb: "KB5046615",
        cvss: 6.5, cwe: "CWE-200", is_kev: true, title: "Windows NTLM Authentication Stack Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43451", build_major: 19045, min_fixed_ubr: 5131, fixing_kb: "KB5046613",
        cvss: 6.5, cwe: "CWE-200", is_kev: true, title: "Windows NTLM Authentication Stack Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43451", build_major: 20348, min_fixed_ubr: 2849, fixing_kb: "KB5046616",
        cvss: 6.5, cwe: "CWE-200", is_kev: true, title: "Windows NTLM Authentication Stack Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43451", build_major: 22621, min_fixed_ubr: 4460, fixing_kb: "KB5046633",
        cvss: 6.5, cwe: "CWE-200", is_kev: true, title: "Windows NTLM Authentication Stack Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43451", build_major: 22631, min_fixed_ubr: 4460, fixing_kb: "KB5046633",
        cvss: 6.5, cwe: "CWE-200", is_kev: true, title: "Windows NTLM Authentication Stack Missing Cumulative Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-43451", build_major: 26100, min_fixed_ubr: 2314, fixing_kb: "KB5046617",
        cvss: 6.5, cwe: "CWE-200", is_kev: true, title: "Windows NTLM Authentication Stack Missing Cumulative Update",
    },
    // CVE-2024-21338: Windows Kernel AppLocker Driver EoP (CISA KEV)
    WinMsrcBaselineRule {
        cve: "CVE-2024-21338", build_major: 17763, min_fixed_ubr: 5458, fixing_kb: "KB5034768",
        cvss: 7.8, cwe: "CWE-269", is_kev: true, title: "Windows Kernel AppLocker Driver Missing Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-21338", build_major: 20348, min_fixed_ubr: 2322, fixing_kb: "KB5034770",
        cvss: 7.8, cwe: "CWE-269", is_kev: true, title: "Windows Kernel AppLocker Driver Missing Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-21338", build_major: 19045, min_fixed_ubr: 4046, fixing_kb: "KB5034763",
        cvss: 7.8, cwe: "CWE-269", is_kev: true, title: "Windows Kernel AppLocker Driver Missing Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-21338", build_major: 22621, min_fixed_ubr: 3155, fixing_kb: "KB5034765",
        cvss: 7.8, cwe: "CWE-269", is_kev: true, title: "Windows Kernel AppLocker Driver Missing Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2024-21338", build_major: 22631, min_fixed_ubr: 3155, fixing_kb: "KB5034765",
        cvss: 7.8, cwe: "CWE-269", is_kev: true, title: "Windows Kernel AppLocker Driver Missing Security Update",
    },
    // CVE-2023-21768: Windows AFD.sys Elevation of Privilege (CISA KEV)
    WinMsrcBaselineRule {
        cve: "CVE-2023-21768", build_major: 20348, min_fixed_ubr: 1487, fixing_kb: "KB5022291",
        cvss: 7.8, cwe: "CWE-269", is_kev: true, title: "Windows Ancillary Function Driver (AFD.sys) Missing Security Update",
    },
    // CVE-2022-21907: Windows HTTP.sys Protocol Stack Posture (CISA KEV)
    WinMsrcBaselineRule {
        cve: "CVE-2022-21907", build_major: 17763, min_fixed_ubr: 2452, fixing_kb: "KB5009557",
        cvss: 9.8, cwe: "CWE-400", is_kev: true, title: "Windows HTTP.sys Protocol Stack Missing Security Update",
    },
    WinMsrcBaselineRule {
        cve: "CVE-2022-21907", build_major: 20348, min_fixed_ubr: 469, fixing_kb: "KB5009555",
        cvss: 9.8, cwe: "CWE-400", is_kev: true, title: "Windows HTTP.sys Protocol Stack Missing Security Update",
    },
];

fn normalize_kb_token(raw: &str) -> String {
    let t = raw.trim().to_ascii_uppercase();
    if t.is_empty() {
        return String::new();
    }
    if t.starts_with("KB") {
        t
    } else if t.chars().all(|c| c.is_ascii_digit()) {
        format!("KB{}", t)
    } else {
        t
    }
}

fn parse_u32_json(v: Option<&JsonVal>) -> u32 {
    v.and_then(|x| x.as_str())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

fn parse_f64_json(v: Option<&JsonVal>, default_v: f64) -> f64 {
    v.and_then(|x| x.as_str())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(default_v)
}

fn sev_from_cvss(cvss: f64) -> &'static str {
    if cvss >= 9.0 {
        "Critical"
    } else if cvss >= 7.0 {
        "High"
    } else if cvss >= 4.0 {
        "Medium"
    } else {
        "Low"
    }
}

fn windows_cpe23_for_build(build_major: u32, ubr: u32, role: WinEditionRole) -> String {
    let is_client = role == WinEditionRole::Client;
    let nt_ver = match build_major {
        9200 => "6.2",
        9600 => "6.3",
        _ => "10.0",
    };
    let prod = match build_major {
        9200 => {
            if is_client {
                "windows_8"
            } else {
                "windows_server_2012"
            }
        }
        9600 => {
            if is_client {
                "windows_8.1"
            } else {
                "windows_server_2012_r2"
            }
        }
        14393 => {
            if is_client {
                "windows_10_1607"
            } else {
                "windows_server_2016"
            }
        }
        17763 => {
            if is_client {
                "windows_10_1809"
            } else {
                "windows_server_2019"
            }
        }
        20348 => "windows_server_2022",
        26100 => {
            if is_client {
                "windows_11_24h2"
            } else {
                "windows_server_2025"
            }
        }
        19044 => "windows_10_21h2",
        19041..=19043 | 19045 => "windows_10_22h2",
        22621 => "windows_11_22h2",
        22631 => "windows_11_23h2",
        _ => "windows",
    };
    format!(
        "cpe:2.3:o:microsoft:{}:{}.{}.{}:*:*:*:*:*:*:*",
        prod, nt_ver, build_major, ubr
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WinServicingBranch {
    Gdr,
    Ldr,
    Unknown,
}

impl WinServicingBranch {
    fn as_str(self) -> &'static str {
        match self {
            Self::Gdr => "GDR",
            Self::Ldr => "LDR",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WinEditionRole {
    Server,
    Client,
    Any,
}

fn normalize_win_servicing_build_rs(build_major: u32, product_name: &str) -> u32 {
    let p_low = product_name.to_ascii_lowercase();
    match build_major {
        19041..=19043 => {
            if p_low.contains("21h2") {
                19044
            } else {
                19045
            }
        }
        22621 if p_low.contains("23h2") => 22631,
        _ => build_major,
    }
}

fn detect_win_edition_role_rs(product_name: &str, eff_build: u32, raw_ubr: u32) -> WinEditionRole {
    let p_low = product_name.trim().to_ascii_lowercase();
    if p_low.contains("server") {
        WinEditionRole::Server
    } else if p_low.contains("windows 10")
        || p_low.contains("windows 11")
        || p_low.contains("windows 8")
        || p_low.contains("windows rt")
        || p_low.contains("enterprise")
        || p_low.contains("professional")
        || p_low.contains("education")
        || p_low.contains("home")
    {
        WinEditionRole::Client
    } else if eff_build == 26100 && raw_ubr >= 32000 {
        WinEditionRole::Server
    } else if eff_build == 26100 && (8800..20000).contains(&raw_ubr) {
        WinEditionRole::Client
    } else {
        WinEditionRole::Any
    }
}

fn classify_win_ubr_branch_rs(
    eff_build: u32,
    ubr: u32,
    _role: WinEditionRole,
) -> WinServicingBranch {
    if ubr == 0 {
        return WinServicingBranch::Unknown;
    }
    if (eff_build >= 10240 && (20000..30000).contains(&ubr))
        || (eff_build > 0 && eff_build < 10240 && (30000..40000).contains(&ubr))
    {
        WinServicingBranch::Ldr
    } else {
        WinServicingBranch::Gdr
    }
}

fn detect_host_servicing_branch_rs(
    eff_build: u32,
    raw_ubr: u32,
    role: WinEditionRole,
    branch_hint: &str,
    build_lab_ex: &str,
) -> WinServicingBranch {
    let b_low = branch_hint.trim().to_ascii_lowercase();
    if matches!(b_low.as_str(), "ldr" | "qfe" | "hotpatch" | "limited") {
        return WinServicingBranch::Ldr;
    }
    if matches!(b_low.as_str(), "gdr" | "general") {
        return WinServicingBranch::Gdr;
    }
    let lab_low = build_lab_ex.trim().to_ascii_lowercase();
    if lab_low.contains("_ldr")
        || lab_low.contains("_qfe")
        || lab_low.contains(".ldr.")
        || lab_low.contains(".qfe.")
        || lab_low.contains("svc_hotpatch")
        || lab_low.contains("hotpatch")
    {
        return WinServicingBranch::Ldr;
    }
    if lab_low.contains("_gdr") || lab_low.contains(".gdr.") {
        return WinServicingBranch::Gdr;
    }
    classify_win_ubr_branch_rs(eff_build, raw_ubr, role)
}

fn is_subcomponent_product_family_rs(pf_low: &str) -> bool {
    pf_low.starts_with("microsoft .net")
        || pf_low.starts_with(".net framework")
        || pf_low.starts_with("internet explorer")
        || pf_low.starts_with("microsoft defender")
        || pf_low.starts_with("microsoft edge")
}

const WIN_9600_SECURITY_ONLY_KBS: &[&str] = &[
    "KB5003220", "KB5003681", "KB5004285", "KB5005106", "KB5005627", "KB5006729", "KB5007255",
    "KB5008285", "KB5009595", "KB5010395", "KB5011564", "KB5012639", "KB5014001", "KB5014746",
    "KB5015877", "KB5016683", "KB5017365", "KB5018476", "KB5019958", "KB5020010", "KB5021296",
    "KB5022346", "KB5022894", "KB5023764", "KB5025288", "KB5026409", "KB5027282", "KB5028223",
    "KB5029304", "KB5030287", "KB5031407",
];

fn parse_win_pending_flag_rs(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if let Some(hex_s) = low.strip_prefix("0x") {
        if let Ok(hv) = u64::from_str_radix(hex_s, 16) {
            return hv != 0;
        }
    }
    if low.chars().all(|c| c.is_ascii_digit()) {
        return low.parse::<u64>().is_ok_and(|n| n != 0);
    }
    matches!(low.as_str(), "true" | "yes")
}
fn is_dual_edition_win_build_rs(eff_build: u32) -> bool {
    matches!(eff_build, 9600 | 14393 | 17763 | 26100)
}

fn is_always_non_cumulative_kb_rs(kb: &str, summary_low: &str) -> bool {
    if matches!(kb, "KB890830" | "KB2267602" | "KB915597" | "KB4052623" | "KB5007651") {
        return true;
    }
    if WIN_9600_SECURITY_ONLY_KBS.contains(&kb) {
        return true;
    }
    summary_low.contains("security only") || summary_low.contains("security-only")
}

fn is_utility_row_summary_rs(summary_low: &str) -> bool {
    summary_low.contains("servicing stack")
        || summary_low.contains("malicious software removal")
        || summary_low.contains("security intelligence update")
        || summary_low.contains("defender antivirus")
}

fn is_kb_satisfied_by_dag(
    fixing_kb: &str,
    installed_kbs: &HashSet<String>,
    sup_graph: &HashMap<String, Vec<String>>,
) -> bool {
    if fixing_kb.is_empty() {
        return false;
    }
    if installed_kbs.contains(fixing_kb) {
        return true;
    }
    let mut visited: HashSet<String> = HashSet::new();
    let mut q: VecDeque<(String, usize)> = VecDeque::new();
    visited.insert(fixing_kb.to_string());
    q.push_back((fixing_kb.to_string(), 0));
    while let Some((cur, depth)) = q.pop_front() {
        if depth >= 256 {
            continue;
        }
        if let Some(next_list) = sup_graph.get(&cur) {
            for nxt in next_list {
                if installed_kbs.contains(nxt) {
                    return true;
                }
                if visited.insert(nxt.clone()) {
                    q.push_back((nxt.clone(), depth + 1));
                }
            }
        }
    }
    false
}

pub fn evaluate_windows_lsc_json(raw_json: &str) -> String {
    let Some((ast, _)) = parse_j_val(raw_json.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"ok\":false,\"missing_patches\":[],\"cis_findings\":[]}".to_string();
    };
    if ast.as_obj().is_none() {
        return "{\"abi\":1000,\"ok\":false,\"missing_patches\":[],\"cis_findings\":[]}".to_string();
    }

    let host = ast.get("host").and_then(|v| v.as_str()).unwrap_or("windows-host").trim();
    let asset_uri = ast.get("asset_uri").and_then(|v| v.as_str()).unwrap_or(host).trim();
    let product_name = ast.get("product_name").and_then(|v| v.as_str()).unwrap_or("Microsoft Windows").trim();
    let raw_build_major = parse_u32_json(ast.get("build_major"));
    let eff_build = normalize_win_servicing_build_rs(raw_build_major, product_name);
    let raw_ubr = parse_u32_json(ast.get("ubr"));
    let branch_hint = ast.get("build_branch").and_then(|v| v.as_str()).unwrap_or("");
    let build_lab_ex = ast
        .get("build_lab_ex")
        .or_else(|| ast.get("file_version"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let host_role = detect_win_edition_role_rs(product_name, eff_build, raw_ubr);

    let mut reg_map: HashMap<String, String> = HashMap::new();
    if let Some(reg_obj) = ast.get("registry").and_then(|v| v.as_obj()) {
        for (rk, rv) in reg_obj {
            let mut val_s = if let Some(s) = rv.as_str() {
                s.trim().to_string()
            } else if let Some(b) = rv.as_bool() {
                if b { "1".to_string() } else { "0".to_string() }
            } else {
                String::new()
            };
            if let Some(hex_s) = val_s.strip_prefix("0x").or_else(|| val_s.strip_prefix("0X")) {
                if let Ok(hv) = u64::from_str_radix(hex_s, 16) {
                    val_s = hv.to_string();
                }
            }
            if !val_s.is_empty() {
                reg_map.insert(rk.trim().to_ascii_lowercase(), val_s);
            }
        }
    }

    let reboot_pending = ast
        .get("reboot_pending")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || parse_u32_json(ast.get("reboot_pending")) != 0
        || ast
            .get("reboot_pending")
            .and_then(|v| v.as_str())
            .is_some_and(parse_win_pending_flag_rs)
        || reg_map
            .get("rebootpending")
            .is_some_and(|s| parse_win_pending_flag_rs(s))
        || reg_map
            .get("cbsrebootpending")
            .is_some_and(|s| parse_win_pending_flag_rs(s))
        || reg_map
            .get("pendingfilerenameoperations")
            .is_some_and(|s| !s.is_empty() && s != "0");

    let mut installed_kbs: HashSet<String> = HashSet::new();
    if let Some(arr) = ast.get("installed_kbs").and_then(|v| v.as_arr()) {
        for item in arr {
            if let Some(ks) = item.as_str() {
                let nk = normalize_kb_token(ks);
                if !nk.is_empty() {
                    installed_kbs.insert(nk);
                }
            }
        }
    }

    let mut known_rollup_kbs: HashSet<String> = HashSet::new();
    let mut kb_gdr_ubr_map: HashMap<String, u32> = HashMap::new();
    let mut kb_ldr_ubr_map: HashMap<String, u32> = HashMap::new();
    let mut sup_graph: HashMap<String, Vec<String>> = HashMap::new();
    let mut has_incoming_sup: HashSet<String> = HashSet::new();

    let mut add_sup_edge = |from_kb: &str, to_kb: &str| {
        if !from_kb.is_empty() && !to_kb.is_empty() && from_kb != to_kb {
            let list = sup_graph.entry(from_kb.to_string()).or_default();
            if !list.iter().any(|x| x == to_kb) {
                list.push(to_kb.to_string());
            }
            has_incoming_sup.insert(to_kb.to_string());
        }
    };

    let mut prev_builtin_kb: Option<String> = None;
    for &(bm, kb, ubr_v) in WIN_KNOWN_KB_UBR {
        if bm == eff_build || (eff_build == 19044 && bm == 19045) {
            known_rollup_kbs.insert(kb.to_string());
            kb_gdr_ubr_map.insert(kb.to_string(), ubr_v);
            if let Some(ref prev_k) = prev_builtin_kb {
                add_sup_edge(prev_k, kb);
            }
            prev_builtin_kb = Some(kb.to_string());
        }
    }

    struct EvalAdv {
        cve: String,
        gdr_min_ubr: u32,
        ldr_min_ubr: u32,
        gdr_kb: String,
        ldr_kb: String,
        fixing_kbs: Vec<String>,
        is_os_adv: bool,
        cvss: f64,
        cwe: String,
        is_kev: bool,
        title: String,
    }

    let mut rules_for_build: Vec<EvalAdv> = Vec::new();
    let mut cve_idx_map: HashMap<String, usize> = HashMap::new();

    let mut upsert_eval_adv = |cve_s: String,
                               min_ubr: u32,
                               fix_kb: String,
                               is_os_row: bool,
                               cvss_v: f64,
                               cwe_s: String,
                               kev_b: bool,
                               title_s: String| {
        let br = classify_win_ubr_branch_rs(eff_build, min_ubr, host_role);
        if let Some(&idx) = cve_idx_map.get(&cve_s) {
            let ent = &mut rules_for_build[idx];
            if br == WinServicingBranch::Ldr {
                if min_ubr > 0 && (ent.ldr_min_ubr == 0 || min_ubr < ent.ldr_min_ubr) {
                    ent.ldr_min_ubr = min_ubr;
                    if !fix_kb.is_empty() {
                        ent.ldr_kb = fix_kb.clone();
                    }
                }
            } else if min_ubr > 0 && (ent.gdr_min_ubr == 0 || min_ubr < ent.gdr_min_ubr) {
                ent.gdr_min_ubr = min_ubr;
                if !fix_kb.is_empty() {
                    ent.gdr_kb = fix_kb.clone();
                }
            }
            if !fix_kb.is_empty() && !ent.fixing_kbs.contains(&fix_kb) {
                ent.fixing_kbs.push(fix_kb);
            }
            if is_os_row {
                ent.is_os_adv = true;
            }
            if kev_b {
                ent.is_kev = true;
            }
            if cvss_v > ent.cvss {
                ent.cvss = cvss_v;
            }
        } else {
            let idx = rules_for_build.len();
            cve_idx_map.insert(cve_s.clone(), idx);
            let (g_ubr, l_ubr, g_kb, l_kb) = if br == WinServicingBranch::Ldr {
                (0, min_ubr, String::new(), fix_kb.clone())
            } else {
                (min_ubr, 0, fix_kb.clone(), String::new())
            };
            let mut fkbs = Vec::new();
            if !fix_kb.is_empty() {
                fkbs.push(fix_kb);
            }
            rules_for_build.push(EvalAdv {
                cve: cve_s,
                gdr_min_ubr: g_ubr,
                ldr_min_ubr: l_ubr,
                gdr_kb: g_kb,
                ldr_kb: l_kb,
                fixing_kbs: fkbs,
                is_os_adv: is_os_row,
                cvss: cvss_v,
                cwe: cwe_s,
                is_kev: kev_b,
                title: title_s,
            });
        }
    };

    for r in WINDOWS_MSRC_BASELINE {
        if r.build_major == eff_build || (eff_build == 19044 && r.build_major == 19045) {
            upsert_eval_adv(
                r.cve.to_string(),
                r.min_fixed_ubr,
                r.fixing_kb.to_string(),
                true,
                r.cvss,
                r.cwe.to_string(),
                r.is_kev,
                r.title.to_string(),
            );
        }
    }

    let mut non_lcu_kbs: HashSet<String> = HashSet::new();
    let mut kb_has_os_row: HashSet<String> = known_rollup_kbs.clone();
    let mut kb_has_subcomp_row: HashSet<String> = HashSet::new();
    let mut deferred_sup_edges: Vec<(String, String)> = Vec::new();

    if let Some(extra_arr) = ast.get("extra_advisories").and_then(|v| v.as_arr()) {
        let mut srv_cnt = 0usize;
        let mut cli_cnt = 0usize;
        let mut kb_has_srv: HashSet<String> = HashSet::new();
        let mut kb_has_cli: HashSet<String> = HashSet::new();
        if is_dual_edition_win_build_rs(eff_build) && host_role != WinEditionRole::Any {
            for ex in extra_arr {
                let pf_l = ex
                    .get("product_family")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if pf_l.is_empty() || pf_l == "microsoft defender" {
                    continue;
                }
                let fkb = normalize_kb_token(
                    ex.get("fixing_kb").and_then(|v| v.as_str()).unwrap_or(""),
                );
                if pf_l.contains("server") {
                    srv_cnt += 1;
                    if !fkb.is_empty() {
                        kb_has_srv.insert(fkb);
                    }
                } else {
                    cli_cnt += 1;
                    if !fkb.is_empty() {
                        kb_has_cli.insert(fkb);
                    }
                }
            }
        }
        let min_role_rows = if extra_arr.len() >= 64 { 8 } else { 1 };
        let has_role_specific = is_dual_edition_win_build_rs(eff_build)
            && host_role != WinEditionRole::Any
            && srv_cnt >= min_role_rows
            && cli_cnt >= min_role_rows;

        for ex in extra_arr {
            let ex_bm_raw = parse_u32_json(ex.get("build_major"));
            let ex_bm = normalize_win_servicing_build_rs(ex_bm_raw, product_name);
            if ex_bm != 0 && ex_bm != eff_build && ex_bm_raw != raw_build_major {
                continue;
            }
            let pf_raw = ex
                .get("product_family")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let pf_low = pf_raw.to_ascii_lowercase();
            let fix_kb = normalize_kb_token(ex.get("fixing_kb").and_then(|v| v.as_str()).unwrap_or(""));
            if has_role_specific {
                if host_role == WinEditionRole::Server
                    && (pf_low.contains("windows rt") || pf_low.contains("on windows 8.1"))
                {
                    continue;
                }
                if !fix_kb.is_empty()
                    && (kb_has_srv.contains(&fix_kb) || kb_has_cli.contains(&fix_kb))
                {
                    let want_kb = if host_role == WinEditionRole::Server {
                        kb_has_srv.contains(&fix_kb)
                    } else {
                        kb_has_cli.contains(&fix_kb)
                    };
                    if !want_kb {
                        continue;
                    }
                } else if !pf_low.is_empty() && pf_low != "microsoft defender" {
                    let is_srv = pf_low.contains("server");
                    if (host_role == WinEditionRole::Server) != is_srv {
                        continue;
                    }
                }
            }
            let cve_s = ex
                .get("cve_id")
                .or_else(|| ex.get("cve"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if cve_s.is_empty() {
                continue;
            }
            let min_ubr = parse_u32_json(ex.get("min_fixed_ubr"));
            let sum_s = ex
                .get("summary")
                .or_else(|| ex.get("title"))
                .and_then(|v| v.as_str())
                .unwrap_or("Windows MSRC Cumulative Security Update Missing")
                .trim()
                .to_string();
            let sum_low = sum_s.to_ascii_lowercase();
            let is_subcomp_or_util = (!pf_low.is_empty() && is_subcomponent_product_family_rs(&pf_low))
                || is_utility_row_summary_rs(&sum_low);
            let is_always_non_lcu = !fix_kb.is_empty() && is_always_non_cumulative_kb_rs(&fix_kb, &sum_low);
            if !fix_kb.is_empty() {
                if is_always_non_lcu {
                    non_lcu_kbs.insert(fix_kb.clone());
                } else if is_subcomp_or_util {
                    kb_has_subcomp_row.insert(fix_kb.clone());
                } else {
                    kb_has_os_row.insert(fix_kb.clone());
                }
            }
            if !fix_kb.is_empty() && min_ubr > 0 && !non_lcu_kbs.contains(&fix_kb) {
                if classify_win_ubr_branch_rs(eff_build, min_ubr, host_role) == WinServicingBranch::Ldr {
                    let prev = kb_ldr_ubr_map.get(&fix_kb).copied().unwrap_or(0);
                    if min_ubr > prev {
                        kb_ldr_ubr_map.insert(fix_kb.clone(), min_ubr);
                    }
                } else {
                    let prev = kb_gdr_ubr_map.get(&fix_kb).copied().unwrap_or(0);
                    if min_ubr > prev {
                        kb_gdr_ubr_map.insert(fix_kb.clone(), min_ubr);
                    }
                }
            }
            if let Some(sup_raw) = ex.get("superseded_by_kb").and_then(|v| v.as_str()) {
                for tok in sup_raw.split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace()) {
                    let sup_kb = normalize_kb_token(tok);
                    if !fix_kb.is_empty() && !sup_kb.is_empty() {
                        deferred_sup_edges.push((fix_kb.clone(), sup_kb));
                    }
                }
            } else if let Some(sup_arr) = ex.get("superseded_by_kb").and_then(|v| v.as_arr()) {
                for item in sup_arr {
                    if let Some(tok) = item.as_str() {
                        let sup_kb = normalize_kb_token(tok);
                        if !fix_kb.is_empty() && !sup_kb.is_empty() {
                            deferred_sup_edges.push((fix_kb.clone(), sup_kb));
                        }
                    }
                }
            }
            let cvss_v = parse_f64_json(ex.get("cvss"), 7.8);
            let cwe_s = ex
                .get("cwe")
                .and_then(|v| v.as_str())
                .unwrap_or("CWE-1104")
                .trim()
                .to_string();
            let kev_b = ex.get("is_kev").and_then(|v| v.as_bool()).unwrap_or(false)
                || parse_u32_json(ex.get("is_kev")) == 1;
            upsert_eval_adv(
                cve_s,
                min_ubr,
                fix_kb,
                !is_subcomp_or_util,
                cvss_v,
                cwe_s,
                kev_b,
                sum_s,
            );
        }
    }

    // Subcomponent-only or non-LCU KBs may never supersede OS Cumulative Rollup KBs
    for (from_kb, to_kb) in deferred_sup_edges {
        let to_is_subcomp_only = kb_has_subcomp_row.contains(&to_kb) && !kb_has_os_row.contains(&to_kb);
        let to_is_non_lcu = non_lcu_kbs.contains(&to_kb);
        if kb_has_os_row.contains(&from_kb) && (to_is_subcomp_only || to_is_non_lcu) {
            continue;
        }
        add_sup_edge(&from_kb, &to_kb);
    }

    let os_installed_kbs: HashSet<String> = installed_kbs
        .iter()
        .filter(|k| {
            let sub_only = kb_has_subcomp_row.contains(*k) && !kb_has_os_row.contains(*k);
            !sub_only && !non_lcu_kbs.contains(*k)
        })
        .cloned()
        .collect();

    let mut host_branch = detect_host_servicing_branch_rs(
        eff_build,
        raw_ubr,
        host_role,
        branch_hint,
        build_lab_ex,
    );
    let mut effective_gdr_ubr = if host_branch == WinServicingBranch::Gdr {
        raw_ubr
    } else {
        0
    };
    let mut effective_ldr_ubr = if host_branch == WinServicingBranch::Ldr {
        raw_ubr
    } else {
        0
    };

    if !reboot_pending {
        for ikb in &installed_kbs {
            if non_lcu_kbs.contains(ikb) {
                continue;
            }
            if kb_has_subcomp_row.contains(ikb) && !kb_has_os_row.contains(ikb) {
                continue;
            }
            // On NT 6.3 Build 9600 (Monthly Rollup vs Security-Only split), only cumulative rollups
            // (which supersede prior rollups) may advance the global OS UBR watermark.
            let can_advance_ubr = known_rollup_kbs.contains(ikb)
                || has_incoming_sup.contains(ikb)
                || eff_build >= 10240;
            if !can_advance_ubr {
                continue;
            }
            if let Some(&g_ubr) = kb_gdr_ubr_map.get(ikb) {
                if g_ubr > effective_gdr_ubr {
                    effective_gdr_ubr = g_ubr;
                }
            }
            if let Some(&l_ubr) = kb_ldr_ubr_map.get(ikb) {
                if l_ubr > effective_ldr_ubr {
                    effective_ldr_ubr = l_ubr;
                }
            }
        }
    }
    if host_branch == WinServicingBranch::Unknown {
        if effective_ldr_ubr > 0 && effective_gdr_ubr == 0 {
            host_branch = WinServicingBranch::Ldr;
        } else if effective_gdr_ubr > 0 {
            host_branch = WinServicingBranch::Gdr;
        }
    }
    let effective_ubr = if host_branch == WinServicingBranch::Ldr && effective_ldr_ubr > 0 {
        effective_ldr_ubr
    } else if effective_gdr_ubr > 0 {
        effective_gdr_ubr
    } else {
        raw_ubr
    };

    let disp_build = if raw_build_major > 0 {
        raw_build_major
    } else {
        eff_build
    };
    let cpe23 = windows_cpe23_for_build(eff_build, effective_ubr, host_role);
    let mut missing_json: Vec<String> = Vec::new();
    if eff_build > 0 {
        for adv in &rules_for_build {
            if adv.gdr_min_ubr == 0 && adv.ldr_min_ubr == 0 && adv.fixing_kbs.is_empty() {
                continue;
            }
            // LDR/Hotpatch-only advisories (gdr_min_ubr == 0, ldr_min_ubr > 0) do not apply to confirmed GDR hosts
            if adv.gdr_min_ubr == 0
                && adv.ldr_min_ubr > 0
                && host_branch == WinServicingBranch::Gdr
                && effective_ldr_ubr == 0
            {
                continue;
            }
            let patched_by_ubr = (adv.gdr_min_ubr > 0 && effective_gdr_ubr >= adv.gdr_min_ubr)
                || (adv.ldr_min_ubr > 0 && effective_ldr_ubr >= adv.ldr_min_ubr);
            let patched_by_dag = !reboot_pending
                && adv.fixing_kbs.iter().any(|fkb| {
                    if installed_kbs.contains(fkb) {
                        return true;
                    }
                    let eff_set = if adv.is_os_adv {
                        &os_installed_kbs
                    } else {
                        &installed_kbs
                    };
                    is_kb_satisfied_by_dag(fkb, eff_set, &sup_graph)
                });
            if patched_by_ubr || patched_by_dag {
                continue;
            }
            let (target_ubr, target_kb) = if host_branch == WinServicingBranch::Ldr && adv.ldr_min_ubr > 0 {
                (
                    adv.ldr_min_ubr,
                    if !adv.ldr_kb.is_empty() {
                        adv.ldr_kb.as_str()
                    } else {
                        adv.fixing_kbs.first().map(|s| s.as_str()).unwrap_or("")
                    },
                )
            } else {
                (
                    if adv.gdr_min_ubr > 0 {
                        adv.gdr_min_ubr
                    } else {
                        adv.ldr_min_ubr
                    },
                    if !adv.gdr_kb.is_empty() {
                        adv.gdr_kb.as_str()
                    } else {
                        adv.fixing_kbs.first().map(|s| s.as_str()).unwrap_or("")
                    },
                )
            };
            let sev = sev_from_cvss(adv.cvss);
            let kev_lbl = if adv.is_kev { " [CISA-KEV]" } else { "" };
            let rb_note = if reboot_pending { " [Reboot Pending]" } else { "" };
            let ev = format!(
                "OS: {} (Build {}.{} [{}]{}) < Fixed {}.{} ({}) | {}",
                product_name,
                disp_build,
                effective_ubr,
                host_branch.as_str(),
                rb_note,
                eff_build,
                target_ubr,
                target_kb,
                cpe23
            );
            let rem = format!(
                "Microsoft Windows Update yig'ma yangilanishini ({} yoki Build >={}.{}) o'rnating va serverni qayta yuklang.",
                if target_kb.is_empty() {
                    "latest MSRC rollup"
                } else {
                    target_kb
                },
                eff_build,
                target_ubr
            );
            missing_json.push(format!(
                concat!(
                    "{{\"cve\":\"{}\",\"title\":\"[CONFIRMED] {} ({}) [{}]{}\",\"severity\":\"{}\",",
                    "\"cvss\":{:.1},\"cwe\":\"{}\",\"fixing_kb\":\"{}\",\"min_fixed_ubr\":{},\"is_kev\":{},",
                    "\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":99}}"
                ),
                j_esc(&adv.cve),
                j_esc(&adv.title),
                j_esc(host),
                j_esc(&adv.cve),
                kev_lbl,
                sev,
                adv.cvss,
                j_esc(&adv.cwe),
                j_esc(target_kb),
                target_ubr,
                if adv.is_kev { "true" } else { "false" },
                j_esc(asset_uri),
                j_esc(&ev),
                j_esc(&rem),
            ));
        }
    }

    let mut cis_json: Vec<String> = Vec::new();
    let mut push_cis = |title: &str, sev: &str, cvss: f64, cwe: &str, ev: &str, rem: &str| {
        cis_json.push(format!(
            "{{\"title\":\"[CONFIRMED] {} ({})\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":99}}",
            j_esc(title), j_esc(host), sev, cvss, j_esc(cwe), j_esc(asset_uri), j_esc(ev), j_esc(rem)
        ));
    };

    if reg_map.get("smb1").map(|s| s.as_str()) == Some("1") {
        push_cis(
            "Legacy SMBv1 Protocol Enabled in Windows Registry (CIS Benchmark)",
            "High", 8.1, "CWE-327",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\SMB1 = 1",
            "PowerShell orqali `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force` buyrug'ini bajaring.",
        );
    }
    if let Some(lm) = reg_map.get("lmcompatibilitylevel") {
        if matches!(lm.as_str(), "0" | "1" | "2") {
            push_cis(
                "Weak LM / NTLMv1 Authentication Permitted (LmCompatibilityLevel < 3)",
                "High", 7.5, "CWE-287",
                &format!("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel = {}", lm),
                "`LmCompatibilityLevel` qiymatini `5` (`Send NTLMv2 response only. Refuse LM & NTLM`) ga o'zgartiring.",
            );
        }
    }
    if reg_map.get("runasppl").map(|s| s.as_str()) == Some("0") {
        push_cis(
            "Windows LSA Protection Disabled (RunAsPPL=0)",
            "Medium", 6.7, "CWE-522",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL = 0",
            "`HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa` ostida `RunAsPPL = 1` (DWORD) o'rnating.",
        );
    }
    if reg_map.get("alwaysinstallelevated").map(|s| s.as_str()) == Some("1") {
        push_cis(
            "Windows Installer AlwaysInstallElevated Privilege Escalation Posture",
            "High", 7.8, "CWE-269",
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer\\AlwaysInstallElevated = 1",
            "GPO va Reestrdagi `AlwaysInstallElevated` kalitini `0` ga tushiring.",
        );
    }
    if reg_map.get("userauthentication").map(|s| s.as_str()) == Some("0")
        && reg_map.get("fdenytsconnections").map(|s| s.as_str()) != Some("1")
    {
        push_cis(
            "Remote Desktop Services Network Level Authentication (NLA) Disabled",
            "High", 7.5, "CWE-287",
            "RDP-Tcp\\UserAuthentication = 0 (fDenyTSConnections != 1)",
            "RDP xizmati uchun Network Level Authentication (`UserAuthentication = 1`) talabini yoqing.",
        );
    }
    if reg_map.get("uselogoncredential").map(|s| s.as_str()) == Some("1") {
        push_cis(
            "WDigest Cleartext Credential Caching Enabled in Memory (UseLogonCredential=1)",
            "High", 7.8, "CWE-522",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential = 1",
            "`WDigest\\UseLogonCredential` qiymatini `0` qilib o'rnating.",
        );
    }
    if reg_map.get("enablelua").map(|s| s.as_str()) == Some("0") {
        push_cis(
            "Windows User Account Control (UAC) Disabled (EnableLua=0)",
            "Medium", 6.5, "CWE-250",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA = 0",
            "`EnableLUA = 1` o'rnatib UAC ma'muriy tasdiqlash rejimini tiklang.",
        );
    }
    if reg_map.get("limitblankpassworduse").map(|s| s.as_str()) == Some("0") {
        push_cis(
            "Blank Local Account Passwords Permitted Over Network (LimitBlankPasswordUse=0)",
            "High", 7.5, "CWE-521",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse = 0",
            "`LimitBlankPasswordUse = 1` o'rnating.",
        );
    }
    if reg_map.get("requiresecuritysignature").map(|s| s.as_str()) == Some("0") {
        push_cis(
            "SMB Server Packet Signing Not Required in Windows Registry",
            "Medium", 5.9, "CWE-300",
            "LanmanServer\\Parameters\\RequireSecuritySignature = 0",
            "`Set-SmbServerConfiguration -RequireSecuritySignature $true -Force` orqali majburiy SMB imzosini yoqing.",
        );
    }
    if let Some(lsi) = reg_map.get("ldapserverintegrity") {
        if matches!(lsi.as_str(), "0" | "1") {
            push_cis(
                "Active Directory LDAP Server Signing Not Enforced (LDAPServerIntegrity < 2)",
                "Medium", 6.5, "CWE-300",
                &format!("NTDS\\Parameters\\LDAPServerIntegrity = {}", lsi),
                "Domain Controller'da `LDAPServerIntegrity = 2` (Require signing) o'rnating.",
            );
        }
    }

    format!(
        "{{\"abi\":1000,\"ok\":true,\"host\":\"{}\",\"product_name\":\"{}\",\"build_major\":{},\"effective_ubr\":{},\"build_branch\":\"{}\",\"reboot_pending\":{},\"cpe23\":\"{}\",\"missing_patches\":[{}],\"cis_findings\":[{}]}}",
        j_esc(host),
        j_esc(product_name),
        disp_build,
        effective_ubr,
        host_branch.as_str(),
        if reboot_pending { "true" } else { "false" },
        j_esc(&cpe23),
        missing_json.join(","),
        cis_json.join(",")
    )
}

// ============================================================================
// PART 2: ENTERPRISE NETWORK OS (Cisco IOS-XE, FortiOS, PAN-OS, JunOS) AUDITOR
// ============================================================================

struct NetOsPsirtRule {
    cve: &'static str,
    vendor: &'static str,
    os_family: &'static str,
    train_prefix: &'static str,
    min_ver: &'static str,
    fixed_ver: &'static str,
    cvss: f64,
    cwe: &'static str,
    is_kev: bool,
    requires_webui: bool,
    advisory_id: &'static str,
    title: &'static str,
}

const NETOS_PSIRT_BASELINE: &[NetOsPsirtRule] = &[
    // Cisco IOS-XE Web UI Privilege Escalation (CVE-2023-20198, CISA KEV)
    NetOsPsirtRule {
        cve: "CVE-2023-20198", vendor: "Cisco", os_family: "iosxe", train_prefix: "17.9",
        min_ver: "17.9.1", fixed_ver: "17.9.4a", cvss: 10.0, cwe: "CWE-306", is_kev: true, requires_webui: true,
        advisory_id: "cisco-sa-iosxe-webui-privesc-j22SaA4z",
        title: "Cisco IOS-XE Web UI Unauthenticated Privilege Escalation Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2023-20198", vendor: "Cisco", os_family: "iosxe", train_prefix: "17.6",
        min_ver: "17.6.1", fixed_ver: "17.6.6a", cvss: 10.0, cwe: "CWE-306", is_kev: true, requires_webui: true,
        advisory_id: "cisco-sa-iosxe-webui-privesc-j22SaA4z",
        title: "Cisco IOS-XE Web UI Unauthenticated Privilege Escalation Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2023-20198", vendor: "Cisco", os_family: "iosxe", train_prefix: "17.3",
        min_ver: "17.3.1", fixed_ver: "17.3.8a", cvss: 10.0, cwe: "CWE-306", is_kev: true, requires_webui: true,
        advisory_id: "cisco-sa-iosxe-webui-privesc-j22SaA4z",
        title: "Cisco IOS-XE Web UI Unauthenticated Privilege Escalation Advisory",
    },
    // Fortinet FortiOS Out-of-Bound Write & FGFM Auth Bypass (CVE-2024-21762 & CVE-2024-47575, CISA KEV)
    NetOsPsirtRule {
        cve: "CVE-2024-21762", vendor: "Fortinet", os_family: "fortios", train_prefix: "7.4",
        min_ver: "7.4.0", fixed_ver: "7.4.3", cvss: 9.8, cwe: "CWE-787", is_kev: true, requires_webui: false,
        advisory_id: "FG-IR-24-015",
        title: "Fortinet FortiOS SSL-VPN Out-of-Bounds Write Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2024-21762", vendor: "Fortinet", os_family: "fortios", train_prefix: "7.2",
        min_ver: "7.2.0", fixed_ver: "7.2.7", cvss: 9.8, cwe: "CWE-787", is_kev: true, requires_webui: false,
        advisory_id: "FG-IR-24-015",
        title: "Fortinet FortiOS SSL-VPN Out-of-Bounds Write Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2024-21762", vendor: "Fortinet", os_family: "fortios", train_prefix: "7.0",
        min_ver: "7.0.0", fixed_ver: "7.0.14", cvss: 9.8, cwe: "CWE-787", is_kev: true, requires_webui: false,
        advisory_id: "FG-IR-24-015",
        title: "Fortinet FortiOS SSL-VPN Out-of-Bounds Write Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2024-47575", vendor: "Fortinet", os_family: "fortios", train_prefix: "7.4",
        min_ver: "7.4.0", fixed_ver: "7.4.5", cvss: 9.8, cwe: "CWE-306", is_kev: true, requires_webui: false,
        advisory_id: "FG-IR-24-375",
        title: "Fortinet FortiManager/FGFM Missing Authentication Advisory",
    },
    // Palo Alto PAN-OS GlobalProtect & Management Auth Bypass (CVE-2024-3400 & CVE-2024-0012, CISA KEV)
    NetOsPsirtRule {
        cve: "CVE-2024-3400", vendor: "Palo Alto Networks", os_family: "panos", train_prefix: "11.1",
        min_ver: "11.1.0", fixed_ver: "11.1.2-h3", cvss: 10.0, cwe: "CWE-78", is_kev: true, requires_webui: false,
        advisory_id: "PAN-SA-2024-0005",
        title: "Palo Alto PAN-OS GlobalProtect Command Execution Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2024-3400", vendor: "Palo Alto Networks", os_family: "panos", train_prefix: "11.0",
        min_ver: "11.0.0", fixed_ver: "11.0.4-h1", cvss: 10.0, cwe: "CWE-78", is_kev: true, requires_webui: false,
        advisory_id: "PAN-SA-2024-0005",
        title: "Palo Alto PAN-OS GlobalProtect Command Execution Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2024-3400", vendor: "Palo Alto Networks", os_family: "panos", train_prefix: "10.2",
        min_ver: "10.2.0", fixed_ver: "10.2.9-h1", cvss: 10.0, cwe: "CWE-78", is_kev: true, requires_webui: false,
        advisory_id: "PAN-SA-2024-0005",
        title: "Palo Alto PAN-OS GlobalProtect Command Execution Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2024-0012", vendor: "Palo Alto Networks", os_family: "panos", train_prefix: "11.1",
        min_ver: "11.1.0", fixed_ver: "11.1.4-h4", cvss: 9.3, cwe: "CWE-306", is_kev: true, requires_webui: false,
        advisory_id: "PAN-SA-2024-0015",
        title: "Palo Alto PAN-OS Management Web Interface Authentication Bypass Advisory",
    },
    // Juniper JunOS J-Web EX/MX PHP Environment Manipulation (CVE-2023-36845, CISA KEV)
    NetOsPsirtRule {
        cve: "CVE-2023-36845", vendor: "Juniper", os_family: "junos", train_prefix: "22.4",
        min_ver: "22.4R1", fixed_ver: "22.4R2-S2", cvss: 9.8, cwe: "CWE-94", is_kev: true, requires_webui: false,
        advisory_id: "JSA72550",
        title: "Juniper JunOS J-Web External Variable Modification Advisory",
    },
    NetOsPsirtRule {
        cve: "CVE-2023-36845", vendor: "Juniper", os_family: "junos", train_prefix: "21.4",
        min_ver: "21.4R1", fixed_ver: "21.4R3-S5", cvss: 9.8, cwe: "CWE-94", is_kev: true, requires_webui: false,
        advisory_id: "JSA72550",
        title: "Juniper JunOS J-Web External Variable Modification Advisory",
    },
];

#[inline]
fn prefix_utf8_safe_lsc(s: &str, max_bytes: usize) -> &str {
    let mut e = max_bytes.min(s.len());
    while e > 0 && !s.is_char_boundary(e) {
        e -= 1;
    }
    &s[..e]
}

fn detect_netos_family(hint: &str, uri: &str, banner: &str, cfg: &str) -> &'static str {
    let h_l = hint.to_ascii_lowercase();
    let u_l = uri.to_ascii_lowercase();
    if h_l.contains("forti") || u_l.starts_with("fortios://") {
        return "fortios";
    }
    if h_l.contains("pan") || h_l.contains("palo") || u_l.starts_with("panos://") {
        return "panos";
    }
    if h_l.contains("junos") || h_l.contains("juniper") || u_l.starts_with("junos://") {
        return "junos";
    }
    if h_l.contains("ios") || h_l.contains("cisco") || u_l.starts_with("iosxe://") {
        return "iosxe";
    }

    let b_l = banner.to_ascii_lowercase();
    let c_l = prefix_utf8_safe_lsc(cfg, 4000).to_ascii_lowercase();
    if b_l.contains("fortigate") || b_l.contains("fortios") || c_l.contains("#config-version=fg") || c_l.contains("config system interface") {
        return "fortios";
    }
    if b_l.contains("pan-os") || b_l.contains("panos") || c_l.contains("<interface-management-profile>") || c_l.contains("<sw-version>") {
        return "panos";
    }
    if b_l.contains("junos") || c_l.contains("set system services") || c_l.contains("juniper") {
        return "junos";
    }
    if b_l.contains("ios") || b_l.contains("cisco") || c_l.contains("line vty") || c_l.contains("snmp-server community") {
        return "iosxe";
    }
    "unknown"
}

fn is_ver_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '-'
}

fn extract_netos_version(os_family: &str, banner: &str, cfg: &str) -> String {
    let cfg_head = prefix_utf8_safe_lsc(cfg, 2048);
    let combined = format!("{}\n{}", banner, cfg_head);
    if os_family == "panos" {
        if let Some(p1) = combined.find("<sw-version>") {
            let rest = &combined[p1 + 12..];
            if let Some(p2) = rest.find("</sw-version>") {
                let v = rest[..p2].trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    if os_family == "fortios" {
        for ln in combined.lines() {
            let tl = ln.trim();
            if let Some(rest) = tl.strip_prefix("#config-version=") {
                // Format: FG100F-7.4.2-FW-build2571
                let parts: Vec<&str> = rest.split('-').collect();
                if parts.len() >= 2 && parts[1].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    return parts[1].trim().to_string();
                }
            }
        }
    }

    // Scan explicit banner first, then only version-context lines in config (never bare IPv4 interface literals)
    for (is_banner, line_src) in std::iter::once((true, banner))
        .chain(cfg_head.lines().map(|l| (false, l)))
    {
        if !is_banner {
            let ll = line_src.to_ascii_lowercase();
            let has_ver_kw = ["version", "ios", "fortios", "junos", "pan-os", "nx-os", "release"]
                .iter()
                .any(|kw| ll.contains(kw));
            if !has_ver_kw {
                continue;
            }
        }
        for tok in line_src.split(|c: char| !is_ver_char(c)) {
            let t = tok.trim_matches(|c: char| c == '.' || c == '-');
            let clean = t.strip_prefix('v').or_else(|| t.strip_prefix('V')).unwrap_or(t);
            if clean.len() < 3 {
                continue;
            }
            let has_dot = clean.contains('.');
            let starts_dig = clean.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false);
            if has_dot && starts_dig {
                let segs: Vec<&str> = clean.split('.').collect();
                let looks_ipv4 = !is_banner
                    && segs.len() == 4
                    && segs.iter().all(|s| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()));
                if !looks_ipv4 && segs.len() >= 2 && segs[0].chars().all(|c| c.is_ascii_digit()) {
                    return clean.to_string();
                }
            }
        }
    }
    String::new()
}

// Normalizes enterprise network OS versions into comparable integer tuples:
//   - "17.9.4"    -> [17, 9, 4, 0, 0]
//   - "17.9.4a"   -> [17, 9, 4, 1, 0]
//   - "11.1.2-h3" -> [11, 1, 2, 3, 0]
//   - "22.4R3-S2" -> [22, 4, 3, 2, 0]
//   - "22.4R1.10" -> [22, 4, 1, 0, 10]
fn parse_netos_ver_tuple(ver: &str) -> [i32; 8] {
    let mut out = [0i32; 8];
    let up = ver.trim().trim_start_matches(|c: char| c == 'v' || c == 'V');
    if up.is_empty() {
        return out;
    }

    // JunOS format: Major.MinorR<rel>[-EVO][-S<svc>[.<spin>]][.<spin>]
    let up_u = up.to_ascii_uppercase();
    if let Some((lhs, rhs)) = up_u.split_once('R') {
        let lhs_junos_ok = !lhs.is_empty()
            && lhs.matches('.').count() <= 1
            && lhs.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && rhs.bytes().next().map(|b| b.is_ascii_digit()).unwrap_or(false);
        if lhs_junos_ok {
            let mut lhs_it = lhs.split('.');
            out[0] = lhs_it.next().and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
            out[2] = lhs_it.next().and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
            if out[0] > 0 {
                let (rel_part, svc_part) = rhs.split_once("-S").unwrap_or((rhs, ""));
                let mut rel_it = rel_part.split('.');
                let rel_lead: String = rel_it
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                out[4] = rel_lead.parse::<i32>().unwrap_or(0);
                let mut spin_v = rel_it
                    .next()
                    .map(|s| s.chars().take_while(|c| c.is_ascii_digit()).collect::<String>())
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(0);
                if !svc_part.is_empty() {
                    let mut svc_it = svc_part.split('.');
                    let svc_digits: String = svc_it
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    out[6] = svc_digits.parse::<i32>().unwrap_or(0);
                    if let Some(sp2) = svc_it.next() {
                        let sp2_d: String = sp2.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if let Ok(sp_n) = sp2_d.parse::<i32>() {
                            spin_v = sp_n;
                        }
                    }
                }
                out[7] = spin_v;
                return out;
            }
        }
    }

    // Slots: [seg0_num, seg0_let, seg1_num, seg1_let, seg2_num, seg2_let, seg3_num, hotfix_or_prerel]
    let (base_part, hf_part) = up.split_once('-').unwrap_or((up, ""));
    for (idx, seg) in base_part.split('.').take(4).enumerate() {
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        let num_v = digits.parse::<i32>().unwrap_or(0);
        let letters: String = seg.chars().skip_while(|c| c.is_ascii_digit()).collect();
        let let_v = letters
            .chars()
            .next()
            .filter(|ch| ch.is_ascii_alphabetic())
            .map(|ch| (ch.to_ascii_lowercase() as i32) - ('a' as i32) + 1)
            .unwrap_or(0);
        match idx {
            0 => {
                out[0] = num_v;
                out[1] = let_v;
            }
            1 => {
                out[2] = num_v;
                out[3] = let_v;
            }
            2 => {
                out[4] = num_v;
                out[5] = let_v;
            }
            _ => {
                out[6] = num_v;
                if let_v > 0 {
                    out[7] = let_v;
                }
            }
        }
    }
    if !hf_part.is_empty() {
        let hf_l = hf_part.to_ascii_lowercase();
        let is_prerel = ["alpha", "beta", "rc", "pre", "dev", "canary", "snapshot"]
            .iter()
            .any(|p| hf_l.starts_with(p));
        if is_prerel {
            let stripped = hf_l.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            let hf_digits: String = stripped.chars().take_while(|c| c.is_ascii_digit()).collect();
            let hn = hf_digits.parse::<i32>().unwrap_or(0);
            let rank = if hf_l.starts_with("dev") || hf_l.starts_with("snapshot") {
                -4000
            } else if hf_l.starts_with("alpha") {
                -3000
            } else if hf_l.starts_with("beta") {
                -2000
            } else {
                -1000
            };
            out[7] = rank + hn.clamp(0, 900);
        } else {
            // Only recognize true vendor hotfix/service-pack suffixes (-h3, -s2, -p1, or pure numeric patch)
            // and ignore build/image metadata suffixes (-build2571, -fw, -generic).
            let hotfix_tail = hf_l
                .strip_prefix("hf")
                .or_else(|| hf_l.strip_prefix('h'))
                .or_else(|| hf_l.strip_prefix('s'))
                .or_else(|| hf_l.strip_prefix('p'))
                .unwrap_or_else(|| {
                    if hf_l.bytes().next().map(|b| b.is_ascii_digit()).unwrap_or(false) {
                        hf_l.as_str()
                    } else {
                        ""
                    }
                });
            let hf_digits: String = hotfix_tail.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(hn) = hf_digits.parse::<i32>() {
                if hn > 0 {
                    out[7] = hn;
                }
            }
        }
    }
    out
}

fn cmp_netos_ver(a: &str, b: &str) -> i32 {
    let ta = parse_netos_ver_tuple(a);
    let tb = parse_netos_ver_tuple(b);
    for i in 0..8 {
        if ta[i] < tb[i] {
            return -1;
        }
        if ta[i] > tb[i] {
            return 1;
        }
    }
    0
}

fn matches_train_prefix(detected_ver: &str, train: &str) -> bool {
    if train.is_empty() {
        return true;
    }
    let dv = detected_ver.trim().trim_start_matches(|c: char| c == 'v' || c == 'V');
    if dv.starts_with(train) {
        let rem = &dv[train.len()..];
        if rem.is_empty() || rem.starts_with('.') || rem.starts_with('R') || rem.starts_with('r') || rem.starts_with('-') {
            return true;
        }
    }
    // Also support Cisco IOS-XE zero-padded trains (e.g., "17.09.03" matching train "17.9")
    let tr_segs: Vec<i32> = train.split('.').filter_map(|s| s.parse::<i32>().ok()).collect();
    if !tr_segs.is_empty() && tr_segs.len() <= 3 {
        let dv_tup = parse_netos_ver_tuple(dv);
        return tr_segs.iter().enumerate().all(|(idx, &tv)| dv_tup[idx * 2] == tv);
    }
    false
}

fn audit_cisco_ios_blocks(cfg: &str, host: &str, asset: &str, out: &mut Vec<String>) -> bool {
    let mut http_enabled = false;
    let mut https_enabled = false;
    let mut http_explicitly_disabled = false;
    let mut https_explicitly_disabled = false;
    let mut no_pwd_enc = false;
    let mut weak_enable_pwd = false;
    let mut has_enable_secret = false;
    let mut ssh_v1 = false;
    let mut vty_telnet = false;
    let mut in_vty = false;
    let mut bad_snmp: Option<String> = None;
    let mut weak_vpn_crypto = false;

    for raw_ln in cfg.lines() {
        let trimmed = raw_ln.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            if trimmed.starts_with('!') {
                in_vty = false;
            }
            continue;
        }
        let is_top = !raw_ln.starts_with(' ') && !raw_ln.starts_with('\t');
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("line ") {
            in_vty = low.starts_with("line vty");
        } else if low == "exit" || low == "end" {
            in_vty = false;
        } else if is_top
            && (low.starts_with("interface ")
                || low.starts_with("router ")
                || low.starts_with("ip ")
                || low.starts_with("no ip ")
                || low.starts_with("snmp-server ")
                || low.starts_with("crypto ")
                || low.starts_with("aaa ")
                || low.starts_with("access-list ")
                || low.starts_with("banner ")
                || low.starts_with("hostname "))
        {
            in_vty = false;
        }
        if low == "ip http server" {
            http_enabled = true;
            http_explicitly_disabled = false;
        } else if low == "no ip http server" {
            http_enabled = false;
            http_explicitly_disabled = true;
        } else if low == "ip http secure-server" {
            https_enabled = true;
            https_explicitly_disabled = false;
        } else if low == "no ip http secure-server" {
            https_enabled = false;
            https_explicitly_disabled = true;
        } else if low == "service password-encryption" {
            no_pwd_enc = false;
        } else if low == "no service password-encryption" {
            no_pwd_enc = true;
        } else if low.starts_with("enable secret ") {
            has_enable_secret = true;
        } else if low.starts_with("enable password ") {
            weak_enable_pwd = true;
        } else if low.starts_with("ip ssh version 1") {
            ssh_v1 = true;
        } else if low.starts_with("ip ssh version 2") {
            ssh_v1 = false;
        } else if in_vty && low.starts_with("transport input ") {
            let toks: Vec<&str> = low.split_whitespace().skip(2).collect();
            if toks.iter().any(|&t| t == "telnet" || t == "all") {
                vty_telnet = true;
            }
        } else if low.starts_with("snmp-server community ") && bad_snmp.is_none() {
            let toks: Vec<&str> = trimmed.split_whitespace().collect();
            if toks.len() >= 3 {
                let comm = toks[2];
                let comm_l = comm.to_ascii_lowercase();
                let mode_u = toks.get(3).map(|s| s.to_ascii_uppercase()).unwrap_or_else(|| "RO".to_string());
                let has_acl = toks.len() >= 5;
                if comm_l == "public" || comm_l == "private" || !has_acl || mode_u == "RW" {
                    bad_snmp = Some(format!("community={} mode={} acl={}", comm, mode_u, if has_acl { "present" } else { "missing" }));
                }
            }
        } else if (low.starts_with("encryption ")
            && low[11..]
                .split_whitespace()
                .any(|t| matches!(t, "des" | "3des" | "des-cbc" | "3des-cbc")))
            || ((low.starts_with("hash ") || low.starts_with("integrity "))
                && low.split_whitespace().skip(1).any(|t| t == "md5"))
            || (low.starts_with("group ")
                && low[6..].split_whitespace().any(|t| matches!(t, "1" | "2" | "5")))
        {
            weak_vpn_crypto = true;
        }
    }

    let push = |out_v: &mut Vec<String>, title: &str, sev: &str, cvss: f64, cwe: &str, ev: &str, rem: &str| {
        out_v.push(format!(
            "{{\"title\":\"[CONFIRMED] {} ({})\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":98}}",
            j_esc(title), j_esc(host), sev, cvss, j_esc(cwe), j_esc(asset), j_esc(ev), j_esc(rem)
        ));
    };

    if http_enabled {
        push(
            out,
            "Cisco Unencrypted HTTP Management Server Enabled (ip http server)",
            "High", 7.5, "CWE-319",
            "Running-config directive: ip http server",
            "Global konfiguratsiyada `no ip http server` buyrug'i bilan shifrlanmagan boshqaruvni o'chiring.",
        );
    }
    if vty_telnet {
        push(
            out,
            "Cisco VTY Cleartext Telnet Administrative Transport Permitted",
            "High", 7.5, "CWE-319",
            "line vty -> transport input includes telnet/all",
            "`line vty` blokida faqat `transport input ssh` qoldiring.",
        );
    }
    if let Some(snmp_ev) = bad_snmp {
        push(
            out,
            "Cisco Unrestricted or Default SNMPv1/v2c Community Configured",
            "High", 7.8, "CWE-284",
            &snmp_ev,
            "Standart `public/private` satrlarini o'chiring, SNMPv3 (`authPriv`) va qat'iy MGMT ACL ishlating.",
        );
    }
    if no_pwd_enc || (weak_enable_pwd && !has_enable_secret) {
        push(
            out,
            "Cisco Weak or Unencrypted Password Storage Posture (CIS Benchmark)",
            "High", 7.5, "CWE-256",
            "no service password-encryption or legacy `enable password` without `enable secret`",
            "`service password-encryption` va Type-8/9 `enable algorithm-type scrypt secret` sozlang.",
        );
    }
    if ssh_v1 || weak_vpn_crypto {
        push(
            out,
            "Cisco Legacy SSHv1 or Weak IPsec Cryptography Enabled",
            "Medium", 6.5, "CWE-327",
            "SSHv1 or DES/3DES/MD5/DH-Group1-2 detected in running-config",
            "`ip ssh version 2` va AES-256-GCM / SHA-256 / DH Group >= 14 ishlating.",
        );
    }

    let webui_confirmed_disabled = http_explicitly_disabled && https_explicitly_disabled && !http_enabled && !https_enabled;
    webui_confirmed_disabled
}

fn audit_fortios_blocks(cfg: &str, host: &str, asset: &str, out: &mut Vec<String>) {
    let mut section = "";
    let mut sub_config_depth = 0usize;
    let mut cur_edit = String::new();
    let mut cur_role = String::new();
    let mut cur_allow = String::new();
    let mut wan_exposed: Vec<String> = Vec::new();
    let mut cleartext_mgmt: Vec<String> = Vec::new();
    let mut weak_crypto = false;
    let mut default_snmp = false;

    let flush_if = |ed: &str, role: &str, allow: &str, wan_v: &mut Vec<String>, clr_v: &mut Vec<String>| {
        if ed.is_empty() || allow.is_empty() {
            return;
        }
        let toks: Vec<&str> = allow.split_whitespace().collect();
        if toks.iter().any(|&t| t == "http" || t == "telnet") {
            clr_v.push(format!("{}({})", ed, allow));
        }
        let is_wan = role == "wan" || ed.to_ascii_lowercase().starts_with("wan");
        if is_wan && toks.iter().any(|&t| matches!(t, "https" | "ssh" | "http" | "telnet" | "fgfm" | "snmp")) {
            wan_v.push(format!("{}[role={} allow={}]", ed, if role.is_empty() { "wan" } else { role }, allow));
        }
    };

    for raw_ln in cfg.lines() {
        let t = raw_ln.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if section.is_empty() {
            if low.starts_with("config system interface") {
                section = "interface";
                sub_config_depth = 0;
                continue;
            } else if low.starts_with("config system global") {
                section = "global";
                sub_config_depth = 0;
                continue;
            } else if low.starts_with("config system snmp community") {
                section = "snmp";
                sub_config_depth = 0;
                continue;
            } else if low.starts_with("config ") {
                section = "other";
                sub_config_depth = 0;
                continue;
            }
        } else if low.starts_with("config ") {
            sub_config_depth += 1;
            continue;
        } else if low == "end" {
            if sub_config_depth > 0 {
                sub_config_depth -= 1;
                continue;
            }
            if section == "interface" {
                flush_if(&cur_edit, &cur_role, &cur_allow, &mut wan_exposed, &mut cleartext_mgmt);
                cur_edit.clear();
                cur_role.clear();
                cur_allow.clear();
            }
            section = "";
            continue;
        }

        if sub_config_depth > 0 {
            continue;
        }

        if section == "interface" {
            if let Some(rest) = low.strip_prefix("edit ") {
                flush_if(&cur_edit, &cur_role, &cur_allow, &mut wan_exposed, &mut cleartext_mgmt);
                cur_edit = rest.trim().trim_matches('"').to_string();
                cur_role.clear();
                cur_allow.clear();
            } else if low == "next" {
                flush_if(&cur_edit, &cur_role, &cur_allow, &mut wan_exposed, &mut cleartext_mgmt);
                cur_edit.clear();
                cur_role.clear();
                cur_allow.clear();
            } else if let Some(r) = low.strip_prefix("set role ") {
                cur_role = r.trim().trim_matches('"').to_string();
            } else if let Some(a) = low.strip_prefix("set allowaccess ") {
                cur_allow = a.trim().trim_matches('"').to_string();
            }
        } else if section == "global" && low == "set strong-crypto disable" {
            weak_crypto = true;
        } else if section == "snmp" {
            if let Some(nm) = low.strip_prefix("set name ") {
                let c = nm.trim().trim_matches('"');
                if c == "public" || c == "private" {
                    default_snmp = true;
                }
            }
        }
    }
    if section == "interface" && !cur_edit.is_empty() {
        flush_if(&cur_edit, &cur_role, &cur_allow, &mut wan_exposed, &mut cleartext_mgmt);
    }

    let push = |out_v: &mut Vec<String>, title: &str, sev: &str, cvss: f64, cwe: &str, ev: &str, rem: &str| {
        out_v.push(format!(
            "{{\"title\":\"[CONFIRMED] {} ({})\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":98}}",
            j_esc(title), j_esc(host), sev, cvss, j_esc(cwe), j_esc(asset), j_esc(ev), j_esc(rem)
        ));
    };

    if !wan_exposed.is_empty() {
        push(
            out,
            "FortiOS Administrative Management Exposed on WAN Interface",
            "High", 8.2, "CWE-284",
            &format!("WAN interfaces allowing management: {}", wan_exposed.join(", ")),
            "WAN interfeysidan `https/ssh/http/telnet/fgfm/snmp` ni olib tashlang va admin hisoblariga `trusthost` cheklovi qo'ying.",
        );
    }
    if !cleartext_mgmt.is_empty() {
        push(
            out,
            "FortiOS Cleartext Administrative Access (HTTP/Telnet) Enabled",
            "High", 7.8, "CWE-319",
            &format!("Cleartext allowaccess on: {}", cleartext_mgmt.join(", ")),
            "`allowaccess` ro'yxatidan `http` va `telnet` ni butunlay o'chiring.",
        );
    }
    if weak_crypto {
        push(
            out,
            "FortiOS Strong-Crypto Disabled in Global Configuration",
            "High", 7.5, "CWE-327",
            "config system global -> set strong-crypto disable",
            "`config system global` ichida `set strong-crypto enable` o'rnating.",
        );
    }
    if default_snmp {
        push(
            out,
            "FortiOS Default SNMP Community String Configured",
            "High", 7.5, "CWE-798",
            "config system snmp community -> name public/private",
            "Standart SNMP community nomini o'chiring va SNMPv3 ga o'ting.",
        );
    }
}

fn audit_panos_xml(cfg: &str, host: &str, asset: &str, out: &mut Vec<String>) {
    let low = cfg.to_ascii_lowercase();
    let mut cleartext_profs: Vec<String> = Vec::new();
    let mut unrestricted_profs: Vec<String> = Vec::new();

    if let Some(p_start) = low.find("<interface-management-profile>") {
        let after = &cfg[p_start + 30..];
        let after_low = &low[p_start + 30..];
        let block = if let Some(p_end) = after_low.find("</interface-management-profile>") {
            &after[..p_end]
        } else {
            after
        };
        let block_low = block.to_ascii_lowercase();
        let mut cursor = 0usize;
        while let Some(rel_e) = block_low[cursor..].find("<entry") {
            let e_pos = cursor + rel_e;
            let rest_low = &block_low[e_pos..];
            let rest_orig = &block[e_pos..];
            // Find matching closing </entry> considering nested <permitted-ip><entry .../></permitted-ip>
            let rb = rest_low.as_bytes();
            let mut end_off = rb.len();
            let mut depth = 0i32;
            let mut scan = 0usize;
            while scan < rb.len() {
                if rb[scan..].starts_with(b"<entry")
                    && matches!(
                        rb.get(scan + 6).copied().unwrap_or(b' '),
                        b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'
                    )
                {
                    let close_gt = rb[scan..].iter().position(|&b| b == b'>').unwrap_or(rb.len() - scan);
                    let self_closing = close_gt > 0 && rb.get(scan + close_gt - 1) == Some(&b'/');
                    scan += close_gt.saturating_add(1);
                    if !self_closing {
                        depth += 1;
                    } else if depth == 0 {
                        end_off = scan;
                        break;
                    }
                } else if rb[scan..].starts_with(b"</entry>") {
                    depth -= 1;
                    scan += 8;
                    if depth <= 0 {
                        end_off = scan;
                        break;
                    }
                } else {
                    scan += 1;
                }
            }
            let entry_low = &rest_low[..end_off];
            let entry_orig = &rest_orig[..end_off];
            let open_tag = entry_orig.split('>').next().unwrap_or(entry_orig);
            let prof_name = open_tag
                .split_once("name=\"")
                .and_then(|(_, r)| r.split_once('"'))
                .map(|(n, _)| n)
                .unwrap_or("mgmt-profile");
            if entry_low.contains("<http>yes</http>") || entry_low.contains("<telnet>yes</telnet>") {
                cleartext_profs.push(prof_name.to_string());
            }
            let has_mgmt = entry_low.contains("<https>yes</https>") || entry_low.contains("<ssh>yes</ssh>");
            let has_perm_ip = if let Some(p_start) = entry_low.find("<permitted-ip>") {
                let after_p = &entry_low[p_start + 14..];
                if let Some(p_end) = after_p.find("</permitted-ip>") {
                    let perm_body = &after_p[..p_end];
                    perm_body.contains("<entry ") || perm_body.contains("<entry>") || perm_body.contains("<entry/")
                } else {
                    false
                }
            } else {
                false
            };
            if has_mgmt && !has_perm_ip {
                unrestricted_profs.push(prof_name.to_string());
            }
            cursor = e_pos + end_off.max(6);
        }
    }

    let push = |out_v: &mut Vec<String>, title: &str, sev: &str, cvss: f64, cwe: &str, ev: &str, rem: &str| {
        out_v.push(format!(
            "{{\"title\":\"[CONFIRMED] {} ({})\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":98}}",
            j_esc(title), j_esc(host), sev, cvss, j_esc(cwe), j_esc(asset), j_esc(ev), j_esc(rem)
        ));
    };

    if !cleartext_profs.is_empty() {
        push(
            out,
            "PAN-OS Cleartext Management Profile (HTTP/Telnet) Enabled",
            "High", 7.8, "CWE-319",
            &format!("Profiles with HTTP/Telnet=yes: {}", cleartext_profs.join(", ")),
            "Interface Management Profile sozlamalarida `HTTP` va `Telnet` ni `no` qiling.",
        );
    }
    if !unrestricted_profs.is_empty() {
        push(
            out,
            "PAN-OS Management Profile Missing Permitted-IP Access Restriction",
            "Medium", 6.8, "CWE-284",
            &format!("Profiles without <permitted-ip>: {}", unrestricted_profs.join(", ")),
            "Interface Management Profile ichida faqat ishonchli MGMT subnetlar uchun `Permitted IP Addresses` kiriting.",
        );
    }
    if low.contains("<community-string>public</community-string>") || low.contains("<community-string>private</community-string>") {
        push(
            out,
            "PAN-OS Default SNMPv2c Community String Configured",
            "High", 7.5, "CWE-798",
            "<community-string>public/private</community-string>",
            "SNMPv2c standart community satrini o'chirib, SNMPv3 ga o'ting.",
        );
    }
}

fn audit_junos_lines(cfg: &str, host: &str, asset: &str, out: &mut Vec<String>) {
    let mut has_telnet = false;
    let mut has_http_jweb = false;
    let mut root_ssh_allow = false;
    let mut snmp_comms: HashMap<String, bool> = HashMap::new();

    for raw_ln in cfg.lines() {
        let t = raw_ln.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("/*") {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if low.starts_with("inactive:") || low.starts_with("delete ") {
            continue;
        }
        if low == "set system services telnet" || low.starts_with("set system services telnet ") {
            has_telnet = true;
        }
        if low == "set system services web-management http" || low.starts_with("set system services web-management http ") {
            has_http_jweb = true;
        }
        if low.starts_with("set system services ssh root-login allow") {
            root_ssh_allow = true;
        }
        if let Some(rest) = low.strip_prefix("set snmp community ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if let Some(&comm) = toks.first() {
                let c_clean = comm.trim_matches('"').to_string();
                let entry = snmp_comms.entry(c_clean).or_insert(false);
                if toks.iter().any(|&w| w == "clients" || w == "client-list-name") {
                    *entry = true;
                }
            }
        }
    }

    let push = |out_v: &mut Vec<String>, title: &str, sev: &str, cvss: f64, cwe: &str, ev: &str, rem: &str| {
        out_v.push(format!(
            "{{\"title\":\"[CONFIRMED] {} ({})\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":98}}",
            j_esc(title), j_esc(host), sev, cvss, j_esc(cwe), j_esc(asset), j_esc(ev), j_esc(rem)
        ));
    };

    if has_telnet {
        push(
            out,
            "JunOS Cleartext Telnet Administrative Service Enabled",
            "High", 7.8, "CWE-319",
            "set system services telnet",
            "`delete system services telnet` orqali Telnet xizmatini o'chiring.",
        );
    }
    if has_http_jweb {
        push(
            out,
            "JunOS Unencrypted J-Web HTTP Management Enabled",
            "High", 7.5, "CWE-319",
            "set system services web-management http",
            "`delete system services web-management http` buyrug'i bilan shifrlanmagan J-Web interfeysini o'chiring.",
        );
    }
    if root_ssh_allow {
        push(
            out,
            "JunOS Direct Root Login Over SSH Permitted",
            "Medium", 6.5, "CWE-250",
            "set system services ssh root-login allow",
            "`set system services ssh root-login deny` o'rnating.",
        );
    }
    for (comm, has_clients) in &snmp_comms {
        if comm == "public" || comm == "private" || !*has_clients {
            push(
                out,
                "JunOS Unrestricted or Default SNMP Community Configured",
                "High", 7.5, "CWE-284",
                &format!("snmp community '{}' (clients_restricted={})", comm, has_clients),
                "Standart community nomini almashtiring va `clients <mgmt-cidr>` cheklovi yoki SNMPv3 qo'llang.",
            );
            break;
        }
    }
}

pub fn audit_netos_config_json(raw_json: &str) -> String {
    let Some((ast, _)) = parse_j_val(raw_json.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"ok\":false,\"psirt_findings\":[],\"cis_findings\":[]}".to_string();
    };
    if ast.as_obj().is_none() {
        return "{\"abi\":1000,\"ok\":false,\"psirt_findings\":[],\"cis_findings\":[]}".to_string();
    }

    let host = ast.get("host").and_then(|v| v.as_str()).unwrap_or("netos-device").trim();
    let asset_uri = ast.get("asset_uri").and_then(|v| v.as_str()).unwrap_or(host).trim();
    let vendor_hint = ast.get("vendor_hint").and_then(|v| v.as_str()).unwrap_or("").trim();
    let version_banner = ast.get("version_banner").and_then(|v| v.as_str()).unwrap_or("").trim();
    let config_text = ast.get("config_text").and_then(|v| v.as_str()).unwrap_or("");

    let os_family = detect_netos_family(vendor_hint, asset_uri, version_banner, config_text);
    let detected_ver = extract_netos_version(os_family, version_banner, config_text);

    let mut cis_findings: Vec<String> = Vec::new();
    let mut cisco_webui_disabled = false;
    match os_family {
        "iosxe" => {
            cisco_webui_disabled = audit_cisco_ios_blocks(config_text, host, asset_uri, &mut cis_findings);
        }
        "fortios" => audit_fortios_blocks(config_text, host, asset_uri, &mut cis_findings),
        "panos" => audit_panos_xml(config_text, host, asset_uri, &mut cis_findings),
        "junos" => audit_junos_lines(config_text, host, asset_uri, &mut cis_findings),
        _ => {}
    }

    let mut psirt_findings: Vec<String> = Vec::new();
    let mut seen_cves: HashSet<String> = HashSet::new();

    if !detected_ver.is_empty() && os_family != "unknown" {
        for r in NETOS_PSIRT_BASELINE {
            if r.os_family != os_family || !matches_train_prefix(&detected_ver, r.train_prefix) {
                continue;
            }
            if r.requires_webui && cisco_webui_disabled {
                continue;
            }
            if cmp_netos_ver(&detected_ver, r.min_ver) >= 0 && cmp_netos_ver(&detected_ver, r.fixed_ver) < 0 {
                if !seen_cves.insert(r.cve.to_string()) {
                    continue;
                }
                let sev = sev_from_cvss(r.cvss);
                let kev_lbl = if r.is_kev { " [CISA-KEV]" } else { "" };
                let ev = format!(
                    "{} {} detected version {} in vulnerable train [{} .. {}) ({})",
                    r.vendor, os_family.to_ascii_uppercase(), detected_ver, r.min_ver, r.fixed_ver, r.advisory_id
                );
                let rem = format!(
                    "{} {} qurilmasini `{}` yoki undan yuqori xavfsiz relizga yangilang ({}).",
                    r.vendor, os_family.to_ascii_uppercase(), r.fixed_ver, r.advisory_id
                );
                psirt_findings.push(format!(
                    concat!(
                        "{{\"cve\":\"{}\",\"advisory_id\":\"{}\",\"title\":\"[CONFIRMED] {} ({}) [{}]{}\",",
                        "\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"fixed_ver\":\"{}\",\"is_kev\":{},",
                        "\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":98}}"
                    ),
                    j_esc(r.cve), j_esc(r.advisory_id), j_esc(r.title), j_esc(host), j_esc(r.cve), kev_lbl,
                    sev, r.cvss, j_esc(r.cwe), j_esc(r.fixed_ver), if r.is_kev { "true" } else { "false" },
                    j_esc(asset_uri), j_esc(&ev), j_esc(&rem)
                ));
            }
        }

        if let Some(extra_arr) = ast.get("extra_advisories").and_then(|v| v.as_arr()) {
            for ex in extra_arr {
                let ex_fam = ex.get("os_family").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
                if !ex_fam.is_empty() && ex_fam != os_family {
                    continue;
                }
                let cve_s = ex.get("cve_id").or_else(|| ex.get("cve")).and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
                let train = ex.get("train_prefix").and_then(|v| v.as_str()).unwrap_or("").trim();
                let min_v = ex.get("min_ver").and_then(|v| v.as_str()).unwrap_or("0.0").trim();
                let fix_v = ex.get("fixed_ver").and_then(|v| v.as_str()).unwrap_or("").trim();
                if cve_s.is_empty() || fix_v.is_empty() || !matches_train_prefix(&detected_ver, train) {
                    continue;
                }
                if cmp_netos_ver(&detected_ver, min_v) >= 0 && cmp_netos_ver(&detected_ver, fix_v) < 0 {
                    if !seen_cves.insert(cve_s.clone()) {
                        continue;
                    }
                    let vend = ex.get("vendor").and_then(|v| v.as_str()).unwrap_or("NetworkVendor").trim();
                    let adv_id = ex.get("advisory_id").and_then(|v| v.as_str()).unwrap_or(&cve_s).trim();
                    let cvss_v = parse_f64_json(ex.get("cvss"), 8.1);
                    let cwe_s = ex.get("cwe").and_then(|v| v.as_str()).unwrap_or("CWE-1104").trim();
                    let kev_b = ex.get("is_kev").and_then(|v| v.as_bool()).unwrap_or(false)
                        || parse_u32_json(ex.get("is_kev")) == 1;
                    let sum_s = ex.get("summary").or_else(|| ex.get("title")).and_then(|v| v.as_str()).unwrap_or("Network OS Security Advisory").trim();
                    let sev = sev_from_cvss(cvss_v);
                    let kev_lbl = if kev_b { " [CISA-KEV]" } else { "" };
                    let ev = format!("{} {} {} in [{} .. {}) ({})", vend, os_family, detected_ver, min_v, fix_v, adv_id);
                    let rem = format!("{} qurilmasini >= {} relizga yangilang ({}).", vend, fix_v, adv_id);
                    psirt_findings.push(format!(
                        concat!(
                            "{{\"cve\":\"{}\",\"advisory_id\":\"{}\",\"title\":\"[CONFIRMED] {} ({}) [{}]{}\",",
                            "\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"fixed_ver\":\"{}\",\"is_kev\":{},",
                            "\"asset\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":98}}"
                        ),
                        j_esc(&cve_s), j_esc(adv_id), j_esc(sum_s), j_esc(host), j_esc(&cve_s), kev_lbl,
                        sev, cvss_v, j_esc(cwe_s), j_esc(fix_v), if kev_b { "true" } else { "false" },
                        j_esc(asset_uri), j_esc(&ev), j_esc(&rem)
                    ));
                }
            }
        }
    }

    format!(
        "{{\"abi\":1000,\"ok\":true,\"host\":\"{}\",\"os_family\":\"{}\",\"detected_version\":\"{}\",\"psirt_findings\":[{}],\"cis_findings\":[{}]}}",
        j_esc(host),
        j_esc(os_family),
        j_esc(&detected_ver),
        psirt_findings.join(","),
        cis_findings.join(",")
    )
}
