// DEADHAND Rust 3rd-Party Installed Software -> CPE 2.3 & Multi-Branch SemVer/CU LSC Evaluator (ABI v1000)
// SPDX-License-Identifier: MIT
// Enforces Dual Vendor + Product word-boundary verification (0% vendor-collision FP) across Windows, macOS, DB & Hypervisor LSC.

use std::collections::{HashMap, HashSet};

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

fn j_esc_sw(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) >= 0x20 => out.push(c),
            _ => {}
        }
    }
    out
}

#[derive(Clone)]
struct SoftwareAliasSpec {
    cpe_vendor: String,
    cpe_product: String,
    vendor_tokens: Vec<String>,
    product_tokens: Vec<String>,
    exclude_tokens: Vec<String>,
    bundle_prefixes: Vec<String>,
}

#[derive(Clone)]
struct SoftwareAdvRule {
    cve_id: String,
    min_ver: String,
    fixed_ver: String,
    cvss: f64,
    cwe: String,
    is_kev: bool,
    summary: String,
}

const BUILTIN_ALIASES: &[(&str, &str, &[&str], &[&str], &[&str], &[&str])] = &[
    ("google", "chrome", &["google"], &["chrome"], &["helper", "updater", "elevation", "crashpad", "remote desktop"], &["com.google.chrome"]),
    ("microsoft", "edge", &["microsoft"], &["edge"], &["webview2", "update", "elevation"], &["com.microsoft.edgemac"]),
    ("mozilla", "firefox", &["mozilla"], &["firefox"], &["maintenance service", "helper"], &["org.mozilla.firefox"]),
    ("7-zip", "7-zip", &["igor pavlov", "7-zip"], &["7-zip", "7zip"], &["theme"], &["org.7-zip"]),
    ("rarlab", "winrar", &["win.rar", "rarlab", "alexander roshal"], &["winrar"], &["theme"], &["com.rarlab.winrar"]),
    ("adobe", "acrobat_reader_dc", &["adobe"], &["acrobat"], &["genuine", "arm", "update"], &["com.adobe.reader", "com.adobe.acrobat"]),
    ("videolan", "vlc_media_player", &["videolan"], &["vlc"], &["skin"], &["org.videolan.vlc"]),
    ("zoom", "meetings", &["zoom"], &["zoom"], &["outlook plugin", "vdi"], &["us.zoom.xos"]),
    ("jetbrains", "teamcity", &["jetbrains"], &["teamcity"], &["agent"], &["com.jetbrains.teamcity"]),
    ("vmware", "esxi", &["vmware", "broadcom"], &["esxi"], &["client"], &["com.vmware.esxi"]),
    ("vmware", "vcenter_server", &["vmware", "broadcom"], &["vcenter"], &["converter"], &["com.vmware.vcenter"]),
    ("vmware", "tools", &["vmware", "broadcom"], &["vmware tools"], &[], &["com.vmware.tools"]),
    ("vmware", "workstation", &["vmware", "broadcom"], &["vmware workstation"], &[], &["com.vmware.fusion"]),
    ("proxmox", "virtual_environment", &["proxmox"], &["proxmox virtual environment", "pve-manager"], &[], &["com.proxmox.ve"]),
    (
        "microsoft",
        "sql_server",
        &["microsoft"],
        &["sql server"],
        &[
            "management studio", "odbc", "oledb", "ole db", "driver", "native client",
            "compact", "clr types", "setup", "localdb", "data tools", "dacfx",
            "transact-sql", "language service",
        ],
        &[],
    ),
    ("microsoft", "exchange_server", &["microsoft"], &["exchange server"], &["management"], &[]),
    ("microsoft", "sharepoint_server", &["microsoft"], &["sharepoint server"], &["designer"], &[]),
    ("microsoft", "dotnet", &["microsoft"], &[".net runtime", "asp.net core"], &["sdk"], &["com.microsoft.dotnet"]),
    ("postgresql", "postgresql", &["postgresql"], &["postgresql"], &["pgadmin", "odbc", "jdbc"], &["org.postgresql.postgres"]),
    ("oracle", "mysql", &["oracle"], &["mysql server"], &["workbench", "connector", "router", "shell"], &["com.oracle.mysql"]),
    ("mariadb", "mariadb", &["mariadb"], &["mariadb server", "mariadb"], &["connector"], &["org.mariadb.server"]),
    ("notepad-plus-plus", "notepad++", &["notepad++", "don ho"], &["notepad++"], &["plugin"], &[]),
    ("putty", "putty", &["simon tatham", "putty"], &["putty"], &["manager"], &["org.putty.putty"]),
    ("wireshark", "wireshark", &["wireshark"], &["wireshark"], &["npcap", "usbpcap"], &["org.wireshark.wireshark"]),
    ("git-scm", "git", &["git", "the git development community"], &["git"], &["github desktop", "gitlab", "gitkraken", "tortoisegit"], &["com.git-scm.git"]),
    ("nodejs", "node.js", &["node.js", "openjs"], &["node.js"], &[], &["org.nodejs.node"]),
    ("python", "python", &["python software foundation"], &["python 3."], &["launcher"], &["org.python.python"]),
    ("apache", "tomcat", &["apache"], &["apache tomcat", "tomcat"], &["connector"], &["org.apache.tomcat"]),
    ("oracle", "jdk", &["oracle", "eclipse adoptium", "adoptopenjdk"], &["java se development kit", "java 8 update", "temurin", "openjdk"], &["auto updater"], &["com.oracle.java", "net.adoptium"]),
    ("libreoffice", "libreoffice", &["the document foundation"], &["libreoffice"], &["help pack"], &["org.libreoffice.script"]),
    ("teamviewer", "teamviewer", &["teamviewer"], &["teamviewer"], &[], &["com.teamviewer.teamviewer"]),
    ("openvpn", "openvpn", &["openvpn"], &["openvpn"], &[], &["net.openvpn.client"]),
    ("filezilla-project", "filezilla_client", &["tim kosse", "filezilla"], &["filezilla"], &["server"], &["org.filezilla-project.filezilla"]),
    ("keepass", "keepass", &["dominik reichl"], &["keepass"], &["plugin"], &["info.keepass"]),
    ("docker", "desktop", &["docker"], &["docker desktop"], &["cli"], &["com.docker.docker"]),
    ("apple", "safari", &["apple"], &["safari"], &["technology preview"], &["com.apple.safari"]),
];

const BUILTIN_SW_ADVISORIES: &[(&str, &str, &str, &str, &str, f64, &str, bool, &str)] = &[
    ("CVE-2024-0519", "google", "chrome", "0.0.0", "120.0.6099.224", 8.8, "CWE-787", true, "Google Chrome V8 Out-of-Bounds Memory Access (CISA KEV)"),
    ("CVE-2024-4671", "google", "chrome", "121.0.0", "124.0.6367.201", 8.8, "CWE-416", true, "Google Chrome Visuals Use-After-Free (CISA KEV)"),
    ("CVE-2024-4671", "microsoft", "edge", "121.0.0", "124.0.2478.97", 8.8, "CWE-416", true, "Microsoft Edge (Chromium) Visuals Use-After-Free (CISA KEV)"),
    ("CVE-2024-9680", "mozilla", "firefox", "0.0.0", "131.0.2", 9.8, "CWE-416", true, "Mozilla Firefox Animation Timeline Use-After-Free (CISA KEV)"),
    ("CVE-2024-11477", "7-zip", "7-zip", "0.0.0", "24.07", 7.8, "CWE-191", false, "7-Zip Zstandard Decompression Integer Underflow"),
    ("CVE-2023-38831", "rarlab", "winrar", "0.0.0", "6.23", 7.8, "CWE-22", true, "RARLAB WinRAR ZIP Archive Extension Spoofing (CISA KEV)"),
    ("CVE-2024-41869", "adobe", "acrobat_reader_dc", "20.0.0", "24.002.21005", 7.8, "CWE-416", false, "Adobe Acrobat Reader Use-After-Free Memory Corruption"),
    ("CVE-2023-47359", "videolan", "vlc_media_player", "0.0.0", "3.0.20", 7.8, "CWE-787", false, "VideoLAN VLC MMS Stream Heap Buffer Overflow"),
    ("CVE-2024-24691", "zoom", "meetings", "0.0.0", "5.17.5", 9.6, "CWE-288", false, "Zoom Workplace Client Improper Input Validation Privilege Escalation"),
    ("CVE-2024-27198", "jetbrains", "teamcity", "0.0.0", "2023.11.4", 9.8, "CWE-288", true, "JetBrains TeamCity Authentication Bypass (CISA KEV)"),
    ("CVE-2024-37085", "vmware", "esxi", "7.0.0", "7.0.3.21686933", 6.8, "CWE-287", true, "VMware ESXi Active Directory Group Authentication Bypass (CISA KEV)"),
    ("CVE-2024-37085", "vmware", "esxi", "8.0.0", "8.0.3.24022510", 6.8, "CWE-287", true, "VMware ESXi 8.0 Active Directory Authentication Bypass (CISA KEV)"),
    ("CVE-2024-38812", "vmware", "vcenter_server", "7.0.0", "7.0.3.24201990", 9.8, "CWE-122", true, "VMware vCenter Server DCE/RPC Heap Overflow (CISA KEV)"),
    ("CVE-2024-38812", "vmware", "vcenter_server", "8.0.0", "8.0.3.24262322", 9.8, "CWE-122", true, "VMware vCenter Server 8.0 DCE/RPC Heap Overflow (CISA KEV)"),
    ("CVE-2023-34057", "vmware", "tools", "10.0.0", "12.3.5", 7.8, "CWE-269", false, "VMware Tools SAML Token Privilege Escalation"),
    ("CVE-2023-46849", "proxmox", "virtual_environment", "7.0.0", "8.1.4", 7.5, "CWE-287", false, "Proxmox VE API Quorum Configuration Posture Vulnerability"),
    ("CVE-2024-37334", "microsoft", "sql_server", "15.0.0", "15.0.4382.1", 8.8, "CWE-502", false, "Microsoft SQL Server 2019 Native Scoring Cumulative Update Missing"),
    ("CVE-2024-37334", "microsoft", "sql_server", "16.0.0", "16.0.4135.4", 8.8, "CWE-502", false, "Microsoft SQL Server 2022 Native Scoring Cumulative Update Missing"),
    ("CVE-2024-21410", "microsoft", "exchange_server", "15.2.0", "15.2.1544.4", 9.8, "CWE-287", true, "Microsoft Exchange Server NTLM Relay EoP (CISA KEV)"),
    ("CVE-2024-38094", "microsoft", "sharepoint_server", "16.0.0", "16.0.10412.20001", 7.2, "CWE-502", true, "Microsoft SharePoint Server Deserialization (CISA KEV)"),
    ("CVE-2024-38095", "microsoft", "dotnet", "8.0.0", "8.0.7", 7.5, "CWE-400", false, "Microsoft .NET 8 Runtime System.Formats.Asn1 DoS"),
    ("CVE-2024-10979", "postgresql", "postgresql", "15.0", "15.10", 8.8, "CWE-78", false, "PostgreSQL 15 PL/Perl Environment Variable Control"),
    ("CVE-2024-10979", "postgresql", "postgresql", "16.0", "16.6", 8.8, "CWE-78", false, "PostgreSQL 16 PL/Perl Environment Variable Control"),
    ("CVE-2024-20994", "oracle", "mysql", "8.0.0", "8.0.37", 6.5, "CWE-400", false, "Oracle MySQL Server InnoDB Optimizer Availability Vulnerability"),
    ("CVE-2023-52969", "mariadb", "mariadb", "10.6.0", "10.6.17", 7.5, "CWE-476", false, "MariaDB Server Node Fixation Crash Vulnerability"),
    ("CVE-2023-40031", "notepad-plus-plus", "notepad++", "0.0.0", "8.5.7", 7.8, "CWE-787", false, "Notepad++ UTF-16LE Buffer Write Overflow"),
    ("CVE-2024-31497", "putty", "putty", "0.68", "0.81", 5.9, "CWE-330", false, "PuTTY ECDSA NIST P-521 Biased Nonce Private Key Recovery"),
    ("CVE-2024-0208", "wireshark", "wireshark", "4.0.0", "4.2.2", 7.5, "CWE-787", false, "Wireshark GVCP Dissector Buffer Crash"),
    ("CVE-2024-32002", "git-scm", "git", "2.0.0", "2.45.1", 9.0, "CWE-22", false, "Git Submodule Case-Insensitive Symlink Directory Traversal"),
    ("CVE-2024-22019", "nodejs", "node.js", "20.0.0", "20.11.1", 7.5, "CWE-400", false, "Node.js HTTP Chunked Reading Unbounded Memory DoS"),
    ("CVE-2024-50379", "apache", "tomcat", "9.0.0", "9.0.98", 9.8, "CWE-367", false, "Apache Tomcat TOCTOU Race Condition JSP Compilation"),
    ("CVE-2024-50379", "apache", "tomcat", "10.1.0", "10.1.34", 9.8, "CWE-367", false, "Apache Tomcat 10.1 TOCTOU Race Condition JSP Compilation"),
    ("CVE-2024-20918", "oracle", "jdk", "17.0.0", "17.0.10", 7.4, "CWE-787", false, "Java SE / OpenJDK 17 Hotspot Compiler Out-of-Bounds Access"),
    ("CVE-2024-3044", "libreoffice", "libreoffice", "7.0.0", "24.2.3", 7.8, "CWE-94", false, "LibreOffice Macro Signature Validation Bypass"),
];

fn is_word_char_sw(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn contains_token_bounded(hay_low: &str, needle_low: &str) -> bool {
    if needle_low.is_empty() || hay_low.len() < needle_low.len() {
        return false;
    }
    let hb = hay_low.as_bytes();
    let nb = needle_low.as_bytes();
    let check_left = is_word_char_sw(nb[0]);
    let check_right = is_word_char_sw(nb[nb.len() - 1]);

    let mut start = 0usize;
    while let Some(rel) = hay_low[start..].find(needle_low) {
        let pos = start + rel;
        let end = pos + nb.len();
        let left_ok = !check_left || pos == 0 || !is_word_char_sw(hb[pos - 1]);
        let right_ok = !check_right || end == hb.len() || !is_word_char_sw(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn detect_sw_prerelease_rank(rem: &str) -> i8 {
    let low = rem.trim_start_matches(|c: char| matches!(c, '.' | '-' | '_' | '+')).to_ascii_lowercase();
    if low.starts_with("alpha")
        || low.starts_with("beta")
        || low.starts_with("rc")
        || low.starts_with("pre")
        || low.starts_with("dev")
        || (low.len() >= 2
            && matches!(low.as_bytes()[0], b'a' | b'b')
            && low.as_bytes()[1].is_ascii_digit())
    {
        -1
    } else {
        0
    }
}

fn is_iso_date_or_git_sha_sw(raw: &str) -> bool {
    let s = raw.trim().trim_start_matches(|c: char| matches!(c, '<' | '>' | '=')).trim();
    let b = s.as_bytes();
    if b.len() >= 10
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[4] == b'-'
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[7] == b'-'
        && b[8..10].iter().all(|c| c.is_ascii_digit())
        && (b.len() == 10 || !b[10].is_ascii_digit())
    {
        return true;
    }
    if (7..=40).contains(&b.len())
        && !b.contains(&b'.')
        && b.iter().all(|c| c.is_ascii_hexdigit())
        && b.iter().any(|c| c.is_ascii_alphabetic())
    {
        return true;
    }
    if let Some(last_dash) = s.rfind('-') {
        let sha_part = &b[last_dash + 1..];
        let prefix = &s[..last_dash];
        if (7..=40).contains(&sha_part.len()) && sha_part.iter().all(|c| c.is_ascii_hexdigit()) {
            if let Some(prev_dash) = prefix.rfind('-') {
                let ts_part = &prefix.as_bytes()[prev_dash + 1..];
                if ts_part.len() >= 12 && ts_part.iter().all(|c| c.is_ascii_digit()) {
                    return true;
                }
            }
        }
    }
    false
}

fn strip_sw_range_operator(raw: &str) -> (&str, bool) {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("<=") {
        (rest.trim(), true)
    } else if let Some(rest) = s.strip_prefix('<') {
        (rest.trim(), false)
    } else if let Some(rest) = s.strip_prefix(">=") {
        (rest.trim(), false)
    } else if let Some(rest) = s.strip_prefix('>') {
        (rest.trim(), true)
    } else {
        (s, false)
    }
}

fn parse_sw_ver_parts(raw: &str) -> Option<([u64; 5], i8)> {
    parse_sw_ver_parts_for_product("", raw)
}

fn parse_sw_ver_parts_for_product(product: &str, raw: &str) -> Option<([u64; 5], i8)> {
    let is_openssh = product.trim().eq_ignore_ascii_case("openssh");
    let mut out = [0u64; 5];
    let (mut s, _) = strip_sw_range_operator(raw);
    if s.is_empty() || s == "*" || is_iso_date_or_git_sha_sw(s) {
        return None;
    }
    if let Some(colon_idx) = s.find(':') {
        if colon_idx > 0 && s.as_bytes()[..colon_idx].iter().all(|c| c.is_ascii_digit()) {
            if let Some(after_epoch) = s.get(colon_idx + 1..) {
                s = after_epoch;
            }
        }
    }
    if let Some(rest) = s.strip_prefix('v').or_else(|| s.strip_prefix('V')) {
        s = rest;
    }
    let mut count = 0usize;
    let mut cur_num = 0u64;
    let mut in_digits = false;
    let mut pre_rank = 0i8;
    let mut openssh_two_seg_portable = false;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            in_digits = true;
            cur_num = cur_num.saturating_mul(10).saturating_add((b - b'0') as u64);
        } else {
            if in_digits {
                if count < 5 {
                    let val = if openssh_two_seg_portable {
                        openssh_two_seg_portable = false;
                        cur_num.saturating_sub(1)
                    } else {
                        cur_num
                    };
                    out[count] = val;
                    count += 1;
                }
                cur_num = 0;
                in_digits = false;
                let rem = s.get(idx..).unwrap_or("");
                if matches!(b, b'p' | b'P' | b'h' | b'H')
                    && rem.as_bytes().get(1).is_some_and(|c| c.is_ascii_digit())
                {
                    if is_openssh && matches!(b, b'p' | b'P') && count == 2 {
                        openssh_two_seg_portable = true;
                    }
                    continue;
                }
                if b.is_ascii_alphabetic() {
                    pre_rank = detect_sw_prerelease_rank(rem);
                    if pre_rank == 0 && count < 5 {
                        let mut l_val = 0u64;
                        let mut l_len = 0usize;
                        for &ch in rem.as_bytes() {
                            if ch.is_ascii_alphabetic() {
                                l_len += 1;
                                l_val = l_val
                                    .saturating_mul(26)
                                    .saturating_add((ch.to_ascii_lowercase() - b'a' + 1) as u64);
                            } else {
                                break;
                            }
                        }
                        if (1..=2).contains(&l_len) {
                            out[count] = l_val;
                            count += 1;
                        }
                    }
                    break;
                }
                if matches!(b, b'-' | b'_' | b'.') && detect_sw_prerelease_rank(rem) < 0 {
                    pre_rank = -1;
                    break;
                }
                if matches!(b, b'-' | b'_') {
                    let rb = rem.as_bytes();
                    if rb.len() >= 3
                        && matches!(rb[1], b'h' | b'H' | b'p' | b'P')
                        && rb[2].is_ascii_digit()
                    {
                        if is_openssh && matches!(rb[1], b'p' | b'P') && count == 2 {
                            openssh_two_seg_portable = true;
                        }
                        continue;
                    }
                }
                if count >= 5 {
                    break;
                }
            } else if count > 0 {
                let rem = s.get(idx..).unwrap_or("");
                if matches!(b, b'h' | b'H' | b'p' | b'P')
                    && rem.as_bytes().get(1).is_some_and(|c| c.is_ascii_digit())
                {
                    continue;
                }
                if b.is_ascii_alphabetic() {
                    pre_rank = detect_sw_prerelease_rank(rem);
                    break;
                }
                if b != b'.' && b != b'_' && b != b'-' && b != b'+' {
                    break;
                }
            }
        }
    }
    if in_digits && count < 5 {
        let val = if openssh_two_seg_portable {
            cur_num.saturating_sub(1)
        } else {
            cur_num
        };
        out[count] = val;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some((out, pre_rank))
    }
}

fn evaluate_sw_semver_range_for_product(
    product: &str,
    inst_raw: &str,
    min_raw: &str,
    fixed_raw: &str,
) -> (bool, String, bool, bool) {
    let Some(inst) = parse_sw_ver_parts_for_product(product, inst_raw) else {
        return (false, String::new(), false, false);
    };
    let (fixed_clean, max_inc) = strip_sw_range_operator(fixed_raw);
    let Some(fixed) = parse_sw_ver_parts_for_product(product, fixed_clean) else {
        return (false, String::new(), false, false);
    };
    let min_trim = min_raw.trim();
    let (min_clean, min_exc) = strip_sw_range_operator(min_trim);
    let unbounded_min = min_clean.is_empty() || min_clean == "*" || min_clean == "0" || min_clean == "0.0.0";
    if unbounded_min && fixed.1 < 0 && inst.1 >= 0 {
        return (false, String::new(), false, false);
    }
    let low_ok = if unbounded_min {
        true
    } else {
        let Some(min_v) = parse_sw_ver_parts_for_product(product, min_clean) else {
            return (false, String::new(), false, false);
        };
        if (max_inc && min_v > fixed) || (!max_inc && min_v >= fixed) {
            return (false, String::new(), false, false);
        }
        if min_exc {
            inst > min_v
        } else {
            inst >= min_v
        }
    };
    let high_ok = if max_inc { inst <= fixed } else { inst < fixed };
    let same_minor_max = inst.0[0] == fixed.0[0] && inst.0[1] == fixed.0[1];
    let same_train_patched = low_ok && !high_ok && same_minor_max;
    let disp_fix = if max_inc {
        format!(">{}", fixed_clean)
    } else {
        fixed_clean.to_string()
    };
    (low_ok && high_ok, disp_fix, same_minor_max, same_train_patched)
}

fn resolve_software_alias<'a>(
    disp_name: &str,
    publisher: &str,
    bundle_id: &str,
    aliases: &'a [SoftwareAliasSpec],
) -> Option<&'a SoftwareAliasSpec> {
    let d_low = disp_name.trim().to_ascii_lowercase();
    let p_low = publisher.trim().to_ascii_lowercase();
    let b_low = bundle_id.trim().to_ascii_lowercase();
    let comb_vendor = format!("{} {}", p_low, d_low);

    // Tier 1: Exact macOS/MSI Bundle Identifier prefix match (when product exclusion doesn't reject helper)
    if !b_low.is_empty() {
        for al in aliases {
            if al.exclude_tokens.iter().any(|ex| contains_token_bounded(&d_low, ex)) {
                continue;
            }
            for bp in &al.bundle_prefixes {
                if !bp.is_empty() && (b_low == *bp || b_low.starts_with(&format!("{}.", bp))) {
                    return Some(al);
                }
            }
        }
    }

    // Tier 2: Strict Dual Vendor + Product Word-Boundary Match (0% collision FP)
    // CRITICAL: When publisher is present, vendor_tokens MUST match publisher itself (never self-match product_token in display_name).
    for al in aliases {
        if al.exclude_tokens.iter().any(|ex| contains_token_bounded(&d_low, ex)) {
            continue;
        }
        let Some(matched_pt) = al.product_tokens.iter().find(|pt| contains_token_bounded(&d_low, pt)) else {
            continue;
        };
        let vend_ok = if !p_low.is_empty() {
            al.vendor_tokens.iter().any(|vt| contains_token_bounded(&p_low, vt))
        } else {
            al.vendor_tokens
                .iter()
                .any(|vt| vt != matched_pt && contains_token_bounded(&comb_vendor, vt))
        };
        if vend_ok {
            return Some(al);
        }
    }
    None
}

fn collect_str_vec(v: Option<&JsonVal>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = v.and_then(|x| x.as_arr()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let clean = s.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    out.push(clean);
                }
            }
        }
    } else if let Some(csv) = v.and_then(|x| x.as_str()) {
        for part in csv.split('|') {
            let clean = part.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                out.push(clean);
            }
        }
    }
    out
}

pub fn evaluate_installed_software_cpe_json(input_json: &str) -> String {
    let Some((root, _)) = parse_j_val(input_json.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"error\":\"invalid_json\",\"resolved_cpe_inventory\":[],\"findings\":[]}".to_string();
    };

    let mut aliases: Vec<SoftwareAliasSpec> = Vec::with_capacity(BUILTIN_ALIASES.len() + 32);
    for &(cv, cp, v_toks, p_toks, ex_toks, b_pfxs) in BUILTIN_ALIASES {
        aliases.push(SoftwareAliasSpec {
            cpe_vendor: cv.to_string(),
            cpe_product: cp.to_string(),
            vendor_tokens: v_toks.iter().map(|s| s.to_string()).collect(),
            product_tokens: p_toks.iter().map(|s| s.to_string()).collect(),
            exclude_tokens: ex_toks.iter().map(|s| s.to_string()).collect(),
            bundle_prefixes: b_pfxs.iter().map(|s| s.to_string()).collect(),
        });
    }
    if let Some(dyn_aliases) = root.get("aliases").and_then(|x| x.as_arr()) {
        for da in dyn_aliases {
            let cv = da.get("cpe_vendor").and_then(|x| x.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            let cp = da.get("cpe_product").and_then(|x| x.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            let vt = collect_str_vec(da.get("vendor_tokens"));
            let pt = collect_str_vec(da.get("product_tokens"));
            if !cv.is_empty() && !cp.is_empty() && !vt.is_empty() && !pt.is_empty() {
                aliases.push(SoftwareAliasSpec {
                    cpe_vendor: cv,
                    cpe_product: cp,
                    vendor_tokens: vt,
                    product_tokens: pt,
                    exclude_tokens: collect_str_vec(da.get("exclude_tokens")),
                    bundle_prefixes: collect_str_vec(da.get("bundle_prefixes")),
                });
            }
        }
    }

    let mut adv_by_vp: HashMap<(String, String), Vec<SoftwareAdvRule>> = HashMap::new();
    let mut seen_adv_keys: HashSet<String> = HashSet::new();
    for &(cid, cv, cp, min_v, fix_v, cvss, cwe, kev, summ) in BUILTIN_SW_ADVISORIES {
        let k = format!("{}|{}|{}|{}|{}", cid, cv, cp, min_v, fix_v);
        seen_adv_keys.insert(k);
        adv_by_vp.entry((cv.to_string(), cp.to_string())).or_default().push(SoftwareAdvRule {
            cve_id: cid.to_string(),
            min_ver: min_v.to_string(),
            fixed_ver: fix_v.to_string(),
            cvss,
            cwe: cwe.to_string(),
            is_kev: kev,
            summary: summ.to_string(),
        });
    }

    if let Some(dyn_advs) = root.get("advisories").and_then(|x| x.as_arr()) {
        for ad in dyn_advs {
            let cid = ad.get("cve_id").and_then(|x| x.as_str()).unwrap_or("").trim().to_ascii_uppercase();
            let cv = ad.get("vendor").and_then(|x| x.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            let cp = ad.get("product").and_then(|x| x.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            let min_v = ad.get("min_ver").and_then(|x| x.as_str()).unwrap_or("*").trim().to_string();
            let fix_v = ad.get("fixed_ver").or_else(|| ad.get("max_ver")).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            if cid.is_empty() || cv.is_empty() || cp.is_empty() || fix_v.is_empty() || fix_v == "*" {
                continue;
            }
            let k = format!("{}|{}|{}|{}|{}", cid, cv, cp, min_v, fix_v);
            if !seen_adv_keys.insert(k) {
                continue;
            }
            let cvss = ad
                .get("cvss")
                .and_then(|x| x.as_str())
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(7.5);
            let cwe = ad.get("cwe").and_then(|x| x.as_str()).unwrap_or("CWE-1104").trim().to_string();
            let is_kev = ad
                .get("is_kev")
                .map(|x| x.as_bool().unwrap_or_else(|| matches!(x.as_str(), Some("1" | "true" | "TRUE"))))
                .unwrap_or(false);
            let summary = ad.get("summary").and_then(|x| x.as_str()).unwrap_or(&cid).trim().to_string();
            adv_by_vp.entry((cv, cp)).or_default().push(SoftwareAdvRule {
                cve_id: cid,
                min_ver: min_v,
                fixed_ver: fix_v,
                cvss,
                cwe,
                is_kev,
                summary,
            });
        }
    }

    let mut inv_json = Vec::new();
    let mut findings_json = Vec::new();
    let mut seen_cpe_ver: HashSet<String> = HashSet::new();

    if let Some(apps) = root.get("installed_apps").and_then(|x| x.as_arr()) {
        for app in apps {
            let d_name = app.get("display_name").and_then(|x| x.as_str()).unwrap_or("").trim();
            let d_ver = app.get("display_version").and_then(|x| x.as_str()).unwrap_or("").trim();
            let pub_s = app.get("publisher").and_then(|x| x.as_str()).unwrap_or("").trim();
            let b_id = app.get("bundle_id").and_then(|x| x.as_str()).unwrap_or("").trim();
            let src_s = app.get("source").and_then(|x| x.as_str()).unwrap_or("lsc_inventory").trim();
            if d_name.is_empty() || d_ver.is_empty() || parse_sw_ver_parts(d_ver).is_none() {
                continue;
            }
            let Some(al) = resolve_software_alias(d_name, pub_s, b_id, &aliases) else {
                continue;
            };
            let cpe23 = format!("cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*", al.cpe_vendor, al.cpe_product, d_ver);
            if !seen_cpe_ver.insert(cpe23.clone()) {
                continue;
            }
            inv_json.push(format!(
                concat!(
                    "{{\"display_name\":\"{}\",\"installed_version\":\"{}\",\"publisher\":\"{}\",",
                    "\"cpe_vendor\":\"{}\",\"cpe_product\":\"{}\",\"cpe23\":\"{}\",\"source\":\"{}\"}}"
                ),
                j_esc_sw(d_name), j_esc_sw(d_ver), j_esc_sw(pub_s),
                j_esc_sw(&al.cpe_vendor), j_esc_sw(&al.cpe_product), j_esc_sw(&cpe23), j_esc_sw(src_s)
            ));

            if let Some(rules) = adv_by_vp.get(&(al.cpe_vendor.clone(), al.cpe_product.clone())) {
                let mut has_same_train_patched: HashSet<String> = HashSet::new();
                let mut has_same_train_vuln: HashSet<String> = HashSet::new();
                for rl in rules {
                    let (ok_pre, _, same_minor_pre, patched_pre) = evaluate_sw_semver_range_for_product(
                        &al.cpe_product, d_ver, &rl.min_ver, &rl.fixed_ver,
                    );
                    if ok_pre && same_minor_pre {
                        has_same_train_vuln.insert(rl.cve_id.clone());
                    }
                    if patched_pre {
                        has_same_train_patched.insert(rl.cve_id.clone());
                    }
                }

                let mut hit_cves: Vec<String> = Vec::new();
                let mut best_cvss = 0.0f64;
                let mut best_cwe = "CWE-1104".to_string();
                let mut best_fix = String::new();
                let mut best_sum = String::new();
                let mut any_kev = false;

                for rl in rules {
                    let (matched_b, disp_fix, same_minor_max, _) = evaluate_sw_semver_range_for_product(
                        &al.cpe_product, d_ver, &rl.min_ver, &rl.fixed_ver,
                    );
                    if !matched_b {
                        continue;
                    }
                    if !same_minor_max
                        && (has_same_train_patched.contains(&rl.cve_id)
                            || has_same_train_vuln.contains(&rl.cve_id))
                    {
                        continue;
                    }
                    if !hit_cves.contains(&rl.cve_id) {
                        hit_cves.push(rl.cve_id.clone());
                    }
                    if rl.is_kev {
                        any_kev = true;
                    }
                    if rl.cvss >= best_cvss {
                        best_cvss = rl.cvss;
                        best_cwe = rl.cwe.clone();
                        best_sum = rl.summary.clone();
                    }
                    if best_fix.is_empty()
                        || parse_sw_ver_parts(&disp_fix) > parse_sw_ver_parts(&best_fix)
                    {
                        best_fix = disp_fix;
                    }
                }

                if !hit_cves.is_empty() && !best_fix.is_empty() {
                    let sev = if best_cvss >= 9.0 {
                        "Critical"
                    } else if best_cvss >= 7.0 {
                        "High"
                    } else if best_cvss >= 4.0 {
                        "Medium"
                    } else {
                        "Low"
                    };
                    let cves_joined = hit_cves.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                    let kev_tag = if any_kev { " [CISA KEV]" } else { "" };
                    let title = format!(
                        "[CONFIRMED] Outdated Installed Software '{}' ({} < {}){}",
                        d_name, d_ver, best_fix, kev_tag
                    );
                    let ev = format!(
                        "LSC Source={} | DisplayName='{}' | Publisher='{}' | Installed={} < Fixed={} | CPE={} | CVEs={}",
                        src_s, d_name, pub_s, d_ver, best_fix, cpe23, cves_joined
                    );
                    let rem = format!(
                        "'{}' dasturini kamida `{}` yoki undan yuqori xavfsiz relizga yangilang.",
                        d_name, best_fix
                    );
                    findings_json.push(format!(
                        concat!(
                            "{{\"rule_id\":\"LSC-SW-{}-{}\",\"cve\":\"{}\",\"title\":\"{}\",",
                            "\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"is_kev\":{},",
                            "\"cpe23\":\"{}\",\"cpe_vendor\":\"{}\",\"cpe_product\":\"{}\",",
                            "\"installed_version\":\"{}\",\"fixed_version\":\"{}\",",
                            "\"summary\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\",\"qod\":97}}"
                        ),
                        j_esc_sw(&al.cpe_vendor.to_ascii_uppercase()),
                        j_esc_sw(&al.cpe_product.to_ascii_uppercase()),
                        j_esc_sw(&cves_joined),
                        j_esc_sw(&title),
                        sev,
                        best_cvss,
                        j_esc_sw(&best_cwe),
                        if any_kev { "true" } else { "false" },
                        j_esc_sw(&cpe23),
                        j_esc_sw(&al.cpe_vendor),
                        j_esc_sw(&al.cpe_product),
                        j_esc_sw(d_ver),
                        j_esc_sw(&best_fix),
                        j_esc_sw(&best_sum),
                        j_esc_sw(&ev),
                        j_esc_sw(&rem)
                    ));
                }
            }
        }
    }

    format!(
        "{{\"abi\":1000,\"resolved_count\":{},\"finding_count\":{},\"resolved_cpe_inventory\":[{}],\"findings\":[{}]}}",
        inv_json.len(),
        findings_json.len(),
        inv_json.join(","),
        findings_json.join(",")
    )
}
