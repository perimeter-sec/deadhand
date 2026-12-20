// DEADHAND Rust Zero-Request CPE 2.3 Consolidator & 7-Gate Evidence Verifier
// SPDX-License-Identifier: MIT
// Normalizes passive/active HTTP headers, socket banners, and tech hints into NIST CPE 2.3
// URIs and evaluates version boundaries against Clean-Room NVD/OSV ranges with 0 extra packets.

use crate::cmp_deb_rpm_part;
use crate::rust_cleanroom_nvd_cpe_pack::CLEANROOM_RANGE_RULES;
use crate::rust_cpe_advisory_engine::{CPE_PRODUCTS, SEMVER_ADVISORIES};

struct BannerSig {
    token_lower: &'static str,
    vendor: &'static str,
    product: &'static str,
    part: char,
}

static BANNER_SIGS: &[BannerSig] = &[
    BannerSig { token_lower: "openssh_", vendor: "openbsd", product: "openssh", part: 'a' },
    BannerSig { token_lower: "openssh/", vendor: "openbsd", product: "openssh", part: 'a' },
    BannerSig { token_lower: "nginx/", vendor: "f5", product: "nginx", part: 'a' },
    BannerSig { token_lower: "apache/", vendor: "apache", product: "http_server", part: 'a' },
    BannerSig { token_lower: "tomcat/", vendor: "apache", product: "tomcat", part: 'a' },
    BannerSig { token_lower: "php/", vendor: "php", product: "php", part: 'a' },
    BannerSig { token_lower: "redis_version:", vendor: "redis", product: "redis", part: 'a' },
    BannerSig { token_lower: "redis/", vendor: "redis", product: "redis", part: 'a' },
    BannerSig { token_lower: "postgresql ", vendor: "postgresql", product: "postgresql", part: 'a' },
    BannerSig { token_lower: "jenkins/", vendor: "jenkins", product: "jenkins", part: 'a' },
    BannerSig { token_lower: "x-jenkins:", vendor: "jenkins", product: "jenkins", part: 'a' },
    BannerSig { token_lower: "grafana/", vendor: "grafana", product: "grafana", part: 'a' },
    BannerSig { token_lower: "gitlab/", vendor: "gitlab", product: "gitlab", part: 'a' },
    BannerSig { token_lower: "next.js/", vendor: "vercel", product: "next.js", part: 'a' },
    BannerSig { token_lower: "activemq/", vendor: "apache", product: "activemq", part: 'a' },
    BannerSig { token_lower: "activemq ", vendor: "apache", product: "activemq", part: 'a' },
    BannerSig { token_lower: "teamcity/", vendor: "jetbrains", product: "teamcity", part: 'a' },
    BannerSig { token_lower: "keycloak/", vendor: "redhat", product: "keycloak", part: 'a' },
    BannerSig { token_lower: "zabbix ", vendor: "zabbix", product: "zabbix", part: 'a' },
    BannerSig { token_lower: "vmware esxi ", vendor: "vmware", product: "esxi", part: 'o' },
    BannerSig { token_lower: "vmware vcenter ", vendor: "vmware", product: "vcenter_server", part: 'a' },
    BannerSig { token_lower: "pve-api-daemon/", vendor: "proxmox", product: "virtual_environment", part: 'a' },
    BannerSig { token_lower: "proxmox ve ", vendor: "proxmox", product: "virtual_environment", part: 'a' },
    BannerSig { token_lower: "splunkd/", vendor: "splunk", product: "splunk", part: 'a' },
    BannerSig { token_lower: "splunk ", vendor: "splunk", product: "splunk", part: 'a' },
    BannerSig { token_lower: "veeam ", vendor: "veeam", product: "backup_and_replication", part: 'a' },
    BannerSig { token_lower: "saprouter ", vendor: "sap", product: "saprouter", part: 'a' },
    BannerSig { token_lower: "db2/", vendor: "ibm", product: "db2", part: 'a' },
    BannerSig { token_lower: "sql0", vendor: "ibm", product: "db2", part: 'a' },
    BannerSig { token_lower: "adaptive server enterprise/", vendor: "sap", product: "adaptive_server_enterprise", part: 'a' },
    BannerSig { token_lower: "orthanc/", vendor: "orthanc-server", product: "orthanc", part: 'a' },
    BannerSig { token_lower: "dcm4chee/", vendor: "dcm4che", product: "dcm4chee", part: 'a' },
    BannerSig { token_lower: "hikvision-webs/", vendor: "hikvision", product: "ip_camera_firmware", part: 'o' },
    BannerSig { token_lower: "dahua/", vendor: "dahuasecurity", product: "nvr_firmware", part: 'o' },
    BannerSig { token_lower: "routeros ", vendor: "mikrotik", product: "routeros", part: 'o' },
    BannerSig { token_lower: "fortios ", vendor: "fortinet", product: "fortios", part: 'o' },
    BannerSig { token_lower: "pan-os ", vendor: "paloaltonetworks", product: "pan-os", part: 'o' },
    BannerSig { token_lower: "junos ", vendor: "juniper", product: "junos", part: 'o' },
    BannerSig { token_lower: "coredns-", vendor: "coredns", product: "coredns", part: 'a' },
    BannerSig { token_lower: "postfix/", vendor: "postfix", product: "postfix", part: 'a' },
    BannerSig { token_lower: "exim ", vendor: "exim", product: "exim", part: 'a' },
    BannerSig { token_lower: "dovecot/", vendor: "dovecot", product: "dovecot", part: 'a' },
    BannerSig { token_lower: "mariadb-", vendor: "mariadb", product: "mariadb", part: 'a' },
    BannerSig { token_lower: "mariadb/", vendor: "mariadb", product: "mariadb", part: 'a' },
    BannerSig { token_lower: "mysql/", vendor: "oracle", product: "mysql", part: 'a' },
    BannerSig { token_lower: "rabbitmq/", vendor: "vmware", product: "rabbitmq", part: 'a' },
    BannerSig { token_lower: "mosquitto/", vendor: "eclipse", product: "mosquitto", part: 'a' },
    BannerSig { token_lower: "envoy/", vendor: "envoyproxy", product: "envoy", part: 'a' },
    BannerSig { token_lower: "harbor/", vendor: "linuxfoundation", product: "harbor", part: 'a' },
    BannerSig { token_lower: "ollama/", vendor: "ollama", product: "ollama", part: 'a' },
];

fn extract_version_after(raw: &str, start_idx: usize) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut i = start_idx;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'v' || bytes[i] == b'V') {
        i += 1;
    }
    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
        return None;
    }
    let v_start = i;
    while i < bytes.len() {
        let c = bytes[i];
        let ok = c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'+' || c == b'~';
        if !ok {
            break;
        }
        i += 1;
    }
    let cand = raw[v_start..i].trim_end_matches(|c: char| c == '.' || c == '-');
    if cand.contains('.') {
        Some(cand.to_string())
    } else {
        None
    }
}

pub fn json_escape_rs(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out
}

fn has_alpine_rev_suffix(vl: &str) -> bool {
    if let Some((_, tail)) = vl.rsplit_once("-r") {
        !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn has_distro_backport_marker(local_ctx_lower: &str, prod: &str, ver: &str) -> bool {
    let vl = ver.to_ascii_lowercase();
    if vl.contains("ubuntu")
        || vl.contains("+deb")
        || vl.contains("-deb")
        || vl.contains("~deb")
        || vl.contains("deb1")
        || vl.contains(".el7")
        || vl.contains(".el8")
        || vl.contains(".el9")
        || vl.contains(".el10")
        || vl.contains(".amzn2")
        || vl.contains(".amzn2023")
        || has_alpine_rev_suffix(&vl)
    {
        return true;
    }
    if local_ctx_lower.contains("ubuntu")
        || local_ctx_lower.contains("debian")
        || local_ctx_lower.contains("alpine")
        || local_ctx_lower.contains("red hat")
        || local_ctx_lower.contains("almalinux")
        || local_ctx_lower.contains("rocky")
        || local_ctx_lower.contains("centos")
        || local_ctx_lower.contains("amazon linux")
        || local_ctx_lower.contains("suse")
    {
        return true;
    }
    prod == "openssh" && matches!(ver, "8.9p1" | "9.2p1" | "9.6p1")
}

fn is_prerelease_tag_rs(rl: &str) -> bool {
    rl.starts_with("rc")
        || rl.starts_with("alpha")
        || rl.starts_with("beta")
        || rl.starts_with("pre")
        || rl.starts_with("dev")
        || rl.starts_with("canary")
        || rl.starts_with("nightly")
        || rl.starts_with("snapshot")
        || rl.starts_with("next")
        || rl.starts_with("milestone")
        || (rl.starts_with('m') && rl.as_bytes().get(1).map(|b| b.is_ascii_digit()).unwrap_or(false))
}

fn is_vendor_hotfix_tag_rs(rl: &str) -> bool {
    if let Some(d) = rl.strip_prefix('h').or_else(|| rl.strip_prefix('s')) {
        let digits: String = d.chars().take_while(|c| c.is_ascii_digit()).collect();
        return !digits.is_empty() && (digits.len() == d.len() || d[digits.len()..].starts_with('.'));
    }
    false
}

fn normalize_upstream_for_cmp(ver: &str) -> String {
    let no_build = ver.split('+').next().unwrap_or(ver);
    if let Some((base, rest)) = no_build.split_once('-') {
        let rl = rest.to_ascii_lowercase();
        if is_prerelease_tag_rs(&rl) {
            return format!("{}~{}", base, rl);
        }
        if is_vendor_hotfix_tag_rs(&rl) {
            return format!("{}-{}", base, rl);
        }
        return base.to_string();
    }
    no_build.to_string()
}

fn trim_pure_numeric_trailing_zeros(v: &str) -> String {
    if !v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return v.to_string();
    }
    let mut segs: Vec<&str> = v.split('.').collect();
    while segs.len() > 2 && segs.last().copied() == Some("0") {
        segs.pop();
    }
    segs.join(".")
}

fn normalize_numeric_base_before_tilde(v: &str) -> String {
    if let Some((base, tail)) = v.split_once('~') {
        if base.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return format!("{}~{}", trim_pure_numeric_trailing_zeros(base), tail);
        }
        return v.to_string();
    }
    if v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return trim_pure_numeric_trailing_zeros(v);
    }
    v.to_string()
}

fn cmp_semver_or_deb(ver_a: &str, ver_b: &str) -> i32 {
    let ca = normalize_numeric_base_before_tilde(ver_a);
    let cb = normalize_numeric_base_before_tilde(ver_b);
    cmp_deb_rpm_part(ca.as_bytes(), cb.as_bytes())
}

fn local_line_context(obs_low: &str, pos: usize) -> &str {
    let start = obs_low[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let end = obs_low[pos..].find('\n').map(|i| pos + i).unwrap_or(obs_low.len());
    &obs_low[start..end]
}

pub fn consolidate_cpe_and_audit_json(observations: &str) -> String {
    let obs_low = observations.to_ascii_lowercase();
    let mut seen_prod: Vec<(char, &str, &str, &str, String, usize)> = Vec::new();

    for sig in BANNER_SIGS {
        let mut search_from = 0usize;
        while let Some(rel) = obs_low[search_from..].find(sig.token_lower) {
            let abs_pos = search_from + rel;
            let hit_end = abs_pos + sig.token_lower.len();
            let left_ok = if abs_pos == 0 {
                true
            } else {
                let prev_b = obs_low.as_bytes()[abs_pos - 1];
                !prev_b.is_ascii_alphanumeric() && prev_b != b'-' && prev_b != b'_' && prev_b != b'.'
            };
            if left_ok {
                if let Some(ver) = extract_version_after(observations, hit_end) {
                    if !seen_prod.iter().any(|(_, _, _, p, v, _)| *p == sig.product && *v == ver) {
                        seen_prod.push((sig.part, sig.product, sig.vendor, sig.product, ver, abs_pos));
                    }
                }
            }
            search_from = hit_end;
            if search_from >= obs_low.len() {
                break;
            }
        }
    }
    for cp in CPE_PRODUCTS {
        for sep in ["/", " ", ":"] {
            let tok = format!("{}{}", cp.key, sep);
            let mut search_from = 0usize;
            while let Some(rel) = obs_low[search_from..].find(&tok) {
                let abs_pos = search_from + rel;
                let hit_end = abs_pos + tok.len();
                let left_ok = if abs_pos == 0 {
                    true
                } else {
                    let prev_b = obs_low.as_bytes()[abs_pos - 1];
                    !prev_b.is_ascii_alphanumeric() && prev_b != b'-' && prev_b != b'_' && prev_b != b'.'
                };
                if left_ok {
                    if let Some(ver) = extract_version_after(observations, hit_end) {
                        let (vend, slug) = (cp.vendor, cp.slug);
                        if !seen_prod.iter().any(|(_, _, _, p, v, _)| *p == slug && *v == ver) {
                            seen_prod.push(('a', cp.key, vend, slug, ver, abs_pos));
                        }
                    }
                }
                search_from = hit_end;
                if search_from >= obs_low.len() {
                    break;
                }
            }
        }
    }

    let mut items_json: Vec<String> = Vec::new();
    for (part_ch, cp_key, vendor, prod, ver, hit_pos) in &seen_prod {
        let cmp_ver = normalize_upstream_for_cmp(ver);
        let cpe_ver = ver.split('+').next().unwrap_or(ver.as_str());
        let cpe23 = format!("cpe:2.3:{}:{}:{}:{}:*:*:*:*:*:*:*", part_ch, vendor, prod, cpe_ver);
        let backport = has_distro_backport_marker(local_line_context(&obs_low, *hit_pos), prod, ver);
        let qod = if backport { 60 } else { 88 };

        let mut matched_cves: Vec<String> = Vec::new();
        let mut seen_cve_ids: Vec<&str> = Vec::new();
        for rule in CLEANROOM_RANGE_RULES {
            if (rule.product != *prod && rule.product != *cp_key) || seen_cve_ids.contains(&rule.cve_id) {
                continue;
            }
            let ge_min = cmp_semver_or_deb(&cmp_ver, rule.min_ver) >= 0;
            let lt_max = cmp_semver_or_deb(&cmp_ver, rule.max_ver_excl) < 0;
            if ge_min && lt_max {
                seen_cve_ids.push(rule.cve_id);
                matched_cves.push(format!(
                    "{{\"cve\":\"{}\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"is_kev\":{},\"qod\":{},\"backport_possible\":{},\"summary\":\"{}\",\"fix\":\"{}\"}}",
                    json_escape_rs(rule.cve_id),
                    rule.severity,
                    (rule.cvss_x10 as f64) / 10.0,
                    rule.cwe,
                    if rule.is_kev { "true" } else { "false" },
                    qod,
                    if backport { "true" } else { "false" },
                    json_escape_rs(rule.summary),
                    json_escape_rs(rule.fix),
                ));
            }
        }
        for srule in SEMVER_ADVISORIES {
            if (srule.product != *prod && srule.product != *cp_key) || seen_cve_ids.contains(&srule.cve) {
                continue;
            }
            let ge_min = cmp_semver_or_deb(&cmp_ver, srule.min_v) >= 0;
            let lt_max = cmp_semver_or_deb(&cmp_ver, srule.max_v) < 0;
            if ge_min && lt_max {
                seen_cve_ids.push(srule.cve);
                matched_cves.push(format!(
                    "{{\"cve\":\"{}\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"is_kev\":false,\"qod\":{},\"backport_possible\":{},\"summary\":\"{}\",\"fix\":\"Upgrade {} to >= {}\"}}",
                    json_escape_rs(srule.cve),
                    srule.severity,
                    (srule.cvss_x10 as f64) / 10.0,
                    srule.cwe,
                    qod,
                    if backport { "true" } else { "false" },
                    json_escape_rs(srule.title),
                    json_escape_rs(prod),
                    json_escape_rs(srule.max_v),
                ));
            }
        }
        items_json.push(format!(
            "{{\"vendor\":\"{}\",\"product\":\"{}\",\"version\":\"{}\",\"cpe23\":\"{}\",\"backport_possible\":{},\"qod\":{},\"advisories\":[{}]}}",
            vendor,
            prod,
            json_escape_rs(ver),
            json_escape_rs(&cpe23),
            if backport { "true" } else { "false" },
            qod,
            matched_cves.join(",")
        ));
    }
    format!("[{}]", items_json.join(","))
}

pub fn evaluate_seven_triage_brocards(
    severity: &str,
    cwe: &str,
    asset: &str,
    evidence: &str,
    remediation: &str,
    qod: i32,
) -> i32 {
    let sev_l = severity.trim().to_ascii_lowercase();
    if sev_l == "info" || sev_l == "informational" || sev_l.is_empty() {
        return 0;
    }
    let ev_l = evidence.to_ascii_lowercase();
    if ev_l.contains("welcome to nginx!") || ev_l.contains("attention required!") || ev_l.contains("telegram web") {
        return 10;
    }
    let mut score = 0i32;
    let a_trim = asset.trim();
    if a_trim.starts_with("http://") || a_trim.starts_with("https://") || a_trim.contains(':') || a_trim.contains('/') {
        score += 15;
    }
    if matches!(sev_l.as_str(), "critical" | "high" | "medium" | "low") {
        score += 15;
    }
    if cwe.trim().to_ascii_uppercase().starts_with("CWE-") {
        score += 15;
    }
    if evidence.trim().len() >= 12 {
        score += 20;
    }
    if remediation.trim().len() >= 10 {
        score += 15;
    }
    if qod >= 80 {
        score += 20;
    } else if qod >= 60 {
        score += 10;
    }
    score.min(100)
}

