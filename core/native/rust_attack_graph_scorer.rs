// DEADHAND Rust Attack Graph Scorer, 7-Gate Refuting Triage & Taint v2 Kernel (ABI v1000)
// SPDX-License-Identifier: MIT
// Clean-room zero-dependency Rust security verification engine providing:
//   1. Probabilistic Multi-Hop Attack Graph Scorer with MITRE ATT&CK v15 chain synthesis
//   2. 7-Gate Refuting Triage Pipeline (eliminating stub, decoy, mock, sanitizer & backport FPs)
//   3. 6-Language Intra-Procedural Multi-Hop Source-to-Sink Taint Engine v2

use std::collections::{HashMap, HashSet};
use crate::rust_js_sourcemap_extractor::is_vendor_js_asset;
use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};
use crate::rust_vuln_posture_engine::is_exempt_cookie_name_rs;

fn json_escape_rs(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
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

fn infer_crown_jewel_acr(
    host: &str,
    explicit_acr: i32,
    has_bola: bool,
    has_cloud: bool,
    has_k8s: bool,
    has_db: bool,
) -> (bool, i32) {
    if explicit_acr > 0 {
        let clamped = explicit_acr.clamp(1, 10);
        return (clamped >= 8, clamped);
    }
    let hl = host.to_ascii_lowercase();
    let is_crit_host = hl.starts_with("auth.")
        || hl.starts_with("sso.")
        || hl.starts_with("id.")
        || hl.starts_with("iam.")
        || hl.starts_with("login.")
        || hl.starts_with("pay.")
        || hl.starts_with("payment.")
        || hl.starts_with("billing.")
        || hl.starts_with("vault.")
        || hl.starts_with("admin.")
        || hl.starts_with("core.")
        || hl.starts_with("db.")
        || hl.contains(".auth.")
        || hl.contains("-prod");
    let mut acr = if is_crit_host { 9 } else { 5 };
    if has_db || has_cloud || has_k8s {
        acr = acr.max(9);
    } else if has_bola {
        acr = acr.max(8);
    }
    let clamped = acr.clamp(1, 10);
    (clamped >= 8, clamped)
}

pub fn compute_exposure_priority_score_eps(
    external_reachable: bool,
    is_kev: bool,
    epss_prob: f64,
    has_auth_or_bola: bool,
    has_cloud_k8s_or_host_lsc: bool,
    has_code_sast_or_vex: bool,
    layers_spanned: usize,
    max_cvss: f64,
) -> (f64, &'static str) {
    let epss_norm = if !epss_prob.is_finite() || epss_prob <= 0.0 {
        0.0
    } else if epss_prob > 1.0 {
        (epss_prob / 100.0).clamp(0.0, 1.0)
    } else {
        epss_prob.clamp(0.0, 1.0)
    };
    let mut score = (max_cvss.clamp(0.0, 10.0)) * 2.2;
    if external_reachable {
        score += 18.0;
    }
    if is_kev {
        score += 20.0;
    }
    score += epss_norm * 12.0;
    if has_auth_or_bola {
        score += 14.0;
    }
    if has_cloud_k8s_or_host_lsc {
        score += 12.0;
    }
    if has_code_sast_or_vex {
        score += 12.0;
    }
    if layers_spanned >= 5 {
        score += 10.0;
    } else if layers_spanned >= 3 {
        score += 6.0;
    }
    let clamped = ((score.clamp(0.0, 100.0)) * 10.0).round() / 10.0;
    let tier = if clamped >= 85.0 {
        "P0-Immediate"
    } else if clamped >= 65.0 {
        "P1-Urgent"
    } else if clamped >= 40.0 {
        "P2-Scheduled"
    } else {
        "P3-Backlog"
    };
    (clamped, tier)
}

pub fn compute_threat_bt_score(
    base_cvss: f64,
    is_kev: bool,
    epss_prob: f64,
    qod: i32,
    acr: i32,
) -> f64 {
    if !base_cvss.is_finite() || base_cvss <= 0.0 {
        return 0.0;
    }
    let base_c = base_cvss.clamp(0.1, 10.0);
    let epss_safe = if epss_prob.is_finite() && epss_prob > 0.0 {
        epss_prob
    } else {
        0.0
    };
    let epss_c = if epss_safe > 1.0 {
        (epss_safe / 100.0).clamp(0.0, 1.0)
    } else {
        epss_safe.clamp(0.0, 1.0)
    };
    let kev_delta = if is_kev { 1.15 } else { 0.0 };
    let epss_delta = epss_c * 0.95;
    let acr_c = if acr <= 0 { 5 } else { acr.clamp(1, 10) };
    let acr_delta = ((acr_c - 5) as f64) * 0.14;
    let qod_factor = if qod < 70 {
        0.86
    } else if qod >= 95 {
        1.04
    } else {
        1.0
    };
    let raw = ((base_c + kev_delta + epss_delta + acr_delta) * qod_factor).clamp(0.1, 10.0);
    (raw * 10.0).round() / 10.0
}

pub fn is_distro_pkg_comparable_notus(installed: &[u8], fixed: &[u8]) -> bool {
    let Ok(inst_raw) = std::str::from_utf8(installed) else {
        return false;
    };
    let Ok(fix_raw) = std::str::from_utf8(fixed) else {
        return false;
    };
    let inst_s = inst_raw.trim().to_ascii_lowercase();
    let fix_s = fix_raw.trim().to_ascii_lowercase();
    if inst_s.is_empty() || fix_s.is_empty() {
        return false;
    }
    // Modular RPM stream check (`pkg@nodejs:18` vs `pkg@nodejs:20`)
    let inst_mod = inst_s.split_once('@').map(|(_, m)| m);
    let fix_mod = fix_s.split_once('@').map(|(_, m)| m);
    if let (Some(im), Some(fm)) = (inst_mod, fix_mod) {
        if im != fm {
            return false;
        }
    } else if inst_mod.is_some() != fix_mod.is_some() {
        return false;
    }
    // Enterprise livepatch/FIPS backport streams (`.ksplice`, `.fips`, `klp`) must only match matching stream advisories
    for exc in &[".ksplice", ".fips", "+ksplice", ".klp"] {
        if inst_s.contains(exc) != fix_s.contains(exc) {
            return false;
        }
    }
    // Optional explicit architecture suffix guard (`.x86_64`, `.aarch64`, `.noarch`, `.s390x`)
    let arches = [".x86_64", ".aarch64", ".noarch", ".s390x", ".ppc64le", ".i686"];
    let mut inst_arch = "";
    let mut fix_arch = "";
    for &ar in &arches {
        if inst_s.ends_with(ar) {
            inst_arch = ar;
        }
        if fix_s.ends_with(ar) {
            fix_arch = ar;
        }
    }
    if !inst_arch.is_empty() && !fix_arch.is_empty() && inst_arch != fix_arch {
        return false;
    }
    true
}

pub(crate) fn is_code_identifier_fp_rs(raw: &str) -> bool {
    let s = raw
        .trim()
        .trim_matches(|c: char| matches!(c, '\'' | '"' | '`'))
        .trim_end_matches("...");
    if s.is_empty() {
        return false;
    }
    const REAL_TOKEN_PREFIXES: &[&str] = &[
        "AIza", "AKIA", "ASIA", "ABIA", "ACCA", "sk-", "rk-", "pk_live_", "sk_live_",
        "rk_live_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
        "xoxb-", "xoxp-", "xoxa-", "SG.", "AQ.", "hf_", "gsk_", "eyJ",
    ];
    if REAL_TOKEN_PREFIXES.iter().any(|p| s.starts_with(p)) {
        return false;
    }
    let bytes = s.as_bytes();
    let mut digits = 0usize;
    let mut humps = 0usize;
    if bytes[0].is_ascii_uppercase()
        && bytes.get(1).map(|b| b.is_ascii_lowercase()).unwrap_or(false)
    {
        humps += 1;
    }
    for i in 0..bytes.len() {
        if bytes[i].is_ascii_digit() {
            digits += 1;
        }
        if i > 0
            && bytes[i].is_ascii_uppercase()
            && (bytes[i - 1].is_ascii_lowercase() || bytes[i - 1].is_ascii_digit())
        {
            humps += 1;
        }
    }
    const ID_PREFIXES: &[&str] = &[
        "get", "set", "handle", "on", "use", "is", "has", "should",
        "fetch", "load", "render", "update", "create",
    ];
    const ID_SUFFIXES: &[&str] = &[
        "Controller", "Service", "Provider", "Component", "Manager", "Handler",
        "Config", "Options", "Callback", "Listener", "Selector", "Request", "Response",
    ];
    let has_id_affix = ID_PREFIXES.iter().any(|p| s.starts_with(p))
        || ID_SUFFIXES.iter().any(|sfx| s.ends_with(sfx));
    if bytes.iter().all(|b| b.is_ascii_alphabetic())
        && (bytes.len() < 40 || humps >= 2 || has_id_affix)
    {
        return true;
    }
    if digits == 0
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphabetic() || matches!(*b, b'_' | b'$' | b'-'))
    {
        return true;
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'$'))
        && digits <= 2
        && humps >= 2
    {
        return true;
    }
    false
}

pub fn is_authentic_secret_token(raw_val: &[u8]) -> bool {
    let Ok(s_raw) = std::str::from_utf8(raw_val) else {
        return false;
    };
    let mut s = s_raw.trim();
    if let Some((lhs, rhs)) = s.split_once('=') {
        let r_trim = rhs.trim().trim_matches(|c| c == '\'' || c == '"' || c == '`');
        if !lhs.is_empty() && r_trim.len() >= 6 {
            s = r_trim;
        }
    } else if let Some((lhs, rhs)) = s.split_once(':') {
        if !lhs.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with("http://") && !s.starts_with("https://") {
            let r_trim = rhs.trim().trim_matches(|c| c == '\'' || c == '"' || c == '`');
            if r_trim.len() >= 6 {
                s = r_trim;
            }
        }
    }
    s = s.trim_matches(|c| c == '\'' || c == '"' || c == '`');
    let n = s.len();
    if n < 8 || n > 512 || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if is_code_identifier_fp_rs(s) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    for bad in &[
        "example", "changeme", "your_", "your-", "placeholder", "dummy", "sample",
        "xxxx", "000000", "123456", "abcdef", "replace_me", "insert_", "test_key",
        "test_secret", "mock_", "fake_", "todo", "undefined", "null", "<your",
    ] {
        if low.contains(bad) {
            return false;
        }
    }
    // Reject standard RFC-4122 UUIDs (`8-4-4-4-12` hex) and public CAPTCHA widget siteKeys
    if n == 36 {
        let b = low.as_bytes();
        if b[8] == b'-' && b[13] == b'-' && b[18] == b'-' && b[23] == b'-'
            && b.iter().enumerate().all(|(idx, &ch)| matches!(idx, 8 | 13 | 18 | 23) || ch.is_ascii_hexdigit())
        {
            return false;
        }
    }
    if (n == 40 && s.starts_with("6L") && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        || (n >= 22 && s.starts_with("0x4AAAA"))
    {
        return false;
    }
    // Known structured prefixes (`AKIA`, `AIza`, `ghp_`, `sk_live_`, `:AA`, `.ingest.sentry.io`)
    let has_strict_prefix = s.starts_with("AKIA")
        || s.starts_with("ASIA")
        || s.starts_with("AIza")
        || s.starts_with("ghp_")
        || s.starts_with("gho_")
        || s.starts_with("ghs_")
        || s.starts_with("github_pat_")
        || s.starts_with("sk_live_")
        || s.starts_with("rk_live_")
        || s.starts_with("xoxb-")
        || s.starts_with("xoxp-")
        || s.contains(":AA")
        || low.contains(".ingest.sentry.io/");

    if !has_strict_prefix && matches!(n, 32 | 40 | 64 | 128) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }

    let mut counts = [0u32; 256];
    let (mut has_up, mut has_lo, mut has_dg) = (false, false, false);
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
        if b.is_ascii_uppercase() { has_up = true; }
        if b.is_ascii_lowercase() { has_lo = true; }
        if b.is_ascii_digit() { has_dg = true; }
    }
    let unique_chars = counts.iter().filter(|&&c| c > 0).count();
    if unique_chars < 5 {
        return false;
    }
    let len_f = n as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len_f;
            entropy -= p * p.log2();
        }
    }
    if has_strict_prefix {
        return entropy >= 2.8;
    }
    let class_count = (has_up as u8) + (has_lo as u8) + (has_dg as u8);
    entropy >= 3.25 && class_count >= 2
}

pub fn score_attack_graph_json(tsv_nodes: &str) -> String {
    // Format per line:
    // host \t max_cvss \t kev \t epss_pct \t bola \t cors_cookie \t xss \t cloud_iam \t k8s_priv \t sast_taint \t db_ports [\t acr]
    let mut items: Vec<(i32, String)> = Vec::new();
    for raw_line in tsv_nodes.lines() {
        let ln = raw_line.trim();
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = ln.split('\t').collect();
        if cols.len() < 11 {
            continue;
        }
        let host = cols[0].trim();
        if host.is_empty() {
            continue;
        }
        let max_cvss: f64 = cols[1].trim().parse::<f64>().ok().filter(|v| v.is_finite()).unwrap_or(0.0);
        let is_kev = cols[2].trim() == "1";
        let epss_pct: f64 = cols[3].trim().parse::<f64>().ok().filter(|v| v.is_finite()).unwrap_or(0.0);
        let has_bola = cols[4].trim() == "1";
        let has_cors_ck = cols[5].trim() == "1";
        let has_xss = cols[6].trim() == "1";
        let has_cloud = cols[7].trim() == "1";
        let has_k8s = cols[8].trim() == "1";
        let has_sast = cols[9].trim() == "1";
        let has_db = cols[10].trim() == "1";
        let explicit_acr: i32 = if cols.len() >= 12 {
            cols[11].trim().parse().unwrap_or(0)
        } else {
            0
        };

        let mut p_not = 1.0f64;
        let mut hops: Vec<&str> = Vec::new();
        let mut mitre: Vec<&str> = Vec::new();

        if max_cvss >= 7.0 {
            let p_cve = (max_cvss / 10.0) * if is_kev { 0.96 } else { 0.72 };
            p_not *= 1.0 - p_cve.clamp(0.1, 0.96);
            hops.push(if is_kev { "KEV-Exploited-Surface" } else { "High-CVSS-Surface" });
            mitre.push("T1190");
        }
        if has_bola {
            p_not *= 1.0 - 0.82;
            hops.push("Cross-Role-BOLA");
            mitre.push("T1078");
        }
        if has_cors_ck || has_xss {
            p_not *= 1.0 - if has_cors_ck && has_xss { 0.86 } else { 0.58 };
            hops.push(if has_xss { "Client-DOM-Session-Pivot" } else { "Credentialed-CORS-Session" });
            mitre.push("T1539");
        }
        if has_sast {
            p_not *= 1.0 - 0.78;
            hops.push("WhiteBox-Sink-Reachability");
            mitre.push("T1059");
        }
        if has_cloud {
            p_not *= 1.0 - 0.84;
            hops.push("Cloud-IAM-Privilege-Pivot");
            mitre.push("T1098");
        }
        if has_k8s {
            p_not *= 1.0 - 0.85;
            hops.push("K8s-Pod-Node-Breakout");
            mitre.push("T1611");
        }
        if has_db {
            p_not *= 1.0 - 0.76;
            hops.push("Exposed-Data-Store");
            mitre.push("T1213");
        }

        if hops.is_empty() {
            continue;
        }
        let (is_crown_jewel, acr) = infer_crown_jewel_acr(
            host,
            explicit_acr,
            has_bola,
            has_cloud,
            has_k8s,
            has_db,
        );
        let compound_prob = 1.0 - p_not;
        let epss_boost = (epss_pct / 100.0).clamp(0.0, 1.0) * 8.0;
        let hop_bonus = if hops.len() >= 3 { 9.0 } else if hops.len() == 2 { 5.0 } else { 0.0 };
        let acr_bonus = if is_crown_jewel { ((acr - 7) as f64) * 2.0 } else { 0.0 };
        let raw_score = (compound_prob * 85.0 + epss_boost + hop_bonus + acr_bonus).round() as i32;
        let final_score = raw_score.clamp(15, 100);
        let vpr_score = compute_threat_bt_score(
            max_cvss.max(if hops.len() >= 2 { 7.8 } else { 6.2 }),
            is_kev,
            epss_pct,
            92,
            acr,
        );
        let sev = if final_score >= 88 {
            "Critical"
        } else if final_score >= 70 {
            "High"
        } else {
            "Medium"
        };
        let (eps_val, eps_tier) = compute_exposure_priority_score_eps(
            true,
            is_kev,
            epss_pct,
            has_bola,
            has_cloud || has_k8s || has_db,
            has_sast,
            hops.len(),
            max_cvss,
        );
        let chain_str = hops.join(" -> ");
        let mitre_str = mitre.join(",");
        let entry = format!(
            concat!(
                "{{\"host\":\"{}\",\"score\":{},\"eps_score\":{:.1},\"eps_priority\":\"{}\",",
                "\"severity\":\"{}\",\"hop_count\":{},\"is_crown_jewel\":{},\"acr\":{},",
                "\"vpr_score\":{:.1},\"chain\":\"{}\",\"mitre\":\"{}\"}}"
            ),
            json_escape_rs(host),
            final_score,
            eps_val,
            eps_tier,
            sev,
            hops.len(),
            if is_crown_jewel { "true" } else { "false" },
            acr,
            vpr_score,
            json_escape_rs(&chain_str),
            json_escape_rs(&mitre_str),
        );
        items.push((final_score, entry));
    }
    items.sort_by(|a, b| b.0.cmp(&a.0));
    let joined: Vec<String> = items.into_iter().map(|(_, s)| s).collect();
    format!("[{}]", joined.join(","))
}


pub fn refute_triage_seven_gates_json(tsv_finding: &str) -> String {
    // Format: severity \t cwe \t asset \t evidence \t remediation \t qod \t distro_hint
    let all_cols: Vec<&str> = tsv_finding.split('\t').collect();
    if all_cols.len() > 7 {
        return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":0,\"reason\":\"MALFORMED_TSV_COLUMNS\"}".to_string();
    }
    let sev = all_cols.first().copied().unwrap_or("").trim();
    let cwe = all_cols.get(1).copied().unwrap_or("").trim();
    let asset = all_cols.get(2).copied().unwrap_or("").trim();
    let evidence = all_cols.get(3).copied().unwrap_or("").trim();
    let remediation = all_cols.get(4).copied().unwrap_or("").trim();
    let qod_raw: i32 = all_cols.get(5).copied().unwrap_or("80").trim().parse().unwrap_or(80);
    let distro_hint = all_cols.get(6).copied().unwrap_or("").trim().to_ascii_lowercase();

    let sev_l = sev.to_ascii_lowercase();
    let asset_l = asset.to_ascii_lowercase();
    let ev_l = evidence.to_ascii_lowercase();

    // Gate 1: Non-Info & Reachable Non-Stub Asset
    if sev_l == "info" || sev_l == "informational" || asset.is_empty() || ev_l.contains("content-length: 0") {
        return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":0,\"reason\":\"G1_STUB_OR_INFO_NOISE\"}".to_string();
    }
    // Gate 2: Non-Decoy / Non-Default Stub Origin
    for decoy in &[
        "welcome to nginx!",
        "apache2 ubuntu default page",
        "telegram web",
        "attention required! | cloudflare",
        "accessdenied</code",
    ] {
        if ev_l.contains(decoy) {
            return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":1,\"reason\":\"G2_DECOY_OR_DEFAULT_STUB\"}".to_string();
        }
    }
    // Gate 3: Non-Test / Non-Fixture Context
    for tdir in &[
        "/tests/", "/__tests__/", "/fixtures/", "/testdata/",
        "_test.go", "_test.py", ".spec.ts", ".test.ts", ".spec.tsx", ".test.tsx",
        ".spec.js", ".test.js", ".spec.jsx", ".test.jsx",
    ] {
        if asset_l.contains(tdir) {
            return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":2,\"reason\":\"G3_TEST_FIXTURE_PATH\"}".to_string();
        }
    }
    // Gate 4: Explicit Sanitizer / Parameterized Kill-Set Absence
    for san in &[
        "dompurify.sanitize(",
        "preparedstatement",
        "shlex.quote(",
        "hmac.compare_digest(",
        "crypto.timingsafeequal(",
        "subtle.constanttimecompare(",
    ] {
        if ev_l.contains(san) {
            return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":3,\"reason\":\"G4_SANITIZER_PRESENT\"}".to_string();
        }
    }
    // Gate 5: Valid CWE/CVE Identifier & Remediation Presence
    let cwe_up = cwe.to_ascii_uppercase();
    if (!cwe_up.starts_with("CWE-") && !cwe_up.starts_with("CVE-")) || remediation.len() < 8 {
        return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":30,\"gates_passed\":4,\"reason\":\"G5_MISSING_CWE_OR_REMEDIATION\"}".to_string();
    }
    if cwe_up == "CWE-540" && is_vendor_js_asset(asset) {
        return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":5,\"reason\":\"G5_VENDOR_SOURCEMAP_FP\"}".to_string();
    }
    if cwe_up == "CWE-798" {
        if ["sitekey", "site_key", "recaptcha", "hcaptcha", "turnstile", "data-cf-beacon"]
            .iter()
            .any(|w| ev_l.contains(w))
        {
            return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":5,\"reason\":\"G5_PUBLIC_WIDGET_SITEKEY\"}".to_string();
        }
        if ev_l.contains("generic-api-key") && has_generic_api_key_fp_rs(evidence) {
            return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":5,\"reason\":\"G5_HEX_DIGEST_OR_IDENTIFIER_FP\"}".to_string();
        }
    }
    // Gate 6: Distro Backport Guard
    let is_banner_cve = (ev_l.contains("banner")
        || ((cwe_up.starts_with("CVE-") || ev_l.contains("cve-") || ev_l.contains("eol-"))
            && (ev_l.contains("server header:") || ev_l.contains("server:") || ev_l.contains("x-powered-by:"))))
        && !ev_l.contains("confirmed")
        && !ev_l.contains("lockfile")
        && !ev_l.contains("lsc");
    let has_backport_os = distro_hint.contains("debian")
        || distro_hint.contains("ubuntu")
        || distro_hint.contains("rhel")
        || distro_hint.contains("rocky")
        || distro_hint.contains("alma")
        || distro_hint.contains("centos")
        || distro_hint.contains("red hat")
        || ev_l.contains("ubuntu-")
        || ev_l.contains("(ubuntu)")
        || ev_l.contains("(debian)")
        || ev_l.contains("(rocky")
        || ev_l.contains("(alma")
        || ev_l.contains("(centos)")
        || ev_l.contains("(red hat")
        || ev_l.contains("+deb")
        || ev_l.contains(".el7")
        || ev_l.contains(".el8")
        || ev_l.contains(".el9")
        || ev_l.contains(".el10")
        || ev_l.contains(".amzn")
        || ev_l.contains("openssh_8.9p1")
        || ev_l.contains("openssh_9.2p1")
        || ev_l.contains("openssh_9.6p1");
    if is_banner_cve && has_backport_os {
        return "{\"verdict\":\"DOWNGRADED_BACKPORT\",\"adjusted_qod\":60,\"gates_passed\":6,\"reason\":\"G6_DISTRO_BACKPORT_POSSIBLE\"}".to_string();
    }
    // Gate 7: Empirical Evidence & Minimum QoD Threshold
    if evidence.len() < 6 || qod_raw < 60 {
        return format!(
            "{{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":{},\"gates_passed\":6,\"reason\":\"G7_INSUFFICIENT_EMPIRICAL_QOD\"}}",
            qod_raw.clamp(0, 59)
        );
    }
    let adj_qod = qod_raw.clamp(70, 99);
    format!(
        "{{\"verdict\":\"VERIFIED\",\"adjusted_qod\":{},\"gates_passed\":7,\"reason\":\"ALL_7_GATES_PASSED\"}}",
        adj_qod
    )
}


fn is_ident_char_rs(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn contains_ident_word(expr: &str, var_name: &str) -> bool {
    if var_name.is_empty() || expr.len() < var_name.len() {
        return false;
    }
    let eb = expr.as_bytes();
    let vb = var_name.as_bytes();
    let mut pos = 0usize;
    while pos + vb.len() <= eb.len() {
        if let Some(rel) = expr[pos..].find(var_name) {
            let idx = pos + rel;
            let left_ok = idx == 0 || !is_ident_char_rs(eb[idx - 1]);
            let right_idx = idx + vb.len();
            let right_ok = right_idx >= eb.len() || !is_ident_char_rs(eb[right_idx]);
            if left_ok && right_ok {
                return true;
            }
            pos = idx + vb.len();
        } else {
            break;
        }
    }
    false
}

fn extract_lhs_rhs(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_quote = 0u8;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_quote != 0 {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == in_quote {
                in_quote = 0;
            }
            i += 1;
            continue;
        }
        match ch {
            b'\'' | b'"' | b'`' => {
                in_quote = ch;
                i += 1;
                continue;
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                i += 1;
                continue;
            }
            b')' | b']' | b'}' => {
                if depth > 0 {
                    depth -= 1;
                }
                i += 1;
                continue;
            }
            _ => {}
        }
        if ch == b'=' && depth == 0 {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if next == b'=' || next == b'>' || prev == b'!' || prev == b'<' || prev == b'>' || prev == b'=' {
                i += 1;
                continue;
            }
            let lhs_raw = if prev == b':' && i >= 2 { &line[..i - 1] } else { &line[..i] };
            let rhs = line[i + 1..].trim();
            let mut lhs = lhs_raw.trim();
            for kw in &["const ", "let ", "var ", "final ", "String ", "string ", "auto "] {
                if let Some(rest) = lhs.strip_prefix(kw) {
                    lhs = rest.trim();
                }
            }
            let var_tok = lhs.split_whitespace().last().unwrap_or("").trim();
            if !var_tok.is_empty() && var_tok.bytes().all(is_ident_char_rs) {
                return Some((var_tok, rhs));
            }
            return None;
        }
        i += 1;
    }
    None
}
pub fn analyze_taint_flow_v2_json(raw_src: &[u8], lang_tag: &[u8]) -> String {
    let lang = SourceLang::from_tag_or_sniff(lang_tag, raw_src);
    let stripped = strip_comments_for_lang(raw_src, lang);
    let Ok(code) = std::str::from_utf8(&stripped) else {
        return "[]".to_string();
    };

    let sources = [
        "request.args", "request.form", "request.json", "request.GET", "request.POST",
        "req.query", "req.body", "req.params", "location.search", "location.hash",
        "r.URL.Query()", "r.FormValue(", "request.getParameter(", "$_GET[", "$_POST[",
        "$_REQUEST[", "Request.Query[", "HttpContext.Request",
    ];
    let sanitizers = [
        "shlex.quote(", "DOMPurify.sanitize(", "html.escape(", "htmlspecialchars(",
        "escapeshellarg(", "filepath.Clean(", "PreparedStatement", "SqlParameter(",
        "parseInt(", "Number(", "int(", "strconv.Atoi(", "UUID.fromString(",
    ];
    let sinks: &[(&str, &str, &str)] = &[
        ("cursor.execute(", "CWE-89", "SQL_SINK"),
        ("db.Query(", "CWE-89", "SQL_SINK"),
        ("Statement.executeQuery(", "CWE-89", "SQL_SINK"),
        ("mysqli_query(", "CWE-89", "SQL_SINK"),
        ("subprocess.Popen(", "CWE-78", "CMD_SINK"),
        ("os.system(", "CWE-78", "CMD_SINK"),
        ("child_process.exec(", "CWE-78", "CMD_SINK"),
        ("exec.Command(", "CWE-78", "CMD_SINK"),
        ("Runtime.getRuntime().exec(", "CWE-78", "CMD_SINK"),
        ("shell_exec(", "CWE-78", "CMD_SINK"),
        (".innerHTML", "CWE-79", "DOM_SINK"),
        ("requests.get(", "CWE-918", "SSRF_SINK"),
        ("http.Get(", "CWE-918", "SSRF_SINK"),
    ];

    let mut tainted: HashMap<String, String> = HashMap::new();
    let mut emitted: HashSet<(usize, &str)> = HashSet::new();
    let mut out: Vec<String> = Vec::new();

    for (idx, raw_ln) in code.lines().enumerate() {
        let lno = idx + 1;
        let ln = raw_ln.trim();
        if ln.is_empty() {
            continue;
        }
        let has_sanitizer = sanitizers.iter().any(|s| ln.contains(s));
        if let Some((lhs, rhs)) = extract_lhs_rhs(ln) {
            if has_sanitizer {
                tainted.remove(lhs);
            } else if sources.iter().any(|src| rhs.contains(src)) {
                tainted.insert(lhs.to_string(), lhs.to_string());
            } else {
                let mut inherited: Option<String> = None;
                for (tvar, root_src) in &tainted {
                    if contains_ident_word(rhs, tvar) {
                        inherited = Some(root_src.clone());
                        break;
                    }
                }
                if let Some(origin) = inherited {
                    tainted.insert(lhs.to_string(), origin);
                } else if ((rhs.starts_with('"') || rhs.starts_with('\''))
                    && !rhs.contains('+')
                    && !rhs.contains('{')
                    && !rhs.contains('$')
                    && !rhs.contains('%'))
                    || (!rhs.is_empty() && rhs.trim_end_matches(';').bytes().all(|b| b.is_ascii_digit()))
                {
                    tainted.remove(lhs);
                }
            }
        }
        if has_sanitizer {
            continue;
        }
        let has_sql_bind_ph = ln.contains("?,")
            || ln.contains("?\"")
            || ln.contains("?'")
            || ln.contains("?)")
            || ln.contains("? ")
            || ln.contains("$1")
            || ln.contains("%s\", (")
            || ln.contains("%s', (")
            || ln.contains("%s\", [")
            || ln.contains("%s', [");
        let has_sql_interp = ln.contains('+')
            || ln.contains("f\"")
            || ln.contains("F\"")
            || ln.contains("f'")
            || ln.contains("F'")
            || ln.contains("${")
            || ln.contains("$\"")
            || ln.contains("$@\"")
            || ln.contains("@$\"")
            || ln.contains(".format(")
            || ln.contains("fmt.Sprintf")
            || ln.contains("\" % ")
            || ln.contains("' % ");
        let is_param_sql = has_sql_bind_ph && !has_sql_interp;
        if is_param_sql {
            continue;
        }
        for &(sink_pat, cwe, kind) in sinks {
            if ln.contains(sink_pat) {
                for (tvar, root_src) in &tainted {
                    if contains_ident_word(ln, tvar) && !emitted.contains(&(lno, cwe)) {
                        emitted.insert((lno, cwe));
                        out.push(format!(
                            "{{\"line\":{},\"cwe\":\"{}\",\"sink\":\"{}\",\"source_var\":\"{}\",\"taint_var\":\"{}\"}}",
                            lno, cwe, kind, json_escape_rs(root_src), json_escape_rs(tvar)
                        ));
                        break;
                    }
                }
            }
        }
    }
    format!("[{}]", out.join(","))
}

pub fn normalize_agent_tag_rs(agent: &str, category: &str, asset: &str) -> String {
    let ag = agent.trim();
    if ag.is_empty() {
        return "DEADHAND-Web".to_string();
    }
    if ag.starts_with("DEADHAND-")
        && !ag.starts_with("DEADHAND-Agent")
        && !ag.starts_with("DEADHAND-ACT_")
        && ag != "DEADHAND-ActiveWeb"
        && ag != "DEADHAND-SchemaIAM"
        && ag != "DEADHAND-TLS-Audit"
    {
        return ag.to_string();
    }
    if ag == "DEADHAND-ActiveWeb" {
        return "DEADHAND-Web".to_string();
    }
    if ag == "DEADHAND-SchemaIAM" {
        return "DEADHAND-Schema".to_string();
    }
    if ag == "DEADHAND-TLS-Audit" {
        return "DEADHAND-Protocol".to_string();
    }
    if ag.starts_with("DEADHAND-ACT_") {
        return if category.contains("r1_") {
            "DEADHAND-Recon".to_string()
        } else {
            "DEADHAND-Web".to_string()
        };
    }
    let ag_u = ag.to_ascii_uppercase();
    let cat_u = category.to_ascii_uppercase();
    if ag_u.contains("CICD") || cat_u.contains("CI/CD") || cat_u.contains("WORKFLOW") {
        return "DEADHAND-CICD".to_string();
    }
    if ag_u.contains("AI-") || ag_u.contains("AI ") || cat_u.contains("AI/") || cat_u.contains("LLM") || cat_u.contains("MCP") {
        return "DEADHAND-AI-Security".to_string();
    }
    if ag_u.contains("IAC") || cat_u.contains("IAC") || cat_u.contains("CONTAINER") {
        return "DEADHAND-IaC".to_string();
    }
    if ag_u.contains("SCA") || cat_u.contains("SCA") || cat_u.contains("SUPPLY") {
        return "DEADHAND-SCA".to_string();
    }
    if ag_u.contains("SAST") || cat_u.contains("SAST") {
        return "DEADHAND-SAST".to_string();
    }
    if ag_u.contains("SOCKET")
        || ag_u.contains("NETWORKAUDIT")
        || ag_u.contains("PROTOCOLAUDIT")
        || cat_u.contains("DATABASE")
        || asset.contains(":22")
    {
        return "DEADHAND-Socket-NVT".to_string();
    }
    if ag_u.contains("TLS") || ag_u.contains("CACHE") {
        return "DEADHAND-Protocol".to_string();
    }
    if ag_u.contains("CORS") {
        return "DEADHAND-Origin".to_string();
    }
    if ag_u.contains("BOLA") || ag_u.contains("AUTHZ") || ag_u.contains("JWT") {
        return "DEADHAND-Schema".to_string();
    }
    if ag.starts_with("Agent-1") || ag.starts_with("DEADHAND-Agent1") {
        return "DEADHAND-Recon".to_string();
    }
    "DEADHAND-Web".to_string()
}

pub fn normalize_confidence_and_qod_rs(confidence: &str) -> (String, i32) {
    let c = confidence.trim();
    let label = match c {
        "" | "High" => "High (QoD: 90%)".to_string(),
        "Confirmed-PoC" => "Confirmed-PoC (QoD: 95%)".to_string(),
        "Static-SAST" => "Static-SAST (QoD: 80%)".to_string(),
        "Medium" => "Medium (QoD: 75%)".to_string(),
        "Low" | "Tentative" => "Low (QoD: 60%)".to_string(),
        "Manual-Review" => "Manual-Review (QoD: 60%)".to_string(),
        other => other.to_string(),
    };
    let mut qod = if label.contains("Passive Shodan") || label.contains("OS Distro Backport") || label.starts_with("Manual-Review") || label.starts_with("Low") {
        60i32
    } else if label.starts_with("Medium") {
        75i32
    } else {
        90i32
    };
    if let Some(pos) = label.find("QoD:") {
        let rest = label[pos + 4..].trim_start();
        let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
        if let Ok(parsed) = digits.parse::<i32>() {
            qod = parsed.clamp(0, 100);
        }
    }
    (label, qod)
}

fn is_hex_or_widget_fp_tok(tok: &str) -> bool {
    let clean = tok.trim().trim_end_matches("...");
    ((16..=128).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_hexdigit()))
        || (clean.len() >= 20
            && clean.starts_with("6L")
            && clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        || clean.starts_with("0x4AAAA")
}

fn has_generic_api_key_fp_rs(evid: &str) -> bool {
    let tail = if let Some((_, rhs)) = evid.split_once("Match:") { rhs } else { evid };
    let mut found_fp = false;
    let mut found_real = false;
    let mut saw_quoted = false;
    for (idx, seg) in tail.split(['"', '\'']).enumerate() {
        if idx % 2 == 1 {
            let clean = seg.trim().trim_end_matches("...");
            if clean.len() >= 8 {
                saw_quoted = true;
                if is_hex_or_widget_fp_tok(clean) || is_code_identifier_fp_rs(clean) {
                    found_fp = true;
                } else {
                    found_real = true;
                }
            }
        }
    }
    if !saw_quoted {
        let rhs_raw = tail
            .rsplit_once('=')
            .map(|(_, r)| r)
            .or_else(|| tail.rsplit_once(':').map(|(_, r)| r))
            .unwrap_or(tail)
            .trim()
            .trim_end_matches("...");
        if rhs_raw.len() >= 8 && (is_hex_or_widget_fp_tok(rhs_raw) || is_code_identifier_fp_rs(rhs_raw)) {
            found_fp = true;
        }
    }
    found_fp && !found_real
}

fn has_recaptcha_or_hex_fp_rs(title_l: &str, evid: &str) -> bool {
    for tok in evid.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
        if tok.len() >= 22 && tok.starts_with("6L") {
            return true;
        }
    }
    if title_l.contains("generic-api-key") || evid.to_ascii_lowercase().contains("generic-api-key") {
        if has_generic_api_key_fp_rs(evid) {
            return true;
        }
    }
    false
}

pub(crate) fn extract_aiza_key_rs(raw: &str, case_sensitive: bool, min_tail: usize) -> Option<String> {
    let bytes = raw.as_bytes();
    let is_kch = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let mut i = 0usize;
    while i + 4 + min_tail <= bytes.len() {
        let pfx_ok = if case_sensitive {
            bytes.get(i..i + 4) == Some(b"AIza")
        } else {
            bytes.get(i..i + 4).map(|w| w.eq_ignore_ascii_case(b"aiza")).unwrap_or(false)
        };
        if pfx_ok && (i == 0 || !is_kch(bytes[i - 1])) {
            let mut end = i + 4;
            while end < bytes.len() && (end - (i + 4)) < 39 && is_kch(bytes[end]) {
                end += 1;
            }
            let tail_len = end - (i + 4);
            let right_ok = end >= bytes.len() || !is_kch(bytes[end]);
            if (min_tail..=39).contains(&tail_len) && right_ok {
                if let Some(tok) = raw.get(i..end) {
                    if !is_authentic_placeholder_aiza(tok) {
                        return Some(tok.to_string());
                    }
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }
    None
}

fn is_authentic_placeholder_aiza(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    ["example", "sample", "placeholder", "your_", "xxxx", "000000", "testkey", "dummy"]
        .iter()
        .any(|d| low.contains(d))
}

fn extract_first_ipv4_rs(raw: &str) -> Option<String> {
    for seg in raw.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let t = seg.trim_matches('.');
        let parts: Vec<&str> = t.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok()) {
            return Some(t.to_string());
        }
    }
    None
}

pub fn is_deletion_or_empty_cookie_rs(raw_cookie: &str) -> bool {
    let mut trimmed = raw_cookie.trim();
    for pfx in ["cookie:", "set-cookie:"] {
        if trimmed
            .get(..pfx.len())
            .map(|h| h.eq_ignore_ascii_case(pfx))
            .unwrap_or(false)
        {
            if let Some(rest) = trimmed.get(pfx.len()..) {
                trimmed = rest.trim();
            }
            break;
        }
    }
    if trimmed.is_empty() {
        return false;
    }
    let mut segs = trimmed.split(';');
    let first_nv = segs.next().unwrap_or("").trim();
    if let Some((_, raw_val)) = first_nv.split_once('=') {
        let v_clean = raw_val.trim().trim_matches('"').trim_matches('\'').trim();
        if v_clean.is_empty() || v_clean.eq_ignore_ascii_case("deleted") || v_clean.eq_ignore_ascii_case("null") {
            return true;
        }
    }
    for attr in segs {
        let al = attr.trim().to_ascii_lowercase();
        if let Some(ma) = al.strip_prefix("max-age=") {
            let ma_t = ma.trim().trim_matches('"');
            if ma_t == "0" || ma_t.starts_with('-') || ma_t.parse::<i64>().map(|n| n <= 0).unwrap_or(false) {
                return true;
            }
        } else if let Some(ex) = al.strip_prefix("expires=") {
            if ex.contains("1970") || ex.contains("1969") || ex.contains(" 0001 ") {
                return true;
            }
        }
    }
    false
}

pub fn is_actionable_html_dev_comment_rs(raw_comment: &str) -> bool {
    let trimmed = raw_comment.trim();
    if trimmed.chars().count() <= 6 {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("social") || low.starts_with("[if ") || low.starts_with("[endif") {
        return false;
    }
    let has_workflow_kw = ["todo", "fixme", "hack", "xxx", "bug:"].iter().any(|kw| {
        low.split(|c: char| !c.is_ascii_alphanumeric() && c != ':')
            .any(|w| w == *kw || (kw.ends_with(':') && low.contains(kw)))
    });
    if has_workflow_kw && (trimmed.split_whitespace().count() >= 3 || trimmed.contains(':')) {
        return true;
    }
    let has_sec_kw = [
        "api_key", "apikey", "secret", "token", "password", "passwd",
        "debug", "staging", "internal", "legacy", "admin", "graphql",
    ]
    .iter()
    .any(|kw| low.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|w| w == *kw));
    if !has_sec_kw {
        return false;
    }
    let has_kv_assign = trimmed.contains('=')
        || trimmed
            .split_once(':')
            .map(|(_, rhs)| !rhs.trim().is_empty())
            .unwrap_or(false);
    let has_url_or_path = low.contains("http://")
        || low.contains("https://")
        || low.contains("/api/")
        || low.contains("/v1/")
        || low.contains("/v2/")
        || low.contains("/admin")
        || low.contains("/internal")
        || [".php", ".jsp", ".aspx", ".env", ".git", ".sql", ".bak", ".yml", ".yaml", ".json"]
            .iter()
            .any(|ext| low.contains(ext));
    let has_private_ip_or_sql = extract_first_ipv4_rs(trimmed).is_some()
        || low.contains(".local")
        || low.contains(".internal")
        || low.contains(".corp")
        || low.contains("select ")
        || low.contains("exception")
        || low.contains("stacktrace");
    has_kv_assign || has_url_or_path || has_private_ip_or_sql
}

pub fn derive_rule_id_and_host_rs(title_l: &str, cwe: &str, asset: &str) -> (String, String) {
    let a_key = asset
        .trim()
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let stripped = a_key.strip_prefix("https://").or_else(|| a_key.strip_prefix("http://")).unwrap_or(&a_key);
    let host_only = stripped.split('/').next().unwrap_or(stripped).to_string();
    if title_l.contains("graphql introspection enabled") {
        return ("SEM_GRAPHQL_INTROSPECTION".to_string(), a_key);
    }
    if a_key.contains(":9100")
        && !title_l.contains("across ")
        && (title_l.contains("exposed web interface on non-standard port") || title_l.contains("prometheus node exporter"))
    {
        return ("SEM_NODE_EXPORTER_9100".to_string(), host_only);
    }
    if (a_key.ends_with("/metrics") || a_key.ends_with("/actuator/prometheus"))
        && (title_l.contains("prometheus") || title_l.contains("openmetrics") || title_l.contains("/metrics"))
    {
        return ("SEM_PROMETHEUS_METRICS".to_string(), a_key);
    }
    if title_l.contains("open directory") && title_l.contains("listing") {
        return ("SEM_OPEN_DIR_LISTING".to_string(), a_key);
    }
    if title_l.contains("keepass") && (a_key.ends_with(".kdbx") || a_key.ends_with(".kdb")) {
        return ("SEM_EXPOSED_KEEPASS_DB".to_string(), a_key);
    }
    if (a_key.ends_with("/swagger.json")
        || a_key.ends_with("/openapi.json")
        || a_key.ends_with("/openapi.yaml")
        || a_key.ends_with("/api-docs")
        || a_key.ends_with("/v3/api-docs")
        || a_key.ends_with("/v2/api-docs"))
        && (title_l.contains("swagger") || title_l.contains("openapi"))
    {
        return ("SEM_OPENAPI_EXPOSED".to_string(), a_key);
    }
    if title_l.contains("vault seal") || a_key.contains("/v1/sys/seal-status") {
        return ("SEM_VAULT_SEAL_STATUS".to_string(), a_key);
    }
    if title_l.contains("spring boot actuator env") || a_key.ends_with("/actuator/env") {
        return ("SEM_SPRING_ACTUATOR_ENV".to_string(), a_key);
    }
    if title_l.contains("laravel ignition") || a_key.ends_with("/_ignition/health-check") {
        return ("SEM_LARAVEL_IGNITION".to_string(), a_key);
    }
    if title_l.contains("wordpress rest api user") || a_key.ends_with("/wp-json/wp/v2/users") {
        return ("SEM_WP_USERS_ENUM".to_string(), a_key);
    }
    if let Some(k_low) = extract_aiza_key_rs(title_l, false, 8) {
        let k16 = k_low.get(..k_low.len().min(16)).unwrap_or(&k_low);
        return ("SEM_GOOGLE_BROWSER_API_KEY".to_string(), format!("aiza:{}", k16));
    }
    if title_l.contains("server-timing header") {
        return ("SEM_SERVER_TIMING_METRICS".to_string(), "project_global".to_string());
    }
    if title_l.starts_with("exposed web interface on non-standard port") {
        return ("SEM_NON_STD_WEB_PORT".to_string(), "project_global".to_string());
    }
    if title_l.starts_with("passive host ip cve inventory") {
        return ("SEM_PASSIVE_SHODAN_CVE".to_string(), "project_global".to_string());
    }
    if title_l.contains("weak / legacy ssh protocol or algorithm") {
        return ("SEM_SSH_WEAK_ALGO".to_string(), "project_global".to_string());
    }
    let eff_h = if host_only.is_empty() { a_key.clone() } else { host_only };
    if title_l.contains("smb signing not required") || title_l.contains("legacy smbv1") {
        let smb_raw = eff_h.split_whitespace().next().unwrap_or(&eff_h);
        let smb_h = if smb_raw.starts_with('[') {
            smb_raw.split(']').next().unwrap_or(smb_raw).trim_start_matches('[')
        } else {
            smb_raw.split(':').next().unwrap_or(smb_raw)
        };
        return (
            "SEM_SMB_SIGNING".to_string(),
            if smb_h.is_empty() { eff_h } else { smb_h.to_string() },
        );
    }
    if title_l.starts_with("publicly exposed ssh service") {
        return ("SSH_EXPOSED_PORT".to_string(), eff_h);
    }
    if title_l.starts_with("missing http security hardening headers") {
        return ("MISSING_SECURITY_HEADERS".to_string(), eff_h);
    }
    if title_l.starts_with("dom xss sink") {
        return ("DOM_XSS_SINKS".to_string(), eff_h);
    }
    if title_l.starts_with("cleartext legacy service exposed") {
        return ("CLEARTEXT_LEGACY_SERVICE".to_string(), eff_h);
    }
    if cwe.eq_ignore_ascii_case("CWE-298")
        || title_l.contains("expired ssl/tls certificate")
        || title_l.contains("expired x.509 tls certificate")
    {
        return ("SEM_TLS_CERT_EXPIRED".to_string(), eff_h);
    }
    let base_t = title_l.split('(').next().unwrap_or(title_l).trim();
    let slug: String = (if base_t.is_empty() { title_l } else { base_t })
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .take(42)
        .collect();
    let cwe_p = if cwe.trim().is_empty() { "GEN" } else { cwe.trim() };
    (format!("{}_{}", cwe_p, slug.trim_matches('_')), eff_h)
}

pub fn canonicalize_finding_tsv_json(tsv_in: &str) -> String {
    // Format: agent \t title \t category \t severity \t cvss \t cwe \t asset \t evidence \t root_cause \t confidence
    let cols: Vec<&str> = tsv_in.split('\t').collect();
    if cols.len() != 10 {
        return "{\"verdict\":\"DROP\",\"reason\":\"MALFORMED_TSV\"}".to_string();
    }
    let raw_agent = cols[0].trim();
    let mut title = cols[1].trim().to_string();
    let category = cols[2].trim();
    let mut severity = cols[3].trim().to_string();
    let mut cvss: f64 = cols[4]
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 10.0))
        .unwrap_or(0.0);
    let cwe = cols[5].trim();
    let asset = cols[6].trim();
    let mut evid = cols[7].trim().to_string();
    let mut root_cause = cols[8].trim().to_string();
    let raw_conf = cols[9].trim();

    let tl = title.to_ascii_lowercase();
    let ev_l = evid.to_ascii_lowercase();
    if title.is_empty() || severity.eq_ignore_ascii_case("info") || severity.eq_ignore_ascii_case("informational") || tl.starts_with("unlinked lazy-loaded webpack chunks reconstructed (") {
        return "{\"verdict\":\"DROP\",\"reason\":\"INFO_OR_EMPTY\"}".to_string();
    }
    let mut eff_cwe = cwe.to_string();
    if (title.contains("Hardcoded Secret Exposure") || title.contains("Gitleaks Secret Leak") || tl.contains("generic-api-key")) && (
        asset.ends_with(".cache")
        || ["data-cf-beacon", "<html", "sitekey", "site_key", "recaptcha", "hcaptcha", "turnstile", "0x4aaaa"].iter().any(|k| ev_l.contains(k))
        || has_recaptcha_or_hex_fp_rs(&tl, &evid)
    ) {
        return "{\"verdict\":\"DROP\",\"reason\":\"SECRET_CACHE_OR_HEX_FP\"}".to_string();
    }
    if (tl.starts_with("candidate secret pattern:") || tl.starts_with("trufflehog candidate secret pattern:")) && ev_l.contains("verified: false") {
        let det_part = tl
            .trim_start_matches("trufflehog candidate secret pattern:")
            .trim_start_matches("candidate secret pattern:")
            .split('(')
            .next()
            .unwrap_or("")
            .trim();
        if matches!(
            det_part,
            "box" | "generic" | "uri" | "url" | "slackwebhook"
                | "gcp" | "firebase" | "googlegeminiapikey" | "googlegemini"
        ) {
            return "{\"verdict\":\"DROP\",\"reason\":\"TRUFFLEHOG_UNVERIFIED_FP\"}".to_string();
        }
    }
    if tl.contains("exposed javascript sourcemap") {
        let map_in_title = title
            .split_once('(')
            .and_then(|(_, r)| r.split_once(')'))
            .map(|(m, _)| m.trim())
            .unwrap_or("");
        if is_vendor_js_asset(asset)
            || (!map_in_title.is_empty() && !map_in_title.contains(' ') && is_vendor_js_asset(map_in_title))
        {
            return "{\"verdict\":\"DROP\",\"reason\":\"VENDOR_SOURCEMAP_FP\"}".to_string();
        }
    }
    if tl.starts_with("exposed web interface on non-standard port (") && ev_l.contains("http 403") && ev_l.contains("title: '403 forbidden'") {
        return "{\"verdict\":\"DROP\",\"reason\":\"PORT_403_STUB_FP\"}".to_string();
    }
    let asset_norm_slash = asset.replace('\\', "/");
    if let Some((_, after_sm)) = asset_norm_slash.split_once("/workspaces/sourcemaps/") {
        let rel_sm = after_sm
            .split_once('/')
            .map(|(_, r)| r)
            .unwrap_or(after_sm)
            .split(':')
            .next()
            .unwrap_or("");
        if !rel_sm.is_empty() && is_vendor_js_asset(rel_sm) {
            return "{\"verdict\":\"DROP\",\"reason\":\"VENDOR_SOURCEMAP_SAST_FP\"}".to_string();
        }
    }
    if let Some((map_u, frag)) = asset_norm_slash.split_once('#') {
        let frag_path = frag.split(':').next().unwrap_or(frag);
        if (map_u.ends_with(".map") || is_vendor_js_asset(map_u))
            && (is_vendor_js_asset(map_u) || is_vendor_js_asset(frag_path))
        {
            return "{\"verdict\":\"DROP\",\"reason\":\"VENDOR_SOURCEMAP_SAST_FP\"}".to_string();
        }
    }
    if (ev_l.contains("event_handler_attr_breakout") || ev_l.contains("html_event_attr"))
        && (asset.contains("%22") || asset.contains("%27") || ev_l.contains("%22") || ev_l.contains("%27") || ev_l.contains("%2522"))
        && !ev_l.contains("sp7x\"'")
        && !ev_l.contains("sp7x'\"")
    {
        return "{\"verdict\":\"DROP\",\"reason\":\"URL_ENCODED_EVENT_ATTR_FP\"}".to_string();
    }
    if tl.starts_with("developer comments / hints in html source") || (cwe.eq_ignore_ascii_case("CWE-615") && ev_l.starts_with("comments:")) {
        let raw_body = evid
            .split_once(':')
            .map(|(_, r)| r)
            .unwrap_or(&evid);
        let kept_c: Vec<&str> = raw_body
            .split('|')
            .map(|s| s.trim())
            .filter(|s| is_actionable_html_dev_comment_rs(s))
            .collect();
        if kept_c.is_empty() {
            return "{\"verdict\":\"DROP\",\"reason\":\"BENIGN_UI_HTML_COMMENT_FP\"}".to_string();
        }
        evid = format!("Comments: {}", kept_c.join(" | "));
    }
    if tl.starts_with("insecure cookie flags (") {
        let ck_sub = title
            .split_once('(')
            .and_then(|(_, r)| r.split_once(')'))
            .map(|(c, _)| c)
            .unwrap_or("");
        if is_exempt_cookie_name_rs(ck_sub) || is_deletion_or_empty_cookie_rs(&evid) {
            return "{\"verdict\":\"DROP\",\"reason\":\"EXEMPT_OR_DELETED_COOKIE_FP\"}".to_string();
        }
        if ev_l.split(';').skip(1).any(|seg| {
            let st = seg.trim_start();
            st == "httponly" || st.starts_with("httponly ") || st.starts_with("httponly\t") || st.starts_with("httponly|")
        }) {
            root_cause = "Session cookie'da Secure bayrog'i o'rnatilmagan (HttpOnly mavjud).".to_string();
        }
    }
    if tl.contains("vary: origin") && ["cache status: dynamic", "cache status: bypass", "no-store", "no-cache", "private"].iter().any(|k| ev_l.contains(k)) {
        return "{\"verdict\":\"DROP\",\"reason\":\"UNCACHED_VARY_ORIGIN_FP\"}".to_string();
    }
    if (tl.contains("authentication / login portal") && ["title: 'loading", "external redirect (", "redirect (30"].iter().any(|k| ev_l.contains(k)))
        || (tl.contains("favicon") && ev_l.contains("safari-pinned-tab.svg"))
    {
        return "{\"verdict\":\"DROP\",\"reason\":\"STALE_PORTAL_OR_FAVICON_FP\"}".to_string();
    }
    if tl.contains("server-timing header") && ["desc=\"hit", "desc=\"miss", "host;desc=\"cp", "services: host, co_id", "services: host"].iter().any(|k| ev_l.contains(k)) {
        return "{\"verdict\":\"DROP\",\"reason\":\"CDN_SERVER_TIMING_FP\"}".to_string();
    }
    if tl.starts_with("dom xss sink in ") {
        let bname = title.get(16..).unwrap_or("").trim();
        let btok = bname.split_whitespace().next().unwrap_or(bname);
        if is_vendor_js_asset(asset) || (!btok.is_empty() && is_vendor_js_asset(btok)) {
            return "{\"verdict\":\"DROP\",\"reason\":\"VENDOR_ONLY_DOM_XSS\"}".to_string();
        }
    }
    if tl.contains("dom xss sinks identified across") {
        let asset_is_vendor = is_vendor_js_asset(asset);
        let asset_fname = asset
            .split('?')
            .next()
            .unwrap_or(asset)
            .split('#')
            .next()
            .unwrap_or(asset)
            .rsplit('/')
            .next()
            .unwrap_or("");
        let rhs = evid.split_once(':').map(|(_, r)| r).unwrap_or(&evid);
        let kept: Vec<&str> = rhs
            .split('|')
            .map(|p| p.trim())
            .filter(|p| {
                if p.is_empty() {
                    return false;
                }
                let bname = p.split_whitespace().next().unwrap_or(p);
                if is_vendor_js_asset(bname) {
                    return false;
                }
                if asset_is_vendor && !asset_fname.is_empty() && bname.eq_ignore_ascii_case(asset_fname) {
                    return false;
                }
                true
            })
            .collect();
        if kept.is_empty() {
            return "{\"verdict\":\"DROP\",\"reason\":\"VENDOR_ONLY_DOM_XSS\"}".to_string();
        }
        title = if kept.len() > 1 {
            format!("DOM XSS Sinks Identified Across {} JS Bundles", kept.len())
        } else {
            format!("DOM XSS Sink in {}", kept[0].split_whitespace().next().unwrap_or(kept[0]))
        };
        evid = format!("Topilgan JS paketlar ({}): {}", kept.len(), kept.join(" | "));
    }
    let (mut norm_conf, mut qod_score) = normalize_confidence_and_qod_rs(raw_conf);
    if tl.starts_with("cleartext legacy service exposed (ftp") && severity.eq_ignore_ascii_case("High") {
        severity = "Medium".to_string();
        cvss = 5.3;
        norm_conf = "High (QoD: 90%)".to_string();
        qod_score = 90;
    }
    let aiza_cand = extract_aiza_key_rs(&evid, true, 10)
        .or_else(|| extract_aiza_key_rs(&title, true, 10))
        .or_else(|| {
            if tl.contains("google browser api key restriction advisory") {
                extract_aiza_key_rs(&title, true, 8)
            } else {
                None
            }
        });
    let mut aiza_canon_host = String::new();
    if let Some(k) = aiza_cand {
        if !ev_l.contains("verified: true") {
            let k12 = k.get(..k.len().min(12)).unwrap_or(&k);
            let k16 = k.get(..k.len().min(16)).unwrap_or(&k);
            title = format!("Client-Side Google Browser API Key Restriction Advisory ({}...)", k12);
            severity = "Low".to_string();
            cvss = 3.7;
            eff_cwe = "CWE-284".to_string();
            norm_conf = "Header-Config (QoD: 80%)".to_string();
            qod_score = 80;
            aiza_canon_host = format!("aiza:{}", k16);
        }
    }
    let norm_agent = normalize_agent_tag_rs(raw_agent, category, asset);
    let (mut rule_id, mut canonical_host) = derive_rule_id_and_host_rs(&title.to_ascii_lowercase(), &eff_cwe, asset);
    if let Some(after_nvt) = evid.strip_prefix("NVT ") {
        let nvt_id = after_nvt
            .split(|c: char| c.is_ascii_whitespace() || c == '|')
            .next()
            .unwrap_or("")
            .trim();
        if nvt_id.starts_with("NVT-") || nvt_id.starts_with("YAML-NVT-") {
            rule_id = format!("SEM_NVT_{}", nvt_id.to_ascii_uppercase());
            canonical_host = "project_nvt_cluster".to_string();
        }
    }
    if !aiza_canon_host.is_empty() {
        rule_id = "SEM_GOOGLE_BROWSER_API_KEY".to_string();
        canonical_host = aiza_canon_host;
    } else if rule_id == "SEM_SMB_SIGNING" {
        if let Some(ip4) = extract_first_ipv4_rs(&evid).or_else(|| extract_first_ipv4_rs(asset)) {
            canonical_host = ip4;
        }
    }
    format!(
        concat!(
            "{{\"verdict\":\"KEEP\",\"agent\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",",
            "\"cvss_score\":{:.1},\"cwe\":\"{}\",\"evidence\":\"{}\",\"root_cause\":\"{}\",",
            "\"confidence\":\"{}\",\"qod_score\":{},\"rule_id\":\"{}\",\"canonical_host\":\"{}\"}}"
        ),
        json_escape_rs(&norm_agent), json_escape_rs(&title), json_escape_rs(&severity),
        cvss, json_escape_rs(&eff_cwe), json_escape_rs(&evid), json_escape_rs(&root_cause),
        json_escape_rs(&norm_conf), qod_score, json_escape_rs(&rule_id), json_escape_rs(&canonical_host),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_refute_triage_hex_digests_and_public_widget_keys() {
        let md5_tsv = concat!(
            "High\tCWE-798\thttps://app.example.org/bundle.js\t",
            "Rule: generic-api-key | Match: \"d41d8cd98f00b204e9800998ecf8427e\"\t",
            "Rotate credential and move to secret vault.\t90\t"
        );
        let r_md5 = refute_triage_seven_gates_json(md5_tsv);
        assert!(r_md5.contains("REFUTED_FALSE_POSITIVE"));

        let sha256_tsv = concat!(
            "High\tCWE-798\thttps://app.example.org/vendor.js\t",
            "Rule: generic-api-key | Match: \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\t",
            "Rotate credential and move to secret vault.\t90\t"
        );
        let r_sha = refute_triage_seven_gates_json(sha256_tsv);
        assert!(r_sha.contains("REFUTED_FALSE_POSITIVE"));

        let recap_tsv = concat!(
            "High\tCWE-798\thttps://app.example.org/login.js\t",
            "Rule: generic-api-key | siteKey: \"6LftPVYUAAAAAKAudZAR1234567890abcd\"\t",
            "Rotate credential and move to secret vault.\t90\t"
        );
        let r_recap = refute_triage_seven_gates_json(recap_tsv);
        assert!(r_recap.contains("REFUTED_FALSE_POSITIVE"));

        let real_key_tsv = concat!(
            "High\tCWE-798\thttps://app.example.org/config.js\t",
            "Rule: generic-api-key | Match: \"sp_tok_98a7B6C5d4e3F2g1H0j9K8l7M6n5\"\t",
            "Rotate credential and move to secret vault.\t95\t"
        );
        let r_real = refute_triage_seven_gates_json(real_key_tsv);
        assert!(r_real.contains("\"verdict\":\"VERIFIED\""));
    }

    #[test]
    fn test_refute_triage_backport_and_sanitizer_gates() {
        let san_tsv = concat!(
            "Medium\tCWE-79\thttps://app.example.org/ui.js\t",
            "DOMPurify.sanitize(userHtml) assigned to innerHTML\t",
            "Use contextual output encoding.\t80\t"
        );
        assert!(refute_triage_seven_gates_json(san_tsv).contains("G4_SANITIZER_PRESENT"));

        let bp_tsv = concat!(
            "High\tCVE-2024-6387\thost.example.org:22\t",
            "SSH Banner: OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\t",
            "Upgrade openssh-server package.\t80\tubuntu"
        );
        assert!(refute_triage_seven_gates_json(bp_tsv).contains("DOWNGRADED_BACKPORT"));
    }

    #[test]
    fn test_taint_flow_v2_multiline_and_parameterized_guard() {
        let vuln_py = b"def query_acct(cursor, request):\n    uid = request.args.get('id')\n    sql = f\"SELECT * FROM accounts WHERE id = {uid}\"\n    cursor.execute(sql)\n";
        let hits = analyze_taint_flow_v2_json(vuln_py, b"py");
        assert!(hits.contains("CWE-89"));

        let safe_py = b"def query_safe(cursor, request):\n    uid = int(request.args.get('id'))\n    cursor.execute(\"SELECT * FROM accounts WHERE id = %s\", (uid,))\n";
        let safe_hits = analyze_taint_flow_v2_json(safe_py, b"py");
        assert_eq!(safe_hits, "[]");
    }

    #[test]
    fn test_attack_graph_crown_jewel_scoring() {
        let tsv = "auth.corp.example.org\t9.1\t1\t85.0\t1\t1\t0\t1\t0\t0\t1\t9\n";
        let out = score_attack_graph_json(tsv);
        assert!(out.contains("\"is_crown_jewel\":true"));
        assert!(out.contains("\"severity\":\"Critical\""));
    }

    #[test]
    fn test_canonicalize_finding_ingest_funnel() {
        let csrf_ck = "DEADHAND-Web\tInsecure Cookie Flags (csrftoken)\tSession Security\tLow\t3.1\tCWE-614\thttps://app.example.org\tSet-Cookie: csrftoken=abc; Path=/\tMissing flags\tHigh";
        assert!(canonicalize_finding_tsv_json(csrf_ck).contains("\"verdict\":\"DROP\""));

        let httponly_ck = "Agent-2\tInsecure Cookie Flags (sid)\tSession Security\tLow\t3.1\tCWE-614\thttps://app.example.org\tSet-Cookie: sid=xyz; Path=/; HttpOnly\tOld rc\tHigh";
        let res_ck = canonicalize_finding_tsv_json(httponly_ck);
        assert!(res_ck.contains("\"verdict\":\"KEEP\""));
        assert!(res_ck.contains("\"agent\":\"DEADHAND-Web\""));
        assert!(res_ck.contains("HttpOnly mavjud"));
        assert!(res_ck.contains("\"qod_score\":90"));

        let port_403 = "DEADHAND-Recon\tExposed Web Interface on Non-Standard Port (:8443)\tSurface\tLow\t3.7\tCWE-200\thttps://app.example.org:8443\tHTTP 403 | Title: '403 Forbidden'\tRC\tHigh";
        assert!(canonicalize_finding_tsv_json(port_403).contains("\"verdict\":\"DROP\""));

        let prom_ok = "DEADHAND-Socket-NVT\tPrometheus Node Exporter Metrics Exposed (:9100)\tTelemetry\tMedium\t5.3\tCWE-200\thttps://node.example.org:9100/metrics\tHELP go_gc_duration_seconds\tRC\tConfirmed-PoC";
        let res_prom = canonicalize_finding_tsv_json(prom_ok);
        assert!(res_prom.contains("\"rule_id\":\"SEM_NODE_EXPORTER_9100\""));
        assert!(res_prom.contains("\"canonical_host\":\"node.example.org:9100\""));
        assert!(res_prom.contains("\"qod_score\":95"));

        // M-06: DOM XSS bundle filter without "vendor-" substring using full is_vendor_js_asset()
        let dom_vendor_only = concat!(
            "DEADHAND-SAST\tDOM XSS Sinks Identified Across 6 JS Bundles\tCross-Site Scripting (DOM Review)\tMedium\t6.1\tCWE-79\t",
            "https://admin.example.org:8443/javascript/externals/require.js\t",
            "Topilgan JS paketlar (6): require.js (eval) | prototype.js (eval, innerHTML) | jsw.min.js (eval) | adminlte.min.js (innerHTML) | runtime-app.js (eval) | polyfills-es5.js (innerHTML)\t",
            "RC\tStatic-SAST (QoD: 80%)"
        );
        assert!(canonicalize_finding_tsv_json(dom_vendor_only).contains("\"verdict\":\"DROP\""));

        let dom_mixed = concat!(
            "DEADHAND-SAST\tDOM XSS Sinks Identified Across 8 JS Bundles\tCross-Site Scripting (DOM Review)\tMedium\t6.1\tCWE-79\t",
            "https://mail.example.org/webmail/static.php/program/js/app.min.js\t",
            "Topilgan JS paketlar (8): app.min.js (document.write, eval) | global.js (innerHTML) | jsw.min.js (eval) | ",
            "require.js (eval) | prototype.js (eval) | common.js (innerHTML) | main.js (innerHTML) | daterangepicker.js (innerHTML)\t",
            "RC\tStatic-SAST (QoD: 80%)"
        );
        let res_mixed = canonicalize_finding_tsv_json(dom_mixed);
        assert!(res_mixed.contains("\"verdict\":\"KEEP\""));
        assert!(res_mixed.contains("\"title\":\"DOM XSS Sinks Identified Across 3 JS Bundles\""));
        assert!(res_mixed.contains("Topilgan JS paketlar (3): global.js (innerHTML) | common.js (innerHTML) | main.js (innerHTML)"));
    }
}


