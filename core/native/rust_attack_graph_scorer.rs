// SPECTRE v10.0 Rust Attack Graph Scorer, 7-Gate Refuting Triage & Taint v2 Kernel (ABI v1000)
// SPDX-License-Identifier: Apache-2.0
// Clean-room zero-dependency Rust security verification engine providing:
//   1. Probabilistic Multi-Hop Attack Graph Scorer with MITRE ATT&CK v15 chain synthesis
//   2. 7-Gate Refuting Triage Pipeline (eliminating stub, decoy, mock, sanitizer & backport FPs)
//   3. 6-Language Intra-Procedural Multi-Hop Source-to-Sink Taint Engine v2

use std::collections::{HashMap, HashSet};
use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};

fn json_escape_rs(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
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

pub fn compute_threat_bt_score(
    base_cvss: f64,
    is_kev: bool,
    epss_prob: f64,
    qod: i32,
    acr: i32,
) -> f64 {
    if base_cvss <= 0.0 {
        return 0.0;
    }
    let base_c = base_cvss.clamp(0.1, 10.0);
    let epss_c = if epss_prob > 1.0 {
        (epss_prob / 100.0).clamp(0.0, 1.0)
    } else {
        epss_prob.clamp(0.0, 1.0)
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
    let arches = [".x86_64", ".aarch64", ".s390x", ".ppc64le", ".i686"];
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
        let max_cvss: f64 = cols[1].trim().parse().unwrap_or(0.0);
        let is_kev = cols[2].trim() == "1";
        let epss_pct: f64 = cols[3].trim().parse().unwrap_or(0.0);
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
        let chain_str = hops.join(" -> ");
        let mitre_str = mitre.join(",");
        let entry = format!(
            "{{\"host\":\"{}\",\"score\":{},\"severity\":\"{}\",\"hop_count\":{},\"is_crown_jewel\":{},\"acr\":{},\"vpr_score\":{:.1},\"chain\":\"{}\",\"mitre\":\"{}\"}}",
            json_escape_rs(host),
            final_score,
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
    let mut parts = tsv_finding.splitn(7, '\t');
    let sev = parts.next().unwrap_or("").trim();
    let cwe = parts.next().unwrap_or("").trim();
    let asset = parts.next().unwrap_or("").trim();
    let evidence = parts.next().unwrap_or("").trim();
    let remediation = parts.next().unwrap_or("").trim();
    let qod_raw: i32 = parts.next().unwrap_or("80").trim().parse().unwrap_or(80);
    let distro_hint = parts.next().unwrap_or("").trim().to_ascii_lowercase();

    let sev_l = sev.to_ascii_lowercase();
    let asset_l = asset.to_ascii_lowercase();
    let ev_l = evidence.to_ascii_lowercase();

    // Gate 1: Non-Info & Reachable Non-Stub Asset
    if sev_l == "info" || sev_l == "informational" || asset.is_empty() || ev_l.contains("content-length: 0") {
        return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":0,\"reason\":\"G1_STUB_OR_INFO_NOISE\"}".to_string();
    }
    // Gate 2: Non-Decoy / Non-Default Stub Origin (Law 5)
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
    for tdir in &["/tests/", "/__tests__/", "/fixtures/", "/testdata/", "_test.go", ".spec.ts", ".test.js"] {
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
    if cwe_up == "CWE-798" {
        if ["sitekey", "site_key", "recaptcha", "hcaptcha", "turnstile", "data-cf-beacon"]
            .iter()
            .any(|w| ev_l.contains(w))
        {
            return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":5,\"reason\":\"G5_PUBLIC_WIDGET_SITEKEY\"}".to_string();
        }
        if ev_l.contains("generic-api-key") {
            let tail = if let Some((_, rhs)) = evidence.split_once("Match:") { rhs } else { evidence };
            for seg in tail.split(['"', '\'']) {
                let tok = seg.trim().trim_end_matches("...");
                if (matches!(tok.len(), 32 | 40 | 64 | 128) && tok.bytes().all(|b| b.is_ascii_hexdigit()))
                    || (tok.len() >= 20 && tok.starts_with("6L") && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
                    || tok.starts_with("0x4AAAA")
                {
                    return "{\"verdict\":\"REFUTED_FALSE_POSITIVE\",\"adjusted_qod\":0,\"gates_passed\":5,\"reason\":\"G5_HEX_DIGEST_OR_WIDGET_KEY\"}".to_string();
                }
            }
        }
    }
    // Gate 6: Distro Backport Guard (Law 10)
    let is_banner_cve = ev_l.contains("banner") && !ev_l.contains("confirmed") && !ev_l.contains("lockfile");
    let has_backport_os = distro_hint.contains("debian")
        || distro_hint.contains("ubuntu")
        || distro_hint.contains("rhel")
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
            pos = idx + 1;
        } else {
            break;
        }
    }
    false
}

fn extract_lhs_rhs(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if next == b'=' || next == b'>' || prev == b'!' || prev == b'<' || prev == b'>' || prev == b'=' {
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
                } else if rhs.starts_with('"') && !rhs.contains('+') && !rhs.contains('{') && !rhs.contains('$') {
                    tainted.remove(lhs);
                }
            }
        }
        if has_sanitizer {
            continue;
        }
        let is_param_sql = (ln.contains("?,") || ln.contains("$1") || ln.contains("%s\", (") || ln.contains("%s', ("))
            && !ln.contains('+')
            && !ln.contains("f\"")
            && !ln.contains("fmt.Sprintf");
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
}


