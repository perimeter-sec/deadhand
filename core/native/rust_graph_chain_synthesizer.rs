// DEADHAND Asset-Bound Multi-Hop Posture Graph Correlation & Chain Synthesizer (ABI v1000)
// SPDX-License-Identifier: MIT
// Memory-safe, zero-dependency Phase-3 correlation engine executing:
//   1. In-process 7-Gate Refuting Triage & Distro Backport QoD Downgrade
//   2. Parking/Shodan Cache Isolation & Canonical Asset-to-Host Resolution
//   3. Cookie, CORS, BOLA Word-Boundary & Cloudflare Origin-Parity Guards
//   4. Host-Bound & Project-Global Multi-Hop Risk Chain Synthesis

use std::collections::{HashMap, HashSet};

use crate::rust_attack_graph_scorer::{
    compute_exposure_priority_score_eps, refute_triage_seven_gates_json, score_attack_graph_json,
};
use crate::rust_js_sourcemap_extractor::is_vendor_js_asset;
use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};
use crate::rust_vuln_posture_engine::is_exempt_cookie_name_rs;

fn json_esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0x0f) as usize] as char);
                out.push(hex[(code & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out
}

fn j_str(node: &JsonVal, key: &str) -> String {
    match node.get(key) {
        Some(JsonVal::Str(s)) => s.clone(),
        Some(JsonVal::Bool(true)) => "true".to_string(),
        Some(JsonVal::Bool(false)) => "false".to_string(),
        _ => String::new(),
    }
}

fn j_str_opt(node: &JsonVal, key: &str) -> Option<String> {
    match node.get(key) {
        Some(JsonVal::Str(s)) => Some(s.clone()),
        Some(JsonVal::Bool(b)) => Some(if *b { "true".to_string() } else { "false".to_string() }),
        _ => None,
    }
}

fn j_i64(node: &JsonVal, key: &str) -> i64 {
    match node.get(key) {
        Some(JsonVal::Str(s)) => {
            let t = s.trim();
            if let Ok(v) = t.parse::<i64>() {
                v
            } else if let Ok(fv) = t.parse::<f64>() {
                if fv.is_finite() { fv as i64 } else { 0 }
            } else {
                0
            }
        }
        Some(JsonVal::Bool(true)) => 1,
        _ => 0,
    }
}

fn j_pos_digits_i32(node: &JsonVal, key: &str) -> Option<i32> {
    let s = node.get(key)?.as_str()?.trim();
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = s.parse::<i32>() {
            if v > 0 {
                return Some(v);
            }
        }
    }
    None
}

fn j_f64(node: &JsonVal, key: &str, default_val: f64) -> f64 {
    match node.get(key) {
        Some(JsonVal::Str(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .unwrap_or(default_val),
        _ => default_val,
    }
}

fn j_bool(node: &JsonVal, key: &str) -> bool {
    match node.get(key) {
        Some(JsonVal::Bool(b)) => *b,
        Some(JsonVal::Str(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1"),
        _ => false,
    }
}

fn j_nested_arr(node: &JsonVal, json_key: &str, raw_key: &str) -> Vec<JsonVal> {
    if let Some(arr) = node.get(raw_key).and_then(|v| v.as_arr()) {
        return arr.to_vec();
    }
    match node.get(json_key) {
        Some(JsonVal::Arr(arr)) => arr.clone(),
        Some(JsonVal::Str(raw)) => {
            let t = raw.trim();
            if t.is_empty() {
                return Vec::new();
            }
            if let Some((JsonVal::Arr(arr), _)) = parse_j_val(t.as_bytes(), 0, 0) {
                arr
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn j_nested_obj(node: &JsonVal, json_key: &str, raw_key: &str) -> Option<JsonVal> {
    if let Some(v @ JsonVal::Obj(_)) = node.get(raw_key) {
        return Some(v.clone());
    }
    match node.get(json_key) {
        Some(v @ JsonVal::Obj(_)) => Some(v.clone()),
        Some(JsonVal::Str(raw)) => {
            let t = raw.trim();
            if t.is_empty() {
                return None;
            }
            match parse_j_val(t.as_bytes(), 0, 0) {
                Some((v @ JsonVal::Obj(_), _)) => Some(v),
                _ => None,
            }
        }
        _ => None,
    }
}

fn extract_url_hostname(url_s: &str) -> String {
    let s = url_s.trim();
    let Some((_, rest)) = s.split_once("://") else {
        return String::new();
    };
    let end = rest
        .find(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '\t' | '\r' | '\n'))
        .unwrap_or(rest.len());
    let auth_full = rest.get(..end).unwrap_or("");
    let auth = match auth_full.rfind('@') {
        Some(at_i) => auth_full.get(at_i + 1..).unwrap_or(""),
        None => auth_full,
    };
    if let Some(after_lb) = auth.strip_prefix('[') {
        if let Some((v6, _)) = after_lb.split_once(']') {
            return v6.to_ascii_lowercase();
        }
        return String::new();
    }
    auth.split(':').next().unwrap_or("").to_ascii_lowercase()
}

fn starts_with_http_scheme(s: &str) -> bool {
    let b = s.as_bytes();
    b.get(..7).map(|p| p.eq_ignore_ascii_case(b"http://")).unwrap_or(false)
        || b.get(..8).map(|p| p.eq_ignore_ascii_case(b"https://")).unwrap_or(false)
}

fn contains_host_boundary(low_s: &str, kh: &str) -> bool {
    let hb = low_s.as_bytes();
    let kb = kh.as_bytes();
    if kb.is_empty() || hb.len() < kb.len() {
        return false;
    }
    let bad_left = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-';
    let bad_right = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
    let mut i = 0usize;
    while i + kb.len() <= hb.len() {
        if &hb[i..i + kb.len()] == kb {
            let l_ok = i == 0 || !bad_left(hb[i - 1]);
            let r_ok = i + kb.len() == hb.len() || !bad_right(hb[i + kb.len()]);
            if l_ok && r_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn extract_asset_host(
    asset_str: &str,
    known_hosts: &HashSet<String>,
    sorted_known: &[String],
    ip_to_host: &HashMap<String, String>,
) -> String {
    let s = asset_str.trim();
    if s.is_empty() {
        return String::new();
    }
    if starts_with_http_scheme(s) {
        let h = extract_url_hostname(s);
        if let Some(mapped) = ip_to_host.get(&h) {
            return mapped.clone();
        }
        return h;
    }
    let tok0 = s.split_whitespace().next().unwrap_or("");
    let raw_first = if let Some(v6_in) = tok0.strip_prefix('[') {
        v6_in.split_once(']').map(|(v6, _)| v6).unwrap_or(v6_in)
    } else if tok0.matches(':').count() == 1 {
        tok0.split(':').next().unwrap_or("")
    } else {
        tok0
    };
    let first = raw_first
        .trim_matches(|c| c == '(' || c == ')')
        .to_ascii_lowercase();
    if let Some(mapped) = ip_to_host.get(&first) {
        return mapped.clone();
    }
    if known_hosts.contains(&first) {
        return first;
    }
    let low_s = s.to_ascii_lowercase();
    for kh in sorted_known {
        if contains_host_boundary(&low_s, kh) {
            return kh.clone();
        }
    }
    String::new()
}

fn extract_qod_pct(conf: &str) -> Option<i32> {
    let mut from = 0usize;
    while let Some(rel) = conf.get(from..)?.find("QoD:") {
        let after = from + rel + 4;
        from = after;
        let b = conf.as_bytes();
        let mut k = after;
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        let d_start = k;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        if k > d_start && k < b.len() && b[k] == b'%' {
            if let Some(num_s) = conf.get(d_start..k) {
                if let Ok(v) = num_s.parse::<i32>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn extract_epss_pct(ev: &str) -> Option<f64> {
    let mut from = 0usize;
    while let Some(rel) = ev.get(from..)?.find("[EPSS:") {
        let after = from + rel + 6;
        from = after;
        let b = ev.as_bytes();
        let mut k = after;
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        let n_start = k;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        if k == n_start {
            continue;
        }
        if k < b.len() && b[k] == b'.' {
            k += 1;
            let f_start = k;
            while k < b.len() && b[k].is_ascii_digit() {
                k += 1;
            }
            if k == f_start {
                continue;
            }
        }
        if b.get(k..k + 2) == Some(b"%]") {
            if let Some(ns) = ev.get(n_start..k) {
                if let Ok(val) = ns.parse::<f64>() {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn has_semicolon_httponly_word(ev_low: &str) -> bool {
    let b = ev_low.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b';' {
            let mut k = i + 1;
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if b.get(k..k + 8) == Some(b"httponly") {
                let r_ok = b
                    .get(k + 8)
                    .map(|&ch| !ch.is_ascii_alphanumeric() && ch != b'_')
                    .unwrap_or(true);
                if r_ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_ascii_word(s: &str, word: &[u8]) -> bool {
    if word.is_empty() {
        return false;
    }
    let b = s.as_bytes();
    if b.len() < word.len() {
        return false;
    }
    let is_w = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = 0usize;
    while i + word.len() <= b.len() {
        if b[i..i + word.len()].eq_ignore_ascii_case(word) {
            let l_ok = i == 0 || !is_w(b[i - 1]);
            let r_ok = i + word.len() == b.len() || !is_w(b[i + word.len()]);
            if l_ok && r_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_bola_bfla_idor_word(tl: &str) -> bool {
    let cleaned: String = tl
        .split_whitespace()
        .filter(|tok| {
            let t = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '\'' | '"' | ',' | ';'));
            !t.starts_with("http://")
                && !t.starts_with("https://")
                && !t.contains('/')
                && !t.ends_with(".js")
                && !t.ends_with(".map")
                && !t.ends_with(".html")
                && !t.ends_with(".ts")
        })
        .collect::<Vec<&str>>()
        .join(" ");
    let chars: Vec<char> = cleaned.chars().collect();
    let is_w = |c: char| c.is_alphanumeric();
    let targets: [&[char]; 3] = [&['b', 'o', 'l', 'a'], &['b', 'f', 'l', 'a'], &['i', 'd', 'o', 'r']];
    let mut i = 0usize;
    while i + 4 <= chars.len() {
        let win = &chars[i..i + 4];
        if targets.iter().any(|t| *t == win) {
            let l_ok = i == 0 || !is_w(chars[i - 1]);
            let r_ok = i + 4 == chars.len() || !is_w(chars[i + 4]);
            if l_ok && r_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_low_qod_or_passive_unverified(f: &FindingRow) -> bool {
    f.triage_status == "Manual-Review"
        || f.qod_score < 80
        || f.rule_id == "SEM_PASSIVE_SHODAN_CVE"
        || [
            "Passive Shodan Cache",
            "OS Distro Backport Possible",
            "QoD: 60%",
            "Manual-Review",
        ]
        .iter()
        .any(|sc| f.confidence.contains(sc))
}

fn strip_hosts_count_tag(title: &str) -> String {
    let mut cur = title.to_string();
    let mut search_from = 0usize;
    while let Some(rel) = cur.get(search_from..).and_then(|s| s.find(" Hosts)")) {
        let pos = search_from + rel;
        let cb = cur.as_bytes();
        let mut d_start = pos;
        while d_start > 0 && cb[d_start - 1].is_ascii_digit() {
            d_start -= 1;
        }
        if d_start < pos && d_start > 0 && cb[d_start - 1] == b'(' {
            let mut ws_start = d_start - 1;
            while ws_start > 0 && cb[ws_start - 1].is_ascii_whitespace() {
                ws_start -= 1;
            }
            let prefix = cur.get(..ws_start).unwrap_or("");
            let suffix = cur.get(pos + 7..).unwrap_or("");
            cur = format!("{}{}", prefix, suffix);
            search_from = ws_start;
        } else {
            search_from = pos + 7;
        }
    }
    cur
}

fn clean_tsv_col(s: &str) -> String {
    s.chars()
        .map(|c| if matches!(c, '\t' | '\n' | '\r') { ' ' } else { c })
        .collect()
}

#[derive(Clone)]
struct FindingRow {
    agent: String,
    title: String,
    category: String,
    severity: String,
    cvss_score: f64,
    cwe: String,
    asset: String,
    evidence: String,
    root_cause: String,
    remediation: String,
    confidence: String,
    triage_status: String,
    rule_id: String,
    qod_score: i32,
}

fn is_google_browser_key_advisory(f: &FindingRow) -> bool {
    if f.rule_id == "SEM_GOOGLE_BROWSER_API_KEY" {
        return true;
    }
    let tl = f.title.to_ascii_lowercase();
    tl.contains("restriction advisory") && tl.contains("google")
}

#[derive(Default)]
struct HostPostureNode {
    cors: Vec<FindingRow>,
    weak_cookies: Vec<String>,
    xss_sinks: Vec<String>,
    bola_authz: Vec<FindingRow>,
    redirects: Vec<FindingRow>,
    cves: Vec<FindingRow>,
    cloud_keys: Vec<FindingRow>,
    open_ports: Vec<String>,
    api_routes: Vec<String>,
    state_routes: Vec<String>,
    data_stores: Vec<FindingRow>,
    xfh_poison: Vec<FindingRow>,
    proto_debug: Vec<FindingRow>,
    smb_relay: Vec<FindingRow>,
    ad_surface: Vec<String>,
    has_web: bool,
}

struct TriageMutation {
    id: i64,
    triage_status: &'static str,
    confidence: Option<String>,
    qod_score: Option<i32>,
}

struct ChainRecord {
    chain_title: String,
    severity: String,
    cvss_score: f64,
    nodes: Vec<String>,
    attack_scenario: String,
    impact: String,
    remediation: String,
    log_msg: String,
}

fn push_chain(
    chains: &mut Vec<ChainRecord>,
    seen_titles: &mut HashSet<String>,
    chain_title: String,
    severity: &str,
    cvss_score: f64,
    nodes: Vec<String>,
    attack_scenario: String,
    impact: &str,
    remediation: String,
    log_msg: String,
) {
    let rounded = ((cvss_score * 10.0).round()) / 10.0;
    if seen_titles.insert(chain_title.clone()) {
        chains.push(ChainRecord {
            chain_title,
            severity: severity.to_string(),
            cvss_score: rounded,
            nodes,
            attack_scenario,
            impact: impact.to_string(),
            remediation,
            log_msg,
        });
    }
}

fn get_or_insert_host<'a>(
    graph: &'a mut HashMap<String, HostPostureNode>,
    order: &mut Vec<String>,
    host: &str,
) -> &'a mut HostPostureNode {
    if !graph.contains_key(host) {
        order.push(host.to_string());
        graph.insert(host.to_string(), HostPostureNode::default());
    }
    graph.entry(host.to_string()).or_default()
}

pub fn correlate_and_build_chains_json(json_input: &str) -> String {
    let Some((root, _)) = parse_j_val(json_input.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"verified_count\":0,\"manual_count\":0,\"triage_updates\":[],\"chains\":[]}".to_string();
    };

    let proj = root.get("project");
    let pt_raw = proj.map(|p| j_str(p, "primary_target")).unwrap_or_default();
    let pt_host = pt_raw
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let domains = root
        .get("domains")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);
    let ports = root
        .get("ports")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);
    let http_svcs = root
        .get("http_services")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);
    let endpoints = root
        .get("endpoints")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);
    let js_assets = root
        .get("js_assets")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);
    let raw_findings = root
        .get("findings")
        .and_then(|v| v.as_arr())
        .unwrap_or(&[]);

    // 1. In-process 7-Gate Refuting Triage
    let mut verified_count = 0i64;
    let mut manual_count = 0i64;
    let mut triage_updates: Vec<TriageMutation> = Vec::new();
    let mut active_findings: Vec<(FindingRow, String)> = Vec::new();

    for jf in raw_findings {
        let cur_status = j_str(jf, "triage_status");
        if cur_status == "False-Positive" || cur_status == "Remediated" {
            continue;
        }
        let fid = j_i64(jf, "id");
        let title_s = j_str(jf, "title");
        let conf_val = j_str(jf, "confidence");
        let sev_raw = j_str(jf, "severity");
        let cwe_raw = j_str(jf, "cwe");
        let asset_s = j_str(jf, "asset");
        let evid_s = j_str(jf, "evidence");
        let rem_s = j_str(jf, "remediation");
        let rc_s = j_str(jf, "root_cause");
        let cat_s = j_str(jf, "category");
        let ag_s = j_str(jf, "agent");
        let rule_id_s = j_str(jf, "rule_id");
        let can_host_s = j_str(jf, "canonical_host");
        let cvss_v = j_f64(jf, "cvss_score", 0.0);

        let qod_num = if let Some(pos_q) = j_pos_digits_i32(jf, "qod_score") {
            pos_q
        } else if let Some(parsed_q) = extract_qod_pct(&conf_val) {
            parsed_q
        } else if title_s.contains("[CONFIRMED]") {
            95
        } else {
            80
        };

        let distro_hint = if conf_val.contains("OS Distro Backport") {
            "debian"
        } else {
            ""
        };
        let sev_eff = if sev_raw.trim().is_empty() { "Medium" } else { sev_raw.trim() };
        let cwe_eff = if cwe_raw.trim().is_empty() { "CWE-200" } else { cwe_raw.trim() };
        let gate_tsv = format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            clean_tsv_col(sev_eff),
            clean_tsv_col(cwe_eff),
            clean_tsv_col(&asset_s),
            clean_tsv_col(&evid_s),
            clean_tsv_col(&rem_s),
            qod_num,
            distro_hint
        );
        let gate_out = refute_triage_seven_gates_json(&gate_tsv);
        let (verdict_s, reason_s, adj_q_raw) = match parse_j_val(gate_out.as_bytes(), 0, 0) {
            Some((gv, _)) => {
                let vd = j_str(&gv, "verdict");
                let rs = j_str(&gv, "reason");
                let aq = j_i64(&gv, "adjusted_qod") as i32;
                (
                    if vd.is_empty() { "VERIFIED".to_string() } else { vd },
                    rs,
                    if aq > 0 { aq } else { 60 },
                )
            }
            None => ("VERIFIED".to_string(), String::new(), qod_num),
        };

        let hard_decoy_or_san = matches!(
            reason_s.as_str(),
            "G1_STUB_OR_INFO_NOISE"
                | "G2_DECOY_OR_DEFAULT_STUB"
                | "G3_TEST_FIXTURE_PATH"
                | "G4_SANITIZER_PRESENT"
                | "G5_VENDOR_SOURCEMAP_FP"
                | "G5_PUBLIC_WIDGET_SITEKEY"
                | "G5_HEX_DIGEST_OR_IDENTIFIER_FP"
        );
        if matches!(verdict_s.as_str(), "REFUTED_FALSE_POSITIVE" | "REFUTED")
            && (hard_decoy_or_san
                || (!title_s.contains("[CONFIRMED]") && !conf_val.contains("Confirmed-PoC")))
        {
            if fid > 0 {
                triage_updates.push(TriageMutation {
                    id: fid,
                    triage_status: "False-Positive",
                    confidence: None,
                    qod_score: None,
                });
            }
            continue;
        }

        let mut row = FindingRow {
            agent: ag_s,
            title: title_s.clone(),
            category: cat_s,
            severity: sev_raw,
            cvss_score: cvss_v,
            cwe: cwe_raw,
            asset: asset_s,
            evidence: evid_s,
            root_cause: rc_s,
            remediation: rem_s,
            confidence: conf_val.clone(),
            triage_status: cur_status.clone(),
            rule_id: rule_id_s,
            qod_score: qod_num,
        };

        if matches!(verdict_s.as_str(), "DOWNGRADED_BACKPORT" | "DOWNGRADED_QOD") {
            let new_conf = format!(
                "Manual-Review (QoD: {}% [OS Distro Backport Possible])",
                adj_q_raw
            );
            if fid > 0 {
                triage_updates.push(TriageMutation {
                    id: fid,
                    triage_status: "Manual-Review",
                    confidence: Some(new_conf.clone()),
                    qod_score: Some(adj_q_raw),
                });
            }
            row.triage_status = "Manual-Review".to_string();
            row.confidence = new_conf;
            row.qod_score = adj_q_raw;
            manual_count += 1;
        } else if title_s.contains("[CONFIRMED]") || conf_val.contains("Confirmed-PoC") {
            if cur_status != "Verified" {
                if fid > 0 {
                    triage_updates.push(TriageMutation {
                        id: fid,
                        triage_status: "Verified",
                        confidence: None,
                        qod_score: None,
                    });
                }
                row.triage_status = "Verified".to_string();
            }
            verified_count += 1;
        } else if conf_val.contains("Manual-Review") || qod_num < 70 {
            if cur_status == "Open" {
                if fid > 0 {
                    triage_updates.push(TriageMutation {
                        id: fid,
                        triage_status: "Manual-Review",
                        confidence: None,
                        qod_score: None,
                    });
                }
                row.triage_status = "Manual-Review".to_string();
            }
            manual_count += 1;
        } else {
            verified_count += 1;
        }

        active_findings.push((row, can_host_s));
    }

    // 2. Parking & Canonical Host Mapping
    let mut parking_hosts: HashSet<String> = HashSet::new();
    let mut parking_ips: HashSet<String> = HashSet::new();
    for svc in http_svcs {
        let st_title = j_str(svc, "title").to_ascii_lowercase();
        if st_title.starts_with("external redirect")
            && ["/parking", "sedoparking", "parked"]
                .iter()
                .any(|pk| st_title.contains(pk))
        {
            let sh = extract_url_hostname(&j_str(svc, "url"));
            if !sh.is_empty() {
                parking_hosts.insert(sh);
            }
        }
    }
    for d in domains {
        let dom_l = j_str(d, "domain").trim().to_ascii_lowercase();
        let dip_s = j_str(d, "ip").trim().to_string();
        let cdn_l = j_str(d, "cdn_waf").to_ascii_lowercase();
        if cdn_l.contains("external-parking") || parking_hosts.contains(&dom_l) {
            if !dom_l.is_empty() {
                parking_hosts.insert(dom_l);
            }
            if !dip_s.is_empty() {
                parking_ips.insert(dip_s);
            }
        }
    }

    let mut known_hosts: HashSet<String> = HashSet::new();
    for d in domains {
        let dom_l = j_str(d, "domain").trim().to_ascii_lowercase();
        if !dom_l.is_empty() && !parking_hosts.contains(&dom_l) {
            known_hosts.insert(dom_l);
        }
    }
    let mut sorted_known: Vec<String> = known_hosts.iter().cloned().collect();
    sorted_known.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let mut dom_indices: Vec<usize> = (0..domains.len()).collect();
    dom_indices.sort_by_key(|&idx| {
        let raw_d = j_str(&domains[idx], "domain");
        let dl = raw_d.to_ascii_lowercase();
        (if dl == pt_host { 0usize } else { 1usize }, raw_d.len())
    });
    let mut ip_to_host: HashMap<String, String> = HashMap::new();
    for idx in dom_indices {
        let d = &domains[idx];
        let dom_l = j_str(d, "domain").trim().to_ascii_lowercase();
        let dip_s = j_str(d, "ip").trim().to_string();
        let cdn_s = j_str(d, "cdn_waf");
        if !dip_s.is_empty()
            && !dom_l.is_empty()
            && cdn_s.trim().is_empty()
            && !parking_hosts.contains(&dom_l)
            && !parking_ips.contains(&dip_s)
        {
            ip_to_host.entry(dip_s).or_insert(dom_l);
        }
    }

    // 3. Populate Per-Host Posture Graph
    let mut graph: HashMap<String, HostPostureNode> = HashMap::new();
    let mut host_order: Vec<String> = Vec::new();
    let mut sast_sinks: Vec<FindingRow> = Vec::new();

    for svc in http_svcs {
        let scode = j_i64(svc, "status_code");
        let st_t_low = j_str(svc, "title").to_ascii_lowercase();
        let st_srv_low = j_str(svc, "server").to_ascii_lowercase();
        if matches!(scode, 301 | 302 | 303 | 307 | 308 | 400 | 404 | 410 | 502 | 503 | 504 | 520..=530)
            || (scode == 403 && (st_srv_low.contains("cloudflare") || st_t_low.is_empty() || st_t_low == "403 forbidden"))
        {
            continue;
        }
        let h = extract_asset_host(&j_str(svc, "url"), &known_hosts, &sorted_known, &ip_to_host);
        if h.is_empty() || parking_hosts.contains(&h) || h.chars().any(char::is_whitespace) {
            continue;
        }
        let g = get_or_insert_host(&mut graph, &mut host_order, &h);
        g.has_web = true;
        for ck in j_nested_arr(svc, "cookies_json", "cookies") {
            if ck.as_obj().is_none() {
                continue;
            }
            let ck_name_raw = j_str(&ck, "name");
            let ck_n = if ck_name_raw.is_empty() {
                "session".to_string()
            } else {
                ck_name_raw
            };
            if is_exempt_cookie_name_rs(&ck_n) {
                continue;
            }
            let ck_raw_l = j_str(&ck, "raw").to_ascii_lowercase();
            if !j_bool(&ck, "httponly") && !has_semicolon_httponly_word(&ck_raw_l) {
                g.weak_cookies.push(ck_n);
            }
        }
    }

    for pt in ports {
        if j_str(pt, "source").trim().eq_ignore_ascii_case("shodan_internetdb") {
            continue;
        }
        let host_col = j_str(pt, "host");
        let ip_col = j_str(pt, "ip");
        let raw_pt_h = (if !host_col.is_empty() { &host_col } else { &ip_col })
            .trim()
            .to_ascii_lowercase();
        let pt_ip = ip_col.trim();
        if parking_hosts.contains(&raw_pt_h) || parking_ips.contains(pt_ip) {
            continue;
        }
        let h = ip_to_host
            .get(&raw_pt_h)
            .cloned()
            .or_else(|| ip_to_host.get(pt_ip).cloned())
            .unwrap_or(raw_pt_h);
        if !h.is_empty() && !parking_hosts.contains(&h) && !h.chars().any(char::is_whitespace) {
            let p_num = j_i64(pt, "port");
            let proto = j_str(pt, "protocol");
            let svc_opt = j_str_opt(pt, "service");
            let svc_s = svc_opt.as_deref().unwrap_or("");
            let nd = get_or_insert_host(&mut graph, &mut host_order, &h);
            nd.open_ports.push(format!("{}/{} ({})", p_num, proto, svc_s));
            if matches!(p_num, 88 | 135 | 389 | 636 | 3268 | 3269 | 3389 | 5985 | 5986) {
                let ad_svc = svc_opt.as_deref().unwrap_or("ad");
                nd.ad_surface.push(format!("{}/{}", p_num, ad_svc));
            }
        }
    }

    for ep in endpoints {
        let ep_url = j_str(ep, "url");
        if is_vendor_js_asset(&ep_url) {
            continue;
        }
        let h = extract_asset_host(&ep_url, &known_hosts, &sorted_known, &ip_to_host);
        if h.is_empty() {
            continue;
        }
        let g = get_or_insert_host(&mut graph, &mut host_order, &h);
        let tags = j_nested_arr(ep, "risk_tags_json", "risk_tags");
        let has_idor_tag = tags.iter().any(|t| t.as_str() == Some("IDOR_Candidate"));
        let cat = j_str(ep, "category");
        let m_raw = j_str(ep, "method");
        let method = if m_raw.is_empty() { "GET" } else { m_raw.as_str() };
        if matches!(cat.as_str(), "api_endpoint" | "high_value_endpoint") || has_idor_tag {
            g.api_routes.push(format!("{} {}", method, ep_url));
        }
        if matches!(method, "POST" | "PUT" | "DELETE" | "PATCH") {
            g.state_routes.push(format!("{} {}", method, ep_url));
        }
    }

    for js in js_assets {
        let js_u = j_str(js, "js_url");
        if is_vendor_js_asset(&js_u) {
            continue;
        }
        let h = extract_asset_host(&js_u, &known_hosts, &sorted_known, &ip_to_host);
        let sinks_arr = j_nested_arr(js, "sinks_json", "sinks");
        let sinks: Vec<String> = sinks_arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
        if !h.is_empty() && !sinks.is_empty() {
            let base = js_u.rsplit('/').next().unwrap_or(&js_u);
            let top3 = sinks[..sinks.len().min(3)].join(", ");
            let g = get_or_insert_host(&mut graph, &mut host_order, &h);
            g.xss_sinks.push(format!("{} ({})", base, top3));
        }
    }

    let mut finding_hosts: Vec<String> = Vec::with_capacity(active_findings.len());
    for (f, can_host_raw) in &active_findings {
        let is_low_qod = is_low_qod_or_passive_unverified(f);
        let tl = f.title.to_ascii_lowercase();
        let cat_l = f.category.to_ascii_lowercase();
        if !is_low_qod
            && (cat_l.contains("sast")
                || (f.asset.contains(':') && f.asset.contains('/') && !f.asset.starts_with("http")))
        {
            if [
                "sql injection",
                "command injection",
                "deserialization",
                "ssti",
                "ssrf",
                "traversal",
            ]
            .iter()
            .any(|k| tl.contains(k))
            {
                sast_sinks.push(f.clone());
            }
        }
        let direct_h = extract_asset_host(&f.asset, &known_hosts, &sorted_known, &ip_to_host);
        let mut h = direct_h.clone();
        if h.is_empty() {
            let ch_raw = can_host_raw.trim().to_ascii_lowercase();
            if !ch_raw.is_empty() && ch_raw != "project_global" {
                let ch_host = if let Some(v6_in) = ch_raw.strip_prefix('[') {
                    v6_in.split(']').next().unwrap_or(&ch_raw)
                } else if ch_raw.matches(':').count() == 1 {
                    ch_raw.split(':').next().unwrap_or(&ch_raw)
                } else {
                    &ch_raw
                };
                let ch_mapped = ip_to_host.get(ch_host).map(|s| s.as_str()).unwrap_or(ch_host);
                if known_hosts.contains(ch_mapped) && !parking_hosts.contains(ch_mapped) {
                    h = ch_mapped.to_string();
                }
            }
        }
        finding_hosts.push(h.clone());
        if h.is_empty() || is_low_qod {
            continue;
        }
        let is_cors_hit = tl.contains("cors")
            && !tl.contains("permissive cors policy (access-control-allow-origin: *)")
            && !tl.contains("vary: origin");
        if is_cors_hit && f.evidence.contains("Affected Origins (") {
            let ev_low_cors = f.evidence.to_ascii_lowercase();
            for kh_c in &known_hosts {
                if kh_c != &h
                    && (ev_low_cors.contains(&format!("://{}/", kh_c))
                        || ev_low_cors.contains(&format!("://{},", kh_c))
                        || ev_low_cors.contains(&format!("://{}:", kh_c))
                        || ev_low_cors.ends_with(&format!("://{}", kh_c)))
                {
                    let gc_other = get_or_insert_host(&mut graph, &mut host_order, kh_c);
                    gc_other.cors.push(f.clone());
                }
            }
        }
        let g = get_or_insert_host(&mut graph, &mut host_order, &h);
        if is_cors_hit {
            g.cors.push(f.clone());
        }
        let ev_ck_l = f.evidence.to_ascii_lowercase();
        let has_httponly_ev = has_semicolon_httponly_word(&ev_ck_l)
            || f.root_cause.to_ascii_lowercase().contains("httponly mavjud");
        let ck_cand = if let Some((_, rhs)) = tl.split_once('(') {
            rhs.split_once(')').map(|(lhs, _)| lhs).unwrap_or(rhs)
        } else {
            tl.as_str()
        };
        let is_secure_or_samesite_only = (tl.contains("secure") || tl.contains("samesite"))
            && !tl.contains("httponly")
            && !tl.contains("cookie flag")
            && !f.evidence.to_ascii_lowercase().contains("missing httponly")
            && !f.evidence.to_ascii_lowercase().contains("httponly yo'q");
        if (f.cwe == "CWE-614" || f.cwe == "CWE-1004" || tl.contains("cookie flag") || tl.contains("httponly"))
            && !is_secure_or_samesite_only
            && f.cwe != "CWE-565"
            && !tl.contains("wildcard cookie scope")
            && g.weak_cookies.is_empty()
            && !has_httponly_ev
            && !is_exempt_cookie_name_rs(ck_cand)
        {
            g.weak_cookies.push(f.title.clone());
        }
        if (tl.contains("dom xss") || tl.contains("reflection") || tl.contains("xss"))
            && !tl.contains("x-forwarded-host")
            && !tl.contains("x-xss-protection")
        {
            g.xss_sinks.push(f.title.clone());
        }
        if tl.contains("x-forwarded-host") {
            g.xfh_poison.push(f.clone());
        }
        if tl.contains("anonymous ftp")
            || tl.contains("smb signing")
            || tl.contains("verbose ")
            || tl.contains("nfsv4")
            || tl.contains("rsync")
            || cat_l.contains("network file share exposure")
        {
            g.proto_debug.push(f.clone());
        }
        if tl.contains("smb signing") || f.cwe == "CWE-300" {
            g.smb_relay.push(f.clone());
        }
        if ["ldap anonymous", "winrm", "rdp exposed", "kerberos"]
            .iter()
            .any(|k| tl.contains(k))
        {
            g.ad_surface.push(f.title.clone());
        }
        let agent_l = f.agent.to_ascii_lowercase();
        let is_gkey_adv = is_google_browser_key_advisory(f);
        if !is_gkey_adv && (cat_l.contains("cloud") || tl.contains("aws ") || tl.contains("gcp ")) {
            g.cloud_keys.push(f.clone());
        }
        let is_version_adv = cat_l.contains("outdated")
            || cat_l.contains("vulnerable components")
            || cat_l.contains("vulnerable & outdated")
            || tl.contains("advisory")
            || matches!(f.cwe.as_str(), "CWE-1104" | "CWE-1395");
        if !is_gkey_adv
            && !is_version_adv
            && cat_l != "hidden attack surface"
            && !tl.contains("cors")
            && !cat_l.starts_with("cors")
            && !agent_l.contains("manualtestguide")
            && (has_bola_bfla_idor_word(&tl)
                || has_bola_bfla_idor_word(&cat_l)
                || tl.contains("unauthenticated access")
                || tl.contains("privilege escalation")
                || cat_l.contains("access control")
                || cat_l.contains("broken function level authorization")
                || cat_l.contains("broken object level authorization")
                || cat_l.contains("concurrency / toctou"))
        {
            g.bola_authz.push(f.clone());
        }
        if (tl.contains("redirect") || tl.contains("oauth") || tl.contains("ssrf"))
            && !agent_l.contains("manualtestguide")
        {
            g.redirects.push(f.clone());
        }
        let is_nuclei_non_cve = tl.contains("nuclei:")
            && !tl.contains("cve-")
            && !tl.contains("outdated")
            && !tl.contains("end-of-life")
            && f.cwe != "CWE-1104"
            && f.cwe != "CWE-1395";
        if !is_gkey_adv
            && !is_nuclei_non_cve
            && (tl.contains("cve")
                || tl.contains("nuclei:")
                || tl.contains("advisory")
                || tl.contains("end-of-life"))
        {
            if f.triage_status != "Manual-Review"
                && ![
                    "Passive Shodan Cache",
                    "OS Distro Backport Possible",
                    "QoD: 60%",
                    "Manual-Review",
                ]
                .iter()
                .any(|sc| f.confidence.contains(sc))
            {
                g.cves.push(f.clone());
            }
        } else if is_nuclei_non_cve && f.triage_status != "Manual-Review" && f.qod_score >= 85 {
            g.proto_debug.push(f.clone());
        }
        if tl.contains("data store")
            || tl.contains("nfsv4")
            || tl.contains("rsync")
            || tl.contains("anonymous ftp")
            || [
                "database / cache",
                "message broker",
                "streaming / queue",
                "cluster coordination",
                "network file share exposure",
            ]
            .iter()
            .any(|k| cat_l.contains(k))
        {
            g.data_stores.push(f.clone());
        }
    }

    // 4. Per-Host Asset-Bound Graph Correlation Rules
    let mut chains: Vec<ChainRecord> = Vec::new();
    let mut seen_titles: HashSet<String> = HashSet::new();
    let mut seen_cve_chain_sigs: HashSet<String> = HashSet::new();

    for host in &host_order {
        let Some(g) = graph.get(host) else {
            continue;
        };
        if !g.xss_sinks.is_empty() && !g.weak_cookies.is_empty() {
            let ck0 = &g.weak_cookies[0];
            let xss0 = &g.xss_sinks[0];
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] Client-Side Execution + Non-HttpOnly Cookie -> Session Hijacking",
                    host
                ),
                "High",
                8.4,
                vec![
                    format!("Host: {}", host),
                    format!("Sink/Reflection: {}", xss0),
                    format!("Exposed Cookie: {}", ck0),
                ],
                format!(
                    "'{}' xostida aniqlangan XSS/DOM sink va HttpOnly bayrog'isiz '{}' cookie birgalikda sessiyani egallash zanjirini hosil qiladi.",
                    host, ck0
                ),
                "Account Takeover (ATO) — foydalanuvchi sessiyasining o'g'irlanishi.",
                "Cookie'ga HttpOnly; Secure o'rnating va barcha chiqish nuqtalarini kontekstli kodlang.".to_string(),
                format!("  [CHAIN] {}: XSS/DOM Sink + Cookie '{}' -> ATO zanjiri tuzildi!", host, ck0),
            );
        }

        if !g.cors.is_empty() && (!g.api_routes.is_empty() || !g.bola_authz.is_empty()) {
            let sample_rt = if !g.api_routes.is_empty() {
                g.api_routes[0].as_str()
            } else {
                g.bola_authz[0].asset.as_str()
            };
            let mut max_c = 8.5f64;
            for x in &g.cors {
                let sc = if x.cvss_score > 0.0 { x.cvss_score } else { 5.3 };
                if sc > max_c {
                    max_c = sc;
                }
            }
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] CORS Trust Misconfiguration + API Route -> Cross-Origin Data Exfiltration",
                    host
                ),
                if max_c >= 9.0 { "Critical" } else { "High" },
                max_c.min(9.4),
                vec![
                    format!("Host: {}", host),
                    g.cors[0].title.clone(),
                    format!("API Target: {}", sample_rt),
                ],
                format!(
                    "'{}' xostidagi noto'g'ri CORS siyosati va '{}' API endpointi tashqi domendan shaxsiy JSON ma'lumotlarni o'qish imkonini beradi.",
                    host, sample_rt
                ),
                "Avtorizatsiyalangan foydalanuvchi ma'lumotlarining uchinchi tomon saytidan o'qilishi.",
                "Access-Control-Allow-Origin qiymatini qat'iy oq ro'yxat bilan cheklang.".to_string(),
                format!("  [CHAIN] {}: CORS + API ({}) zanjiri tuzildi!", host, sample_rt),
            );
        }

        if !g.bola_authz.is_empty() && (!g.state_routes.is_empty() || !g.api_routes.is_empty()) {
            let bf = &g.bola_authz[0];
            let is_conf = bf.title.contains("[CONFIRMED]");
            let rt_lbl = if !g.state_routes.is_empty() {
                &g.state_routes[0]
            } else {
                &g.api_routes[0]
            };
            let v_pfx = if is_conf { "Verified " } else { "" };
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] {}Access Control / BOLA Weakness + API Surface -> Account Data Compromise",
                    host, v_pfx
                ),
                if is_conf { "Critical" } else { "High" },
                if is_conf { 9.1 } else { 8.3 },
                vec![
                    format!("Host: {}", host),
                    bf.title.clone(),
                    format!("Route: {}", rt_lbl),
                ],
                format!(
                    "'{}' xostida obyekt darajasidagi avtorizatsiya (BOLA/RBAC) zaifligi va '{}' yo'li orqali begona yozuvlarni o'qish yoki o'zgartirish xavfi mavjud.",
                    host, rt_lbl
                ),
                "Gorizontal yoki vertikal imtiyozlarni oshirish va ma'lumotlar sizib chiqishi.",
                "Har bir obyekt so'rovida joriy foydalanuvchi egaligini (ownership check) tekshiring.".to_string(),
                format!("  [CHAIN] {}: BOLA/Authz + API ({}) zanjiri tuzildi!", host, rt_lbl),
            );
        }

        if !g.redirects.is_empty() && !g.api_routes.is_empty() {
            let rf = &g.redirects[0];
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] Redirect / OAuth Flow Weakness + Active API -> Token Leakage Path",
                    host
                ),
                "High",
                7.9,
                vec![
                    format!("Host: {}", host),
                    rf.title.clone(),
                    format!("API Context: {}", g.api_routes[0]),
                ],
                format!(
                    "'{}' dagi tekshirilmagan yo'naltirish / OAuth parametri aktiv API sessiya kontekstida token o'g'irlanishiga olib kelishi mumkin.",
                    host
                ),
                "OAuth code/token sizib chiqishi yoki fishing zanjiri.",
                "Redirect URI parametrlarini aniq domen va yo'l bo'yicha tasdiqlang.".to_string(),
                String::new(),
            );
        }

        if !g.cves.is_empty() && (!g.open_ports.is_empty() || g.has_web) {
            let cf = &g.cves[0];
            let cf_tl = cf.title.to_ascii_lowercase();
            let is_ssh_only_cve = cf_tl.contains("openssh")
                && !g
                    .open_ports
                    .iter()
                    .any(|p| p.starts_with("22/") || p.starts_with("1022/"));
            let cve_sig = strip_hosts_count_tag(&cf.title);
            if !is_ssh_only_cve && seen_cve_chain_sigs.insert(cve_sig) {
                let surf_lbl = if !g.open_ports.is_empty() {
                    let p4 = g.open_ports[..g.open_ports.len().min(4)].join(", ");
                    format!("Open Ports: {}", p4)
                } else {
                    "Public HTTP/HTTPS Surface".to_string()
                };
                let short_t: String = cf.title.chars().take(45).collect();
                push_chain(
                    &mut chains,
                    &mut seen_titles,
                    format!(
                        "[{}] Exposed Service Surface + Outdated Component Advisory -> Infrastructure Risk",
                        host
                    ),
                    "High",
                    8.9,
                    vec![format!("Host: {}", host), surf_lbl, cf.title.clone()],
                    format!(
                        "'{}' xostida ochiq tarmoq/veb xizmati va eskirgan komponent versiyasi ({}) aniqlandi.",
                        host, cf.title
                    ),
                    "Tashqi tarmoqdan xizmat barqarorligi va xavfsizligiga ta'sir.",
                    "Ma'muriy portlarni Firewall orqali yoping va xizmat paketlarini yangilang.".to_string(),
                    format!("  [CHAIN] {}: Exposed Surface + CVE Advisory ({}) zanjiri tuzildi!", host, short_t),
                );
            }
        }

        if !g.data_stores.is_empty() && g.has_web {
            let df = &g.data_stores[0];
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] Public Web Application + Exposed Backend Data Store -> Backend Risk Chain",
                    host
                ),
                "Critical",
                9.2,
                vec![
                    format!("Host: {}", host),
                    "Public Web Service".to_string(),
                    df.title.clone(),
                ],
                format!(
                    "'{}' xostida ommaviy veb-ilova bilan bir qatorda ma'lumotlar ombori porti ({}) tashqi interfeysda ochiq qoldirilgan.",
                    host, df.title
                ),
                "Ma'lumotlar bazasi va ilova sessiyalarining bevosita xavf ostida qolishi.",
                "Ma'lumotlar ombori portlarini faqat lokal/VPC tarmoqqa bog'lang va tashqi kirishni yoping.".to_string(),
                format!("  [CHAIN] {}: Web Surface + Exposed Data Store zanjiri tuzildi!", host),
            );
        }

        // In-process Multi-Hop Probabilistic Graph Scorer
        let max_cv = g
            .cves
            .iter()
            .map(|c| c.cvss_score)
            .fold(0.0f64, f64::max);
        let has_kev = if g.cves.iter().any(|c| c.evidence.contains("[CISA-KEV")) {
            1
        } else {
            0
        };
        let mut has_cloud_h = 0;
        let mut has_k8s_h = 0;
        for (idx_f, (f_it, _)) in active_findings.iter().enumerate() {
            if is_low_qod_or_passive_unverified(f_it) {
                continue;
            }
            let fh = &finding_hosts[idx_f];
            let f_cat_l = f_it.category.to_ascii_lowercase();
            let f_tl_l = f_it.title.to_ascii_lowercase();
            if fh == host
                && !is_google_browser_key_advisory(f_it)
                && (f_cat_l.contains("cloud") || f_tl_l.contains("bucket"))
            {
                has_cloud_h = 1;
            }
            if (fh == host || fh == &pt_host || (fh.is_empty() && host == &pt_host))
                && (f_tl_l.contains("kubernetes") || f_tl_l.contains("k8s"))
            {
                has_k8s_h = 1;
            }
        }
        let has_sast_h = if !sast_sinks.is_empty() && (host == &pt_host || !g.api_routes.is_empty())
        {
            1
        } else {
            0
        };
        let mut max_epss: Option<f64> = None;
        for c_it in &g.cves {
            if let Some(ep_v) = extract_epss_pct(&c_it.evidence) {
                max_epss = Some(max_epss.map(|cur| cur.max(ep_v)).unwrap_or(ep_v));
            }
        }
        let epss_pct = max_epss.unwrap_or(if max_cv > 0.0 { 25.0 } else { 0.0 });
        let hl_cj = host.to_ascii_lowercase();
        let is_cj_pfx = [
            "auth.", "sso.", "id.", "iam.", "pay.", "payment.", "billing.", "vault.", "admin.",
            "db.",
        ]
        .iter()
        .any(|p| hl_cj.starts_with(p));
        let acr_val = if is_cj_pfx || !g.data_stores.is_empty() || has_cloud_h == 1 {
            9
        } else if !g.bola_authz.is_empty() {
            8
        } else {
            5
        };
        let safe_host_tsv = clean_tsv_col(host);
        let safe_host_col = safe_host_tsv.trim_start_matches('#');
        let tsv_row = format!(
            "{}\t{:.1}\t{}\t{:.1}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            if safe_host_col.is_empty() { "host" } else { safe_host_col },
            max_cv,
            has_kev,
            epss_pct,
            if !g.bola_authz.is_empty() { 1 } else { 0 },
            if !g.cors.is_empty() || !g.weak_cookies.is_empty() { 1 } else { 0 },
            if !g.xss_sinks.is_empty() { 1 } else { 0 },
            has_cloud_h,
            has_k8s_h,
            has_sast_h,
            if !g.data_stores.is_empty() { 1 } else { 0 },
            acr_val
        );
        let scored_s = score_attack_graph_json(&tsv_row);
        if let Some((JsonVal::Arr(sc_arr), _)) = parse_j_val(scored_s.as_bytes(), 0, 0) {
            if let Some(top_c) = sc_arr.first() {
                let hop_cnt = j_i64(top_c, "hop_count");
                let sc_num = j_i64(top_c, "score");
                if hop_cnt >= 3 && sc_num >= 88 {
                    let acr_out = j_i64(top_c, "acr");
                    let eff_acr = if acr_out > 0 { acr_out } else { acr_val as i64 };
                    let vpr_v = j_f64(top_c, "vpr_score", 9.0);
                    let cj_tag = if j_bool(top_c, "is_crown_jewel") {
                        format!(" [Crown-Jewel ACR={} | VPR={:.1}]", eff_acr, vpr_v)
                    } else {
                        String::new()
                    };
                    let ch_path = j_str(top_c, "chain");
                    let mitre_s = j_str(top_c, "mitre");
                    let sev_s = j_str(top_c, "severity");
                    let eff_sev = if sev_s.is_empty() { "Critical" } else { sev_s.as_str() };
                    let cv_out = vpr_v.max((sc_num as f64) / 10.0).min(9.9);
                    push_chain(
                        &mut chains,
                        &mut seen_titles,
                        format!(
                            "[{}] Multi-Hop Compound Attack Path ({}){}",
                            host, ch_path, cj_tag
                        ),
                        eff_sev,
                        cv_out,
                        vec![
                            format!("Host: {}{}", host, cj_tag),
                            format!("Path: {}", ch_path),
                            format!("MITRE v15: {}", mitre_s),
                        ],
                        format!(
                            "Rust Multi-Hop Attack Graph Scorer '{}' xostida {}-bosqichli zanjirni tasdiqladi (Score={}/100, ACR={}, VPR={:.1}).",
                            host, hop_cnt, sc_num, eff_acr, vpr_v
                        ),
                        "Bir nechta zaifliklarning ketma-ket ulanishi orqali muhim aktiv (Crown-Jewel) xavfsizligining to'liq buzilishi.",
                        "Zanjirdagi har bir bo'g'inni (Edge/Auth/Backend) mustaqil himoya qatlami bilan yoping.".to_string(),
                        String::new(),
                    );
                }
            }
        }

        if !g.xfh_poison.is_empty() && (g.has_web || !g.api_routes.is_empty()) {
            let xf = &g.xfh_poison[0];
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] Unvalidated X-Forwarded-Host + Active Web Surface -> Cache / Reset Link Poisoning",
                    host
                ),
                "High",
                8.1,
                vec![
                    format!("Host: {}", host),
                    xf.title.clone(),
                    "Link / Redirect Generation".to_string(),
                ],
                format!(
                    "'{}' xostida X-Forwarded-Host tekshirilmasdan havola yasalishi parolni tiklash linklari yoki veb-keshni zaharlash zanjirini hosil qiladi.",
                    host
                ),
                "Foydalanuvchi parolini tiklash tokenining uchinchi tomon xostiga yuborilishi yoki kesh ifloslanishi.",
                "Reverse-proxy da X-Forwarded-Host sarlavhasini tozalang va ALLOWED_HOSTS oq ro'yxatini yoqing.".to_string(),
                format!("  [CHAIN] {}: X-Forwarded-Host + Web Surface zanjiri tuzildi!", host),
            );
        }

        if !g.smb_relay.is_empty() && !g.ad_surface.is_empty() {
            let sf = &g.smb_relay[0];
            let ad_ev = &g.ad_surface[0];
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] [AD/SMB Exposure Chain] SMB Signing Disabled + Directory/RPC Surface -> NTLM Relay Escalation",
                    host
                ),
                "High",
                8.8,
                vec![
                    format!("Host: {}", host),
                    sf.title.clone(),
                    format!("AD/Mgmt Surface: {}", ad_ev),
                ],
                format!(
                    "'{}' xostida SMB imzolash majburiy emasligi (`CWE-300`) va ochiq Directory/RPC/WinRM xizmati (`{}`) NTLM Relay zanjirini hosil qiladi.",
                    host, ad_ev
                ),
                "Ichki tarmoqda autentifikatsiya sessiyalarini relay qilish orqali domen/server ustidan imtiyoz olish xavfi.",
                "SMB Signing (`RequireSecuritySignature=True`), LDAP Signing va Channel Binding (EPA) siyosatlarini majburiy yoqing.".to_string(),
                format!("  [CHAIN] {}: [AD/SMB Exposure Chain] SMB Signing + {} zanjiri tuzildi!", host, ad_ev),
            );
        }

        if g.has_web {
            if let Some(pf) = g
                .proto_debug
                .iter()
                .find(|p| !g.data_stores.iter().any(|d| d.title == p.title))
            {
                push_chain(
                    &mut chains,
                    &mut seen_titles,
                    format!(
                        "[{}] Exposed Legacy Protocol / Debug Trace + Web Surface -> Infrastructure Exposure Chain",
                        host
                    ),
                    "High",
                    8.2,
                    vec![
                        format!("Host: {}", host),
                        "Public Web Service".to_string(),
                        pf.title.clone(),
                    ],
                    format!(
                        "'{}' xostida ommaviy veb-xizmat bilan birga ochiq tarmoq protokoli yoki batafsil debug ma'lumoti ({}) aniqlandi.",
                        host, pf.title
                    ),
                    "Tizim ichki yo'llari va tarmoq xizmatlari orqali yonlama harakatlanish xavfi.",
                    "Production serverda DEBUG rejimini o'chiring va FTP/SMB portlarini tashqi interfeysdan yoping.".to_string(),
                    format!("  [CHAIN] {}: Protocol/Debug + Web Surface zanjiri tuzildi!", host),
                );
            }
        }
    }

    // 5. Project-Global Correlation Rules (Cloudflare Origin, CNAME, SourceMap, Infra, CI/CD, AI/MCP, SAST->DAST)
    let cdn_tokens = [
        "cloudflare",
        "cloudfront",
        "akamai",
        "fastly",
        "imperva",
        "incapsula",
        "sucuri",
        "ddos-guard",
        "servicepipe",
        "stormwall",
        "variti",
        "gcore",
        "qrator",
        "external-parking",
    ];
    let mut direct_non_cf_hosts: HashSet<String> = HashSet::new();
    for sv in http_svcs {
        let sc = j_i64(sv, "status_code");
        let srv = j_str(sv, "server");
        if sc == 200 && !srv.trim().is_empty() {
            let combined = format!(
                "{} {} {}",
                srv,
                j_str(sv, "waf"),
                j_str(sv, "headers_json")
            )
            .to_ascii_lowercase();
            if !combined.contains("cloudflare") {
                let sv_h = extract_url_hostname(&j_str(sv, "url"));
                if !sv_h.is_empty() {
                    direct_non_cf_hosts.insert(sv_h);
                }
            }
        }
    }

    let mut cf_hosts: Vec<String> = domains
        .iter()
        .filter_map(|d| {
            let dom = j_str(d, "domain");
            let dom_l = dom.trim().to_ascii_lowercase();
            let cdn_l = j_str(d, "cdn_waf").to_ascii_lowercase();
            if !dom_l.is_empty()
                && cdn_l.contains("cloudflare")
                && !direct_non_cf_hosts.contains(&dom_l)
            {
                Some(dom)
            } else {
                None
            }
        })
        .collect();
    cf_hosts.sort_by(|a, b| {
        let pa = if a.to_ascii_lowercase() == pt_host { 0usize } else { 1usize };
        let pb = if b.to_ascii_lowercase() == pt_host { 0usize } else { 1usize };
        pa.cmp(&pb).then_with(|| a.len().cmp(&b.len())).then_with(|| a.cmp(b))
    });

    let mut prim_own_ips: HashSet<String> = HashSet::new();
    let www_pt = format!("www.{}", pt_host);
    if !pt_host.is_empty() {
        for d in domains {
            let dn_l = j_str(d, "domain").trim().to_ascii_lowercase();
            if dn_l == pt_host || dn_l == www_pt {
                let dip = j_str(d, "ip").trim().to_string();
                if !dip.is_empty() {
                    prim_own_ips.insert(dip);
                }
                if let Some(rec_obj) = j_nested_obj(d, "records_json", "records") {
                    if let Some(a_arr) = rec_obj.get("A").and_then(|v| v.as_arr()) {
                        for av in a_arr {
                            if let Some(aip) = av.as_str() {
                                let at = aip.trim();
                                if !at.is_empty() {
                                    prim_own_ips.insert(at.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut ext_redir_hosts: HashSet<String> = HashSet::new();
    for sv in http_svcs {
        let tl = j_str(sv, "title").to_ascii_lowercase();
        if (tl.starts_with("redirect (") || tl.starts_with("external redirect"))
            && [
                "outlook.com",
                "office.com",
                "google.com",
                "yandex.",
                "mail.ru",
                "zoho.",
            ]
            .iter()
            .any(|tp| tl.contains(tp))
        {
            let sh = extract_url_hostname(&j_str(sv, "url"));
            if !sh.is_empty() {
                ext_redir_hosts.insert(sh);
            }
        }
    }

    let non_origin_prefixes = [
        "autodiscover.",
        "mail.",
        "mx.",
        "smtp.",
        "imap.",
        "pop.",
        "pop3.",
        "ns1.",
        "ns2.",
        "ns3.",
        "ns.",
        "_dmarc.",
        "vpn.",
        "ftp.",
        "cpanel.",
        "webmail.",
    ];
    let saas_cname_tokens = [
        ".outlook.com",
        ".office.com",
        ".google.com",
        ".googlehosted.com",
        ".yandex.",
        ".mail.ru",
        ".zoho.",
        ".sendgrid.net",
    ];
    let generic_titles = [
        "redirect (",
        "external redirect",
        "meta-refresh",
        "403 forbidden",
        "404 not found",
        "welcome to nginx",
        "apache2",
        "attention required",
        "just a moment",
        "loading",
        "minio console",
        "argo cd",
        "grafana",
        "kibana",
        "zabbix",
        "jenkins",
        "phpmyadmin",
        "odoo",
    ];

    let cf_primary = cf_hosts
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let www_cf_primary = format!("www.{}", cf_primary);
    let mut cf_app_titles: HashSet<String> = HashSet::new();
    let mut ip_app_titles: HashMap<String, HashSet<String>> = HashMap::new();
    for sv in http_svcs {
        let sv_h = extract_url_hostname(&j_str(sv, "url"));
        let sv_t = j_str(sv, "title").trim().to_ascii_lowercase();
        if sv_t.chars().count() < 6 || generic_titles.iter().any(|gt| sv_t.contains(gt)) {
            continue;
        }
        if !cf_primary.is_empty() && (sv_h == cf_primary || sv_h == www_cf_primary) {
            cf_app_titles.insert(sv_t.clone());
        }
        for d_it in domains {
            if j_str(d_it, "domain").trim().to_ascii_lowercase() == sv_h {
                let dip = j_str(d_it, "ip").trim().to_string();
                if !dip.is_empty() {
                    ip_app_titles.entry(dip).or_default().insert(sv_t.clone());
                }
            }
        }
    }

    let mut confirmed_origins: Vec<String> = Vec::new();
    let mut seen_orig_ips: HashSet<String> = HashSet::new();
    for (f_or, _) in &active_findings {
        let ftl = f_or.title.to_ascii_lowercase();
        let fcat = f_or.category.to_ascii_lowercase();
        if ftl.contains("direct origin server ip confirmed")
            || ftl.contains("origin ip favicon match")
            || fcat.contains("origin ip exposure")
        {
            let asset_or = f_or.asset.trim();
            if asset_or.is_empty() {
                continue;
            }
            let asset_ip = if starts_with_http_scheme(asset_or) {
                extract_url_hostname(asset_or)
            } else {
                let tok0 = asset_or.split_whitespace().next().unwrap_or("");
                let raw_tok = if let Some(v6_in) = tok0.strip_prefix('[') {
                    v6_in.split_once(']').map(|(v6, _)| v6).unwrap_or(v6_in)
                } else if tok0.matches(':').count() == 1 {
                    tok0.split(':').next().unwrap_or("")
                } else {
                    tok0
                };
                raw_tok.to_ascii_lowercase()
            };
            if !asset_ip.is_empty() && prim_own_ips.contains(&asset_ip) {
                continue;
            }
            if !confirmed_origins.iter().any(|x| x == asset_or) {
                confirmed_origins.push(asset_or.to_string());
            }
        }
    }
    for d in domains {
        let raw_dom = j_str(d, "domain");
        let dom_n = raw_dom.trim().to_ascii_lowercase();
        let d_ip = j_str(d, "ip").trim().to_string();
        let d_cdn = j_str(d, "cdn_waf").to_ascii_lowercase();
        let d_cn = j_str(d, "cname").to_ascii_lowercase();
        let d_rec = j_str(d, "records_json").to_ascii_lowercase();
        if d_ip.is_empty()
            || seen_orig_ips.contains(&d_ip)
            || prim_own_ips.contains(&d_ip)
            || parking_hosts.contains(&dom_n)
            || ext_redir_hosts.contains(&dom_n)
        {
            continue;
        }
        if non_origin_prefixes.iter().any(|p| dom_n.starts_with(p))
            || saas_cname_tokens
                .iter()
                .any(|sc| d_cn.contains(sc) || d_rec.contains(sc))
        {
            continue;
        }
        if cdn_tokens
            .iter()
            .any(|ct| d_cdn.contains(ct) || d_rec.contains(ct))
            || (d_rec.contains("amazon.com") && d_cn.contains("cloudfront"))
        {
            continue;
        }
        if !cf_app_titles.is_empty() {
            let shares_title = ip_app_titles
                .get(&d_ip)
                .map(|set_t| set_t.iter().any(|t| cf_app_titles.contains(t)))
                .unwrap_or(false);
            if shares_title {
                seen_orig_ips.insert(d_ip.clone());
                confirmed_origins.push(format!("{} ({})", raw_dom, d_ip));
            }
        }
    }

    let cf_primary_hosts: Vec<&String> = cf_hosts
        .iter()
        .filter(|ch| {
            let chl = ch.to_ascii_lowercase();
            !pt_host.is_empty() && (chl == pt_host || chl == www_pt)
        })
        .collect();
    if !cf_primary_hosts.is_empty() && !confirmed_origins.is_empty() {
        let w_cf_host = cf_primary_hosts[0];
        let top_or = confirmed_origins[..confirmed_origins.len().min(3)].join(", ");
        push_chain(
            &mut chains,
            &mut seen_titles,
            format!(
                "[{}] Cloudflare WAF Frontend + Exposed Direct Origin IP -> WAF Bypass",
                w_cf_host
            ),
            "High",
            8.8,
            vec![
                format!("WAF Host: {}", w_cf_host),
                format!("Direct Origin: {}", top_or),
                "Origin Direct HTTP Access".to_string(),
            ],
            "Asosiy domen Cloudflare ortida bo'lsa-da, tasdiqlangan Origin IP manzil to'g'ridan-to'g'ri HTTP/HTTPS ulanish uchun ochiq qolgan.".to_string(),
            "WAF qoidalarini Host sarlavhasi orqali to'g'ridan-to'g'ri Origin IP ga so'rov yuborib aylanib o'tish.",
            "Origin serverda faqat Cloudflare IP diapazonlaridan keluvchi 80/443 ulanishlarga ruxsat bering.".to_string(),
            String::new(),
        );
    }

    if !http_svcs.is_empty() {
        if let Some((cf0, _)) = active_findings.iter().find(|(f, _)| {
            !is_low_qod_or_passive_unverified(f) && {
                let tl = f.title.to_ascii_lowercase();
                tl.contains("dangling dns cname") || tl.contains("unclaimed cloud cname")
            }
        }) {
            let ex_h = extract_asset_host(&cf0.asset, &known_hosts, &sorted_known, &ip_to_host);
            let c_host = if !ex_h.is_empty() { ex_h } else { cf0.asset.clone() };
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[{}] Dangling Cloud CNAME + Parent Domain Origin Trust -> Subdomain Trust Risk",
                    c_host
                ),
                "High",
                8.6,
                vec![
                    format!("Subdomain: {}", c_host),
                    cf0.title.clone(),
                    format!("Parent Web Surface ({} active services)", http_svcs.len()),
                ],
                format!(
                    "'{}' subdomenidagi uzilgan CNAME yozuvi asosiy domen cookie va CORS ishonch doirasiga ta'sir ko'rsatishi mumkin.",
                    c_host
                ),
                "Subdomen ishonch chegarasining buzilishi va sessiya xavfsizligiga ta'sir.",
                "DNS zonasidan barcha foydalanilmayotgan CNAME yozuvlarini olib tashlang va `__Host-` cookie prefiksidan foydalaning.".to_string(),
                String::new(),
            );
        }
    }

    let all_api_eps: Vec<String> = endpoints
        .iter()
        .filter_map(|e| {
            let cat = j_str(e, "category");
            let u_s = j_str(e, "url");
            if matches!(cat.as_str(), "api_endpoint" | "high_value_endpoint") && !is_vendor_js_asset(&u_s) {
                Some(u_s)
            } else {
                None
            }
        })
        .collect();

    let extract_origin_strict = |raw_u: &str| -> String {
        let low = raw_u.trim().to_ascii_lowercase();
        if let Some((sch, rest)) = low.split_once("://") {
            let auth = rest.split('/').next().unwrap_or(rest).split('?').next().unwrap_or(rest).split('#').next().unwrap_or(rest);
            if !auth.is_empty() {
                if auth.contains(':') || auth.ends_with(']') {
                    return format!("{}://{}", sch, auth);
                }
                let def_p = if sch == "http" { "80" } else { "443" };
                return format!("{}://{}:{}", sch, auth, def_p);
            }
        }
        String::new()
    };

    if !all_api_eps.is_empty() {
        for (sf0, _) in &active_findings {
            if is_low_qod_or_passive_unverified(sf0)
                || !sf0.title.to_ascii_lowercase().contains("exposed javascript sourcemap")
                || is_vendor_js_asset(&sf0.asset)
            {
                continue;
            }
            let sf_orig = extract_origin_strict(&sf0.asset);
            if sf_orig.is_empty() {
                continue;
            }
            if let Some(same_orig_ep) = all_api_eps.iter().find(|ep| extract_origin_strict(ep) == sf_orig) {
                push_chain(
                    &mut chains,
                    &mut seen_titles,
                    format!(
                        "[SourceMap->API] {} + Reconstructed API Surface -> White-Box Assisted Exposure",
                        sf0.title
                    ),
                    "High",
                    8.5,
                    vec![
                        format!("SourceMap: {}", sf0.asset),
                        "Reconstructed TypeScript/JSX Source".to_string(),
                        format!("API Target: {}", same_orig_ep),
                    ],
                    "Production serverda ochiq qolgan SourceMap (.js.map) orqali tiklangan asl manba kodi shu origin'dagi ichki API marshrutlari va parametrlarini to'liq ochib bermoqda.".to_string(),
                    "Yashirin biznes-mantiq va API endpointlarning tahlil qilinishi.",
                    "Build jarayonida `productionSourceMap: false` o'rnating va `*.map` fayllariga tashqi kirishni yoping.".to_string(),
                    String::new(),
                );
                break;
            }
        }
    }

    if let Some((ic0, _)) = active_findings.iter().find(|(f, _)| {
        if is_low_qod_or_passive_unverified(f) {
            return false;
        }
        let tl = f.title.to_ascii_lowercase();
        [
            "docker daemon",
            "docker registry v2",
            "kubelet",
            "actuator environment",
            "ignition debug",
            "prometheus node exporter",
            "jdwp",
            "fastcgi",
            "java rmi",
        ]
        .iter()
        .any(|k| tl.contains(k))
    }) {
        let ex_h = extract_asset_host(&ic0.asset, &known_hosts, &sorted_known, &ip_to_host);
        let ic_h = if !ex_h.is_empty() { ex_h } else { pt_host.clone() };
        let is_crit = ic0.severity == "Critical";
        let rem = if ic0.remediation.is_empty() {
            "Boshqaruv va diagnostika portlarini tashqi tarmoqdan Firewall orqali yoping.".to_string()
        } else {
            ic0.remediation.clone()
        };
        push_chain(
            &mut chains,
            &mut seen_titles,
            format!(
                "[{}] Unauthenticated Control/Telemetry Interface + Public Surface -> Infrastructure Exposure",
                ic_h
            ),
            if is_crit { "Critical" } else { "High" },
            if is_crit { 9.5 } else { 8.4 },
            vec![
                format!("Host: {}", ic_h),
                ic0.title.clone(),
                format!("Endpoint: {}", ic0.asset),
            ],
            "Tashqi tarmoqqa ochiq qoldirilgan konteyner, orkestrator, RPC/debagger yoki diagnostika interfeysi tizim konfiguratsiyasini oshkor qilmoqda.".to_string(),
            "Muhit o'zgaruvchilari, tokenlar yoki konteyner boshqaruvi ustidan ruxsatsiz amallar xavfi.",
            rem,
            String::new(),
        );
    }

    let cicd_first = active_findings.iter().map(|(f, _)| f).find(|f| {
        !is_low_qod_or_passive_unverified(f)
            && (matches!(f.agent.as_str(), "DEADHAND-CICD" | "Agent-2 (CICD-Auditor)")
                || f.category.to_ascii_lowercase().contains("ci/cd"))
    });
    let iac_sca_first = active_findings.iter().map(|(f, _)| f).find(|f| {
        !is_low_qod_or_passive_unverified(f)
            && (matches!(
                f.agent.as_str(),
                "DEADHAND-IaC" | "DEADHAND-SCA" | "Agent-2 (IaC-Auditor)" | "Agent-2 (SCA-Engine)"
            ) || {
                let cl = f.category.to_ascii_lowercase();
                cl.contains("iac") || cl.contains("container") || cl.contains("sca")
            })
    });
    if let (Some(cf0), Some(isf0)) = (cicd_first, iac_sca_first) {
        let is_crit = cf0.severity == "Critical" || isf0.severity == "Critical";
        let rem = format!("{} {}", cf0.remediation, isf0.remediation)
            .trim()
            .to_string();
        push_chain(
            &mut chains,
            &mut seen_titles,
            format!(
                "[CI/CD->Infra] {} + {} -> Supply-Chain & Deployment Risk",
                cf0.title, isf0.title
            ),
            if is_crit { "Critical" } else { "High" },
            9.2,
            vec![
                format!("Pipeline: {}", cf0.asset),
                cf0.title.clone(),
                isf0.title.clone(),
            ],
            "CI/CD quvuridagi zaiflik hamda konteyner/paket infratuzilmasidagi xatolik birgalikda dasturiy ta'minot zanjiri (Supply-Chain) xavfini yuzaga keltiradi.".to_string(),
            "Build muhiti va deploy qilinadigan konteyner obrazlarining yaxlitligi buzilishi.",
            rem,
            String::new(),
        );
    }

    let ai_first = active_findings.iter().map(|(f, _)| f).find(|f| {
        !is_low_qod_or_passive_unverified(f)
            && !is_google_browser_key_advisory(f)
            && (matches!(f.agent.as_str(), "DEADHAND-AI-Security" | "Agent-2 (AI-Posture)") || {
                let cl = f.category.to_ascii_lowercase();
                cl.contains("ai /")
                    || has_ascii_word(&cl, b"llm")
                    || has_ascii_word(&cl, b"mcp")
                    || has_ascii_word(&cl, b"rag")
            })
    });
    if let Some(af0) = ai_first {
        if !all_api_eps.is_empty() || iac_sca_first.is_some() {
            let rhs_lbl = match iac_sca_first {
                Some(isf) => isf.title.clone(),
                None => format!("API Surface ({})", all_api_eps[0]),
            };
            let rem = if af0.remediation.is_empty() {
                "AI/MCP endpointlarida OAuth 2.1 / mTLS autentifikatsiyasini majburiy qiling."
                    .to_string()
            } else {
                af0.remediation.clone()
            };
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[AI/MCP->Data] {} + {} -> Agentic RAG & Model Exposure Chain",
                    af0.title, rhs_lbl
                ),
                "Critical",
                9.6,
                vec![
                    format!("AI Surface: {}", af0.asset),
                    af0.title.clone(),
                    rhs_lbl,
                ],
                "Autentifikatsiyasiz AI/LLM, RAG vektor ombori yoki MCP vositalar serveri ichki API va korporativ ma'lumotlarga vositachi bo'lib xizmat qilmoqda.".to_string(),
                "Korporativ RAG hujjatlarining sizib chiqishi yoki AI agent vositalari (`tools/list`) orqali ichki resurslarga murojaat.",
                rem,
                String::new(),
            );
        }
    }

    if let Some(sf) = sast_sinks.first() {
        if !all_api_eps.is_empty() {
            let rem = if sf.remediation.is_empty() {
                "Parametrlangan so'rovlar va xavfsiz API chaqiruvlaridan foydalaning.".to_string()
            } else {
                sf.remediation.clone()
            };
            push_chain(
                &mut chains,
                &mut seen_titles,
                format!(
                    "[SAST->DAST] {} + Reachable API Surface -> High-Impact Code Path",
                    sf.title
                ),
                if sf.severity == "Critical" { "Critical" } else { "High" },
                9.0,
                vec![
                    format!("Code Sink: {}", sf.asset),
                    sf.title.clone(),
                    format!("Reachable Route: {}", all_api_eps[0]),
                ],
                "Manba kodida (yoki tiklangan SourceMap ichida) topilgan xavfli funksiya hamda ochiq API endpoint birgalikda real ekspluatatsiya yo'lini ko'rsatmoqda.".to_string(),
                "Backend server yoki ma'lumotlar bazasi ustidan ruxsatsiz amallar bajarilishi.",
                rem,
                String::new(),
            );
        }
    }

    // 5b. Full-Spectrum 8-Node Cross-Layer Sieve Synthesis & EPS (0..100)
    // Canonical order: ExternalSurface -> NetworkService -> HostOS -> ContainerImage -> K8sWorkload -> CloudIAM -> ApiEndpoint -> SourceCodeSink
    let mut layer_hits: [Option<&FindingRow>; 8] = [None, None, None, None, None, None, None, None];
    let mut max_proj_cvss = 0.0f64;
    let mut any_kev = false;
    let mut max_epss = 0.0f64;

    if !http_svcs.is_empty() || !confirmed_origins.is_empty() {
        for (f, _) in &active_findings {
            if !is_low_qod_or_passive_unverified(f) {
                let cl = f.category.to_ascii_lowercase();
                let tl = f.title.to_ascii_lowercase();
                if cl.contains("waf bypass")
                    || cl.contains("origin")
                    || tl.contains("waf-bypass")
                    || tl.contains("subdomain")
                    || starts_with_http_scheme(&f.asset)
                {
                    if layer_hits[0].is_none() {
                        layer_hits[0] = Some(f);
                    }
                }
            }
        }
    }

    for (f, _) in &active_findings {
        if is_low_qod_or_passive_unverified(f) {
            continue;
        }
        if f.cvss_score > max_proj_cvss {
            max_proj_cvss = f.cvss_score;
        }
        if f.title.contains("[KEV")
            || f.title.contains("CISA KEV")
            || f.title.contains("[CISA-KEV")
            || f.evidence.contains("[CISA-KEV")
            || f.evidence.contains("CISA KEV")
            || f.evidence.contains("[KEV]")
        {
            any_kev = true;
        }
        if let Some(ep_v) = extract_epss_pct(&f.evidence) {
            if ep_v > max_epss {
                max_epss = ep_v;
            }
        }
        let al = f.asset.to_ascii_lowercase();
        let cl = f.category.to_ascii_lowercase();
        let tl = f.title.to_ascii_lowercase();
        let ag = f.agent.as_str();
        let cwe_u = f.cwe.to_ascii_uppercase();

        if (ag == "DEADHAND-SAST"
            || cl.contains("(sast)")
            || tl.contains("[reachable in code]")
            || (ag == "DEADHAND-SCA" && f.evidence.to_ascii_lowercase().contains("reachable")))
            && layer_hits[7].is_none()
        {
            layer_hits[7] = Some(f);
        } else if (matches!(cwe_u.as_str(), "CWE-639" | "CWE-285" | "CWE-915")
            || has_bola_bfla_idor_word(&cl)
            || cl.contains("bopla")
            || cl.contains("graphql")
            || cl.contains("grpc"))
            && layer_hits[6].is_none()
        {
            layer_hits[6] = Some(f);
        } else if (al.starts_with("arn:aws:")
            || al.starts_with("gs://")
            || al.starts_with("projects/")
            || al.starts_with("/subscriptions/")
            || al.starts_with("cloudflare://")
            || cl.contains("cloud cspm")
            || cl.contains("iam privilege"))
            && layer_hits[5].is_none()
        {
            layer_hits[5] = Some(f);
        } else if (cl.contains("kubernetes")
            || has_ascii_word(&tl, b"k8s")
            || (has_ascii_word(&tl, b"pod") && (cl.contains("container") || cl.contains("iac") || tl.contains("kubernetes")))
            || tl.contains("clusterrole"))
            && layer_hits[4].is_none()
        {
            layer_hits[4] = Some(f);
        } else if (al.starts_with("oci://")
            || al.starts_with("oci-registry://")
            || cl.contains("container"))
            && layer_hits[3].is_none()
        {
            layer_hits[3] = Some(f);
        } else if (al.starts_with("fleet-agent://")
            || al.starts_with("winrm")
            || al.starts_with("ssh://")
            || al.starts_with("smb://")
            || cl.contains("3rd-party software")
            || cl.contains("windows msrc")
            || cl.contains("authenticated package")
            || cl.contains("cis "))
            && layer_hits[2].is_none()
        {
            layer_hits[2] = Some(f);
        } else if (ag == "DEADHAND-Protocol"
            || ag == "DEADHAND-Network"
            || cl.contains("protocol")
            || cl.contains("socket")
            || cl.contains("tls"))
            && layer_hits[1].is_none()
        {
            layer_hits[1] = Some(f);
        } else if layer_hits[0].is_none() {
            layer_hits[0] = Some(f);
        }
    }

    const LAYER_NAMES: [&str; 8] = [
        "ExternalSurface",
        "NetworkService",
        "HostOS",
        "ContainerImage",
        "K8sWorkload",
        "CloudIAM",
        "ApiEndpoint",
        "SourceCodeSink",
    ];
    let mut active_layer_names: Vec<&str> = Vec::new();
    let mut cross_nodes: Vec<String> = Vec::new();
    let mut cross_rems: Vec<String> = Vec::new();
    for idx in 0..8 {
        if let Some(fh) = layer_hits[idx] {
            active_layer_names.push(LAYER_NAMES[idx]);
            cross_nodes.push(format!("{}: {} ({})", LAYER_NAMES[idx], fh.title, fh.asset));
            if !fh.remediation.is_empty() && cross_rems.len() < 4 {
                cross_rems.push(fh.remediation.clone());
            }
        }
    }

    let (proj_eps_score, proj_eps_tier) = compute_exposure_priority_score_eps(
        layer_hits[0].is_some() || layer_hits[1].is_some() || !http_svcs.is_empty(),
        any_kev,
        max_epss,
        layer_hits[6].is_some(),
        layer_hits[2].is_some() || layer_hits[4].is_some() || layer_hits[5].is_some(),
        layer_hits[7].is_some(),
        active_layer_names.len(),
        max_proj_cvss,
    );

    if active_layer_names.len() >= 3 {
        let path_lbl = active_layer_names.join(" -> ");
        let chain_cvss = (max_proj_cvss.max(8.5) + 0.4).min(10.0);
        push_chain(
            &mut chains,
            &mut seen_titles,
            format!(
                "[Full-Spectrum {}-Layer Graph | EPS={:.1} {}] {}",
                active_layer_names.len(),
                proj_eps_score,
                proj_eps_tier,
                path_lbl
            ),
            if proj_eps_score >= 80.0 || chain_cvss >= 9.0 {
                "Critical"
            } else {
                "High"
            },
            chain_cvss,
            cross_nodes,
            format!(
                "Yagona Elak (Full-Spectrum Sieve) tahlili {} ta qavatni ({}) uzviy bog'lovchi tasdiqlangan ekspozitsiya zanjirini aniqladi (EPS={:.1}/100, {}).",
                active_layer_names.len(),
                path_lbl,
                proj_eps_score,
                proj_eps_tier
            ),
            "Tashqi perimetrdan API, konteyner/bulut IAM va manba kodigacha bo'lgan ko'p qavatli ruxsatsiz kirish xavfi.",
            if cross_rems.is_empty() {
                "Zanjirdagi barcha chokepoint tugunlarda RBAC, tarmoq segmentatsiyasi va patchlarni qo'llang.".to_string()
            } else {
                cross_rems.join(" | ")
            },
            String::new(),
        );
    }

    // 6. Serialize Response JSON
    let mut out = String::with_capacity(
        triage_updates
            .len()
            .saturating_mul(96)
            .saturating_add(chains.len().saturating_mul(420))
            .saturating_add(128),
    );
    out.push_str("{\"abi\":1000,\"verified_count\":");
    out.push_str(&verified_count.to_string());
    out.push_str(",\"manual_count\":");
    out.push_str(&manual_count.to_string());
    out.push_str(",\"eps_score\":");
    out.push_str(&format!("{:.1}", proj_eps_score));
    out.push_str(",\"eps_priority\":\"");
    out.push_str(proj_eps_tier);
    out.push_str("\",\"active_sieve_layers\":[");
    for (li, ln) in active_layer_names.iter().enumerate() {
        if li > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(ln);
        out.push('"');
    }
    out.push_str("],\"triage_updates\":[");
    for (idx, tu) in triage_updates.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        out.push_str(&tu.id.to_string());
        out.push_str(",\"triage_status\":\"");
        out.push_str(tu.triage_status);
        out.push('"');
        if let Some(ref cf) = tu.confidence {
            out.push_str(",\"confidence\":\"");
            out.push_str(&json_esc(cf));
            out.push('"');
        }
        if let Some(qs) = tu.qod_score {
            out.push_str(",\"qod_score\":");
            out.push_str(&qs.to_string());
        }
        out.push('}');
    }
    out.push_str("],\"chains\":[");
    for (idx, ch) in chains.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"chain_title\":\"");
        out.push_str(&json_esc(&ch.chain_title));
        out.push_str("\",\"severity\":\"");
        out.push_str(&json_esc(&ch.severity));
        out.push_str("\",\"cvss_score\":");
        out.push_str(&format!("{:.1}", ch.cvss_score));
        out.push_str(",\"nodes\":[");
        for (ni, nd) in ch.nodes.iter().enumerate() {
            if ni > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&json_esc(nd));
            out.push('"');
        }
        out.push_str("],\"attack_scenario\":\"");
        out.push_str(&json_esc(&ch.attack_scenario));
        out.push_str("\",\"impact\":\"");
        out.push_str(&json_esc(&ch.impact));
        out.push_str("\",\"remediation\":\"");
        out.push_str(&json_esc(&ch.remediation));
        out.push_str("\",\"log_msg\":\"");
        out.push_str(&json_esc(&ch.log_msg));
        out.push_str("\"}");
    }
    out.push_str("]}");
    out
}
