// DEADHAND Rust Declarative CIS Level-1/2 & DISA STIG Compliance Benchmark DSL Evaluator (ABI v1000)
// SPDX-License-Identifier: MIT
// Pure-std memory-safe evaluator supporting 8 typed configuration operators (0 .unwrap()/.expect()):
//   kv_eq, kv_ne, kv_in_set, kv_int_ge, kv_int_le, octal_perm_max, line_present, line_absent

use std::collections::HashMap;

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

fn j_esc_dsl(raw: &str) -> String {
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

fn j_str_arr_dsl(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, it) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&j_esc_dsl(it));
        out.push('"');
    }
    out.push(']');
    out
}

fn dsl_get<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    for (k, v) in obj {
        if k == key {
            return Some(v);
        }
    }
    None
}

fn dsl_str(v: Option<&JsonVal>) -> String {
    match v {
        Some(JsonVal::Str(s)) => s.trim().to_string(),
        Some(JsonVal::Bool(b)) => {
            if *b {
                String::from("true")
            } else {
                String::from("false")
            }
        }
        _ => String::new(),
    }
}

fn dsl_str_vec(v: Option<&JsonVal>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(JsonVal::Arr(arr)) = v {
        for item in arr {
            let s = dsl_str(Some(item));
            if !s.is_empty() {
                out.push(s);
            }
        }
    }
    out
}

fn parse_octal_u32(raw: &str) -> Option<u32> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        s = rest;
    }
    if s.is_empty() || s.len() > 7 || !s.chars().all(|c| ('0'..='7').contains(&c)) {
        return None;
    }
    u32::from_str_radix(s, 8).ok().map(|m| m & 0o7777)
}

fn parse_int_or_hex_i64(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i64::from_str_radix(hex_s, 16).ok();
    }
    t.parse::<i64>().ok()
}

fn strip_inline_unquoted_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if b == b'\\' && (in_sq || in_dq) {
            esc = true;
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if b == b'#' && !in_sq && !in_dq && idx > 0 && bytes[idx - 1].is_ascii_whitespace() {
            return raw[..idx].trim_end();
        }
    }
    raw
}

fn parse_config_lines_and_kv(raw_text: &str) -> (Vec<String>, HashMap<String, String>) {
    let mut active_lines: Vec<String> = Vec::new();
    let mut extracted_kv: HashMap<String, String> = HashMap::new();

    for raw_ln in raw_text.lines() {
        let trimmed = strip_inline_unquoted_comment(raw_ln.trim());
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
            || (trimmed.starts_with('!') && trimmed.len() <= 2)
        {
            continue;
        }
        let cleaned = trimmed.trim_end_matches(';').trim();
        let low_line = cleaned
            .split_whitespace()
            .collect::<Vec<&str>>()
            .join(" ")
            .to_ascii_lowercase();
        if !low_line.is_empty() {
            active_lines.push(low_line);
        }

        let kv_src = if cleaned
            .as_bytes()
            .get(..4)
            .map(|p| p.eq_ignore_ascii_case(b"set "))
            .unwrap_or(false)
        {
            cleaned.get(4..).unwrap_or("").trim_start()
        } else {
            cleaned
        };

        if let Some((k_raw, v_raw)) = kv_src
            .split_once('=')
            .filter(|(kr, _)| !kr.trim().contains(char::is_whitespace))
        {
            let k = k_raw.trim().to_ascii_lowercase();
            let v = v_raw.trim().trim_matches('"').trim_matches('\'').to_string();
            if !k.is_empty() && !v.is_empty() {
                extracted_kv.insert(k, v);
            }
        } else if let Some((k_raw, v_raw)) = kv_src
            .split_once(':')
            .filter(|(kr, _)| !kr.trim().contains(char::is_whitespace))
        {
            let k = k_raw.trim().to_ascii_lowercase();
            let v = v_raw.trim().trim_matches('"').trim_matches('\'').to_string();
            if !k.is_empty() && !v.is_empty() {
                extracted_kv.insert(k, v);
            }
        } else {
            let mut parts = kv_src.splitn(2, char::is_whitespace);
            if let (Some(k_tok), Some(v_tok)) = (parts.next(), parts.next()) {
                let k = k_tok.trim().to_ascii_lowercase();
                let v = v_tok.trim().trim_matches('"').trim_matches('\'').to_string();
                if !k.is_empty() && !v.is_empty() && k != "no" && k != "undo" && k != "unset" && k != "set" {
                    extracted_kv.entry(k).or_insert(v);
                }
            }
        }
    }
    (active_lines, extracted_kv)
}

fn is_cis_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn line_matches_non_negated(
    active_lines: &[String],
    needle_low: &str,
    enforce_strict_tail: bool,
) -> bool {
    if needle_low.is_empty() {
        return false;
    }
    let nb = needle_low.as_bytes();
    let needle_ends_word = is_cis_word_byte(*nb.last().unwrap_or(&b' '));
    let needle_is_neg = needle_low.starts_with("no ")
        || needle_low.starts_with("undo ")
        || needle_low.starts_with("unset ");
    let is_multiword_cli = needle_low.contains(' ');
    for ln in active_lines {
        if !needle_is_neg && (ln.starts_with("no ") || ln.starts_with("undo ") || ln.starts_with("unset ")) {
            continue;
        }
        if ln == needle_low {
            return true;
        }
        let lb = ln.as_bytes();
        let mut search_from = 0usize;
        while let Some(rel) = ln.get(search_from..).and_then(|s| s.find(needle_low)) {
            let pos = search_from + rel;
            let end_pos = pos + nb.len();
            let left_ok = pos == 0 || !is_cis_word_byte(lb[pos - 1]);
            let right_ok = !needle_ends_word || end_pos >= lb.len() || !is_cis_word_byte(lb[end_pos]);
            if left_ok && right_ok {
                let tail = ln[end_pos..].trim().trim_end_matches(';').trim();
                let has_insecure_override = enforce_strict_tail
                    && is_multiword_cli
                    && pos == 0
                    && !tail.is_empty()
                    && tail.split_whitespace().any(|tok| {
                        matches!(
                            tok,
                            "telnet" | "rlogin" | "all" | "none" | "off" | "false" | "disable" | "disabled"
                        )
                    });
                if !has_insecure_override {
                    return true;
                }
            }
            search_from = pos + 1;
            while search_from < ln.len() && !ln.is_char_boundary(search_from) {
                search_from += 1;
            }
        }
    }
    false
}

enum EvalOutcome {
    Pass,
    Fail(String, String),
    NotApplicable,
}

fn evaluate_single_control(
    ctrl_obj: &[(String, JsonVal)],
    kv_map: &HashMap<String, String>,
    active_lines: &[String],
    strict_missing_as_fail: bool,
) -> EvalOutcome {
    let op = dsl_str(dsl_get(ctrl_obj, "operator")).to_ascii_lowercase();
    let key = dsl_str(dsl_get(ctrl_obj, "key"));
    let key_low = key.to_ascii_lowercase();
    let expected = dsl_str(dsl_get(ctrl_obj, "expected"));

    match op.as_str() {
        "kv_eq" => {
            let Some(actual) = kv_map.get(&key_low) else {
                return if strict_missing_as_fail {
                    EvalOutcome::Fail(String::from("<missing>"), format!("{} == {}", key, expected))
                } else {
                    EvalOutcome::NotApplicable
                };
            };
            if actual.trim().eq_ignore_ascii_case(&expected) {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(actual.clone(), format!("{} == {}", key, expected))
            }
        }
        "kv_ne" => {
            let Some(actual) = kv_map.get(&key_low) else {
                return EvalOutcome::NotApplicable;
            };
            if !actual.trim().eq_ignore_ascii_case(&expected) {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(actual.clone(), format!("{} != {}", key, expected))
            }
        }
        "kv_in_set" => {
            let allowed = dsl_str_vec(dsl_get(ctrl_obj, "expected_set"));
            let Some(actual) = kv_map.get(&key_low) else {
                return if strict_missing_as_fail {
                    EvalOutcome::Fail(
                        String::from("<missing>"),
                        format!("{} in [{}]", key, allowed.join(", ")),
                    )
                } else {
                    EvalOutcome::NotApplicable
                };
            };
            let ok = allowed
                .iter()
                .any(|cand| cand.trim().eq_ignore_ascii_case(actual.trim()));
            if ok {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(
                    actual.clone(),
                    format!("{} in [{}]", key, allowed.join(", ")),
                )
            }
        }
        "kv_int_ge" => {
            let Some(min_v) = parse_int_or_hex_i64(&expected) else {
                return EvalOutcome::NotApplicable;
            };
            let Some(actual) = kv_map.get(&key_low) else {
                return if strict_missing_as_fail {
                    EvalOutcome::Fail(String::from("<missing>"), format!("{} >= {}", key, min_v))
                } else {
                    EvalOutcome::NotApplicable
                };
            };
            let Some(act_v) = parse_int_or_hex_i64(actual) else {
                return EvalOutcome::Fail(actual.clone(), format!("{} >= {}", key, min_v));
            };
            if act_v >= min_v {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(actual.clone(), format!("{} >= {}", key, min_v))
            }
        }
        "kv_int_le" => {
            let Some(max_v) = parse_int_or_hex_i64(&expected) else {
                return EvalOutcome::NotApplicable;
            };
            let Some(actual) = kv_map.get(&key_low) else {
                return if strict_missing_as_fail {
                    EvalOutcome::Fail(String::from("<missing>"), format!("{} <= {}", key, max_v))
                } else {
                    EvalOutcome::NotApplicable
                };
            };
            let Some(act_v) = parse_int_or_hex_i64(actual) else {
                return EvalOutcome::Fail(actual.clone(), format!("{} <= {}", key, max_v));
            };
            if act_v <= max_v {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(actual.clone(), format!("{} <= {}", key, max_v))
            }
        }
        "octal_perm_max" => {
            let Some(allowed_mask) = parse_octal_u32(&expected) else {
                return EvalOutcome::NotApplicable;
            };
            let Some(actual) = kv_map.get(&key_low) else {
                return if strict_missing_as_fail {
                    EvalOutcome::Fail(
                        String::from("<missing>"),
                        format!("chmod {:04o} {}", allowed_mask, key),
                    )
                } else {
                    EvalOutcome::NotApplicable
                };
            };
            let Some(act_mode) = parse_octal_u32(actual) else {
                return EvalOutcome::Fail(
                    actual.clone(),
                    format!("mode({})=0{:03o} mask", key, allowed_mask),
                );
            };
            if (act_mode & (!allowed_mask)) == 0 {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(
                    format!("{:04o}", act_mode),
                    format!("mode({}) subset-of {:04o}", key, allowed_mask),
                )
            }
        }
        "line_present" => {
            if active_lines.is_empty() {
                return if strict_missing_as_fail {
                    EvalOutcome::Fail(String::from("<empty_config>"), format!("present: {}", expected))
                } else {
                    EvalOutcome::NotApplicable
                };
            }
            let needle = expected.to_ascii_lowercase();
            if line_matches_non_negated(active_lines, &needle, true) {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(String::from("directive_missing"), format!("present: {}", expected))
            }
        }
        "line_absent" => {
            if active_lines.is_empty() {
                return EvalOutcome::NotApplicable;
            }
            let needle = expected.to_ascii_lowercase();
            if !line_matches_non_negated(active_lines, &needle, false) {
                EvalOutcome::Pass
            } else {
                EvalOutcome::Fail(
                    format!("found: {}", expected),
                    format!("absent: {}", expected),
                )
            }
        }
        _ => EvalOutcome::NotApplicable,
    }
}

pub fn evaluate_declarative_benchmarks_json(input_json: &str) -> String {
    let Some((root, _)) = parse_j_val(input_json.as_bytes(), 0, 0) else {
        return String::from(
            "{\"abi\":1000,\"ok\":false,\"error\":\"invalid_json\",\"evaluated_controls\":0,\"failed_items\":[]}",
        );
    };
    let JsonVal::Obj(root_obj) = root else {
        return String::from(
            "{\"abi\":1000,\"ok\":false,\"error\":\"root_not_object\",\"evaluated_controls\":0,\"failed_items\":[]}",
        );
    };

    let target_platform = dsl_str(dsl_get(&root_obj, "platform")).to_ascii_lowercase();
    let fw_filter = dsl_str(dsl_get(&root_obj, "framework")).to_ascii_uppercase();
    let max_level: u8 = dsl_str(dsl_get(&root_obj, "max_level"))
        .parse::<u8>()
        .unwrap_or(2)
        .clamp(1, 2);
    let strict_missing = dsl_str(dsl_get(&root_obj, "strict_missing")) == "true";

    let config_text = dsl_str(dsl_get(&root_obj, "config_text"));
    let (active_lines, mut kv_map) = parse_config_lines_and_kv(&config_text);

    if let Some(JsonVal::Obj(facts_obj)) = dsl_get(&root_obj, "kv_facts") {
        for (k, v) in facts_obj {
            let k_clean = k.trim().to_ascii_lowercase();
            let v_clean = dsl_str(Some(v));
            if !k_clean.is_empty() {
                kv_map.insert(k_clean, v_clean);
            }
        }
    }

    let mut total_catalog_matching = 0usize;
    let mut evaluated = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut not_applicable = 0usize;
    let mut passed_ids: Vec<String> = Vec::new();
    let mut failed_json_entries: Vec<String> = Vec::new();

    if let Some(JsonVal::Arr(ctrl_arr)) = dsl_get(&root_obj, "controls") {
        for c_val in ctrl_arr {
            let JsonVal::Obj(c_obj) = c_val else {
                continue;
            };
            let cid = dsl_str(dsl_get(c_obj, "id"));
            if cid.is_empty() {
                continue;
            }
            let c_plat = dsl_str(dsl_get(c_obj, "platform")).to_ascii_lowercase();
            if !target_platform.is_empty() && target_platform != "all" && c_plat != target_platform {
                continue;
            }
            let c_fw = dsl_str(dsl_get(c_obj, "framework")).to_ascii_uppercase();
            if !fw_filter.is_empty() && fw_filter != "ALL" && c_fw != fw_filter {
                continue;
            }
            let c_lvl: u8 = dsl_str(dsl_get(c_obj, "level")).parse::<u8>().unwrap_or(1);
            if c_lvl > max_level {
                continue;
            }
            total_catalog_matching += 1;

            match evaluate_single_control(c_obj, &kv_map, &active_lines, strict_missing) {
                EvalOutcome::Pass => {
                    evaluated += 1;
                    passed += 1;
                    passed_ids.push(cid);
                }
                EvalOutcome::Fail(actual_v, expected_expr) => {
                    evaluated += 1;
                    failed += 1;
                    let title = dsl_str(dsl_get(c_obj, "title"));
                    let sev = {
                        let s = dsl_str(dsl_get(c_obj, "severity"));
                        if s.is_empty() {
                            String::from("Medium")
                        } else {
                            s
                        }
                    };
                    let cwe = {
                        let c = dsl_str(dsl_get(c_obj, "cwe"));
                        if c.is_empty() {
                            String::from("CWE-16")
                        } else {
                            c
                        }
                    };
                    let cis_v8 = dsl_str(dsl_get(c_obj, "cis_v8"));
                    let nist = dsl_str(dsl_get(c_obj, "nist_csf_2"));
                    let pci = dsl_str(dsl_get(c_obj, "pci_dss_4"));
                    let rem = dsl_str(dsl_get(c_obj, "remediation"));
                    failed_json_entries.push(format!(
                        "{{\"id\":\"{}\",\"framework\":\"{}\",\"platform\":\"{}\",\"level\":{},\
\"severity\":\"{}\",\"title\":\"{}\",\"cwe\":\"{}\",\"cis_v8\":\"{}\",\"nist_csf_2\":\"{}\",\
\"pci_dss_4\":\"{}\",\"actual_value\":\"{}\",\"expected_expr\":\"{}\",\"remediation\":\"{}\"}}",
                        j_esc_dsl(&cid),
                        j_esc_dsl(&c_fw),
                        j_esc_dsl(&c_plat),
                        c_lvl,
                        j_esc_dsl(&sev),
                        j_esc_dsl(&title),
                        j_esc_dsl(&cwe),
                        j_esc_dsl(&cis_v8),
                        j_esc_dsl(&nist),
                        j_esc_dsl(&pci),
                        j_esc_dsl(&actual_v),
                        j_esc_dsl(&expected_expr),
                        j_esc_dsl(&rem),
                    ));
                }
                EvalOutcome::NotApplicable => {
                    not_applicable += 1;
                }
            }
        }
    }

    let pass_pct_x100: u64 = if evaluated > 0 {
        ((passed as u64) * 10000) / (evaluated as u64)
    } else {
        10000
    };
    let grade = if pass_pct_x100 >= 9000 {
        "A"
    } else if pass_pct_x100 >= 8000 {
        "B"
    } else if pass_pct_x100 >= 7000 {
        "C"
    } else if pass_pct_x100 >= 6000 {
        "D"
    } else {
        "F"
    };

    format!(
        "{{\"abi\":1000,\"ok\":true,\"platform\":\"{}\",\"max_level\":{},\"catalog_controls\":{},\
\"evaluated_controls\":{},\"passed_controls\":{},\"failed_controls\":{},\"not_applicable_controls\":{},\
\"pass_pct\":{}.{:02},\"grade\":\"{}\",\"passed_ids\":{},\"failed_items\":[{}]}}",
        j_esc_dsl(&target_platform),
        max_level,
        total_catalog_matching,
        evaluated,
        passed,
        failed,
        not_applicable,
        pass_pct_x100 / 100,
        pass_pct_x100 % 100,
        grade,
        j_str_arr_dsl(&passed_ids),
        failed_json_entries.join(","),
    )
}
