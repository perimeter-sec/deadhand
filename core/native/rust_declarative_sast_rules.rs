// DEADHAND Declarative YAML tree-sitter CST + CFG/Phi-SSA SAST Rule Executor (ABI v1000)
// SPDX-License-Identifier: MIT
// Evaluates open user-authored `sast-taint-v1` rules (`plugins/sast/*.yaml`) over genuine
// 8-grammar tree-sitter Concrete Syntax Trees, Basic-Block CFG dominator kills, and SSA
// reassignment/sanitizer kills with zero panics and zero `.unwrap()` / `.expect()` calls.

use std::collections::{HashMap, HashSet};

use crate::rust_cst_const_container_dfa::{
    build_helper_summaries_ts, eval_bool_cond, eval_int_expr, eval_str_expr,
    helper_sanitizes_cwe, is_quoted_literal_no_interp, unquote_lit, ConstFoldState,
    ContainerTaintState, HelperSummaryMap,
};
use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};
use crate::rust_sast_ast_cfg_ssa::{
    analyze_file_ast_cfg_ssa_with_path, CfgDominatorGuardKill, FileAstCfgSsaSummary,
};
use crate::rust_sast_lexer_engine::SourceLang;
use crate::rust_sast_sharp_engine::json_escape_into;

#[derive(Clone, Debug)]
pub struct DeclarativeSastRule {
    pub id: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub cvss: f64,
    pub cwe: String,
    pub owasp: String,
    pub qod: u32,
    pub languages: HashSet<String>,
    pub mode: String,
    pub callees: Vec<String>,
    pub sources: Vec<String>,
    pub param_sources: bool,
    pub sanitizers: Vec<String>,
    pub tainted_arg_indices: Vec<usize>,
    pub require_single_arg: bool,
    pub arg_must_contain_any: Vec<String>,
    pub arg_must_not_contain_any: Vec<String>,
    pub remediation: String,
}

#[derive(Clone, Debug)]
pub struct DeclarativeSastHit {
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub cvss: f64,
    pub cwe: String,
    pub owasp: String,
    pub qod: u32,
    pub file_path: String,
    pub line: usize,
    pub callee: String,
    pub snippet: String,
    pub remediation: String,
}

fn norm_lang_key(raw: &str, path: &str) -> (&'static str, SourceLang) {
    let low = raw.trim().to_ascii_lowercase();
    let p_low = path.trim().to_ascii_lowercase();
    if low == "tsx" || p_low.ends_with(".tsx") {
        return ("tsx", SourceLang::JsTs);
    }
    if low == "typescript" || low == "ts" || p_low.ends_with(".ts") {
        return ("typescript", SourceLang::JsTs);
    }
    if low == "javascript" || low == "js" || low == "jsx" || p_low.ends_with(".js") || p_low.ends_with(".jsx") {
        return ("javascript", SourceLang::JsTs);
    }
    if low == "go" || low == "golang" || p_low.ends_with(".go") {
        return ("go", SourceLang::Go);
    }
    if low == "java" || p_low.ends_with(".java") {
        return ("java", SourceLang::Java);
    }
    if low == "php" || p_low.ends_with(".php") {
        return ("php", SourceLang::Php);
    }
    if low == "csharp" || low == "cs" || low == "c#" || low == "c_sharp" || p_low.ends_with(".cs") {
        return ("csharp", SourceLang::CSharp);
    }
    if low == "rust" || low == "rs" || p_low.ends_with(".rs") {
        return ("rust", SourceLang::Rust);
    }
    if low == "kotlin" || low == "kt" || low == "kts" || p_low.ends_with(".kt") || p_low.ends_with(".kts") {
        return ("kotlin", SourceLang::Kotlin);
    }
    if low == "ruby" || low == "rb" || p_low.ends_with(".rb") {
        return ("ruby", SourceLang::Ruby);
    }
    if low == "cpp"
        || low == "c++"
        || low == "cxx"
        || low == "cc"
        || p_low.ends_with(".cpp")
        || p_low.ends_with(".cc")
        || p_low.ends_with(".cxx")
        || p_low.ends_with(".hpp")
    {
        return ("cpp", SourceLang::CCpp);
    }
    if low == "c" || p_low.ends_with(".c") || p_low.ends_with(".h") {
        return ("c", SourceLang::CCpp);
    }
    ("python", SourceLang::Python)
}

fn j_str(obj: &JsonVal, key: &str, default_val: &str) -> String {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_val.to_string())
}

fn j_str_vec(obj: &JsonVal, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = obj.get(key).and_then(|v| v.as_arr()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
        }
    }
    out
}

fn j_bool(obj: &JsonVal, key: &str, default_val: bool) -> bool {
    match obj.get(key) {
        Some(JsonVal::Bool(b)) => *b,
        Some(JsonVal::Str(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        _ => default_val,
    }
}

fn j_f64(obj: &JsonVal, key: &str, default_val: f64) -> f64 {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => s.trim().parse::<f64>().unwrap_or(default_val),
        _ => default_val,
    }
}

fn parse_rules_from_json(root: &JsonVal) -> Vec<DeclarativeSastRule> {
    let mut rules = Vec::new();
    let Some(arr) = root.get("rules").and_then(|v| v.as_arr()) else {
        return rules;
    };
    for r_val in arr {
        let id = j_str(r_val, "id", "");
        let callees = j_str_vec(r_val, "callees");
        if id.is_empty() || callees.is_empty() {
            continue;
        }
        let mut langs = HashSet::new();
        for l in j_str_vec(r_val, "languages") {
            let (canon, _) = norm_lang_key(&l, "");
            langs.insert(canon.to_string());
        }
        if langs.is_empty() {
            continue;
        }
        let mut arg_idxs = Vec::new();
        if let Some(idx_arr) = r_val.get("tainted_arg_indices").and_then(|v| v.as_arr()) {
            for iv in idx_arr {
                if let Some(s) = iv.as_str() {
                    if let Ok(n) = s.trim().parse::<usize>() {
                        if n <= 12 {
                            arg_idxs.push(n);
                        }
                    }
                }
            }
        }
        let qod_raw = j_f64(r_val, "qod", 92.0);
        let qod_clamped = if qod_raw < 80.0 {
            80
        } else if qod_raw > 100.0 {
            100
        } else {
            qod_raw as u32
        };
        rules.push(DeclarativeSastRule {
            id,
            title: j_str(r_val, "title", "Declarative tree-sitter SAST Finding"),
            category: j_str(r_val, "category", "Injection / Data-Flow (SAST)"),
            severity: j_str(r_val, "severity", "High"),
            cvss: j_f64(r_val, "cvss", 8.0),
            cwe: j_str(r_val, "cwe", "CWE-20"),
            owasp: j_str(r_val, "owasp", "A03:2021"),
            qod: qod_clamped,
            languages: langs,
            mode: j_str(r_val, "mode", "taint").to_ascii_lowercase(),
            callees,
            sources: j_str_vec(r_val, "sources"),
            param_sources: j_bool(r_val, "param_sources", true),
            sanitizers: j_str_vec(r_val, "sanitizers"),
            tainted_arg_indices: arg_idxs,
            require_single_arg: j_bool(r_val, "require_single_arg", false),
            arg_must_contain_any: j_str_vec(r_val, "arg_must_contain_any"),
            arg_must_not_contain_any: j_str_vec(r_val, "arg_must_not_contain_any"),
            remediation: j_str(r_val, "remediation", "Validate and parameterize untrusted inputs."),
        });
    }
    rules
}

fn is_safe_infra_param(name: &str) -> bool {
    let clean = name.trim().trim_start_matches('$');
    matches!(
        clean,
        "self"
            | "cls"
            | "this"
            | "app"
            | "router"
            | "bp"
            | "blueprint"
            | "db"
            | "conn"
            | "cursor"
            | "cur"
            | "tx"
            | "session"
            | "log"
            | "logger"
            | "w"
            | "res"
            | "resp"
            | "response"
            | "next"
            | "err"
            | "ctx_db"
    )
}

fn expr_encloses_var_in_quote(expr: &str, var_name: &str, q: char) -> bool {
    if expr.is_empty() || var_name.is_empty() {
        return false;
    }
    let brace_tok = format!("{{{var_name}");
    if let Some(bp) = expr.find(&brace_tok) {
        let before = &expr[..bp];
        let after = &expr[bp + brace_tok.len()..];
        let has_q_before = before.ends_with(q) || before.ends_with(&format!("\\{q}"));
        let has_q_after = after
            .find('}')
            .is_some_and(|rp| after[rp + 1..].starts_with(q) || after[rp + 1..].starts_with(&format!("\\{q}")));
        if has_q_before && has_q_after {
            return true;
        }
    }
    // String concatenation form: `"... '" + bar + "'..."` or `'... \'' + bar`
    if let Some(vp) = expr.find(var_name) {
        let left = expr[..vp].trim_end();
        if let Some(before_plus) = left.strip_suffix('+') {
            let bp_t = before_plus.trim_end();
            let q_s = if q == '\'' {
                bp_t.ends_with("'\"") || bp_t.ends_with("\\''")
            } else {
                bp_t.ends_with("\"'") || bp_t.ends_with("\\\"\"")
            };
            if q_s {
                return true;
            }
        }
    }
    false
}

fn is_killed_by_dominator_in_expr(
    var_name: &str,
    line: usize,
    last_assign_line: usize,
    rule_cwe: &str,
    expr_ctx: &str,
    kills: &[CfgDominatorGuardKill],
) -> bool {
    let clean = var_name.trim().trim_start_matches('$');
    for k in kills {
        if k.guard_kind == "path_containment_guard"
            && !matches!(rule_cwe, "CWE-22" | "CWE-23" | "CWE-36" | "CWE-73" | "CWE-98")
        {
            continue;
        }
        if k.guard_kind == "strict_single_quoted_literal_guard"
            && !matches!(rule_cwe, "CWE-89" | "CWE-94" | "CWE-95" | "CWE-643")
        {
            continue;
        }
        if k.guard_kind == "single_quote_rejection_guard" {
            if !matches!(rule_cwe, "CWE-89" | "CWE-643")
                || !expr_encloses_var_in_quote(expr_ctx, clean, '\'')
            {
                continue;
            }
        }
        if k.guard_kind == "double_quote_rejection_guard" {
            if !matches!(rule_cwe, "CWE-89" | "CWE-643")
                || !expr_encloses_var_in_quote(expr_ctx, clean, '"')
            {
                continue;
            }
        }
        if k.guard_kind == "url_allowlist_guard"
            && !matches!(rule_cwe, "CWE-601" | "CWE-918")
        {
            continue;
        }
        if k.guard_kind == "type_assignable_guard"
            && !matches!(rule_cwe, "CWE-94" | "CWE-470" | "CWE-502" | "CWE-917")
        {
            continue;
        }
        let kv = k.var_name.trim().trim_start_matches('$');
        if kv == clean
            && line >= k.effective_from_line
            && line <= k.scope_end_line
            && k.guard_line >= last_assign_line
        {
            return true;
        }
    }
    false
}

fn is_killed_by_dominator(
    var_name: &str,
    line: usize,
    last_assign_line: usize,
    rule_cwe: &str,
    kills: &[CfgDominatorGuardKill],
) -> bool {
    is_killed_by_dominator_in_expr(var_name, line, last_assign_line, rule_cwe, "", kills)
}

fn has_brace_interp_prefix(bytes: &[u8], quote_idx: usize, has_rust_fmt_macro: bool) -> bool {
    if has_rust_fmt_macro {
        return true;
    }
    if quote_idx == 0 {
        return false;
    }
    let p1 = bytes[quote_idx - 1];
    if p1 == b'$' {
        return true;
    }
    let mut s = quote_idx;
    while s > 0 && (bytes[s - 1].is_ascii_alphabetic() || bytes[s - 1] == b'@' || bytes[s - 1] == b'$') {
        s -= 1;
    }
    if s < quote_idx && (s == 0 || (!bytes[s - 1].is_ascii_alphanumeric() && bytes[s - 1] != b'_')) {
        if let Ok(pref) = std::str::from_utf8(&bytes[s..quote_idx]) {
            if matches!(
                pref,
                "f" | "F" | "fr" | "rf" | "FR" | "RF" | "fR" | "Rf" | "$" | "$@" | "@$"
            ) {
                return true;
            }
        }
    }
    false
}

fn collect_brace_expr_ids(inner_raw: &str, out: &mut Vec<String>) {
    let bytes = inner_raw.as_bytes();
    let mut cut = bytes.len();
    let mut depth = 0i32;
    let mut in_q: u8 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            in_q = b;
            i += 1;
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            depth -= 1;
        } else if depth == 0 && b == b':' {
            cut = i;
            break;
        } else if depth == 0
            && b == b'!'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b's' | b'r' | b'a')
            && (i + 2 == bytes.len() || bytes[i + 2] == b':')
        {
            cut = i;
            break;
        }
        i += 1;
    }
    if let Ok(expr_part) = std::str::from_utf8(&bytes[..cut]) {
        for id in extract_identifiers_ascii(expr_part) {
            out.push(id);
        }
    }
}

fn scan_quoted_string_ids(
    bytes: &[u8],
    quote_idx: usize,
    q_ch: u8,
    is_triple: bool,
    brace_interp: bool,
    out: &mut Vec<String>,
) -> usize {
    let q_len = if is_triple { 3 } else { 1 };
    let mut i = quote_idx + q_len;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if is_triple {
            if i + 3 <= bytes.len()
                && bytes[i] == q_ch
                && bytes[i + 1] == q_ch
                && bytes[i + 2] == q_ch
            {
                return i + 3;
            }
        } else if b == q_ch {
            return i + 1;
        }
        // JS/TS/Kotlin/Ruby `${expr}` or `#{expr}` inside backtick or double quotes
        if (q_ch == b'`' || q_ch == b'"')
            && (b == b'$' || b == b'#')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'{'
        {
            let mut k = i + 2;
            let mut depth = 1usize;
            while k < bytes.len() && depth > 0 {
                if bytes[k] == b'\\' {
                    k = (k + 2).min(bytes.len());
                    continue;
                }
                if bytes[k] == b'{' {
                    depth += 1;
                } else if bytes[k] == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                k += 1;
            }
            if let Ok(inner) = std::str::from_utf8(&bytes[(i + 2)..k.min(bytes.len())]) {
                for sub_id in extract_identifiers_ascii(inner) {
                    out.push(sub_id);
                }
            }
            i = (k + 1).min(bytes.len());
            continue;
        }
        // PHP / Kotlin `"$var"` or `"{$var}"` inside double quotes (excluding XPath `[@attr=$var]` variable binds)
        let is_xpath_attr_bind = i > quote_idx + 1
            && bytes[i - 1] == b'='
            && bytes[quote_idx..i].contains(&b'@');
        if q_ch == b'"'
            && b == b'$'
            && !is_xpath_attr_bind
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
        {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if let Ok(tok) = std::str::from_utf8(&bytes[(i + 1)..j]) {
                if !tok.is_empty() {
                    out.push(tok.to_string());
                }
            }
            i = j;
            continue;
        }
        // Python f-string / C# `$"..."` / Rust `format!("...")` `{expr}` interpolation
        if brace_interp && b == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let mut k = i + 1;
            let mut depth = 1usize;
            while k < bytes.len() && depth > 0 {
                if bytes[k] == b'\\' {
                    k = (k + 2).min(bytes.len());
                    continue;
                }
                if bytes[k] == b'{' {
                    depth += 1;
                } else if bytes[k] == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                k += 1;
            }
            if let Ok(inner) = std::str::from_utf8(&bytes[(i + 1)..k.min(bytes.len())]) {
                collect_brace_expr_ids(inner, out);
            }
            i = (k + 1).min(bytes.len());
            continue;
        }
        i += 1;
    }
    bytes.len()
}

fn extract_identifiers_ascii(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let has_rust_fmt_macro = expr.contains("format!(")
        || expr.contains("write!(")
        || expr.contains("writeln!(");
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let is_triple = i + 3 <= bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            let brace_interp = has_brace_interp_prefix(bytes, i, has_rust_fmt_macro);
            i = scan_quoted_string_ids(bytes, i, b, is_triple, brace_interp, &mut out);
            continue;
        }
        if b == b'`' {
            i = scan_quoted_string_ids(bytes, i, b'`', false, false, &mut out);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            if let Ok(tok) = std::str::from_utf8(&bytes[start..i]) {
                let clean = tok.trim_start_matches('$');
                let is_str_prefix = matches!(
                    clean,
                    "f" | "r" | "b" | "u" | "F" | "R" | "B" | "U" | "fr" | "rf" | "FR" | "RF" | "fR" | "Rf" | "br" | "rb"
                ) && i < bytes.len()
                    && (bytes[i] == b'"' || bytes[i] == b'\'');
                if is_str_prefix || clean.is_empty() {
                    continue;
                }
                // Check if preceded by `.` and followed by `(` (member method selector `.format(`, `.upper(`, etc.)
                let mut p_idx = start;
                while p_idx > 0 && bytes[p_idx - 1].is_ascii_whitespace() {
                    p_idx -= 1;
                }
                let preceded_by_dot = p_idx > 0 && bytes[p_idx - 1] == b'.';
                let mut n_idx = i;
                while n_idx < bytes.len() && bytes[n_idx].is_ascii_whitespace() {
                    n_idx += 1;
                }
                let followed_by_lparen = n_idx < bytes.len() && bytes[n_idx] == b'(';
                if preceded_by_dot && followed_by_lparen {
                    continue;
                }
                // Skip formal keyword-argument labels `kw=val` inside call parens `(kw=val)` (not `==`, `=>`, `:=`)
                if paren_depth > 0
                    && !preceded_by_dot
                    && n_idx < bytes.len()
                    && bytes[n_idx] == b'='
                    && (n_idx + 1 >= bytes.len()
                        || (bytes[n_idx + 1] != b'=' && bytes[n_idx + 1] != b'>'))
                {
                    continue;
                }
                if !matches!(
                    clean,
                    "true"
                        | "false"
                        | "True"
                        | "False"
                        | "None"
                        | "null"
                        | "nil"
                        | "undefined"
                        | "new"
                        | "return"
                        | "await"
                        | "async"
                        | "not"
                        | "and"
                        | "or"
                        | "in"
                        | "is"
                        | "typeof"
                        | "instanceof"
                ) {
                    out.push(clean.to_string());
                }
            }
            continue;
        }
        i += 1;
    }
    out
}

fn expr_has_sanitizer_call(expr: &str, sanitizers: &[String]) -> bool {
    let trimmed = expr.trim();
    let tb = trimmed.as_bytes();
    for san in sanitizers {
        let s = san.trim();
        if s.is_empty() {
            continue;
        }
        for pat in [format!("{}(", s), format!("{} (", s)] {
            let mut from = 0usize;
            while let Some(rel) = trimmed[from..].find(&pat) {
                let pos = from + rel;
                let left_ok = pos == 0 || {
                    let prev = tb[pos - 1];
                    !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'$'
                };
                if left_ok {
                    return true;
                }
                let step = trimmed[pos..].chars().next().map_or(1, char::len_utf8);
                from = pos + step;
            }
        }
    }
    false
}

fn strip_non_interp_string_text(expr: &str) -> String {
    let bytes = expr.as_bytes();
    let has_rust_fmt = expr.contains("format!(") || expr.contains("write!(") || expr.contains("writeln!(");
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let is_triple = b != b'`' && i + 3 <= bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b;
            let brace_interp = b != b'`' && has_brace_interp_prefix(bytes, i, has_rust_fmt);
            let q_len = if is_triple { 3 } else { 1 };
            out.push(b);
            i += q_len;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if is_triple {
                    if i + 3 <= bytes.len() && bytes[i] == b && bytes[i + 1] == b && bytes[i + 2] == b {
                        out.push(b);
                        i += 3;
                        break;
                    }
                } else if c == b {
                    out.push(b);
                    i += 1;
                    break;
                }
                if (b == b'`' || b == b'"')
                    && (c == b'$' || c == b'#')
                    && i + 1 < bytes.len()
                    && bytes[i + 1] == b'{'
                {
                    let mut k = i + 2;
                    let mut dp = 1usize;
                    while k < bytes.len() && dp > 0 {
                        if bytes[k] == b'\\' {
                            k = (k + 2).min(bytes.len());
                            continue;
                        }
                        if bytes[k] == b'{' {
                            dp += 1;
                        } else if bytes[k] == b'}' {
                            dp -= 1;
                            if dp == 0 {
                                break;
                            }
                        }
                        k += 1;
                    }
                    out.push(b' ');
                    out.extend_from_slice(&bytes[(i + 2)..k.min(bytes.len())]);
                    out.push(b' ');
                    i = (k + 1).min(bytes.len());
                    continue;
                }
                if brace_interp && c == b'{' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                        i += 2;
                        continue;
                    }
                    let mut k = i + 1;
                    let mut dp = 1usize;
                    while k < bytes.len() && dp > 0 {
                        if bytes[k] == b'\\' {
                            k = (k + 2).min(bytes.len());
                            continue;
                        }
                        if bytes[k] == b'{' {
                            dp += 1;
                        } else if bytes[k] == b'}' {
                            dp -= 1;
                            if dp == 0 {
                                break;
                            }
                        }
                        k += 1;
                    }
                    out.push(b' ');
                    out.extend_from_slice(&bytes[(i + 1)..k.min(bytes.len())]);
                    out.push(b' ');
                    i = (k + 1).min(bytes.len());
                    continue;
                }
                i += 1;
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| expr.to_string())
}

fn expr_has_lang_untrusted_source(expr: &str, lang_key: &str, sources: &[String]) -> bool {
    let code_only = strip_non_interp_string_text(expr);
    for src in sources {
        let s = src.trim();
        if !s.is_empty() && code_only.contains(s) {
            return true;
        }
    }
    if code_only.contains("__deadhand_ext_input(") {
        return true;
    }
    if !sources.is_empty()
        && sources.iter().all(|s| {
            let t = s.trim();
            t.contains("Entry.getName")
                || t.contains("entry.getName")
                || t.contains("ze.getName")
                || t.contains("je.getName")
                || t.contains("fileHeader.getFileName")
        })
    {
        return false;
    }
    let expr = code_only.as_str();
    match lang_key {
        "java" => {
            const JAVA_SRCS: &[&str] = &[
                "System.getenv(",
                ".readLine(",
                "resultSet.getString(",
                "rs.getString(",
                "scanner.nextLine(",
                "entry.getName(",
                "zipEntry.getName(",
                "tarEntry.getName(",
                "archEntry.getName(",
                "jarEntry.getName(",
                "ze.getName(",
                "je.getName(",
                "fileHeader.getFileName(",
                ".getNextEntry(",
                ".getOriginalFilename(",
                ".getSubmittedFileName(",
                "handlerRequest.getPathParameter(",
                "context.normalisedPath(",
                "exchange.getRelativePath(",
                ".getParameter(",
                ".getParameterValues(",
                ".getParameterMap(",
                ".getCookies(",
                ".getQueryString(",
                ".getPathInfo(",
                "request.getHeader(",
                "request.getHeaders(",
                "req.getHeader(",
                "req.getHeaders(",
                "request.getInputStream(",
                "req.getInputStream(",
            ];
            JAVA_SRCS.iter().any(|tok| expr.contains(tok))
        }
        "python" => {
            const PY_SRCS: &[&str] = &[
                "request.args",
                "request.form",
                "request.json",
                "request.values",
                "request.cookies",
                "request.headers",
                "request.data",
                "request.get_data(",
                "request.get_json(",
                "request.view_args",
                "request.files",
                "request.query_string",
                "request.environ",
                "request.full_path",
                "request.url",
                "request.GET",
                "request.POST",
                "request.COOKIES",
                "request.META",
                "request.body",
                "request.query_params",
                "request.path_params",
                "flask.request.",
            ];
            PY_SRCS.iter().any(|tok| expr.contains(tok))
        }
        "javascript" | "typescript" | "tsx" => {
            const JS_SRCS: &[&str] = &[
                "req.query",
                "req.body",
                "req.params",
                "req.headers",
                "req.cookies",
                "ctx.query",
                "ctx.params",
                "ctx.request.body",
                "searchParams.get(",
            ];
            JS_SRCS.iter().any(|tok| expr.contains(tok))
        }
        "c" | "cpp" => {
            const CPP_SRCS: &[&str] = &[
                "getenv(",
                "secure_getenv(",
                "fgets(",
                "gets(",
                "readline(",
            ];
            CPP_SRCS.iter().any(|tok| expr.contains(tok))
        }
        _ => false,
    }
}

fn is_pure_constant_expr(expr: &str) -> bool {
    let t = expr.trim();
    if t.is_empty() {
        return true;
    }
    // Check if interpolated f-string / template literal / PHP `$var`
    if (t.starts_with("f\"") || t.starts_with("f'") || t.starts_with("F\"") || t.starts_with("F'"))
        && t.contains('{')
    {
        return false;
    }
    if t.starts_with('`') && t.contains("${") {
        return false;
    }
    if t.starts_with('"') && t.contains('$') && t.ends_with('"') && t.len() > 2 {
        // Possible PHP "$var" interpolation
        if extract_identifiers_ascii(t).iter().any(|id| !id.is_empty()) {
            return false;
        }
    }
    extract_identifiers_ascii(t).is_empty()
}

fn callee_matches_rule(full_callee: &str, short_callee: &str, rule_callees: &[String]) -> bool {
    let fc = full_callee.trim();
    let sc = short_callee.trim();
    for rc in rule_callees {
        let r = rc.trim();
        if r.is_empty() {
            continue;
        }
        if let Some(meth) = r.strip_prefix('.') {
            if sc == meth && (fc.contains('.') || fc.contains("->")) {
                return true;
            }
        } else if r.contains('.') || r.contains("::") || r.contains("->") {
            if fc == r || fc.ends_with(&format!(".{}", r)) || fc.ends_with(r) {
                return true;
            }
        } else if sc == r || fc == r {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug, Default)]
pub(crate) enum ContainerWriteOp {
    #[default]
    None,
    MapSet {
        var: String,
        key: String,
        val_expr: String,
    },
    InitMap {
        var: String,
        entries: Vec<(String, String)>,
    },
    InitList {
        var: String,
        elem_exprs: Vec<String>,
    },
    MapDel {
        var: String,
        key: String,
    },
    ListDel {
        var: String,
        idx: usize,
    },
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ExtractedAstStmt {
    pub(crate) line: usize,
    pub(crate) seq: usize,
    pub(crate) branch_depth: usize,
    pub(crate) is_assign: bool,
    pub(crate) is_return: bool,
    pub(crate) lhs_vars: Vec<String>,
    pub(crate) rhs_text: String,
    pub(crate) is_call: bool,
    pub(crate) full_callee: String,
    pub(crate) short_callee: String,
    pub(crate) receiver_var: String,
    pub(crate) args_text: Vec<String>,
    pub(crate) whole_call_text: String,
    pub(crate) is_dom_prop_assign: bool,
    pub(crate) dom_prop_name: String,
    pub(crate) container_write: ContainerWriteOp,
}

#[cfg(feature = "treesitter")]
fn build_ts_parser_for_lang(lang_key: &str, content: &str) -> Option<tree_sitter::Parser> {
    let mut parser = tree_sitter::Parser::new();
    let ts_lang: tree_sitter::Language = match lang_key {
        "python" => tree_sitter_python::LANGUAGE.into(),
        "typescript" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "javascript" => tree_sitter_javascript::LANGUAGE.into(),
        "go" => tree_sitter_go::LANGUAGE.into(),
        "java" => tree_sitter_java::LANGUAGE.into(),
        "php" => {
            if content.contains("<?") {
                tree_sitter_php::LANGUAGE_PHP.into()
            } else {
                tree_sitter_php::LANGUAGE_PHP_ONLY.into()
            }
        }
        "csharp" => tree_sitter_c_sharp::LANGUAGE.into(),
        _ => return None,
    };
    if parser.set_language(&ts_lang).is_err() {
        return None;
    }
    Some(parser)
}

#[cfg(feature = "treesitter")]
fn node_slice<'a>(node: tree_sitter::Node<'_>, src: &'a [u8]) -> &'a str {
    let s = node.start_byte();
    let e = node.end_byte();
    if s <= e && e <= src.len() {
        std::str::from_utf8(&src[s..e]).unwrap_or("")
    } else {
        ""
    }
}

#[cfg(feature = "treesitter")]
fn extract_call_args_ts(args_node: tree_sitter::Node<'_>, src: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = args_node.walk();
    for ch in args_node.named_children(&mut cur) {
        let k = ch.kind();
        if k == "comment" || k == "line_comment" || k == "block_comment" {
            continue;
        }
        let txt = node_slice(ch, src).trim();
        if !txt.is_empty() {
            out.push(txt.to_string());
        }
    }
    out
}

#[cfg(feature = "treesitter")]
fn invalidate_reassigned_only_ts(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    cstate: &mut ConstFoldState,
) {
    let k = node.kind();
    if matches!(
        k,
        "assignment" | "assignment_expression" | "augmented_assignment" | "update_expression"
    ) {
        if let Some(l_n) = node
            .child_by_field_name("left")
            .or_else(|| node.child_by_field_name("argument"))
            .or_else(|| node.named_child(0))
        {
            for id in extract_identifiers_ascii(node_slice(l_n, src)) {
                cstate.ints.remove(&id);
                cstate.strs.remove(&id);
            }
        }
    }
    let mut w = node.walk();
    for ch in node.children(&mut w) {
        invalidate_reassigned_only_ts(ch, src, cstate);
    }
}

#[cfg(feature = "treesitter")]
fn invalidate_modified_consts_ts(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    cstate: &mut ConstFoldState,
) {
    let k = node.kind();
    if matches!(
        k,
        "assignment"
            | "assignment_expression"
            | "augmented_assignment"
            | "variable_declarator"
            | "short_var_declaration"
    ) {
        if let Some(l_n) = node
            .child_by_field_name("left")
            .or_else(|| node.child_by_field_name("name"))
            .or_else(|| node.named_child(0))
        {
            for id in extract_identifiers_ascii(node_slice(l_n, src)) {
                cstate.ints.remove(&id);
                cstate.strs.remove(&id);
            }
        }
    }
    let mut w = node.walk();
    for ch in node.children(&mut w) {
        invalidate_modified_consts_ts(ch, src, cstate);
    }
}

#[cfg(feature = "treesitter")]
fn fold_rhs_ternary_ts(
    r_n: tree_sitter::Node<'_>,
    lang_key: &str,
    src: &[u8],
    cstate: &ConstFoldState,
    default_rhs: &str,
) -> String {
    let rk = r_n.kind();
    if rk == "conditional_expression" || rk == "ternary_expression" {
        if lang_key == "python" && r_n.named_child_count() >= 3 {
            if let (Some(t_n), Some(c_n), Some(f_n)) = (
                r_n.named_child(0),
                r_n.named_child(1),
                r_n.named_child(2),
            ) {
                let c_txt = node_slice(c_n, src).trim();
                if let Some(b) = eval_bool_cond(c_txt, &cstate.ints, &cstate.strs, 0) {
                    return node_slice(if b { t_n } else { f_n }, src).trim().to_string();
                }
            }
        } else {
            let c_opt = r_n.child_by_field_name("condition").or_else(|| r_n.named_child(0));
            let t_opt = r_n.child_by_field_name("consequence").or_else(|| r_n.named_child(1));
            let f_opt = r_n.child_by_field_name("alternative").or_else(|| r_n.named_child(2));
            if let (Some(c_n), Some(t_n), Some(f_n)) = (c_opt, t_opt, f_opt) {
                let c_txt = node_slice(c_n, src).trim();
                if let Some(b) = eval_bool_cond(c_txt, &cstate.ints, &cstate.strs, 0) {
                    return node_slice(if b { t_n } else { f_n }, src).trim().to_string();
                }
            }
        }
    }
    default_rhs.to_string()
}

#[cfg(feature = "treesitter")]
fn unwrap_flask_make_response_body_ts<'a>(
    r_n: tree_sitter::Node<'a>,
    src: &'a [u8],
) -> Option<&'a str> {
    if !matches!(r_n.kind(), "call" | "call_expression") {
        return None;
    }
    let fn_n = r_n.child_by_field_name("function").or_else(|| r_n.named_child(0))?;
    let fn_txt = node_slice(fn_n, src).trim();
    if fn_txt != "make_response" && fn_txt != "flask.make_response" {
        return None;
    }
    let args_n = r_n.child_by_field_name("arguments")?;
    let mut wa = args_n.walk();
    let named_args: Vec<_> = args_n
        .named_children(&mut wa)
        .filter(|c| !c.kind().contains("comment"))
        .collect();
    let a0 = *named_args.first()?;
    if a0.kind() == "tuple" || a0.kind() == "parenthesized_expression" {
        let inner = if a0.kind() == "parenthesized_expression" {
            a0.named_child(0).unwrap_or(a0)
        } else {
            a0
        };
        if inner.kind() == "tuple" && inner.named_child_count() >= 2 {
            let body_n = inner.named_child(0)?;
            return Some(node_slice(body_n, src).trim());
        }
    }
    if named_args.len() >= 2 {
        return Some(node_slice(a0, src).trim());
    }
    None
}

#[cfg(feature = "treesitter")]
fn collect_cst_statements_ts(
    node: tree_sitter::Node<'_>,
    lang_key: &str,
    src: &[u8],
    cstate: &mut ConstFoldState,
    in_flask_route: bool,
    out: &mut Vec<ExtractedAstStmt>,
) {
    let start_idx = out.len();
    collect_cst_statements_ts_with_depth(node, lang_key, src, cstate, in_flask_route, 0, out);
    let _ = start_idx;
}

#[cfg(feature = "treesitter")]
fn collect_cst_statements_ts_with_depth(
    node: tree_sitter::Node<'_>,
    lang_key: &str,
    src: &[u8],
    cstate: &mut ConstFoldState,
    in_flask_route: bool,
    branch_depth: usize,
    out: &mut Vec<ExtractedAstStmt>,
) {
    let mark = out.len();
    collect_cst_statements_ts_body(
        node,
        lang_key,
        src,
        cstate,
        in_flask_route,
        branch_depth,
        out,
    );
    for st in &mut out[mark..] {
        if st.branch_depth == 0 && branch_depth > 0 {
            st.branch_depth = branch_depth;
        }
    }
}

#[cfg(feature = "treesitter")]
fn collect_cst_statements_ts_body(
    node: tree_sitter::Node<'_>,
    lang_key: &str,
    src: &[u8],
    cstate: &mut ConstFoldState,
    in_flask_route: bool,
    branch_depth: usize,
    out: &mut Vec<ExtractedAstStmt>,
) {
    let kind = node.kind();
    if (kind == "interface_declaration" && matches!(lang_key, "typescript" | "tsx" | "javascript"))
        || matches!(
            kind,
            "type_alias_declaration"
                | "comment"
                | "line_comment"
                | "block_comment"
                | "import_statement"
                | "import_from_statement"
        )
    {
        return;
    }

    // Track Python `@app.route(...)` / FastAPI `@router.get(...)` decorated view functions
    if kind == "decorated_definition" && lang_key == "python" {
        let whole_dec = node_slice(node, src);
        let is_route = whole_dec.contains(".route(")
            || whole_dec.contains(".get(")
            || whole_dec.contains(".post(")
            || whole_dec.contains(".put(")
            || whole_dec.contains(".delete(")
            || whole_dec.contains(".patch(");
        let mut local_cs = cstate.clone();
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            if ch.kind() != "decorator" {
                collect_cst_statements_ts(ch, lang_key, src, &mut local_cs, is_route, out);
            }
        }
        return;
    }

    // Python `module` or `class_definition`: pre-collect single-assigned constants & pure constant-return helpers
    if lang_key == "python" && matches!(kind, "module" | "class_definition") {
        let cls_nm = if kind == "class_definition" {
            node.child_by_field_name("name")
                .map(|n| node_slice(n, src).trim().to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let container_n = if kind == "class_definition" {
            node.child_by_field_name("body").unwrap_or(node)
        } else {
            node
        };
        let mut w_c = container_n.walk();
        for ch in container_n.children(&mut w_c) {
            let asn_opt = if ch.kind() == "assignment" {
                Some(ch)
            } else if ch.kind() == "expression_statement" {
                ch.named_child(0).filter(|sub| sub.kind() == "assignment")
            } else {
                None
            };
            if let Some(asn) = asn_opt {
                if let (Some(ln), Some(rn)) = (
                    asn.child_by_field_name("left"),
                    asn.child_by_field_name("right"),
                ) {
                    let ids = extract_identifiers_ascii(node_slice(ln, src));
                    let r_clean = node_slice(rn, src).trim();
                    if ids.len() == 1 {
                        let nm = &ids[0];
                        if let Some(iv) = eval_int_expr(r_clean, &cstate.ints, 0) {
                            cstate.ints.insert(nm.clone(), iv);
                            if !cls_nm.is_empty() {
                                cstate.ints.insert(format!("{}.{}", cls_nm, nm), iv);
                                cstate.ints.insert(format!("self.{}", nm), iv);
                            }
                        } else if let Some(sv) = eval_str_expr(r_clean, &cstate.strs, &cstate.ints) {
                            cstate.strs.insert(nm.clone(), sv.clone());
                            if !cls_nm.is_empty() {
                                cstate.strs.insert(format!("{}.{}", cls_nm, nm), sv.clone());
                                cstate.strs.insert(format!("self.{}", nm), sv);
                            }
                        }
                    }
                }
            }
        }
        invalidate_reassigned_only_ts(container_n, src, cstate);
        let mut w_m = container_n.walk();
        for ch in container_n.children(&mut w_m) {
            if ch.kind() == "function_definition" {
                if let Some(nn) = ch.child_by_field_name("name") {
                    let m_nm = node_slice(nn, src).trim();
                    let non_self_params = ch
                        .child_by_field_name("parameters")
                        .map(|pn| {
                            let mut wp = pn.walk();
                            pn.named_children(&mut wp)
                                .filter(|c| {
                                    let t = node_slice(*c, src).trim();
                                    !c.kind().contains("comment") && t != "self" && t != "cls"
                                })
                                .count()
                        })
                        .unwrap_or(99);
                    if !m_nm.is_empty() && !m_nm.starts_with("__") && non_self_params == 0 {
                        let b_txt = node_slice(ch, src);
                        if !b_txt.contains("random") && !b_txt.contains("Random") && !b_txt.contains("request.") {
                            let mut rets = Vec::new();
                            crate::rust_cst_const_container_dfa::collect_direct_returns_ts(ch, src, &mut rets, true);
                            if !rets.is_empty() && rets.iter().all(|r| !r.is_empty()) {
                                if let Some(fi) = eval_int_expr(&rets[0], &cstate.ints, 0) {
                                    if rets.iter().skip(1).all(|r| eval_int_expr(r, &cstate.ints, 0) == Some(fi)) {
                                        cstate.ints.insert(format!("{}()", m_nm), fi);
                                        if !cls_nm.is_empty() {
                                            cstate.ints.insert(format!("self.{}()", m_nm), fi);
                                            cstate.ints.insert(format!("{}.{}()", cls_nm, m_nm), fi);
                                        }
                                    }
                                } else if let Some(fs) = eval_str_expr(&rets[0], &cstate.strs, &cstate.ints) {
                                    if rets.iter().skip(1).all(|r| eval_str_expr(r, &cstate.strs, &cstate.ints).as_ref() == Some(&fs)) {
                                        cstate.strs.insert(format!("{}()", m_nm), fs.clone());
                                        if !cls_nm.is_empty() {
                                            cstate.strs.insert(format!("self.{}()", m_nm), fs.clone());
                                            cstate.strs.insert(format!("{}.{}()", cls_nm, m_nm), fs);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut local_cs = cstate.clone();
        let mut w = container_n.walk();
        for ch in container_n.children(&mut w) {
            collect_cst_statements_ts(ch, lang_key, src, &mut local_cs, in_flask_route, out);
        }
        return;
    }

    if matches!(kind, "class_body" | "declaration_list") {
        let mut w_f = node.walk();
        for ch in node.children(&mut w_f) {
            if matches!(
                ch.kind(),
                "field_declaration" | "constant_declaration" | "property_declaration"
            ) {
                let mut w_v = ch.walk();
                for sub in ch.children(&mut w_v) {
                    if sub.kind() == "variable_declarator" {
                        let l_opt = sub.child_by_field_name("name").or_else(|| sub.named_child(0));
                        let r_opt = sub.child_by_field_name("value").or_else(|| {
                            if sub.named_child_count() >= 2 {
                                sub.named_child(sub.named_child_count() - 1)
                            } else {
                                None
                            }
                        });
                        if let (Some(ln), Some(rn)) = (l_opt, r_opt) {
                            let ids = extract_identifiers_ascii(node_slice(ln, src));
                            let r_raw = node_slice(rn, src).trim();
                            let r_clean = r_raw.strip_prefix('=').map(|s| s.trim()).unwrap_or(r_raw);
                            if ids.len() == 1 {
                                let nm = &ids[0];
                                if let Some(iv) = eval_int_expr(r_clean, &cstate.ints, 0) {
                                    cstate.ints.insert(nm.clone(), iv);
                                } else if let Some(sv) = eval_str_expr(r_clean, &cstate.strs, &cstate.ints) {
                                    cstate.strs.insert(nm.clone(), sv);
                                }
                            }
                        }
                    }
                }
            }
        }
        invalidate_reassigned_only_ts(node, src, cstate);
        // Intra-class pure 0-argument constant-return helper methods (`private boolean isOff() { return false; }`)
        let mut w_m = node.walk();
        for ch in node.children(&mut w_m) {
            if matches!(ch.kind(), "method_declaration" | "method_definition" | "function_definition") {
                if let Some(nn) = ch.child_by_field_name("name") {
                    let m_nm = node_slice(nn, src).trim();
                    let p_cnt = ch
                        .child_by_field_name("parameters")
                        .map(|pn| {
                            let mut wp = pn.walk();
                            pn.named_children(&mut wp).filter(|c| !c.kind().contains("comment")).count()
                        })
                        .unwrap_or(99);
                    if !m_nm.is_empty() && p_cnt == 0 {
                        let b_txt = node_slice(ch, src);
                        if !b_txt.contains("Random") && !b_txt.contains("random") {
                            let mut rets = Vec::new();
                            crate::rust_cst_const_container_dfa::collect_direct_returns_ts(ch, src, &mut rets, true);
                            if !rets.is_empty() && rets.iter().all(|r| !r.is_empty()) {
                                if let Some(fi) = eval_int_expr(&rets[0], &cstate.ints, 0) {
                                    if rets.iter().skip(1).all(|r| eval_int_expr(r, &cstate.ints, 0) == Some(fi)) {
                                        cstate.ints.insert(format!("{}()", m_nm), fi);
                                    }
                                } else if let Some(fs) = eval_str_expr(&rets[0], &cstate.strs, &cstate.ints) {
                                    if rets.iter().skip(1).all(|r| eval_str_expr(r, &cstate.strs, &cstate.ints).as_ref() == Some(&fs)) {
                                        cstate.strs.insert(format!("{}()", m_nm), fs);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            if !matches!(
                ch.kind(),
                "field_declaration" | "constant_declaration" | "property_declaration"
            ) {
                collect_cst_statements_ts(ch, lang_key, src, cstate, in_flask_route, out);
            }
        }
        return;
    }

    if matches!(
        kind,
        "function_definition"
            | "method_declaration"
            | "function_declaration"
            | "method_definition"
            | "constructor_declaration"
    ) {
        let mut fn_cs = cstate.clone();
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            collect_cst_statements_ts_with_depth(ch, lang_key, src, &mut fn_cs, in_flask_route, 0, out);
        }
        return;
    }

    // Constant-folded Dead-Branch Pruning on `if_statement` / `elif_clause` (flat Python/PHP & nested JS/Java/Go/C#)
    if kind == "if_statement" {
        let mut alt_nodes: Vec<tree_sitter::Node<'_>> = Vec::new();
        let mut seen_ids: HashSet<usize> = HashSet::new();
        let mut wa = node.walk();
        for ch in node.children(&mut wa) {
            if matches!(ch.kind(), "elif_clause" | "elseif_clause" | "else_clause")
                && seen_ids.insert(ch.id())
            {
                alt_nodes.push(ch);
            }
        }
        if let Some(alt_f) = node.child_by_field_name("alternative") {
            if seen_ids.insert(alt_f.id()) {
                alt_nodes.push(alt_f);
            }
        }

        let main_eval = node
            .child_by_field_name("condition")
            .and_then(|cn| eval_bool_cond(node_slice(cn, src).trim(), &cstate.ints, &cstate.strs, 0));

        match main_eval {
            Some(true) => {
                if let Some(cons_n) = node.child_by_field_name("consequence") {
                    collect_cst_statements_ts_with_depth(
                        cons_n,
                        lang_key,
                        src,
                        cstate,
                        in_flask_route,
                        branch_depth,
                        out,
                    );
                }
                return;
            }
            Some(false) => {
                for (idx, alt_n) in alt_nodes.iter().enumerate() {
                    let ak = alt_n.kind();
                    if ak == "elif_clause" || ak == "elseif_clause" {
                        let elif_eval = alt_n
                            .child_by_field_name("condition")
                            .and_then(|cn| eval_bool_cond(node_slice(cn, src).trim(), &cstate.ints, &cstate.strs, 0));
                        match elif_eval {
                            Some(true) => {
                                if let Some(eb) = alt_n.child_by_field_name("consequence") {
                                    collect_cst_statements_ts_with_depth(
                                        eb,
                                        lang_key,
                                        src,
                                        cstate,
                                        in_flask_route,
                                        branch_depth,
                                        out,
                                    );
                                }
                                return;
                            }
                            Some(false) => continue,
                            None => {
                                for rem_n in &alt_nodes[idx..] {
                                    let mut br_cs = cstate.clone();
                                    collect_cst_statements_ts_with_depth(
                                        *rem_n,
                                        lang_key,
                                        src,
                                        &mut br_cs,
                                        in_flask_route,
                                        branch_depth + 1,
                                        out,
                                    );
                                    invalidate_modified_consts_ts(*rem_n, src, cstate);
                                }
                                return;
                            }
                        }
                    } else {
                        collect_cst_statements_ts_with_depth(
                            *alt_n,
                            lang_key,
                            src,
                            cstate,
                            in_flask_route,
                            branch_depth,
                            out,
                        );
                        return;
                    }
                }
                return;
            }
            None => {
                if let Some(cons_n) = node.child_by_field_name("consequence") {
                    let mut br_cs = cstate.clone();
                    collect_cst_statements_ts_with_depth(
                        cons_n,
                        lang_key,
                        src,
                        &mut br_cs,
                        in_flask_route,
                        branch_depth + 1,
                        out,
                    );
                }
                for alt_n in &alt_nodes {
                    let mut br_cs = cstate.clone();
                    collect_cst_statements_ts_with_depth(
                        *alt_n,
                        lang_key,
                        src,
                        &mut br_cs,
                        in_flask_route,
                        branch_depth + 1,
                        out,
                    );
                }
                invalidate_modified_consts_ts(node, src, cstate);
                return;
            }
        }
    }

    // Constant-folded `switch` / Python `match` pruning with exact token boundaries
    if matches!(kind, "switch_statement" | "switch_expression" | "match_statement") {
        let scrut_opt = node
            .child_by_field_name("condition")
            .or_else(|| node.child_by_field_name("subject"))
            .or_else(|| node.child_by_field_name("value"));
        if let Some(sc_n) = scrut_opt {
            let sc_txt = node_slice(sc_n, src).trim();
            let resolved_s = eval_str_expr(sc_txt, &cstate.strs, &cstate.ints)
                .or_else(|| eval_int_expr(sc_txt, &cstate.ints, 0).map(|v| v.to_string()));
            if let Some(target_val) = resolved_s {
                let body_n = node
                    .child_by_field_name("body")
                    .or_else(|| {
                        let mut wb = node.walk();
                        let found = node.named_children(&mut wb).find(|c| {
                            matches!(c.kind(), "block" | "switch_block" | "switch_body" | "match_body")
                        });
                        found
                    })
                    .unwrap_or(node);
                let mut saw_any_arm = false;
                let mut matched_any = false;
                let mut fallthrough = false;
                let mut default_arm: Option<tree_sitter::Node<'_>> = None;
                let mut w = body_n.walk();
                for arm in body_n.named_children(&mut w) {
                    let ak = arm.kind();
                    if !matches!(
                        ak,
                        "case_clause"
                            | "switch_block_statement_group"
                            | "switch_rule"
                            | "switch_case"
                            | "switch_default"
                    ) {
                        continue;
                    }
                    saw_any_arm = true;
                    let arm_txt = node_slice(arm, src).trim();
                    let mut is_def_arm = false;
                    let mut hits_label = false;
                    for (l_idx, raw_h) in arm_txt.lines().enumerate() {
                        let ht = raw_h.trim();
                        if ht.is_empty() {
                            continue;
                        }
                        if l_idx == 0
                            || ht.starts_with("case ")
                            || ht.starts_with("default")
                        {
                            let (d_m, h_m) = case_header_matches_target(ht, &target_val);
                            is_def_arm |= d_m;
                            hits_label |= h_m;
                        } else {
                            break;
                        }
                    }
                    if is_def_arm {
                        default_arm = Some(arm);
                        if !fallthrough {
                            continue;
                        }
                    }
                    if hits_label || fallthrough {
                        matched_any = true;
                        collect_cst_statements_ts_with_depth(
                            arm,
                            lang_key,
                            src,
                            cstate,
                            in_flask_route,
                            branch_depth,
                            out,
                        );
                        let has_break = arm_txt.contains("break;")
                            || arm_txt.contains("return ")
                            || ak == "case_clause"
                            || ak == "switch_rule";
                        fallthrough = !has_break;
                        if !fallthrough {
                            break;
                        }
                    }
                }
                if saw_any_arm {
                    if !matched_any {
                        if let Some(def_n) = default_arm {
                            collect_cst_statements_ts_with_depth(
                                def_n,
                                lang_key,
                                src,
                                cstate,
                                in_flask_route,
                                branch_depth,
                                out,
                            );
                        }
                    }
                    return;
                }
            }
        }
        let mut sw_cs = cstate.clone();
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            collect_cst_statements_ts_with_depth(
                ch,
                lang_key,
                src,
                &mut sw_cs,
                in_flask_route,
                branch_depth + 1,
                out,
            );
        }
        invalidate_modified_consts_ts(node, src, cstate);
        return;
    }

    if matches!(kind, "except_clause" | "catch_clause") {
        let mut ex_cs = cstate.clone();
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            collect_cst_statements_ts_with_depth(
                ch,
                lang_key,
                src,
                &mut ex_cs,
                in_flask_route,
                branch_depth + 1,
                out,
            );
        }
        invalidate_modified_consts_ts(node, src, cstate);
        return;
    }

    let line = node.start_position().row + 1;

    // Loop header iterator propagation (`for (Cookie c : cookies)` / `for x in items:`)
    if matches!(
        kind,
        "enhanced_for_statement" | "for_in_statement" | "foreach_statement"
    ) || (kind == "for_statement" && lang_key == "python")
    {
        let lhs_n = node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("left"));
        let rhs_n = node
            .child_by_field_name("value")
            .or_else(|| node.child_by_field_name("right"));
        if let (Some(ln), Some(rn)) = (lhs_n, rhs_n) {
            let lids = extract_identifiers_ascii(node_slice(ln, src));
            let rtxt = node_slice(rn, src).trim();
            if !lids.is_empty() && !rtxt.is_empty() {
                let seq = out.len();
                out.push(ExtractedAstStmt {
                    line,
                    seq,
                    is_assign: true,
                    lhs_vars: lids,
                    rhs_text: rtxt.to_string(),
                    ..Default::default()
                });
            }
        }
        invalidate_modified_consts_ts(node, src, cstate);
    }

    // Python `del lst[idx]` / `del d['key']` container mutation
    if kind == "delete_statement" && lang_key == "python" {
        let mut w = node.walk();
        for ch in node.named_children(&mut w) {
            let sub_txt = node_slice(ch, src).trim();
            if sub_txt.ends_with(']') {
                if let Some(lb) = sub_txt.find('[') {
                    let base_obj = sub_txt[..lb].trim();
                    let idx_or_k = sub_txt[lb + 1..sub_txt.len() - 1].trim();
                    if !base_obj.is_empty() && !idx_or_k.is_empty() {
                        if let Some(iv) = eval_int_expr(idx_or_k, &cstate.ints, 0) {
                            if iv >= 0 {
                                let seq = out.len();
                                out.push(ExtractedAstStmt {
                                    line,
                                    seq,
                                    container_write: ContainerWriteOp::ListDel {
                                        var: base_obj.to_string(),
                                        idx: iv as usize,
                                    },
                                    ..Default::default()
                                });
                            }
                        } else {
                            let res_k = eval_str_expr(idx_or_k, &cstate.strs, &cstate.ints)
                                .map(|s| format!("\"{}\"", s))
                                .unwrap_or_else(|| idx_or_k.to_string());
                            let seq = out.len();
                            out.push(ExtractedAstStmt {
                                line,
                                seq,
                                container_write: ContainerWriteOp::MapDel {
                                    var: base_obj.to_string(),
                                    key: res_k,
                                },
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
    }

    // Python `with expr as alias:` context-manager binding
    if kind == "as_pattern" && lang_key == "python" && node.named_child_count() >= 2 {
        if let (Some(expr_n), Some(alias_n)) = (
            node.named_child(0),
            node.child_by_field_name("alias")
                .or_else(|| node.named_child(node.named_child_count() - 1)),
        ) {
            let alias_ids = extract_identifiers_ascii(node_slice(alias_n, src));
            let expr_txt = node_slice(expr_n, src).trim();
            if !alias_ids.is_empty() && !expr_txt.is_empty() {
                let seq = out.len();
                out.push(ExtractedAstStmt {
                    line,
                    seq,
                    is_assign: true,
                    lhs_vars: alias_ids,
                    rhs_text: expr_txt.to_string(),
                    ..Default::default()
                });
            }
        }
    }

    // Record general `return expr;` statements for intra-file inter-procedural return summaries
    if kind == "return_statement" {
        let raw_ret = node_slice(node, src).trim();
        let ret_expr = raw_ret
            .strip_prefix("return")
            .unwrap_or("")
            .trim()
            .trim_end_matches(';')
            .trim();
        if !ret_expr.is_empty() {
            let seq = out.len();
            out.push(ExtractedAstStmt {
                line,
                seq,
                is_return: true,
                rhs_text: ret_expr.to_string(),
                ..Default::default()
            });
        }
    }

    // Flask decorated route raw HTML return statement (`return RESPONSE`)
    if kind == "return_statement" && in_flask_route && lang_key == "python" {
        let raw_ret = node_slice(node, src).trim();
        let ret_expr = raw_ret.strip_prefix("return").unwrap_or("").trim();
        if !ret_expr.is_empty()
            && !ret_expr.starts_with("render_template(")
            && !ret_expr.starts_with("flask.render_template(")
            && !ret_expr.starts_with("redirect(")
            && !ret_expr.starts_with("flask.redirect(")
            && !ret_expr.starts_with("jsonify(")
            && !ret_expr.starts_with("flask.jsonify(")
            && !ret_expr.starts_with("send_file(")
            && !ret_expr.starts_with("flask.send_file(")
            && !ret_expr.starts_with("send_from_directory(")
            && !ret_expr.starts_with("flask.send_from_directory(")
        {
            let seq = out.len();
            out.push(ExtractedAstStmt {
                line,
                seq,
                is_call: true,
                full_callee: "flask_route_html_return".to_string(),
                short_callee: "flask_route_html_return".to_string(),
                args_text: vec![ret_expr.to_string()],
                whole_call_text: raw_ret.to_string(),
                ..Default::default()
            });
        }
    }

    // 1. Assignment / variable declaration nodes
    if matches!(
        kind,
        "assignment"
            | "assignment_expression"
            | "augmented_assignment"
            | "variable_declarator"
            | "short_var_declaration"
            | "var_spec"
    ) {
        let lhs_opt = node
            .child_by_field_name("left")
            .or_else(|| node.child_by_field_name("name"))
            .or_else(|| {
                if kind == "variable_declarator" {
                    node.named_child(0)
                } else {
                    None
                }
            });
        let rhs_opt = node
            .child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value"))
            .or_else(|| node.child_by_field_name("initializer"))
            .or_else(|| {
                if kind == "variable_declarator" && node.named_child_count() >= 2 {
                    node.named_child(node.named_child_count() - 1)
                } else {
                    None
                }
            });
        if let (Some(l_n), Some(r_n)) = (lhs_opt, rhs_opt) {
            let l_kind = l_n.kind();
            let r_kind = r_n.kind();
            let l_txt = node_slice(l_n, src).trim();
            let r_txt_raw = unwrap_flask_make_response_body_ts(r_n, src)
                .unwrap_or_else(|| node_slice(r_n, src).trim());
            let r_base_raw = r_txt_raw.strip_prefix('=').map(|s| s.trim()).unwrap_or(r_txt_raw);
            let r_base = r_base_raw.strip_prefix("await ").map(|s| s.trim()).unwrap_or(r_base_raw);
            let r_folded = fold_rhs_ternary_ts(r_n, lang_key, src, cstate, r_base);
            let r_txt = r_folded.as_str();

            // 1a. Tuple / Array pattern unpacking (`a, b = e1, e2` or `a, b = tup_var`)
            if matches!(
                l_kind,
                "pattern_list" | "tuple_pattern" | "list_pattern" | "array_pattern"
            ) {
                let mut wl = l_n.walk();
                let l_elems: Vec<_> = l_n
                    .named_children(&mut wl)
                    .filter(|c| !c.kind().contains("comment"))
                    .collect();
                if matches!(r_kind, "expression_list" | "tuple" | "list" | "array") {
                    let mut wr = r_n.walk();
                    let r_elems: Vec<_> = r_n
                        .named_children(&mut wr)
                        .filter(|c| !c.kind().contains("comment"))
                        .collect();
                    if l_elems.len() == r_elems.len() && l_elems.len() >= 2 {
                        for (le, re) in l_elems.into_iter().zip(r_elems.into_iter()) {
                            let lids = extract_identifiers_ascii(node_slice(le, src));
                            let r_el = node_slice(re, src).trim();
                            if lids.len() == 1 && !r_el.is_empty() {
                                let nm = &lids[0];
                                if let Some(iv) = eval_int_expr(r_el, &cstate.ints, 0) {
                                    cstate.ints.insert(nm.clone(), iv);
                                    cstate.strs.remove(nm);
                                } else if let Some(sv) = eval_str_expr(r_el, &cstate.strs, &cstate.ints) {
                                    cstate.strs.insert(nm.clone(), sv);
                                    cstate.ints.remove(nm);
                                } else {
                                    cstate.ints.remove(nm);
                                    cstate.strs.remove(nm);
                                }
                                let seq = out.len();
                                out.push(ExtractedAstStmt {
                                    line,
                                    seq,
                                    is_assign: true,
                                    lhs_vars: lids,
                                    rhs_text: r_el.to_string(),
                                    ..Default::default()
                                });
                            }
                        }
                        let mut cur = node.walk();
                        for ch in node.children(&mut cur) {
                            collect_cst_statements_ts(ch, lang_key, src, cstate, in_flask_route, out);
                        }
                        return;
                    }
                } else if l_elems.len() >= 2
                    && !r_txt.is_empty()
                    && r_txt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    for (idx, le) in l_elems.into_iter().enumerate() {
                        let lids = extract_identifiers_ascii(node_slice(le, src));
                        if !lids.is_empty() {
                            for id in &lids {
                                cstate.ints.remove(id);
                                cstate.strs.remove(id);
                            }
                            let seq = out.len();
                            out.push(ExtractedAstStmt {
                                line,
                                seq,
                                is_assign: true,
                                lhs_vars: lids,
                                rhs_text: format!("{}[{}]", r_txt, idx),
                                ..Default::default()
                            });
                        }
                    }
                    let mut cur = node.walk();
                    for ch in node.children(&mut cur) {
                        collect_cst_statements_ts(ch, lang_key, src, cstate, in_flask_route, out);
                    }
                    return;
                }
            }

            // 1b. JS/TS `object_pattern` destructuring (`const { a, b: localB } = obj`)
            if l_kind == "object_pattern" && !r_txt.is_empty() {
                let mut wl = l_n.walk();
                let mut emitted_any = false;
                for prop_n in l_n.named_children(&mut wl) {
                    let pk = prop_n.kind();
                    if pk == "shorthand_property_identifier_pattern" || pk == "identifier" {
                        let p_nm = node_slice(prop_n, src).trim();
                        if !p_nm.is_empty() {
                            cstate.ints.remove(p_nm);
                            cstate.strs.remove(p_nm);
                            let seq = out.len();
                            out.push(ExtractedAstStmt {
                                line,
                                seq,
                                is_assign: true,
                                lhs_vars: vec![p_nm.to_string()],
                                rhs_text: format!("{}[\"{}\"]", r_txt, p_nm),
                                ..Default::default()
                            });
                            emitted_any = true;
                        }
                    } else if pk == "pair_pattern" {
                        if let (Some(kn), Some(vn)) = (
                            prop_n.child_by_field_name("key"),
                            prop_n.child_by_field_name("value"),
                        ) {
                            let raw_k = node_slice(kn, src).trim();
                            let k_clean = unquote_lit(raw_k);
                            let eff_k = if k_clean.is_empty() { raw_k } else { k_clean.as_str() };
                            let vids = extract_identifiers_ascii(node_slice(vn, src));
                            if !vids.is_empty() && !eff_k.is_empty() {
                                for id in &vids {
                                    cstate.ints.remove(id);
                                    cstate.strs.remove(id);
                                }
                                let seq = out.len();
                                out.push(ExtractedAstStmt {
                                    line,
                                    seq,
                                    is_assign: true,
                                    lhs_vars: vids,
                                    rhs_text: format!("{}[\"{}\"]", r_txt, eff_k),
                                    ..Default::default()
                                });
                                emitted_any = true;
                            }
                        }
                    } else if pk == "object_assignment_pattern" {
                        if let Some(ln_p) = prop_n.child_by_field_name("left").or_else(|| prop_n.named_child(0)) {
                            let p_nm = node_slice(ln_p, src).trim();
                            if !p_nm.is_empty() {
                                cstate.ints.remove(p_nm);
                                cstate.strs.remove(p_nm);
                                let seq = out.len();
                                out.push(ExtractedAstStmt {
                                    line,
                                    seq,
                                    is_assign: true,
                                    lhs_vars: vec![p_nm.to_string()],
                                    rhs_text: format!("{}[\"{}\"]", r_txt, p_nm),
                                    ..Default::default()
                                });
                                emitted_any = true;
                            }
                        }
                    }
                }
                if emitted_any {
                    let mut cur = node.walk();
                    for ch in node.children(&mut cur) {
                        collect_cst_statements_ts(ch, lang_key, src, cstate, in_flask_route, out);
                    }
                    return;
                }
            }

            let dom_prop_opt = if l_txt.ends_with(".innerHTML") {
                Some("innerHTML")
            } else if l_txt.ends_with(".outerHTML") {
                Some("outerHTML")
            } else if l_txt.ends_with(".srcdoc") {
                Some("srcdoc")
            } else if l_txt == "location.href"
                || l_txt.ends_with(".location.href")
                || l_txt == "window.location"
                || l_txt == "document.location"
            {
                Some("location.href")
            } else {
                None
            };
            if let Some(prop) = dom_prop_opt {
                let seq = out.len();
                out.push(ExtractedAstStmt {
                    line,
                    seq,
                    args_text: vec![r_txt.to_string()],
                    whole_call_text: node_slice(node, src).trim().to_string(),
                    is_dom_prop_assign: true,
                    dom_prop_name: prop.to_string(),
                    full_callee: prop.to_string(),
                    short_callee: prop.to_string(),
                    ..Default::default()
                });
            } else if let Some(lb) = l_txt.find('[') {
                // Subscript assignment `obj[key] = val` (session trust boundary or map container write)
                if l_txt.ends_with(']') {
                    let base_obj = l_txt[..lb].trim();
                    let key_expr = l_txt[lb + 1..l_txt.len() - 1].trim();
                    if base_obj.to_ascii_lowercase().contains("session") {
                        let seq = out.len();
                        out.push(ExtractedAstStmt {
                            line,
                            seq,
                            is_call: true,
                            full_callee: format!("{}.__setitem__", base_obj),
                            short_callee: "__setitem__".to_string(),
                            args_text: vec![key_expr.to_string(), r_txt.to_string()],
                            whole_call_text: node_slice(node, src).trim().to_string(),
                            ..Default::default()
                        });
                    } else if !base_obj.is_empty() && !key_expr.is_empty() {
                        let res_k = eval_str_expr(key_expr, &cstate.strs, &cstate.ints)
                            .map(|s| format!("\"{}\"", s))
                            .unwrap_or_else(|| key_expr.to_string());
                        let seq = out.len();
                        out.push(ExtractedAstStmt {
                            line,
                            seq,
                            container_write: ContainerWriteOp::MapSet {
                                var: base_obj.to_string(),
                                key: res_k,
                                val_expr: r_txt.to_string(),
                            },
                            ..Default::default()
                        });
                    }
                }
            } else {
                let lhs_ids = if l_txt.contains('.') && !l_txt.contains(',') && !l_txt.contains('(') {
                    let leaf = l_txt.rsplit('.').next().unwrap_or(l_txt);
                    extract_identifiers_ascii(leaf)
                } else {
                    extract_identifiers_ascii(l_txt)
                };
                if !lhs_ids.is_empty() && !r_txt.is_empty() {
                    // Track literal list/tuple/array and dict/object initializers in ContainerTaintState
                    if kind != "augmented_assignment" && lhs_ids.len() == 1 {
                        let single_v = &lhs_ids[0];
                        if matches!(r_kind, "list" | "tuple" | "array" | "expression_list") {
                            let mut wr = r_n.walk();
                            let mut elems = Vec::new();
                            for ch_e in r_n.named_children(&mut wr) {
                                if ch_e.kind().contains("comment") {
                                    continue;
                                }
                                let raw_e = node_slice(ch_e, src).trim();
                                if !raw_e.is_empty() {
                                    let folded_e = if !is_quoted_literal_no_interp(raw_e) {
                                        eval_str_expr(raw_e, &cstate.strs, &cstate.ints)
                                            .map(|sv| format!("\"{}\"", sv))
                                            .unwrap_or_else(|| raw_e.to_string())
                                    } else {
                                        raw_e.to_string()
                                    };
                                    elems.push(folded_e);
                                }
                            }
                            if !elems.is_empty() {
                                let seq = out.len();
                                out.push(ExtractedAstStmt {
                                    line,
                                    seq,
                                    container_write: ContainerWriteOp::InitList {
                                        var: single_v.clone(),
                                        elem_exprs: elems,
                                    },
                                    ..Default::default()
                                });
                            }
                        } else if matches!(r_kind, "dictionary" | "object") {
                            let mut wr = r_n.walk();
                            let mut entries = Vec::new();
                            for pair_n in r_n.named_children(&mut wr) {
                                let pk = pair_n.kind();
                                if pk == "pair" {
                                    if let (Some(kn), Some(vn)) = (
                                        pair_n.child_by_field_name("key"),
                                        pair_n.child_by_field_name("value"),
                                    ) {
                                        let raw_k = node_slice(kn, src).trim();
                                        let res_k = eval_str_expr(raw_k, &cstate.strs, &cstate.ints)
                                            .map(|sv| format!("\"{}\"", sv))
                                            .unwrap_or_else(|| {
                                                if is_quoted_literal_no_interp(raw_k) {
                                                    raw_k.to_string()
                                                } else {
                                                    format!("\"{}\"", raw_k)
                                                }
                                            });
                                        let raw_v = node_slice(vn, src).trim();
                                        let folded_v = if !is_quoted_literal_no_interp(raw_v) {
                                            eval_str_expr(raw_v, &cstate.strs, &cstate.ints)
                                                .map(|sv| format!("\"{}\"", sv))
                                                .unwrap_or_else(|| raw_v.to_string())
                                        } else {
                                            raw_v.to_string()
                                        };
                                        entries.push((res_k, folded_v));
                                    }
                                } else if pk == "shorthand_property_identifier" {
                                    let p_nm = node_slice(pair_n, src).trim();
                                    if !p_nm.is_empty() {
                                        entries.push((format!("\"{}\"", p_nm), p_nm.to_string()));
                                    }
                                }
                            }
                            if !entries.is_empty() {
                                let seq = out.len();
                                out.push(ExtractedAstStmt {
                                    line,
                                    seq,
                                    container_write: ContainerWriteOp::InitMap {
                                        var: single_v.clone(),
                                        entries,
                                    },
                                    ..Default::default()
                                });
                            }
                        }
                    }

                    let eff_rhs = if kind == "augmented_assignment" {
                        for id in &lhs_ids {
                            cstate.ints.remove(id);
                            cstate.strs.remove(id);
                        }
                        format!("{} + ({})", l_txt, r_txt)
                    } else {
                        if lhs_ids.len() == 1 {
                            let single = &lhs_ids[0];
                            if let Some(iv) = eval_int_expr(r_txt, &cstate.ints, 0) {
                                cstate.ints.insert(single.clone(), iv);
                                cstate.strs.remove(single);
                            } else if let Some(sv) = eval_str_expr(r_txt, &cstate.strs, &cstate.ints) {
                                cstate.strs.insert(single.clone(), sv);
                                cstate.ints.remove(single);
                            } else {
                                cstate.ints.remove(single);
                                cstate.strs.remove(single);
                            }
                        }
                        r_txt.to_string()
                    };
                    let seq = out.len();
                    out.push(ExtractedAstStmt {
                        line,
                        seq,
                        is_assign: true,
                        lhs_vars: lhs_ids,
                        rhs_text: eff_rhs,
                        ..Default::default()
                    });
                }
            }
        }
    }

    // 2. JSX `dangerouslySetInnerHTML={{ __html: expr }}`
    if kind == "jsx_attribute" {
        let whole = node_slice(node, src).trim();
        if whole.starts_with("dangerouslySetInnerHTML") {
            let seq = out.len();
            out.push(ExtractedAstStmt {
                line,
                seq,
                full_callee: "dangerouslySetInnerHTML".to_string(),
                short_callee: "dangerouslySetInnerHTML".to_string(),
                args_text: vec![whole.to_string()],
                whole_call_text: whole.to_string(),
                is_dom_prop_assign: true,
                dom_prop_name: "dangerouslySetInnerHTML".to_string(),
                ..Default::default()
            });
        }
    }

    // 2b. Go `composite_literal` (e.g. `tls.Config{InsecureSkipVerify: true}`)
    if kind == "composite_literal" {
        if let (Some(t_n), Some(b_n)) = (
            node.child_by_field_name("type"),
            node.child_by_field_name("body"),
        ) {
            let full_c = node_slice(t_n, src).trim().replace(' ', "");
            let short_c = full_c.rsplit('.').next().unwrap_or(&full_c).to_string();
            let b_txt = node_slice(b_n, src).trim().to_string();
            if !short_c.is_empty() && !b_txt.is_empty() {
                let seq = out.len();
                out.push(ExtractedAstStmt {
                    line,
                    seq,
                    is_call: true,
                    full_callee: full_c,
                    short_callee: short_c,
                    args_text: vec![b_txt],
                    whole_call_text: node_slice(node, src).trim().to_string(),
                    ..Default::default()
                });
            }
        }
    }

    // 2c. PHP intrinsic expressions (`include`, `require`, `echo`, `print`)
    if matches!(
        kind,
        "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression"
            | "echo_statement"
            | "print_intrinsic"
    ) {
        let cname = match kind {
            "include_expression" => "include",
            "include_once_expression" => "include_once",
            "require_expression" => "require",
            "require_once_expression" => "require_once",
            "print_intrinsic" => "print",
            _ => "echo",
        };
        let mut c_args = Vec::new();
        let mut w = node.walk();
        for ch in node.named_children(&mut w) {
            let ck = ch.kind();
            if ck != "comment" {
                let t = node_slice(ch, src).trim();
                if !t.is_empty() {
                    c_args.push(t.to_string());
                }
            }
        }
        if !c_args.is_empty() {
            let seq = out.len();
            out.push(ExtractedAstStmt {
                line,
                seq,
                is_call: true,
                full_callee: cname.to_string(),
                short_callee: cname.to_string(),
                args_text: c_args,
                whole_call_text: node_slice(node, src).trim().to_string(),
                ..Default::default()
            });
        }
    }

    // 3. Call / Invocation / Object-Creation / JS `new_expression` nodes
    if matches!(
        kind,
        "call"
            | "call_expression"
            | "new_expression"
            | "method_invocation"
            | "invocation_expression"
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
            | "object_creation_expression"
    ) {
        let fn_node = node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("constructor"))
            .or_else(|| node.child_by_field_name("name"))
            .or_else(|| node.child_by_field_name("type"))
            .or_else(|| node.named_child(0));
        let args_node = node.child_by_field_name("arguments");
        if let Some(fn_n) = fn_node {
            let mut full_c = node_slice(fn_n, src).trim().replace(' ', "");
            if kind == "method_invocation" || kind == "member_call_expression" {
                if let (Some(obj_n), Some(name_n)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("name"),
                ) {
                    full_c = format!(
                        "{}.{}",
                        node_slice(obj_n, src).trim(),
                        node_slice(name_n, src).trim()
                    );
                }
            } else if kind == "scoped_call_expression" {
                if let (Some(sc_n), Some(name_n)) = (
                    node.child_by_field_name("scope"),
                    node.child_by_field_name("name"),
                ) {
                    full_c = format!(
                        "{}::{}",
                        node_slice(sc_n, src).trim(),
                        node_slice(name_n, src).trim()
                    );
                }
            }
            // Strip generic `<T>` suffix on callee if present
            if let Some(lt) = full_c.find('<') {
                full_c = full_c[..lt].to_string();
            }
            let short_c = full_c
                .rsplit(|c| c == '.' || c == ':' || c == '>')
                .next()
                .unwrap_or(&full_c)
                .trim_start_matches('-')
                .to_string();
            let mut raw_args = match args_node {
                Some(an) => extract_call_args_ts(an, src),
                None => Vec::new(),
            };
            if lang_key == "python"
                && (full_c == "make_response" || full_c == "flask.make_response")
            {
                if let Some(body_only) = unwrap_flask_make_response_body_ts(node, src) {
                    raw_args = vec![body_only.to_string()];
                }
            }
            let mut whole_txt = node_slice(node, src).trim().to_string();
            let mut args_vec = Vec::with_capacity(raw_args.len());
            for a in raw_args {
                if let Some((kw_raw, val_raw)) = a.split_once('=') {
                    let kw = kw_raw.trim();
                    let val = val_raw.trim();
                    if !kw.is_empty()
                        && !val_raw.starts_with('=')
                        && kw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        if !is_quoted_literal_no_interp(val) {
                            if let Some(sv) = eval_str_expr(val, &cstate.strs, &cstate.ints) {
                                let q = format!("{}=\"{}\"", kw, sv);
                                whole_txt.push_str(" /*const:");
                                whole_txt.push_str(&q);
                                whole_txt.push_str("*/");
                                args_vec.push(q);
                                continue;
                            } else if let Some(bv) = eval_bool_cond(val, &cstate.ints, &cstate.strs, 0) {
                                let b_lit = if lang_key == "python" {
                                    if bv { "True" } else { "False" }
                                } else if bv {
                                    "true"
                                } else {
                                    "false"
                                };
                                let q = format!("{}={}", kw, b_lit);
                                whole_txt.push_str(" /*const:");
                                whole_txt.push_str(&q);
                                whole_txt.push_str("*/");
                                args_vec.push(q);
                                continue;
                            }
                        }
                    }
                }
                if !is_quoted_literal_no_interp(&a) {
                    if let Some(sv) = eval_str_expr(&a, &cstate.strs, &cstate.ints) {
                        let q = format!("\"{}\"", sv);
                        whole_txt.push_str(" /*const:");
                        whole_txt.push_str(&q);
                        whole_txt.push_str("*/");
                        args_vec.push(q);
                        continue;
                    }
                }
                args_vec.push(a);
            }
            let recv_v = full_c
                .rsplit_once('.')
                .map(|(r, _)| r.trim_start_matches('$').to_string())
                .unwrap_or_default();
            if !short_c.is_empty() {
                let seq = out.len();
                out.push(ExtractedAstStmt {
                    line,
                    seq,
                    is_call: true,
                    full_callee: full_c,
                    short_callee: short_c,
                    receiver_var: recv_v,
                    args_text: args_vec,
                    whole_call_text: whole_txt,
                    ..Default::default()
                });
            }
        }
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_cst_statements_ts_with_depth(
            ch,
            lang_key,
            src,
            cstate,
            in_flask_route,
            branch_depth,
            out,
        );
    }
}

fn case_header_matches_target(header: &str, target_val: &str) -> (bool, bool) {
    let h = header.trim();
    let is_def = h == "default"
        || h.starts_with("default:")
        || h.starts_with("default ")
        || h.starts_with("default->")
        || h.starts_with("default=>")
        || h == "case _"
        || h.starts_with("case _:")
        || h.starts_with("case _ ");
    if is_def || target_val.is_empty() {
        return (is_def, false);
    }
    let needle_sq = format!("'{target_val}'");
    let needle_dq = format!("\"{target_val}\"");
    if h.contains(&needle_sq) || h.contains(&needle_dq) {
        return (false, true);
    }
    // Unquoted numeric / enum token match with strict left & right non-ident/non-digit boundaries
    let hb = h.as_bytes();
    let tb = target_val.as_bytes();
    if let Some(after_case) = h.strip_prefix("case") {
        let off = h.len() - after_case.len();
        let mut from = off;
        while from + tb.len() <= hb.len() {
            if let Some(rel) = h[from..].find(target_val) {
                let pos = from + rel;
                let prev = if pos > 0 { hb[pos - 1] } else { b' ' };
                let next = if pos + tb.len() < hb.len() {
                    hb[pos + tb.len()]
                } else {
                    b':'
                };
                let left_ok = matches!(prev, b' ' | b'\t' | b'|' | b',' | b'(');
                let right_ok = matches!(
                    next,
                    b':' | b' ' | b'\t' | b'|' | b',' | b')' | b'-' | b'='
                );
                if left_ok && right_ok {
                    return (false, true);
                }
                let step = h[pos..].chars().next().map_or(1, char::len_utf8);
                from = pos + step;
            } else {
                break;
            }
        }
    }
    (false, false)
}

fn strip_leading_type_cast(raw: &str) -> &str {
    let t = raw.trim();
    if t.starts_with('(') {
        if let Some(rp) = t.find(')') {
            let inside = t[1..rp].trim();
            let after = t[rp + 1..].trim();
            if !inside.is_empty()
                && !after.is_empty()
                && !after.starts_with('.')
                && !after.starts_with(')')
                && !after.starts_with('+')
                && !after.starts_with('-')
                && !after.starts_with('*')
                && !after.starts_with('/')
                && inside
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'<' | b'>' | b'[' | b']' | b' '))
            {
                return after;
            }
        }
    }
    t
}

fn is_expr_tainted_with_dom(
    expr: &str,
    stmt_line: usize,
    lang_key: &str,
    rule: &DeclarativeSastRule,
    tainted_vars: &HashMap<String, usize>,
    dominator_kills: &[CfgDominatorGuardKill],
) -> bool {
    if is_pure_constant_expr(expr) || expr_has_sanitizer_call(expr, &rule.sanitizers) {
        return false;
    }
    if expr_has_lang_untrusted_source(expr, lang_key, &rule.sources) {
        return true;
    }
    extract_identifiers_ascii(expr).iter().any(|id| {
        tainted_vars
            .get(id.as_str())
            .map(|&asn_ln| {
                !is_killed_by_dominator_in_expr(
                    id,
                    stmt_line,
                    asn_ln,
                    &rule.cwe,
                    expr,
                    dominator_kills,
                )
            })
            .unwrap_or(false)
    })
}

fn apply_container_write_op(
    op: &ContainerWriteOp,
    stmt_line: usize,
    branch_depth: usize,
    lang_key: &str,
    rule: &DeclarativeSastRule,
    tainted_vars: &HashMap<String, usize>,
    dominator_kills: &[CfgDominatorGuardKill],
    containers: &mut ContainerTaintState,
) -> bool {
    match op {
        ContainerWriteOp::None => false,
        ContainerWriteOp::MapSet { var, key, val_expr } => {
            let vt = is_expr_tainted_with_dom(
                val_expr,
                stmt_line,
                lang_key,
                rule,
                tainted_vars,
                dominator_kills,
            );
            let merged = if branch_depth > 0 {
                containers.get_map_key(var, key).unwrap_or(false) || vt
            } else {
                vt
            };
            containers.set_map_key(var, key, merged);
            true
        }
        ContainerWriteOp::InitMap { var, entries } => {
            containers.clear_map(var);
            for (k, v_expr) in entries {
                let vt = is_expr_tainted_with_dom(
                    v_expr,
                    stmt_line,
                    lang_key,
                    rule,
                    tainted_vars,
                    dominator_kills,
                );
                containers.set_map_key(var, k, vt);
            }
            true
        }
        ContainerWriteOp::InitList { var, elem_exprs } => {
            let v_clean = var.trim().trim_start_matches('$').to_string();
            containers.list_entries.remove(&v_clean);
            for el in elem_exprs {
                let vt = is_expr_tainted_with_dom(
                    el,
                    stmt_line,
                    lang_key,
                    rule,
                    tainted_vars,
                    dominator_kills,
                );
                containers.list_push(&v_clean, vt);
            }
            true
        }
        ContainerWriteOp::MapDel { var, key } => {
            containers.remove_map_key(var, key);
            true
        }
        ContainerWriteOp::ListDel { var, idx } => {
            containers.list_remove(var, *idx);
            true
        }
    }
}

fn is_fixed_prefix_query_only_redirect(arg_s: &str) -> bool {
    let t = arg_s.trim();
    if t.is_empty() {
        return false;
    }
    // Case 1: `"https://site/path?k=" + param` or `'/login?next=' + param`
    if let Some(q0) = t.bytes().next() {
        if q0 == b'\'' || q0 == b'"' {
            let bytes = t.as_bytes();
            let mut i = 1usize;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == q0 {
                    if let Ok(lit_prefix) = std::str::from_utf8(&bytes[1..i]) {
                        if let Some(q_pos) = lit_prefix.find('?') {
                            let before_q = lit_prefix[..q_pos].trim();
                            if !before_q.is_empty()
                                && (before_q.starts_with('/')
                                    || before_q.starts_with("http://")
                                    || before_q.starts_with("https://"))
                            {
                                return true;
                            }
                        }
                    }
                    break;
                }
                i += 1;
            }
        }
    }
    // Case 2: Python f-string `f"/login?next={param}"` or JS template `` `/login?next=${param}` ``
    let inner_opt = if (t.starts_with("f\"") || t.starts_with("F\"")) && t.ends_with('"') && t.len() >= 4 {
        Some(&t[2..t.len() - 1])
    } else if (t.starts_with("f'") || t.starts_with("F'")) && t.ends_with('\'') && t.len() >= 4 {
        Some(&t[2..t.len() - 1])
    } else if t.starts_with('`') && t.ends_with('`') && t.len() >= 3 {
        Some(&t[1..t.len() - 1])
    } else {
        None
    };
    if let Some(inner) = inner_opt {
        if let Some(q_pos) = inner.find('?') {
            let before_q = &inner[..q_pos];
            if !before_q.is_empty()
                && !before_q.contains('{')
                && !before_q.contains('$')
                && (before_q.starts_with('/')
                    || before_q.starts_with("http://")
                    || before_q.starts_with("https://"))
            {
                return true;
            }
        }
    }
    false
}

fn extract_bean_getter_prop(short_m: &str) -> Option<String> {
    if let Some(rest) = short_m.strip_prefix("get") {
        if !rest.is_empty() && rest.as_bytes()[0].is_ascii_uppercase() && rest != "Class" {
            return Some(rest.to_ascii_lowercase());
        }
    }
    if let Some(rest) = short_m.strip_prefix("is") {
        if !rest.is_empty() && rest.as_bytes()[0].is_ascii_uppercase() {
            return Some(rest.to_ascii_lowercase());
        }
    }
    None
}

fn extract_bean_setter_prop(short_m: &str) -> Option<String> {
    for pfx in ["set", "with"] {
        if let Some(rest) = short_m.strip_prefix(pfx) {
            if !rest.is_empty() && rest.as_bytes()[0].is_ascii_uppercase() && rest != "Property" {
                return Some(rest.to_ascii_lowercase());
            }
        }
    }
    None
}

fn infer_rhs_constructed_type(rhs_t: &str, helpers: &HelperSummaryMap) -> Option<String> {
    if let Some(after_new) = rhs_t.strip_prefix("new ") {
        let ty = after_new
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
            .next()
            .unwrap_or("")
            .rsplit('.')
            .next()
            .unwrap_or("");
        if !ty.is_empty() && ty.as_bytes()[0].is_ascii_uppercase() {
            return Some(ty.to_string());
        }
    }
    if rhs_t.ends_with(')') {
        if let Some(lp) = find_primary_call_lparen(rhs_t) {
            let callee = rhs_t[..lp].trim();
            if let Some(tys) = helpers.factory_return_types.get(callee) {
                if tys.len() == 1 {
                    return Some(tys[0].clone());
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_container_or_helper_rhs(
    rhs: &str,
    stmt_line: usize,
    lang_key: &str,
    rule: &DeclarativeSastRule,
    tainted_vars: &HashMap<String, usize>,
    dominator_kills: &[CfgDominatorGuardKill],
    containers: &ContainerTaintState,
    var_types: &HashMap<String, String>,
    helpers: &HelperSummaryMap,
    local_clean_fns: &HashSet<String>,
    local_source_fns: &HashSet<String>,
) -> Option<bool> {
    resolve_container_or_helper_rhs_bounded(
        rhs,
        stmt_line,
        lang_key,
        rule,
        tainted_vars,
        dominator_kills,
        containers,
        var_types,
        helpers,
        local_clean_fns,
        local_source_fns,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_container_or_helper_rhs_bounded(
    rhs: &str,
    stmt_line: usize,
    lang_key: &str,
    rule: &DeclarativeSastRule,
    tainted_vars: &HashMap<String, usize>,
    dominator_kills: &[CfgDominatorGuardKill],
    containers: &ContainerTaintState,
    var_types: &HashMap<String, String>,
    helpers: &HelperSummaryMap,
    local_clean_fns: &HashSet<String>,
    local_source_fns: &HashSet<String>,
    depth: usize,
) -> Option<bool> {
    if depth > 3 {
        return None;
    }
    let raw_stripped = strip_leading_type_cast(rhs);
    let t = raw_stripped
        .strip_prefix("await ")
        .map(|s| s.trim())
        .unwrap_or(raw_stripped);
    // 1. Subscript read `obj['key']` or `lst[0]` (when no outer binary operator `+`)
    if !t.contains(" + ") && t.ends_with(']') {
        if let Some(lb) = t.find('[') {
            let base = t[..lb].trim();
            let key_or_idx = t[lb + 1..t.len() - 1].trim();
            if !key_or_idx.contains(':') {
                if let Ok(idx) = key_or_idx.parse::<usize>() {
                    if let Some(lt) = containers.list_get(base, idx) {
                        return Some(lt);
                    }
                }
                if let Some(mt) = containers.get_map_key(base, key_or_idx) {
                    return Some(mt);
                }
            }
        }
    }
    // 2. Method call `obj.method(args...)` or `fn(args...)`
    if !t.contains(" + ") && t.ends_with(')') {
        if let Some(lp) = t.rfind('(') {
            let outer_lp = find_primary_call_lparen(t).unwrap_or(lp);
            let callee = t[..outer_lp].trim();
            let args_raw = t[outer_lp + 1..t.len() - 1].trim();
            let (recv, short_m) = match callee.rsplit_once('.') {
                Some((r, m)) => (r.trim(), m.trim()),
                None => ("", callee),
            };
            // Check POJO/DTO Bean getter `dto.getFoo()` / `dto.isFoo()` first
            if !recv.is_empty() && args_raw.is_empty() {
                if let Some(prop_low) = extract_bean_getter_prop(short_m) {
                    let bk = format!("\"bean:{prop_low}\"");
                    if let Some(bt) = containers.get_map_key(recv, &bk) {
                        return Some(bt);
                    }
                    if containers.has_bean_fields(recv) {
                        return Some(false);
                    }
                }
            }
            // Check container `.get(...)` / `.getProperty(...)` / `.getOrDefault(...)` / `.pop(...)` FIRST
            if !recv.is_empty() && matches!(short_m, "get" | "getProperty" | "getOrDefault") {
                if let Some((sec_a, def_a)) = args_raw.split_once(',') {
                    let comp_k = format!("\"{}:{}\"", unquote_lit(sec_a), unquote_lit(def_a));
                    if let Some(mt) = containers.get_map_key(recv, &comp_k) {
                        return Some(mt);
                    }
                    if let Some(mt) = containers.get_map_key(recv, sec_a) {
                        return Some(mt);
                    }
                    if containers.has_map(recv) && is_quoted_literal_no_interp(sec_a) {
                        return Some(is_expr_tainted_with_dom(
                            def_a,
                            stmt_line,
                            lang_key,
                            rule,
                            tainted_vars,
                            dominator_kills,
                        ));
                    }
                } else if let Ok(idx) = args_raw.parse::<usize>() {
                    if let Some(lt) = containers.list_get(recv, idx) {
                        return Some(lt);
                    }
                } else if let Some(mt) = containers.get_map_key(recv, args_raw) {
                    return Some(mt);
                } else if containers.has_map(recv) && is_quoted_literal_no_interp(args_raw) {
                    return Some(false);
                }
            }
            if !recv.is_empty() && short_m == "pop" {
                if args_raw.is_empty() {
                    if let Some(lt) = containers.list_last(recv) {
                        return Some(lt);
                    }
                } else if let Ok(idx) = args_raw.parse::<usize>() {
                    if let Some(lt) = containers.list_get(recv, idx) {
                        return Some(lt);
                    }
                } else if let Some(mt) = containers.get_map_key(recv, args_raw) {
                    return Some(mt);
                }
            }
            // Receiver concrete or CHA `Interface -> Single/Multi-Impl` dispatch
            if !recv.is_empty() {
                if let Some(r_ty) = var_types.get(recv) {
                    let cand_slice: &[String] = match helpers.interface_impls.get(r_ty) {
                        Some(impls) if !impls.is_empty() => impls.as_slice(),
                        _ => std::slice::from_ref(r_ty),
                    };
                    let mut saw_any_summary = false;
                    let mut all_clean_or_san = true;
                    let mut union_pass_mask = 0u32;
                    for cls_nm in cand_slice {
                        let qk = format!("{}.{}", cls_nm, short_m);
                        let is_c = helpers.class_const_return_methods.contains(&qk);
                        let is_s = helpers
                            .class_sanitizer_method_cwes
                            .get(&qk)
                            .is_some_and(|&m| helper_sanitizes_cwe(m, &rule.cwe));
                        let pm = helpers.class_passthrough_param_masks.get(&qk).copied().unwrap_or(0);
                        if is_c || is_s || pm != 0 {
                            saw_any_summary = true;
                            if !(is_c || is_s) {
                                all_clean_or_san = false;
                            }
                            if !is_s {
                                union_pass_mask |= pm;
                            }
                        } else {
                            all_clean_or_san = false;
                        }
                    }
                    if saw_any_summary {
                        if all_clean_or_san && union_pass_mask == 0 {
                            return Some(false);
                        }
                        if union_pass_mask != 0 {
                            let call_args = split_top_level_call_args_decl(args_raw);
                            let mut any_t = false;
                            for (ai, ca) in call_args.iter().take(16).enumerate() {
                                if (union_pass_mask & (1u32 << ai)) == 0 {
                                    continue;
                                }
                                let ca_tainted = resolve_container_or_helper_rhs_bounded(
                                    ca,
                                    stmt_line,
                                    lang_key,
                                    rule,
                                    tainted_vars,
                                    dominator_kills,
                                    containers,
                                    var_types,
                                    helpers,
                                    local_clean_fns,
                                    local_source_fns,
                                    depth + 1,
                                )
                                .unwrap_or_else(|| {
                                    is_expr_tainted_with_dom(
                                        ca,
                                        stmt_line,
                                        lang_key,
                                        rule,
                                        tainted_vars,
                                        dominator_kills,
                                    )
                                });
                                if ca_tainted {
                                    any_t = true;
                                    break;
                                }
                            }
                            return Some(any_t);
                        }
                    }
                }
            }
            if local_source_fns.contains(short_m) || helpers.source_return_methods.contains(short_m) {
                return Some(true);
            }
            if local_clean_fns.contains(short_m) || helpers.const_return_methods.contains(short_m) {
                return Some(false);
            }
            if let Some(&mask) = helpers.sanitizer_method_cwes.get(short_m) {
                if helper_sanitizes_cwe(mask, &rule.cwe) {
                    return Some(false);
                }
            } else if helpers.sanitizer_methods.contains(short_m) {
                return Some(false);
            }
        }
    }
    None
}

fn find_primary_call_lparen(t: &str) -> Option<usize> {
    let b = t.as_bytes();
    if b.last().copied() != Some(b')') {
        return None;
    }
    let mut depth = 0i32;
    let mut in_q: u8 = 0;
    let mut i = b.len();
    while i > 0 {
        i -= 1;
        let c = b[i];
        if in_q != 0 {
            if c == in_q && (i == 0 || b[i - 1] != b'\\') {
                in_q = 0;
            }
            continue;
        }
        if c == b'\'' || c == b'"' {
            in_q = c;
            continue;
        }
        if c == b')' {
            depth += 1;
        } else if c == b'(' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn is_java_infra_handle_param(
    lines: &[&str],
    fn_start_line: usize,
    param_line: usize,
    param_name: &str,
) -> bool {
    if matches!(
        param_name,
        "response"
            | "resp"
            | "session"
            | "filterChain"
            | "servletConfig"
            | "servletContext"
            | "bindingResult"
            | "modelMap"
            | "principal"
    ) {
        return true;
    }
    let lo = fn_start_line.saturating_sub(1);
    let hi = param_line.min(lines.len());
    if lo >= hi {
        return false;
    }
    let mut hdr = String::new();
    for ln in &lines[lo..hi] {
        hdr.push(' ');
        hdr.push_str(ln.trim());
    }
    const HANDLE_TYPES: &[&str] = &[
        "MultipartHttpServletRequest",
        "HttpServletRequest",
        "ServletRequest",
        "ServerHttpRequest",
        "NativeWebRequest",
        "WebRequest",
        "HttpServletResponse",
        "ServletResponse",
        "ServerHttpResponse",
        "HttpSession",
        "FilterChain",
        "ServletContext",
        "ServletConfig",
        "BindingResult",
        "Principal",
        "Locale",
        "ServletOutputStream",
        "OutputStream",
        "PrintWriter",
        "JspWriter",
        "Writer",
        "PageContext",
        "FacesContext",
        "ConstraintValidatorContext",
        "SpelExpressionParser",
        "ExpressionParser",
        "ELContext",
        "ModelMap",
        "RedirectAttributes",
    ];
    let hb = hdr.as_bytes();
    for ty in HANDLE_TYPES {
        let mut search_from = 0usize;
        while let Some(rel) = hdr.get(search_from..).and_then(|s| s.find(ty)) {
            let pos = search_from + rel;
            let left_ok = pos == 0 || !(hb[pos - 1].is_ascii_alphanumeric() || hb[pos - 1] == b'_');
            let end_ty = pos + ty.len();
            let right_ok = end_ty >= hb.len() || !(hb[end_ty].is_ascii_alphanumeric() || hb[end_ty] == b'_');
            if left_ok && right_ok {
                let tail = hdr.get(end_ty..).unwrap_or("").trim_start();
                let next_ident = tail
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .find(|s| !s.is_empty())
                    .unwrap_or("");
                if next_ident == param_name {
                    return true;
                }
            }
            search_from = end_ty;
        }
    }
    false
}

fn advance_lexical_brace_depth(raw_ln: &str, mut depth: i32) -> i32 {
    let b = raw_ln.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'"' | b'\'' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'{' => depth += 1,
            b'}' => depth = (depth - 1).max(0),
            _ => {}
        }
        i += 1;
    }
    depth
}

fn collect_java_class_member_fields(
    lines: &[&str],
    top_scopes: &[(usize, usize, String, Vec<(String, usize)>)],
) -> HashSet<String> {
    let mut fields = HashSet::new();
    let mut brace_depth = 0i32;
    for (idx, raw_ln) in lines.iter().enumerate() {
        let ln_no = idx + 1;
        let depth_before = brace_depth;
        brace_depth = advance_lexical_brace_depth(raw_ln, brace_depth);
        if depth_before != 1
            || top_scopes
                .iter()
                .any(|(s, e, _, _)| ln_no >= *s && ln_no <= *e)
        {
            continue;
        }
        let t = raw_ln.trim();
        if t.is_empty()
            || !t.ends_with(';')
            || t.starts_with("package ")
            || t.starts_with("import ")
            || (t.contains("static ") && t.contains("final "))
        {
            continue;
        }
        let lhs = t.split('=').next().unwrap_or(t).trim_end_matches(';').trim();
        if lhs.contains('(') || lhs.contains('{') || lhs.contains('}') {
            continue;
        }
        let raw_words: Vec<&str> = lhs.split_whitespace().filter(|w| !w.starts_with('@')).collect();
        let has_vis_mod = raw_words
            .iter()
            .any(|w| matches!(*w, "private" | "protected" | "public"));
        if !has_vis_mod {
            continue;
        }
        let toks: Vec<&str> = raw_words
            .into_iter()
            .filter(|w| {
                !matches!(
                    *w,
                    "private"
                        | "protected"
                        | "public"
                        | "static"
                        | "final"
                        | "volatile"
                        | "transient"
                )
            })
            .collect();
        if toks.len() >= 2 {
            let nm = toks[toks.len() - 1].trim();
            if !nm.is_empty()
                && nm
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                fields.insert(nm.to_string());
            }
        }
    }
    fields
}

fn collect_java_scope_local_decls(
    lines: &[&str],
    top_scopes: &[(usize, usize, String, Vec<(String, usize)>)],
) -> Vec<HashSet<String>> {
    let mut out = Vec::with_capacity(top_scopes.len());
    for (s_ln, e_ln, _, _) in top_scopes {
        let mut locals = HashSet::new();
        let lo = s_ln.saturating_sub(1);
        let hi = (*e_ln).min(lines.len());
        for raw in lines.get(lo..hi).unwrap_or(&[]) {
            let t = raw.trim();
            if t.is_empty() || t.starts_with("//") || t.starts_with('*') || t.starts_with("return ") {
                continue;
            }
            let head = t
                .split('=')
                .next()
                .unwrap_or(t)
                .trim_end_matches(';')
                .trim();
            if head.contains('(') && !head.starts_with("for") && !head.starts_with("catch") {
                continue;
            }
            let inner = if let Some(lp) = head.find('(') {
                head[lp + 1..]
                    .split([':', ')'])
                    .next()
                    .unwrap_or("")
                    .trim()
            } else {
                head
            };
            let words: Vec<&str> = inner
                .split_whitespace()
                .filter(|w| !matches!(*w, "final"))
                .collect();
            if words.len() >= 2 {
                let ty = words[0];
                let var_cand = words[words.len() - 1]
                    .trim_matches(|c| c == '[' || c == ']' || c == ',')
                    .trim();
                let ty_ok = matches!(
                    ty,
                    "byte" | "short" | "int" | "long" | "float" | "double" | "boolean" | "char" | "var"
                ) || ty.as_bytes().first().is_some_and(|b| b.is_ascii_uppercase());
                if ty_ok
                    && !var_cand.is_empty()
                    && var_cand
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    locals.insert(var_cand.to_string());
                }
            }
        }
        out.push(locals);
    }
    out
}

fn is_java_xml_factory_ctor(rhs_t: &str) -> bool {
    const XML_CTORS: &[&str] = &[
        "DocumentBuilderFactory.newInstance",
        "SAXParserFactory.newInstance",
        "XMLInputFactory.newInstance",
        "XMLInputFactory.newFactory",
        "TransformerFactory.newInstance",
        "SAXTransformerFactory.newInstance",
        "SchemaFactory.newInstance",
        "new SAXReader(",
        "new SAXBuilder(",
    ];
    XML_CTORS.iter().any(|p| rhs_t.contains(p))
}

fn is_java_xml_hardening_call(short_c: &str, call_text: &str) -> bool {
    let has_true = call_text.contains("true") || call_text.contains("Boolean.TRUE");
    let has_false = call_text.contains("false") || call_text.contains("Boolean.FALSE");
    match short_c {
        "setFeature" => {
            (call_text.contains("disallow-doctype-decl") && has_true)
                || (call_text.contains("FEATURE_SECURE_PROCESSING") && has_true)
                || (call_text.contains("external-general-entities") && has_false)
                || (call_text.contains("external-parameter-entities") && has_false)
                || (call_text.contains("load-external-dtd") && has_false)
        }
        "setProperty" | "setAttribute" => {
            (call_text.contains("SUPPORT_DTD") && has_false)
                || (call_text.contains("IS_SUPPORTING_EXTERNAL_ENTITIES") && has_false)
                || (call_text.contains("ACCESS_EXTERNAL_DTD") && call_text.contains("\"\""))
        }
        "setExpandEntities" => has_false,
        "setEntityResolver" | "setXMLResolver" => true,
        _ => false,
    }
}

fn is_const_parse_expression_rhs(rhs_t: &str) -> bool {
    let Some(pos) = rhs_t.find(".parseExpression(") else {
        return false;
    };
    let after = &rhs_t[pos + ".parseExpression(".len()..];
    let Some(end_p) = after.rfind(')') else {
        return false;
    };
    let inner = after[..end_p].trim();
    let first_arg = inner.split(',').next().unwrap_or(inner).trim();
    !first_arg.is_empty() && is_quoted_literal_no_interp(first_arg)
}

fn compute_intra_file_clean_functions(
    ast_sum: &FileAstCfgSsaSummary,
    ordered_stmts: &[ExtractedAstStmt],
    lang_key: &str,
    rule: &DeclarativeSastRule,
    helpers: &HelperSummaryMap,
) -> (HashSet<String>, HashSet<String>) {
    let mut clean_fns = HashSet::new();
    let mut source_fns = HashSet::new();
    for _hop in 0..8 {
        let snap_clean = clean_fns.clone();
        let snap_src = source_fns.clone();
        let mut changed = false;
        for f in &ast_sum.functions {
            let short_fn = f
                .fn_name
                .rsplit(['.', ':'])
                .next()
                .unwrap_or(&f.fn_name);
            if short_fn.is_empty()
                || matches!(
                    short_fn,
                    "doPost" | "doGet" | "main" | "init" | "__init__"
                )
            {
                continue;
            }
            let mut tv: HashMap<String, usize> = HashMap::new();
            let mut cont = ContainerTaintState::default();
            let mut vt: HashMap<String, String> = HashMap::new();
            for p in &f.params {
                if !is_safe_infra_param(&p.name) {
                    tv.insert(p.name.trim_start_matches('$').to_string(), p.line);
                }
            }
            if !f.params.is_empty() && tv.is_empty() {
                continue;
            }
            let mut saw_ret = false;
            let mut any_tainted_ret = false;
            for st in ordered_stmts {
                if st.line < f.start_line || st.line > f.end_line {
                    continue;
                }
                if apply_container_write_op(
                    &st.container_write,
                    st.line,
                    st.branch_depth,
                    lang_key,
                    rule,
                    &tv,
                    &ast_sum.dominator_kills,
                    &mut cont,
                ) {
                    continue;
                }
                if st.is_assign {
                    let rhs_trim = st.rhs_text.trim();
                    if let Some(inferred_ty) = infer_rhs_constructed_type(rhs_trim, helpers) {
                        for lv in &st.lhs_vars {
                            vt.insert(lv.trim_start_matches('$').to_string(), inferred_ty.clone());
                        }
                    }
                    if rhs_trim == "[]"
                        || rhs_trim == "{}"
                        || st.rhs_text.contains("ArrayList")
                        || st.rhs_text.contains("HashMap")
                    {
                        if st.branch_depth == 0 {
                            for lv in &st.lhs_vars {
                                let c = lv.trim_start_matches('$');
                                tv.remove(c);
                                cont.list_entries.remove(c);
                                cont.clear_map(c);
                            }
                        }
                        continue;
                    }
                    if let Some(pt) = resolve_container_or_helper_rhs(
                        &st.rhs_text,
                        st.line,
                        lang_key,
                        rule,
                        &tv,
                        &ast_sum.dominator_kills,
                        &cont,
                        &vt,
                        helpers,
                        &snap_clean,
                        &snap_src,
                    ) {
                        for lv in &st.lhs_vars {
                            let c = lv.trim_start_matches('$').to_string();
                            if pt {
                                tv.insert(c, st.line);
                            } else if st.branch_depth == 0 {
                                tv.remove(&c);
                            }
                        }
                        continue;
                    }
                    let killed = expr_has_sanitizer_call(&st.rhs_text, &rule.sanitizers)
                        || is_pure_constant_expr(&st.rhs_text);
                    if killed {
                        if st.branch_depth == 0 {
                            for lv in &st.lhs_vars {
                                tv.remove(lv.trim_start_matches('$'));
                            }
                        }
                    } else {
                        let has_t =
                            expr_has_lang_untrusted_source(&st.rhs_text, lang_key, &rule.sources)
                                || extract_identifiers_ascii(&st.rhs_text).iter().any(|id| {
                                    tv.get(id.as_str())
                                        .map(|&asn_ln| {
                                            !is_killed_by_dominator_in_expr(
                                                id,
                                                st.line,
                                                asn_ln,
                                                &rule.cwe,
                                                &st.rhs_text,
                                                &ast_sum.dominator_kills,
                                            )
                                        })
                                        .unwrap_or(false)
                                });
                        for lv in &st.lhs_vars {
                            let c = lv.trim_start_matches('$').to_string();
                            if has_t {
                                if !is_safe_infra_param(&c) {
                                    tv.insert(c, st.line);
                                }
                            } else if st.branch_depth == 0 {
                                tv.remove(&c);
                            }
                        }
                    }
                    continue;
                }
                if st.is_call && !st.receiver_var.is_empty() {
                    let sc = st.short_callee.as_str();
                    let arg_t = |a: &str| -> bool {
                        is_expr_tainted_with_dom(
                            a,
                            st.line,
                            lang_key,
                            rule,
                            &tv,
                            &ast_sum.dominator_kills,
                        )
                    };
                    if (sc == "put" || sc == "setProperty") && st.args_text.len() == 2 {
                        cont.set_map_key(&st.receiver_var, &st.args_text[0], arg_t(&st.args_text[1]));
                    } else if sc == "set" && st.args_text.len() == 3 {
                        let ck = format!(
                            "\"{}:{}\"",
                            unquote_lit(&st.args_text[0]),
                            unquote_lit(&st.args_text[1])
                        );
                        cont.set_map_key(&st.receiver_var, &ck, arg_t(&st.args_text[2]));
                    } else if (sc == "add" || sc == "append" || sc == "push")
                        && st.args_text.len() == 1
                    {
                        let vt_a = arg_t(&st.args_text[0]);
                        cont.list_push(&st.receiver_var, vt_a);
                        if sc == "append" && vt_a {
                            tv.insert(st.receiver_var.clone(), st.line);
                        }
                    } else if matches!(
                        sc,
                        "extend" | "update" | "write" | "writelines" | "WriteString"
                    ) && st.args_text.len() == 1
                    {
                        if arg_t(&st.args_text[0]) && !is_safe_infra_param(&st.receiver_var) {
                            tv.insert(st.receiver_var.clone(), st.line);
                        }
                    } else if (sc == "add" || sc == "insert") && st.args_text.len() == 2 {
                        if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                            cont.list_insert(&st.receiver_var, idx, arg_t(&st.args_text[1]));
                        }
                    } else if sc == "pop" && st.args_text.is_empty() {
                        let _ = cont.list_pop_last(&st.receiver_var);
                    } else if (sc == "remove" || sc == "pop") && st.args_text.len() == 1 {
                        if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                            cont.list_remove(&st.receiver_var, idx);
                        } else if sc == "pop" {
                            cont.remove_map_key(&st.receiver_var, &st.args_text[0]);
                        }
                    } else if st.args_text.len() == 1 {
                        if let Some(prop) = extract_bean_setter_prop(sc) {
                            cont.set_map_key(
                                &st.receiver_var,
                                &format!("\"bean:{prop}\""),
                                arg_t(&st.args_text[0]),
                            );
                        }
                    }
                }
                if st.is_return {
                    saw_ret = true;
                    let r = &st.rhs_text;
                    let ret_t = if let Some(pt) = resolve_container_or_helper_rhs(
                        r,
                        st.line,
                        lang_key,
                        rule,
                        &tv,
                        &ast_sum.dominator_kills,
                        &cont,
                        &vt,
                        helpers,
                        &snap_clean,
                        &snap_src,
                    ) {
                        pt
                    } else {
                        is_expr_tainted_with_dom(
                            r,
                            st.line,
                            lang_key,
                            rule,
                            &tv,
                            &ast_sum.dominator_kills,
                        )
                    };
                    if ret_t {
                        any_tainted_ret = true;
                    }
                }
            }
            if saw_ret && !any_tainted_ret {
                if clean_fns.insert(short_fn.to_string()) {
                    changed = true;
                }
            } else if f.params.is_empty() && saw_ret && any_tainted_ret
                && source_fns.insert(short_fn.to_string())
            {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    (clean_fns, source_fns)
}

fn split_top_level_call_args_decl(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut dp = 0i32;
    let mut db = 0i32;
    let mut dc = 0i32;
    let mut in_q = 0u8;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            in_q = b;
            i += 1;
            continue;
        }
        match b {
            b'(' => dp += 1,
            b')' => dp = (dp - 1).max(0),
            b'[' => db += 1,
            b']' => db = (db - 1).max(0),
            b'{' => dc += 1,
            b'}' => dc = (dc - 1).max(0),
            b',' if dp == 0 && db == 0 && dc == 0 => {
                if let Some(seg) = s.get(start..i) {
                    out.push(seg.trim());
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(seg) = s.get(start..) {
        let t = seg.trim();
        if !t.is_empty() {
            out.push(t);
        }
    }
    out
}

fn collect_intra_file_type_names(clean_lines: &[&str]) -> HashSet<String> {
    let mut out = HashSet::new();
    for raw in clean_lines {
        let t = raw.trim();
        for kw in ["class ", "interface ", "record ", "enum "] {
            if let Some(pos) = t.find(kw) {
                if pos == 0 || t.as_bytes()[pos - 1].is_ascii_whitespace() {
                    let after = t[pos + kw.len()..].trim_start();
                    let nm: String = after
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !nm.is_empty() {
                        out.insert(nm);
                    }
                }
            }
        }
    }
    out
}

fn expr_has_shell_exec_flag(s: &str) -> bool {
    for tok in ["\"-c\"", "'-c'", "\"/c\"", "'/c'", "shell=True", "shell = True"] {
        if s.contains(tok) {
            return true;
        }
    }
    false
}

fn is_python_pathlib_receiver_sink(short_c: &str, recv_var: &str) -> bool {
    if matches!(
        short_c,
        "read_text" | "read_bytes" | "write_text" | "write_bytes" | "touch"
    ) {
        return !recv_var.is_empty();
    }
    if matches!(
        short_c,
        "open" | "unlink" | "rmdir" | "mkdir" | "rename" | "replace" | "chmod"
    ) && !recv_var.is_empty()
    {
        return !matches!(
            recv_var,
            "io"
                | "codecs"
                | "os"
                | "shutil"
                | "tarfile"
                | "zipfile"
                | "shelve"
                | "dbm"
                | "gzip"
                | "bz2"
                | "lzma"
                | "wave"
                | "urllib.request"
                | "Image"
        );
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn evaluate_file_against_rules(
    file_path: &str,
    lang_key: &str,
    lexer_lang: SourceLang,
    content: &str,
    rules: &[DeclarativeSastRule],
    ast_sum: &FileAstCfgSsaSummary,
    stmts: &[ExtractedAstStmt],
    helpers: &HelperSummaryMap,
    ccpp_bounds: Option<&crate::rust_ccpp_buffer_bounds::CCppBoundsReport>,
) -> Vec<DeclarativeSastHit> {
    let _ = lexer_lang;
    let lines: Vec<&str> = content.lines().collect();
    let mut hits = Vec::new();
    let mut seen_dedup: HashSet<(String, usize)> = HashSet::new();
    let file_has_py_xml = content.contains("xml")
        || content.contains("lxml")
        || content.contains("etree")
        || content.contains("ElementTree")
        || content.contains("minidom")
        || content.contains("pulldom")
        || content.contains("xpath");

    let stripped_bytes =
        crate::rust_sast_lexer_engine::strip_comments_for_lang(content.as_bytes(), lexer_lang);
    let stripped_src =
        String::from_utf8(stripped_bytes).unwrap_or_else(|_| content.to_string());
    let clean_lines: Vec<&str> = stripped_src.lines().collect();
    let file_type_names = collect_intra_file_type_names(&clean_lines);

    for rule in rules {
        if !rule.languages.contains(lang_key) {
            continue;
        }

        let mut sorted_fns = ast_sum.functions.clone();
        sorted_fns.sort_by_key(|f| (f.start_line, std::cmp::Reverse(f.end_line)));
        let mut top_scopes: Vec<(usize, usize, String, Vec<(String, usize)>)> = Vec::new();
        let mut scope_total_arities: Vec<usize> = Vec::new();
        let mut scope_param_orig_slots: Vec<Vec<usize>> = Vec::new();
        for f in &sorted_fns {
            let short_fn = f
                .fn_name
                .rsplit(|c| c == '.' || c == ':')
                .next()
                .unwrap_or(&f.fn_name)
                .to_string();
            let mut f_params = Vec::new();
            let mut f_orig_slots = Vec::new();
            for p in &f.params {
                let clean_p = p.name.trim_start_matches('$').to_string();
                if is_safe_infra_param(&p.name)
                    || (lang_key == "java"
                        && is_java_infra_handle_param(&clean_lines, f.start_line, p.line, &clean_p))
                {
                    continue;
                }
                f_params.push((clean_p, p.line));
                f_orig_slots.push(p.index);
            }
            // Inherit non-infra parameters from enclosing outer function scopes while keeping sibling inner scopes isolated
            for (o_s, o_e, _, ref o_params) in &top_scopes {
                if f.start_line >= *o_s && f.end_line <= *o_e {
                    for op in o_params {
                        if !f_params.iter().any(|(nm, _)| nm == &op.0) {
                            f_params.push(op.clone());
                            f_orig_slots.push(usize::MAX);
                        }
                    }
                }
            }
            let call_arity = f.params.iter().map(|p| p.index + 1).max().unwrap_or(0);
            top_scopes.push((f.start_line, f.end_line.max(f.start_line), short_fn, f_params));
            scope_total_arities.push(call_arity);
            scope_param_orig_slots.push(f_orig_slots);
        }
        let (java_class_fields, java_scope_locals) = if lang_key == "java" {
            (
                collect_java_class_member_fields(&clean_lines, &top_scopes),
                collect_java_scope_local_decls(&clean_lines, &top_scopes),
            )
        } else {
            (HashSet::new(), Vec::new())
        };
        let java_simple_eval_scopes: Vec<bool> = if lang_key == "java" {
            top_scopes
                .iter()
                .map(|(s_ln, e_ln, _, _)| {
                    let lo = s_ln.saturating_sub(1);
                    let hi = (*e_ln).min(clean_lines.len());
                    let mut saw_simple = false;
                    let mut saw_std = false;
                    for raw in clean_lines.get(lo..hi).unwrap_or(&[]) {
                        let code_ln = strip_non_interp_string_text(raw);
                        if code_ln.contains("SimpleEvaluationContext") {
                            saw_simple = true;
                        }
                        if code_ln.contains("StandardEvaluationContext") {
                            saw_std = true;
                        }
                    }
                    saw_simple && !saw_std
                })
                .collect()
        } else {
            Vec::new()
        };

        let find_innermost_scope = |ln: usize| -> Option<usize> {
            top_scopes
                .iter()
                .enumerate()
                .filter(|(_, (s_ln, e_ln, _, _))| ln >= *s_ln && ln <= *e_ln)
                .min_by_key(|(_, (s_ln, e_ln, _, _))| e_ln.saturating_sub(*s_ln))
                .map(|(idx, _)| idx)
        };

        let mut ordered = stmts.to_vec();
        ordered.sort_by_key(|s| (s.line, s.seq));
        let (local_clean_fns, local_source_fns) =
            compute_intra_file_clean_functions(ast_sum, &ordered, lang_key, rule, helpers);
        let file_has_sax_ges = content.contains("feature_external_ges, True")
            || content.contains("feature_external_pes, True");

        // 8-Hop Intra-File Per-Parameter Call-Site & Class-Field Taint Fixpoint
        let resolve_intra_call_key =
            |st: &ExtractedAstStmt, caller_si: Option<usize>| -> Option<String> {
                if !st.is_call || st.short_callee.is_empty() {
                    return None;
                }
                let recv_ok = st.receiver_var.is_empty()
                    || matches!(
                        st.receiver_var.as_str(),
                        "this" | "self" | "$this" | "cls" | "super"
                    )
                    || file_type_names.contains(st.receiver_var.as_str())
                    || (matches!(lang_key, "c" | "cpp")
                        && ccpp_bounds
                            .is_some_and(|b| b.cpp_method_names.contains(st.short_callee.as_str())));
                if !recv_ok {
                    return None;
                }
                let call_arity = st.args_text.len();
                let mut fallback_ti: Option<usize> = None;
                for (ti, sc) in top_scopes.iter().enumerate() {
                    if Some(ti) == caller_si || sc.2 != st.short_callee {
                        continue;
                    }
                    let decl_arity = scope_total_arities.get(ti).copied().unwrap_or(0);
                    if decl_arity == call_arity {
                        return Some(format!("{}#{decl_arity}", sc.2));
                    }
                    if matches!(lang_key, "c" | "cpp")
                        && call_arity > decl_arity
                        && ccpp_bounds.is_some_and(|b| b.variadic_fns.contains(sc.2.as_str()))
                    {
                        return Some(format!("{}#{decl_arity}", sc.2));
                    }
                    if lang_key != "java" && call_arity < decl_arity && fallback_ti.is_none() {
                        fallback_ti = Some(ti);
                    }
                }
                fallback_ti.map(|ti| {
                    let da = scope_total_arities.get(ti).copied().unwrap_or(0);
                    format!("{}#{da}", top_scopes[ti].2)
                })
            };
        let mut called_intra_fns: HashSet<String> = HashSet::new();
        let mut intra_param_taint_mask: HashMap<String, u32> = HashMap::new();
        let mut intra_class_field_taint: HashMap<String, usize> = HashMap::new();
        if top_scopes.len() > 1 {
            for st in &ordered {
                let caller_si = find_innermost_scope(st.line);
                if let Some(tkey) = resolve_intra_call_key(st, caller_si) {
                    called_intra_fns.insert(tkey);
                }
            }
            for _hop in 0..8 {
                let mut next_param_mask = intra_param_taint_mask.clone();
                let mut next_field_taint = intra_class_field_taint.clone();
                let mut pre_tv: HashMap<String, usize> = HashMap::new();
                let mut pre_cont = ContainerTaintState::default();
                let mut pre_vt: HashMap<String, String> = HashMap::new();
                let mut pre_sc: Option<usize> = None;
                for st in &ordered {
                    let enc = find_innermost_scope(st.line);
                    if enc != pre_sc {
                        pre_tv.clear();
                        pre_cont.clear();
                        pre_vt.clear();
                        pre_sc = enc;
                        for (cf, cf_ln) in &intra_class_field_taint {
                            pre_tv.insert(format!("this.{cf}"), *cf_ln);
                            pre_tv.insert(format!("self.{cf}"), *cf_ln);
                            let shadowed = enc.map_or(true, |si| {
                                top_scopes[si].3.iter().any(|(pn, _)| pn == cf)
                                    || java_scope_locals
                                        .get(si)
                                        .is_some_and(|loc| loc.contains(cf))
                            });
                            if lang_key == "java" && !shadowed {
                                pre_tv.insert(cf.clone(), *cf_ln);
                            }
                        }
                        if let Some(si) = enc {
                            let sc_key = format!(
                                "{}#{}",
                                top_scopes[si].2,
                                scope_total_arities.get(si).copied().unwrap_or(0)
                            );
                            if called_intra_fns.contains(&sc_key) {
                                let mask =
                                    intra_param_taint_mask.get(&sc_key).copied().unwrap_or(0);
                                for (k_idx, (pn, pl)) in top_scopes[si].3.iter().enumerate() {
                                    let orig_slot = scope_param_orig_slots
                                        .get(si)
                                        .and_then(|v| v.get(k_idx))
                                        .copied()
                                        .unwrap_or(usize::MAX);
                                    if orig_slot < 30 && (mask & (1u32 << orig_slot)) != 0 {
                                        pre_tv.insert(pn.clone(), *pl);
                                    }
                                }
                            } else if rule.param_sources {
                                for (pn, pl) in &top_scopes[si].3 {
                                    pre_tv.insert(pn.clone(), *pl);
                                }
                            }
                        }
                    }
                    if apply_container_write_op(
                        &st.container_write,
                        st.line,
                        st.branch_depth,
                        lang_key,
                        rule,
                        &pre_tv,
                        &ast_sum.dominator_kills,
                        &mut pre_cont,
                    ) {
                        continue;
                    }
                    if st.is_assign {
                        let rhs_t = st.rhs_text.trim();
                        if let Some(ity) = infer_rhs_constructed_type(rhs_t, helpers) {
                            for lv in &st.lhs_vars {
                                pre_vt.insert(lv.trim_start_matches('$').to_string(), ity.clone());
                            }
                        }
                        let rhs_tainted = if let Some(pt) = resolve_container_or_helper_rhs(
                            &st.rhs_text,
                            st.line,
                            lang_key,
                            rule,
                            &pre_tv,
                            &ast_sum.dominator_kills,
                            &pre_cont,
                            &pre_vt,
                            helpers,
                            &local_clean_fns,
                            &local_source_fns,
                        ) {
                            pt
                        } else if expr_has_sanitizer_call(&st.rhs_text, &rule.sanitizers)
                            || is_pure_constant_expr(&st.rhs_text)
                        {
                            false
                        } else {
                            is_expr_tainted_with_dom(
                                &st.rhs_text,
                                st.line,
                                lang_key,
                                rule,
                                &pre_tv,
                                &ast_sum.dominator_kills,
                            )
                        };
                        for lv in &st.lhs_vars {
                            let cl = lv.trim_start_matches('$').to_string();
                            if rhs_tainted && !is_safe_infra_param(&cl) {
                                pre_tv.insert(cl.clone(), st.line);
                                if let Some(sf) = cl
                                    .strip_prefix("this.")
                                    .or_else(|| cl.strip_prefix("self."))
                                {
                                    next_field_taint.entry(sf.to_string()).or_insert(st.line);
                                } else if lang_key == "java" && java_class_fields.contains(&cl) {
                                    let shadowed = enc.map_or(true, |si| {
                                        top_scopes[si].3.iter().any(|(pn, _)| pn == &cl)
                                            || java_scope_locals
                                                .get(si)
                                                .is_some_and(|loc| loc.contains(&cl))
                                    });
                                    if !shadowed {
                                        next_field_taint.entry(cl).or_insert(st.line);
                                    }
                                }
                            } else if st.branch_depth == 0 {
                                pre_tv.remove(&cl);
                            }
                        }
                        continue;
                    }
                    if st.is_call && !st.receiver_var.is_empty() {
                        let sc = st.short_callee.as_str();
                        if (sc == "add" || sc == "append" || sc == "push")
                            && st.args_text.len() == 1
                        {
                            let vt_a = is_expr_tainted_with_dom(
                                &st.args_text[0],
                                st.line,
                                lang_key,
                                rule,
                                &pre_tv,
                                &ast_sum.dominator_kills,
                            );
                            pre_cont.list_push(&st.receiver_var, vt_a);
                            if sc == "append" && vt_a {
                                pre_tv.insert(st.receiver_var.clone(), st.line);
                            }
                        } else if (sc == "put" || sc == "setProperty") && st.args_text.len() == 2 {
                            let vt_v = is_expr_tainted_with_dom(
                                &st.args_text[1],
                                st.line,
                                lang_key,
                                rule,
                                &pre_tv,
                                &ast_sum.dominator_kills,
                            );
                            pre_cont.set_map_key(&st.receiver_var, &st.args_text[0], vt_v);
                        } else if st.args_text.len() == 1 {
                            if let Some(prop) = extract_bean_setter_prop(sc) {
                                let vt_p = is_expr_tainted_with_dom(
                                    &st.args_text[0],
                                    st.line,
                                    lang_key,
                                    rule,
                                    &pre_tv,
                                    &ast_sum.dominator_kills,
                                );
                                pre_cont.set_map_key(
                                    &st.receiver_var,
                                    &format!("\"bean:{prop}\""),
                                    vt_p,
                                );
                            }
                        }
                    }
                    if let Some(tkey) = resolve_intra_call_key(st, enc) {
                        let mut call_mask = 0u32;
                        for (a_idx, a) in st.args_text.iter().enumerate().take(30) {
                            let a_tainted = if is_pure_constant_expr(a)
                                || expr_has_sanitizer_call(a, &rule.sanitizers)
                            {
                                false
                            } else if let Some(pt) = resolve_container_or_helper_rhs(
                                a,
                                st.line,
                                lang_key,
                                rule,
                                &pre_tv,
                                &ast_sum.dominator_kills,
                                &pre_cont,
                                &pre_vt,
                                helpers,
                                &local_clean_fns,
                                &local_source_fns,
                            ) {
                                pt
                            } else {
                                is_expr_tainted_with_dom(
                                    a,
                                    st.line,
                                    lang_key,
                                    rule,
                                    &pre_tv,
                                    &ast_sum.dominator_kills,
                                ) || (!a.contains(".get(")
                                    && !a.contains('[')
                                    && extract_identifiers_ascii(a)
                                        .iter()
                                        .any(|id| pre_cont.list_any_tainted(id) == Some(true)))
                            };
                            if a_tainted {
                                call_mask |= 1u32 << a_idx;
                            }
                        }
                        if call_mask != 0 {
                            *next_param_mask.entry(tkey).or_insert(0) |= call_mask;
                        }
                    }
                }
                if next_param_mask == intra_param_taint_mask
                    && next_field_taint == intra_class_field_taint
                {
                    break;
                }
                intra_param_taint_mask = next_param_mask;
                intra_class_field_taint = next_field_taint;
            }
        }

        let mut tainted_vars: HashMap<String, usize> = HashMap::new();
        let mut containers = ContainerTaintState::default();
        let mut var_types: HashMap<String, String> = HashMap::new();
        let mut safe_xml_parser_vars: HashSet<String> = HashSet::new();
        let mut shell_cmd_list_vars: HashSet<String> = HashSet::new();
        let mut unhardened_xml_factories: HashSet<String> = HashSet::new();
        let mut hardened_xml_factories: HashSet<String> = HashSet::new();
        let mut unhardened_xml_parsers: HashSet<String> = HashSet::new();
        let mut safe_yaml_ctor_vars: HashSet<String> = HashSet::new();
        let mut unsafe_yaml_vars: HashSet<String> = HashSet::new();
        let mut std_spel_ctx_vars: HashSet<String> = HashSet::new();
        let mut const_spel_expr_vars: HashSet<String> = HashSet::new();
        let mut canon_path_vars: HashSet<String> = HashSet::new();
        let mut unterminated_canon_path_vars: HashSet<String> = HashSet::new();
        let mut active_scope_idx: Option<usize> = None;

        for st in &ordered {
            let enclosing_idx = find_innermost_scope(st.line);
            if enclosing_idx != active_scope_idx {
                tainted_vars.clear();
                containers.clear();
                var_types.clear();
                safe_xml_parser_vars.clear();
                shell_cmd_list_vars.clear();
                unhardened_xml_factories.clear();
                hardened_xml_factories.clear();
                unhardened_xml_parsers.clear();
                safe_yaml_ctor_vars.clear();
                unsafe_yaml_vars.clear();
                std_spel_ctx_vars.clear();
                const_spel_expr_vars.clear();
                canon_path_vars.clear();
                unterminated_canon_path_vars.clear();
                active_scope_idx = enclosing_idx;
                for (cf, cf_ln) in &intra_class_field_taint {
                    tainted_vars.insert(format!("this.{cf}"), *cf_ln);
                    tainted_vars.insert(format!("self.{cf}"), *cf_ln);
                    let shadowed = enclosing_idx.map_or(true, |si| {
                        top_scopes[si].3.iter().any(|(pn, _)| pn == cf)
                            || java_scope_locals
                                .get(si)
                                .is_some_and(|loc| loc.contains(cf))
                    });
                    if lang_key == "java" && !shadowed {
                        tainted_vars.insert(cf.clone(), *cf_ln);
                    }
                }
                if let Some(sc_i) = enclosing_idx {
                    let sc_key = format!(
                        "{}#{}",
                        top_scopes[sc_i].2,
                        scope_total_arities.get(sc_i).copied().unwrap_or(0)
                    );
                    if called_intra_fns.contains(&sc_key) {
                        let mask = intra_param_taint_mask.get(&sc_key).copied().unwrap_or(0);
                        for (k_idx, (p_name, p_ln)) in top_scopes[sc_i].3.iter().enumerate() {
                            let orig_slot = scope_param_orig_slots
                                .get(sc_i)
                                .and_then(|v| v.get(k_idx))
                                .copied()
                                .unwrap_or(usize::MAX);
                            if orig_slot < 30 && (mask & (1u32 << orig_slot)) != 0 {
                                tainted_vars.insert(p_name.clone(), *p_ln);
                            }
                        }
                    } else if rule.param_sources {
                        for (p_name, p_ln) in &top_scopes[sc_i].3 {
                            tainted_vars.insert(p_name.clone(), *p_ln);
                        }
                    }
                }
            }

            if apply_container_write_op(
                &st.container_write,
                st.line,
                st.branch_depth,
                lang_key,
                rule,
                &tainted_vars,
                &ast_sum.dominator_kills,
                &mut containers,
            ) {
                if let ContainerWriteOp::InitList { ref var, ref elem_exprs } = st.container_write {
                    if elem_exprs.iter().any(|e| expr_has_shell_exec_flag(e)) {
                        shell_cmd_list_vars.insert(var.trim_start_matches('$').to_string());
                    }
                }
                continue;
            }

            if st.is_assign {
                let rhs_t = st.rhs_text.trim();
                if let Some(inferred_ty) = infer_rhs_constructed_type(rhs_t, helpers) {
                    for lv in &st.lhs_vars {
                        var_types.insert(
                            lv.trim_start_matches('$').to_string(),
                            inferred_ty.clone(),
                        );
                    }
                }
                if lang_key == "java" {
                    for lv in &st.lhs_vars {
                        let cl = lv.trim_start_matches('$').to_string();
                        if is_java_xml_factory_ctor(rhs_t) {
                            unhardened_xml_factories.insert(cl.clone());
                            hardened_xml_factories.remove(&cl);
                            if rhs_t.contains("new SAXReader(") || rhs_t.contains("new SAXBuilder(")
                            {
                                unhardened_xml_parsers.insert(cl.clone());
                            }
                        } else if rhs_t.contains(".newDocumentBuilder(")
                            || rhs_t.contains(".newSAXParser(")
                            || rhs_t.contains(".getXMLReader(")
                            || rhs_t.contains(".newTransformer(")
                        {
                            let recv_f = rhs_t.split('.').next().unwrap_or("").trim();
                            if (unhardened_xml_factories.contains(recv_f)
                                || unhardened_xml_parsers.contains(recv_f))
                                && !hardened_xml_factories.contains(recv_f)
                            {
                                unhardened_xml_parsers.insert(cl.clone());
                            } else if st.branch_depth == 0 {
                                unhardened_xml_parsers.remove(&cl);
                            }
                        }
                        if rhs_t.contains("new SafeConstructor") || rhs_t.contains("SafeConstructor(")
                        {
                            safe_yaml_ctor_vars.insert(cl.clone());
                        } else if st.branch_depth == 0 {
                            safe_yaml_ctor_vars.remove(&cl);
                        }
                        if rhs_t.starts_with("new Yaml(")
                            || rhs_t.starts_with("new org.yaml.snakeyaml.Yaml(")
                        {
                            let uses_safe_ctor = rhs_t.contains("SafeConstructor")
                                || extract_identifiers_ascii(rhs_t)
                                    .iter()
                                    .any(|id| safe_yaml_ctor_vars.contains(id.as_str()));
                            if !uses_safe_ctor {
                                unsafe_yaml_vars.insert(cl.clone());
                            } else if st.branch_depth == 0 {
                                unsafe_yaml_vars.remove(&cl);
                            }
                        } else if rhs_t.contains("SafeConstructor") && st.branch_depth == 0 {
                            unsafe_yaml_vars.remove(&cl);
                        }
                        if rhs_t.contains("new StandardEvaluationContext") {
                            std_spel_ctx_vars.insert(cl.clone());
                        } else if rhs_t.contains("SimpleEvaluationContext") && st.branch_depth == 0
                        {
                            std_spel_ctx_vars.remove(&cl);
                        }
                        if rhs_t.contains(".parseExpression(") {
                            if is_const_parse_expression_rhs(rhs_t) {
                                const_spel_expr_vars.insert(cl.clone());
                            } else {
                                const_spel_expr_vars.remove(&cl);
                            }
                        }
                        let has_sep = rhs_t.contains("File.separator")
                            || rhs_t.contains("separatorChar")
                            || rhs_t.contains("+ \"/\"")
                            || rhs_t.contains("+ '\\\\'");
                        if rhs_t.contains(".getCanonicalPath()") {
                            canon_path_vars.insert(cl.clone());
                            if !has_sep {
                                unterminated_canon_path_vars.insert(cl);
                            } else {
                                unterminated_canon_path_vars.remove(&cl);
                            }
                        } else if has_sep {
                            unterminated_canon_path_vars.remove(&cl);
                        }
                    }
                }
                if rhs_t.contains(".replace('\\'', '&apos;')")
                    || rhs_t.contains(".replace(\"'\", \"&apos;\")")
                    || rhs_t.contains(".replace(\"'\", '&apos;')")
                    || rhs_t.contains(".replace('\\'', \"&apos;\")")
                {
                    if rule.cwe == "CWE-643" && st.branch_depth == 0 {
                        for lv in &st.lhs_vars {
                            tainted_vars.remove(lv.trim_start_matches('$'));
                        }
                        continue;
                    }
                }
                for lv in &st.lhs_vars {
                    let cl = lv.trim_start_matches('$');
                    if rhs_t.contains("XMLParser(")
                        && (rhs_t.contains("resolve_entities=False")
                            || rhs_t.contains("resolve_entities = False"))
                    {
                        safe_xml_parser_vars.insert(cl.to_string());
                    } else if st.branch_depth == 0 {
                        safe_xml_parser_vars.remove(cl);
                    }
                    if expr_has_shell_exec_flag(rhs_t) {
                        shell_cmd_list_vars.insert(cl.to_string());
                    } else if st.branch_depth == 0 && (rhs_t == "[]" || rhs_t == "{}") {
                        shell_cmd_list_vars.remove(cl);
                    }
                }
                if rhs_t == "[]"
                    || rhs_t == "{}"
                    || st.rhs_text.contains("ArrayList")
                    || st.rhs_text.contains("HashMap")
                {
                    if st.branch_depth == 0 {
                        for lv in &st.lhs_vars {
                            let clean = lv.trim_start_matches('$');
                            tainted_vars.remove(clean);
                            containers.list_entries.remove(clean);
                            containers.clear_map(clean);
                        }
                    }
                    continue;
                }
                if let Some(precise_taint) = resolve_container_or_helper_rhs(
                    &st.rhs_text,
                    st.line,
                    lang_key,
                    rule,
                    &tainted_vars,
                    &ast_sum.dominator_kills,
                    &containers,
                    &var_types,
                    helpers,
                    &local_clean_fns,
                    &local_source_fns,
                ) {
                    for lv in &st.lhs_vars {
                        let clean_lv = lv.trim_start_matches('$').to_string();
                        if precise_taint {
                            if !is_safe_infra_param(&clean_lv) {
                                tainted_vars.insert(clean_lv, st.line);
                            }
                        } else if st.branch_depth == 0 {
                            tainted_vars.remove(&clean_lv);
                        }
                    }
                    continue;
                }
                let killed_by_san = expr_has_sanitizer_call(&st.rhs_text, &rule.sanitizers);
                let is_const = is_pure_constant_expr(&st.rhs_text);
                if killed_by_san || is_const {
                    if st.branch_depth == 0 {
                        for lv in &st.lhs_vars {
                            tainted_vars.remove(lv.trim_start_matches('$'));
                        }
                    }
                } else {
                    let rhs_ids = extract_identifiers_ascii(&st.rhs_text);
                    let has_src = expr_has_lang_untrusted_source(&st.rhs_text, lang_key, &rule.sources);
                    let has_tainted_id = rhs_ids.iter().any(|id| {
                        tainted_vars
                            .get(id.as_str())
                            .map(|&asn_ln| {
                                !is_killed_by_dominator_in_expr(
                                    id,
                                    st.line,
                                    asn_ln,
                                    &rule.cwe,
                                    &st.rhs_text,
                                    &ast_sum.dominator_kills,
                                )
                            })
                            .unwrap_or(false)
                    });
                    for lv in &st.lhs_vars {
                        let clean_lv = lv.trim_start_matches('$').to_string();
                        if has_src || has_tainted_id {
                            if !is_safe_infra_param(&clean_lv) {
                                tainted_vars.insert(clean_lv, st.line);
                            }
                        } else if st.branch_depth == 0 {
                            tainted_vars.remove(&clean_lv);
                        }
                    }
                }
                continue;
            }

            // Track stateful Map/List/StringBuilder/Java-Dominator method mutations before checking sinks
            if st.is_call && !st.receiver_var.is_empty() {
                let sc = st.short_callee.as_str();
                if lang_key == "java" && is_java_xml_hardening_call(sc, &st.whole_call_text) {
                    hardened_xml_factories.insert(st.receiver_var.clone());
                    unhardened_xml_parsers.remove(&st.receiver_var);
                }
                if lang_key == "java"
                    && sc == "endsWith"
                    && (st.whole_call_text.contains("File.separator")
                        || st.whole_call_text.contains("separatorChar")
                        || st.whole_call_text.contains("\"/\""))
                {
                    unterminated_canon_path_vars.remove(&st.receiver_var);
                }
                if matches!(sc, "append" | "extend" | "insert" | "add" | "push")
                    && st.args_text.iter().any(|a| expr_has_shell_exec_flag(a))
                {
                    shell_cmd_list_vars.insert(st.receiver_var.clone());
                }
                let arg_is_tainted = |a: &str| -> bool {
                    is_expr_tainted_with_dom(
                        a,
                        st.line,
                        lang_key,
                        rule,
                        &tainted_vars,
                        &ast_sum.dominator_kills,
                    )
                };
                if (sc == "put" || sc == "setProperty") && st.args_text.len() == 2 {
                    containers.set_map_key(
                        &st.receiver_var,
                        &st.args_text[0],
                        arg_is_tainted(&st.args_text[1]),
                    );
                } else if sc == "set" && st.args_text.len() == 3 {
                    let comp_k = format!(
                        "\"{}:{}\"",
                        unquote_lit(&st.args_text[0]),
                        unquote_lit(&st.args_text[1])
                    );
                    containers.set_map_key(
                        &st.receiver_var,
                        &comp_k,
                        arg_is_tainted(&st.args_text[2]),
                    );
                } else if (sc == "add" || sc == "append" || sc == "push") && st.args_text.len() == 1 {
                    let t_val = arg_is_tainted(&st.args_text[0]);
                    containers.list_push(&st.receiver_var, t_val);
                    if sc == "append" && t_val && !is_safe_infra_param(&st.receiver_var) {
                        tainted_vars.insert(st.receiver_var.clone(), st.line);
                    }
                } else if (sc == "extend" || sc == "update" || sc == "write" || sc == "writelines" || sc == "WriteString") && st.args_text.len() == 1 {
                    if arg_is_tainted(&st.args_text[0]) && !is_safe_infra_param(&st.receiver_var) {
                        tainted_vars.insert(st.receiver_var.clone(), st.line);
                    }
                } else if (sc == "add" || sc == "insert") && st.args_text.len() == 2 {
                    if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                        containers.list_insert(
                            &st.receiver_var,
                            idx,
                            arg_is_tainted(&st.args_text[1]),
                        );
                    }
                } else if sc == "clear" && st.args_text.is_empty() {
                    containers.list_entries.remove(&st.receiver_var);
                    containers.clear_map(&st.receiver_var);
                    tainted_vars.remove(&st.receiver_var);
                } else if sc == "pop" && st.args_text.is_empty() {
                    let _ = containers.list_pop_last(&st.receiver_var);
                } else if (sc == "remove" || sc == "pop") && st.args_text.len() == 1 {
                    if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                        containers.list_remove(&st.receiver_var, idx);
                    } else if sc == "pop" {
                        containers.remove_map_key(&st.receiver_var, &st.args_text[0]);
                    }
                } else if st.args_text.len() == 1 {
                    if let Some(prop) = extract_bean_setter_prop(sc) {
                        containers.set_map_key(
                            &st.receiver_var,
                            &format!("\"bean:{prop}\""),
                            arg_is_tainted(&st.args_text[0]),
                        );
                    }
                }
            }

            if rule.mode == "dom-sink" {
                if !st.is_dom_prop_assign {
                    continue;
                }
                if !callee_matches_rule(&st.dom_prop_name, &st.dom_prop_name, &rule.callees) {
                    continue;
                }
                let rhs = st.args_text.first().map(|s| s.as_str()).unwrap_or("");
                if rhs.is_empty()
                    || is_pure_constant_expr(rhs)
                    || expr_has_sanitizer_call(rhs, &rule.sanitizers)
                {
                    continue;
                }
                if rule.cwe == "CWE-601" && is_fixed_prefix_query_only_redirect(rhs) {
                    continue;
                }
                let rhs_ids = extract_identifiers_ascii(rhs);
                let is_tainted = expr_has_lang_untrusted_source(rhs, lang_key, &rule.sources)
                    || rhs_ids.iter().any(|id| {
                        tainted_vars
                            .get(id.as_str())
                            .map(|&asn_ln| {
                                !is_killed_by_dominator(
                                    id,
                                    st.line,
                                    asn_ln,
                                    &rule.cwe,
                                    &ast_sum.dominator_kills,
                                )
                            })
                            .unwrap_or(false)
                    });
                if !is_tainted {
                    continue;
                }
                if seen_dedup.insert((rule.id.clone(), st.line)) {
                    let snip = lines
                        .get(st.line.saturating_sub(1))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| st.whole_call_text.clone());
                    hits.push(DeclarativeSastHit {
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        category: rule.category.clone(),
                        severity: rule.severity.clone(),
                        cvss: rule.cvss,
                        cwe: rule.cwe.clone(),
                        owasp: rule.owasp.clone(),
                        qod: rule.qod,
                        file_path: file_path.to_string(),
                        line: st.line,
                        callee: st.dom_prop_name.clone(),
                        snippet: snip,
                        remediation: rule.remediation.clone(),
                    });
                }
                continue;
            }

            if !st.is_call {
                continue;
            }

            let direct_match = callee_matches_rule(&st.full_callee, &st.short_callee, &rule.callees);
            let mut wrapper_arg_indices: Vec<usize> = Vec::new();
            if !direct_match && rule.mode == "taint" {
                if let Some(fwds) = helpers.sink_wrapper_methods.get(st.short_callee.as_str()) {
                    for fwd in fwds {
                        if !callee_matches_rule(
                            &fwd.inner_full_callee,
                            &fwd.inner_short_callee,
                            &rule.callees,
                        ) {
                            continue;
                        }
                        if rule.cwe == "CWE-643"
                            && lang_key == "python"
                            && matches!(
                                fwd.inner_short_callee.as_str(),
                                "find" | "findall" | "iterfind" | "findtext"
                            )
                            && (!file_has_py_xml
                                || fwd.inner_full_callee.starts_with("re.")
                                || fwd.inner_full_callee.starts_with("str."))
                        {
                            continue;
                        }
                        if !rule.arg_must_not_contain_any.is_empty()
                            && rule
                                .arg_must_not_contain_any
                                .iter()
                                .any(|neg| !neg.is_empty() && fwd.inner_call_text.contains(neg.as_str()))
                        {
                            continue;
                        }
                        if !rule.arg_must_contain_any.is_empty()
                            && !rule.arg_must_contain_any.iter().any(|req| {
                                !req.is_empty()
                                    && (fwd.inner_call_text.contains(req.as_str())
                                        || (req == "SAX_EXT_GES_ACTIVE" && file_has_sax_ges))
                            })
                        {
                            continue;
                        }
                        if rule.require_single_arg && fwd.inner_arg_idx > 0 {
                            continue;
                        }
                        if !rule.tainted_arg_indices.is_empty()
                            && !rule.tainted_arg_indices.contains(&fwd.inner_arg_idx)
                        {
                            continue;
                        }
                        if !wrapper_arg_indices.contains(&fwd.param_idx) {
                            wrapper_arg_indices.push(fwd.param_idx);
                        }
                    }
                }
            }
            if !direct_match && wrapper_arg_indices.is_empty() {
                continue;
            }

            // Gate Python ElementTree `.find` / `.findall` / `.iterfind` / `.findtext` on XML imports & non-`re` receiver
            if direct_match
                && rule.cwe == "CWE-643"
                && lang_key == "python"
                && matches!(
                    st.short_callee.as_str(),
                    "find" | "findall" | "iterfind" | "findtext"
                )
            {
                if !file_has_py_xml
                    || st.receiver_var == "re"
                    || st.full_callee.starts_with("re.")
                    || st.full_callee.starts_with("str.")
                {
                    continue;
                }
            }

            // Suppress Python `lxml.etree` XXE when a safe `XMLParser(resolve_entities=False)` variable is passed
            if rule.cwe == "CWE-611" && lang_key == "python" && st.args_text.len() >= 2 {
                let uses_safe_parser = st.args_text.iter().skip(1).any(|a| {
                    extract_identifiers_ascii(a)
                        .iter()
                        .any(|id| safe_xml_parser_vars.contains(id.as_str()))
                });
                if uses_safe_parser {
                    continue;
                }
            }

            if direct_match
                && lang_key == "java"
                && rule.cwe == "CWE-79"
                && matches!(
                    st.receiver_var.as_str(),
                    "Files"
                        | "FileUtils"
                        | "IOUtils"
                        | "String"
                        | "MessageFormat"
                        | "DateFormat"
                        | "SimpleDateFormat"
                        | "DateTimeFormatter"
                        | "NumberFormat"
                        | "DecimalFormat"
                        | "RandomAccessFile"
                )
            {
                continue;
            }

            if direct_match && !rule.arg_must_not_contain_any.is_empty() {
                let blocked = rule
                    .arg_must_not_contain_any
                    .iter()
                    .any(|neg| !neg.is_empty() && st.whole_call_text.contains(neg.as_str()));
                if blocked {
                    continue;
                }
            }
            // Suppress SpEL `parseExpression(...)` when the enclosing Java method evaluates strictly against `SimpleEvaluationContext`
            if lang_key == "java"
                && st.short_callee == "parseExpression"
                && matches!(rule.cwe.as_str(), "CWE-94" | "CWE-917")
                && enclosing_idx
                    .and_then(|si| java_simple_eval_scopes.get(si))
                    .copied()
                    .unwrap_or(false)
            {
                continue;
            }

            let java_xxe_active = lang_key == "java"
                && ((!st.receiver_var.is_empty()
                    && (unhardened_xml_parsers.contains(&st.receiver_var)
                        || (unhardened_xml_factories.contains(&st.receiver_var)
                            && !hardened_xml_factories.contains(&st.receiver_var))))
                    || (is_java_xml_factory_ctor(&st.full_callee)
                        && !st.full_callee.contains("setFeature")));
            let java_snakeyaml_active = lang_key == "java"
                && ((!st.receiver_var.is_empty() && unsafe_yaml_vars.contains(&st.receiver_var))
                    || {
                        let yaml_recv = st
                            .full_callee
                            .rsplit_once('.')
                            .map(|(r, _)| r.trim())
                            .unwrap_or("");
                        (yaml_recv.starts_with("new Yaml(")
                            || yaml_recv.starts_with("new org.yaml.snakeyaml.Yaml("))
                            && !yaml_recv.contains("SafeConstructor")
                            && !extract_identifiers_ascii(yaml_recv)
                                .iter()
                                .any(|id| safe_yaml_ctor_vars.contains(id.as_str()))
                    });
            let java_spel_std_ctx_active = lang_key == "java"
                && (st.receiver_var.is_empty()
                    || (!const_spel_expr_vars.contains(&st.receiver_var)
                        && is_expr_tainted_with_dom(
                            &st.receiver_var,
                            st.line,
                            lang_key,
                            rule,
                            &tainted_vars,
                            &ast_sum.dominator_kills,
                        )))
                && !is_const_parse_expression_rhs(&st.full_callee)
                && (st.whole_call_text.contains("StandardEvaluationContext")
                    || st.args_text.iter().any(|a| {
                        extract_identifiers_ascii(a)
                            .iter()
                            .any(|id| std_spel_ctx_vars.contains(id.as_str()))
                    }));
            let java_partial_path_active = lang_key == "java"
                && st.short_callee == "startsWith"
                && st.args_text.len() == 1
                && (st.full_callee.contains(".getCanonicalPath().startsWith")
                    || (!st.receiver_var.is_empty() && canon_path_vars.contains(&st.receiver_var)))
                && {
                    let a0 = st.args_text[0].trim();
                    let raw_line = clean_lines.get(st.line.saturating_sub(1)).copied().unwrap_or("");
                    let line_has_sep = raw_line.contains("File.separator")
                        || raw_line.contains("separatorChar")
                        || raw_line.contains("+ \"/\"")
                        || raw_line.contains("endsWith(");
                    !line_has_sep
                        && ((a0.ends_with(".getCanonicalPath()")
                            && !a0.contains("File.separator")
                            && !a0.contains("+ \"/\""))
                            || unterminated_canon_path_vars.contains(a0))
                };

            if direct_match && !rule.arg_must_contain_any.is_empty() {
                let matched_req = rule.arg_must_contain_any.iter().any(|req| {
                    !req.is_empty()
                        && (st.whole_call_text.contains(req.as_str())
                            || (req == "SAX_EXT_GES_ACTIVE" && file_has_sax_ges)
                            || (req == "JAVA_XXE_UNHARDENED_ACTIVE" && java_xxe_active)
                            || (req == "SNAKEYAML_UNSAFE_CTOR_ACTIVE" && java_snakeyaml_active)
                            || (req == "SPEL_STD_CTX_ACTIVE" && java_spel_std_ctx_active)
                            || (req == "JAVA_PARTIAL_PATH_TRAVERSAL_ACTIVE"
                                && java_partial_path_active)
                            || (req == "SHELL_EXEC_ACTIVE"
                                && st.args_text.first().is_some_and(|a0| {
                                    extract_identifiers_ascii(a0)
                                        .iter()
                                        .any(|id| shell_cmd_list_vars.contains(id.as_str()))
                                })))
                });
                if !matched_req {
                    continue;
                }
            }

            if rule.mode == "call-ast" {
                if seen_dedup.insert((rule.id.clone(), st.line)) {
                    let snip = lines
                        .get(st.line.saturating_sub(1))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| st.whole_call_text.clone());
                    hits.push(DeclarativeSastHit {
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        category: rule.category.clone(),
                        severity: rule.severity.clone(),
                        cvss: rule.cvss,
                        cwe: rule.cwe.clone(),
                        owasp: rule.owasp.clone(),
                        qod: rule.qod,
                        file_path: file_path.to_string(),
                        line: st.line,
                        callee: st.full_callee.clone(),
                        snippet: snip,
                        remediation: rule.remediation.clone(),
                    });
                }
                continue;
            }

            // Default `mode == "taint"`:
            let check_pathlib_recv = direct_match
                && rule.cwe == "CWE-22"
                && lang_key == "python"
                && is_python_pathlib_receiver_sink(&st.short_callee, &st.receiver_var);

            if st.args_text.is_empty() && !check_pathlib_recv {
                continue;
            }

            // Parameterized query suppression: e.g. `cursor.execute(sql_const, (uid,))` or `db.Query("... $1", uid)`
            if direct_match && rule.require_single_arg && st.args_text.len() >= 2 {
                let first_arg = &st.args_text[0];
                let first_ids = extract_identifiers_ascii(first_arg);
                let first_tainted = expr_has_lang_untrusted_source(first_arg, lang_key, &rule.sources)
                    || first_ids.iter().any(|id| tainted_vars.contains_key(id.as_str()));
                if !first_tainted {
                    continue;
                }
            }

            let check_indices: Vec<usize> = if !direct_match {
                wrapper_arg_indices
            } else if rule.tainted_arg_indices.is_empty() {
                (0..st.args_text.len()).collect()
            } else {
                rule.tainted_arg_indices.clone()
            };

            let is_var_live_tainted = |id: &str, expr_ctx: &str| -> bool {
                if let Some(&asn_ln) = tainted_vars.get(id) {
                    if !is_killed_by_dominator_in_expr(
                        id,
                        st.line,
                        asn_ln,
                        &rule.cwe,
                        expr_ctx,
                        &ast_sum.dominator_kills,
                    ) {
                        let phi_clean = ast_sum.phi_nodes.iter().any(|phi| {
                            phi.var_name.trim_start_matches('$') == id
                                && !phi.may_tainted
                                && phi.join_line <= st.line
                                && asn_ln < phi.join_line
                        });
                        if !phi_clean {
                            return true;
                        }
                    }
                }
                !expr_ctx.contains(".get(")
                    && !expr_ctx.contains('[')
                    && containers.list_any_tainted(id) == Some(true)
            };

            let mut arg_tainted = false;
            if check_pathlib_recv {
                if !is_pure_constant_expr(&st.receiver_var)
                    && !expr_has_sanitizer_call(&st.receiver_var, &rule.sanitizers)
                    && (expr_has_lang_untrusted_source(&st.receiver_var, lang_key, &rule.sources)
                        || extract_identifiers_ascii(&st.receiver_var)
                            .iter()
                            .any(|id| is_var_live_tainted(id.as_str(), &st.receiver_var)))
                {
                    arg_tainted = true;
                }
            }

            if !arg_tainted {
                for idx in check_indices {
                    let Some(arg_s) = st.args_text.get(idx) else {
                        continue;
                    };
                    if is_pure_constant_expr(arg_s) || expr_has_sanitizer_call(arg_s, &rule.sanitizers) {
                        continue;
                    }
                    if rule.cwe == "CWE-601" && is_fixed_prefix_query_only_redirect(arg_s) {
                        continue;
                    }
                    if let Some(pt) = resolve_container_or_helper_rhs(
                        arg_s,
                        st.line,
                        lang_key,
                        rule,
                        &tainted_vars,
                        &ast_sum.dominator_kills,
                        &containers,
                        &var_types,
                        helpers,
                        &local_clean_fns,
                        &local_source_fns,
                    ) {
                        if pt {
                            arg_tainted = true;
                            break;
                        }
                        continue;
                    }
                    if expr_has_lang_untrusted_source(arg_s, lang_key, &rule.sources) {
                        arg_tainted = true;
                        break;
                    }
                    let arg_ids = extract_identifiers_ascii(arg_s);
                    if arg_ids.iter().any(|id| is_var_live_tainted(id.as_str(), arg_s)) {
                        arg_tainted = true;
                        break;
                    }
                }
            }

            if arg_tainted
                && matches!(lang_key, "c" | "cpp")
                && matches!(
                    rule.cwe.as_str(),
                    "CWE-119" | "CWE-120" | "CWE-121" | "CWE-122" | "CWE-787"
                )
                && !matches!(
                    st.short_callee.as_str(),
                    "__ccpp_stack_overflow" | "__ccpp_heap_overflow"
                )
                && ccpp_bounds.is_some_and(|b| b.proven_safe_lines.contains(&st.line))
            {
                continue;
            }

            if arg_tainted && seen_dedup.insert((rule.id.clone(), st.line)) {
                let snip = lines
                    .get(st.line.saturating_sub(1))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|| st.whole_call_text.clone());
                hits.push(DeclarativeSastHit {
                    rule_id: rule.id.clone(),
                    title: rule.title.clone(),
                    category: rule.category.clone(),
                    severity: rule.severity.clone(),
                    cvss: rule.cvss,
                    cwe: rule.cwe.clone(),
                    owasp: rule.owasp.clone(),
                    qod: rule.qod,
                    file_path: file_path.to_string(),
                    line: st.line,
                    callee: st.full_callee.clone(),
                    snippet: snip,
                    remediation: rule.remediation.clone(),
                });
            }
        }
    }

    hits
}

pub fn evaluate_declarative_sast_rules_json(in_json: &str) -> String {
    let Some((root, _)) = parse_j_val(in_json.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"ok\":false,\"error\":\"invalid_json\",\"findings\":[]}".to_string();
    };
    let rules = parse_rules_from_json(&root);
    let Some(files_arr) = root.get("files").and_then(|v| v.as_arr()) else {
        return format!(
            "{{\"abi\":1000,\"ok\":true,\"rules_loaded\":{},\"files_scanned\":0,\"findings\":[]}}",
            rules.len()
        );
    };

    let mut helper_pairs: Vec<(String, String)> = Vec::new();
    let mut auto_sibling_helpers = false;
    if let Some(h_arr) = root.get("helper_files").and_then(|v| v.as_arr()) {
        for h_val in h_arr {
            let hp = j_str(h_val, "path", "");
            let hc = h_val.get("content").and_then(|v| v.as_str()).unwrap_or("");
            if !hp.is_empty() && !hc.is_empty() {
                helper_pairs.push((hp, hc.to_string()));
            }
        }
    } else if files_arr.len() >= 2 && files_arr.len() <= 512 {
        auto_sibling_helpers = true;
        for f_val in files_arr {
            let fp = j_str(f_val, "path", "");
            let fl = j_str(f_val, "language", "");
            let fc = f_val.get("content").and_then(|v| v.as_str()).unwrap_or("");
            if (fl.eq_ignore_ascii_case("java") || fp.ends_with(".java"))
                && !fp.is_empty()
                && !fc.is_empty()
                && fc.len() <= 200_000
            {
                helper_pairs.push((fp, fc.to_string()));
            }
        }
    }
    let mut helpers = build_helper_summaries_ts(&helper_pairs);
    if auto_sibling_helpers {
        helpers.sink_wrapper_methods.clear();
        helpers.source_return_methods.clear();
        helpers.const_return_methods.clear();
        helpers.sanitizer_methods.clear();
        helpers.sanitizer_method_cwes.clear();
        helpers.const_ints.clear();
        helpers.const_strs.clear();
        helpers.factory_return_types.retain(|k, _| k.contains('.'));
    }

    let ccpp_hdr_env = crate::rust_ccpp_buffer_bounds::build_ccpp_header_env(&helper_pairs);
    let mut all_hits: Vec<DeclarativeSastHit> = Vec::new();
    let mut files_scanned = 0usize;

    for f_val in files_arr {
        let path = j_str(f_val, "path", "snippet.py");
        let raw_lang = j_str(f_val, "language", "");
        let content = f_val.get("content").and_then(|v| v.as_str()).unwrap_or("");
        if content.is_empty() || content.len() > 2_000_000 {
            continue;
        }
        let (lang_key, lexer_lang) = norm_lang_key(&raw_lang, &path);
        if !rules.iter().any(|r| r.languages.contains(lang_key)) {
            continue;
        }
        files_scanned += 1;
        let ast_sum = analyze_file_ast_cfg_ssa_with_path(content, lexer_lang, &path);
        let mut stmts: Vec<ExtractedAstStmt> = Vec::new();
        #[cfg(feature = "treesitter")]
        {
            if let Some(mut parser) = build_ts_parser_for_lang(lang_key, content) {
                if let Some(tree) = parser.parse(content.as_bytes(), None) {
                    let mut cs = ConstFoldState {
                        ints: helpers.const_ints.clone(),
                        strs: helpers.const_strs.clone(),
                    };
                    collect_cst_statements_ts(
                        tree.root_node(),
                        lang_key,
                        content.as_bytes(),
                        &mut cs,
                        false,
                        &mut stmts,
                    );
                }
            }
        }
        if stmts.is_empty()
            && matches!(lang_key, "rust" | "kotlin" | "ruby" | "c" | "cpp")
        {
            stmts = crate::rust_sast_4lang_cst_ssa::extract_4lang_cst_statements_with_consts(
                content,
                lang_key,
                lexer_lang,
                &helpers.const_ints,
                &helpers.const_strs,
            );
        }
        let ccpp_rep = if matches!(lang_key, "c" | "cpp") {
            let rep = crate::rust_ccpp_buffer_bounds::analyze_ccpp_unit(content, &ccpp_hdr_env);
            stmts.extend(rep.synth_stmts.clone());
            Some(rep)
        } else {
            None
        };
        let file_hits = evaluate_file_against_rules(
            &path,
            lang_key,
            lexer_lang,
            content,
            &rules,
            &ast_sum,
            &stmts,
            &helpers,
            ccpp_rep.as_ref(),
        );
        all_hits.extend(file_hits);
    }

    let mut out = String::with_capacity(256 + all_hits.len() * 256);
    out.push_str("{\"abi\":1000,\"ok\":true,\"engine\":\"tree-sitter-declarative-v1\",\"rules_loaded\":");
    out.push_str(&rules.len().to_string());
    out.push_str(",\"files_scanned\":");
    out.push_str(&files_scanned.to_string());
    out.push_str(",\"findings\":[");
    for (idx, h) in all_hits.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"rule_id\":\"");
        json_escape_into(&mut out, &h.rule_id);
        out.push_str("\",\"title\":\"");
        json_escape_into(&mut out, &h.title);
        out.push_str("\",\"category\":\"");
        json_escape_into(&mut out, &h.category);
        out.push_str("\",\"severity\":\"");
        json_escape_into(&mut out, &h.severity);
        out.push_str("\",\"cvss\":");
        out.push_str(&format!("{:.1}", h.cvss));
        out.push_str(",\"cwe\":\"");
        json_escape_into(&mut out, &h.cwe);
        out.push_str("\",\"owasp\":\"");
        json_escape_into(&mut out, &h.owasp);
        out.push_str("\",\"qod\":");
        out.push_str(&h.qod.to_string());
        out.push_str(",\"file\":\"");
        json_escape_into(&mut out, &h.file_path);
        out.push_str("\",\"line\":");
        out.push_str(&h.line.to_string());
        out.push_str(",\"callee\":\"");
        json_escape_into(&mut out, &h.callee);
        out.push_str("\",\"snippet\":\"");
        json_escape_into(&mut out, &h.snippet);
        out.push_str("\",\"remediation\":\"");
        json_escape_into(&mut out, &h.remediation);
        out.push('\"');
        out.push('}');
    }
    out.push_str("]}");
    out
}
