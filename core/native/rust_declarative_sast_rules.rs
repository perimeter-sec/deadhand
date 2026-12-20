// DEADHAND Declarative YAML tree-sitter CST + CFG/Phi-SSA SAST Rule Executor (ABI v1000)
// SPDX-License-Identifier: MIT
// Evaluates open user-authored `sast-taint-v1` rules (`plugins/sast/*.yaml`) over genuine
// 8-grammar tree-sitter Concrete Syntax Trees, Basic-Block CFG dominator kills, and SSA
// reassignment/sanitizer kills with zero panics and zero `.unwrap()` / `.expect()` calls.

use std::collections::{HashMap, HashSet};

use crate::rust_cst_const_container_dfa::{
    build_helper_summaries_ts, eval_bool_cond, eval_int_expr, eval_str_expr,
    is_quoted_literal_no_interp, unquote_lit, ConstFoldState, ContainerTaintState,
    HelperSummaryMap,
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

fn is_killed_by_dominator(
    var_name: &str,
    line: usize,
    last_assign_line: usize,
    kills: &[CfgDominatorGuardKill],
) -> bool {
    let clean = var_name.trim().trim_start_matches('$');
    for k in kills {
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

fn extract_identifiers_ascii(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_bt = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && (in_sq || in_dq || in_bt) {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_dq && !in_bt {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq && !in_bt {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if b == b'`' && !in_sq && !in_dq {
            in_bt = !in_bt;
            i += 1;
            continue;
        }
        if in_bt {
            // Extract JS/TS `${ident}` and Ruby `#{ident}` expressions inside backtick literals
            if (b == b'$' || b == b'#') && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                let mut k = i + 2;
                let mut depth = 1usize;
                while k < bytes.len() && depth > 0 {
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
            i += 1;
            continue;
        }
        if in_sq || in_dq {
            // Check interpolated `#{expr}` / `${expr}` inside Ruby/Kotlin/JS double quotes
            if in_dq && (b == b'#' || b == b'$') && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                let mut k = i + 2;
                let mut depth = 1usize;
                while k < bytes.len() && depth > 0 {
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
            // Check interpolated `{var}` or `$var` inside f-strings / template strings / PHP / Kotlin double quotes
            if b == b'{' || b == b'$' {
                let start = if b == b'{' { i + 1 } else { i };
                let mut j = start;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'$')
                {
                    j += 1;
                }
                if j > start {
                    if let Ok(tok) = std::str::from_utf8(&bytes[start..j]) {
                        let clean = tok.trim_start_matches('$');
                        if !clean.is_empty() && !clean.bytes().all(|c| c.is_ascii_digit()) {
                            out.push(clean.to_string());
                        }
                    }
                }
            }
            i += 1;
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
                let is_py_prefix = matches!(clean, "f" | "r" | "b" | "F" | "R" | "B" | "fr" | "rf")
                    && i < bytes.len()
                    && (bytes[i] == b'"' || bytes[i] == b'\'');
                if !clean.is_empty()
                    && !is_py_prefix
                    && !matches!(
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
                    )
                {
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
                from = pos + 1;
            }
        }
    }
    false
}

fn expr_has_source_token(expr: &str, sources: &[String]) -> bool {
    for src in sources {
        let s = src.trim();
        if !s.is_empty() && expr.contains(s) {
            return true;
        }
    }
    if expr.contains("__deadhand_ext_input(") {
        return true;
    }
    false
}

fn expr_has_lang_untrusted_source(expr: &str, lang_key: &str, sources: &[String]) -> bool {
    if expr_has_source_token(expr, sources) {
        return true;
    }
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
                ".getCookies(",
                ".getQueryString(",
                ".getPathInfo(",
                "request.getHeader(",
                "request.getHeaders(",
            ];
            JAVA_SRCS.iter().any(|tok| expr.contains(tok))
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
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ExtractedAstStmt {
    pub(crate) line: usize,
    pub(crate) seq: usize,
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
fn collect_cst_statements_ts(
    node: tree_sitter::Node<'_>,
    lang_key: &str,
    src: &[u8],
    cstate: &mut ConstFoldState,
    in_flask_route: bool,
    out: &mut Vec<ExtractedAstStmt>,
) {
    let kind = node.kind();
    if matches!(
        kind,
        "interface_declaration"
            | "type_alias_declaration"
            | "comment"
            | "line_comment"
            | "block_comment"
            | "import_statement"
            | "import_from_statement"
    ) {
        return;
    }

    // Track Python `@app.route(...)` decorated view functions
    if kind == "decorated_definition" && lang_key == "python" {
        let whole_dec = node_slice(node, src);
        let is_route = whole_dec.contains(".route(")
            || whole_dec.contains(".get(")
            || whole_dec.contains(".post(");
        let mut local_cs = cstate.clone();
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            if ch.kind() != "decorator" {
                collect_cst_statements_ts(ch, lang_key, src, &mut local_cs, is_route, out);
            }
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
            collect_cst_statements_ts(ch, lang_key, src, &mut fn_cs, in_flask_route, out);
        }
        return;
    }

    // Constant-folded Dead-Branch Pruning on `if_statement` / `elif_clause`
    if kind == "if_statement" || kind == "elif_clause" {
        if let Some(cond_n) = node.child_by_field_name("condition") {
            let cond_txt = node_slice(cond_n, src).trim();
            if let Some(cond_val) = eval_bool_cond(cond_txt, &cstate.ints, &cstate.strs, 0) {
                if cond_val {
                    if let Some(cons_n) = node.child_by_field_name("consequence") {
                        collect_cst_statements_ts(cons_n, lang_key, src, cstate, in_flask_route, out);
                    }
                } else {
                    let mut w = node.walk();
                    for ch in node.children(&mut w) {
                        let ck = ch.kind();
                        if ck == "elif_clause" || ck == "else_clause" {
                            collect_cst_statements_ts(ch, lang_key, src, cstate, in_flask_route, out);
                            break;
                        }
                    }
                    if lang_key != "python" {
                        if let Some(alt_n) = node.child_by_field_name("alternative") {
                            collect_cst_statements_ts(alt_n, lang_key, src, cstate, in_flask_route, out);
                        }
                    }
                }
                return;
            }
        }
        let mut branch_cs = cstate.clone();
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            collect_cst_statements_ts(ch, lang_key, src, &mut branch_cs, in_flask_route, out);
        }
        invalidate_modified_consts_ts(node, src, cstate);
        return;
    }

    // Constant-folded `switch` / Python `match` pruning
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
                if let Some(body_n) = node.child_by_field_name("body") {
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
                        let arm_txt = node_slice(arm, src).trim();
                        let header = arm_txt.lines().next().unwrap_or("");
                        if header.starts_with("default") || header.starts_with("case _") {
                            default_arm = Some(arm);
                            if !fallthrough {
                                continue;
                            }
                        }
                        let needle_sq = format!("'{}'", target_val);
                        let needle_dq = format!("\"{}\"", target_val);
                        let needle_num = format!("case {}", target_val);
                        let hits_label = header.contains(&needle_sq)
                            || header.contains(&needle_dq)
                            || header.starts_with(&needle_num);
                        if hits_label || fallthrough {
                            matched_any = true;
                            collect_cst_statements_ts(arm, lang_key, src, cstate, in_flask_route, out);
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
                    if !matched_any {
                        if let Some(def_n) = default_arm {
                            collect_cst_statements_ts(def_n, lang_key, src, cstate, in_flask_route, out);
                        }
                    }
                    return;
                }
            }
        }
        invalidate_modified_consts_ts(node, src, cstate);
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
            && !ret_expr.starts_with("redirect(")
            && !ret_expr.starts_with("jsonify(")
            && !ret_expr.starts_with("send_file(")
            && !ret_expr.starts_with("make_response(")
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
            let l_txt = node_slice(l_n, src).trim();
            let r_txt_raw = node_slice(r_n, src).trim();
            let r_base = r_txt_raw.strip_prefix('=').map(|s| s.trim()).unwrap_or(r_txt_raw);
            let r_folded = fold_rhs_ternary_ts(r_n, lang_key, src, cstate, r_base);
            let r_txt = r_folded.as_str();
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
                let lhs_ids = extract_identifiers_ascii(l_txt);
                if !lhs_ids.is_empty() && !r_txt.is_empty() {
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
            let raw_args = match args_node {
                Some(an) => extract_call_args_ts(an, src),
                None => Vec::new(),
            };
            let mut whole_txt = node_slice(node, src).trim().to_string();
            let mut args_vec = Vec::with_capacity(raw_args.len());
            for a in raw_args {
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
        collect_cst_statements_ts(ch, lang_key, src, cstate, in_flask_route, out);
    }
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

fn resolve_container_or_helper_rhs(
    rhs: &str,
    containers: &ContainerTaintState,
    helpers: &HelperSummaryMap,
    local_clean_fns: &HashSet<String>,
    local_source_fns: &HashSet<String>,
) -> Option<bool> {
    let t = strip_leading_type_cast(rhs);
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
            // Handle chained constructor call `new Test().doSomething(req, param)` -> find method `(`
            let outer_lp = find_primary_call_lparen(t).unwrap_or(lp);
            let callee = t[..outer_lp].trim();
            let args_raw = t[outer_lp + 1..t.len() - 1].trim();
            let (recv, short_m) = match callee.rsplit_once('.') {
                Some((r, m)) => (r.trim(), m.trim()),
                None => ("", callee),
            };
            // Check container `.get(...)` / `.getProperty(...)` FIRST before any helper summary!
            if !recv.is_empty() && (short_m == "get" || short_m == "getProperty") {
                if let Some((sec_a, key_a)) = args_raw.split_once(',') {
                    let comp_k = format!("\"{}:{}\"", unquote_lit(sec_a), unquote_lit(key_a));
                    if let Some(mt) = containers.get_map_key(recv, &comp_k) {
                        return Some(mt);
                    }
                } else if let Ok(idx) = args_raw.parse::<usize>() {
                    if let Some(lt) = containers.list_get(recv, idx) {
                        return Some(lt);
                    }
                } else if let Some(mt) = containers.get_map_key(recv, args_raw) {
                    return Some(mt);
                }
            }
            if local_source_fns.contains(short_m) || helpers.source_return_methods.contains(short_m) {
                return Some(true);
            }
            if local_clean_fns.contains(short_m)
                || helpers.const_return_methods.contains(short_m)
                || helpers.sanitizer_methods.contains(short_m)
            {
                return Some(false);
            }
        }
    }
    None
}

fn find_primary_call_lparen(t: &str) -> Option<usize> {
    // Walks backward from final `)` matching balanced parens to locate the outer call's `(`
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

fn compute_intra_file_clean_functions(
    ast_sum: &FileAstCfgSsaSummary,
    ordered_stmts: &[ExtractedAstStmt],
    lang_key: &str,
    rule: &DeclarativeSastRule,
    helpers: &HelperSummaryMap,
) -> (HashSet<String>, HashSet<String>) {
    let mut clean_fns = HashSet::new();
    let mut source_fns = HashSet::new();
    let empty_clean = HashSet::new();
    let empty_src = HashSet::new();
    for f in &ast_sum.functions {
        let short_fn = f
            .fn_name
            .rsplit(|c| c == '.' || c == ':')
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
            if let ContainerWriteOp::MapSet {
                ref var,
                ref key,
                ref val_expr,
            } = st.container_write
            {
                let vt = !is_pure_constant_expr(val_expr)
                    && !expr_has_sanitizer_call(val_expr, &rule.sanitizers)
                    && (expr_has_lang_untrusted_source(val_expr, lang_key, &rule.sources)
                        || extract_identifiers_ascii(val_expr)
                            .iter()
                            .any(|id| tv.contains_key(id.as_str())));
                cont.set_map_key(var, key, vt);
                continue;
            }
            if st.is_assign {
                if st.rhs_text.trim() == "[]"
                    || st.rhs_text.trim() == "{}"
                    || st.rhs_text.contains("ArrayList")
                    || st.rhs_text.contains("HashMap")
                {
                    for lv in &st.lhs_vars {
                        let c = lv.trim_start_matches('$');
                        tv.remove(c);
                        cont.list_entries.remove(c);
                    }
                    continue;
                }
                if let Some(pt) =
                    resolve_container_or_helper_rhs(&st.rhs_text, &cont, helpers, &empty_clean, &empty_src)
                {
                    for lv in &st.lhs_vars {
                        let c = lv.trim_start_matches('$').to_string();
                        if pt {
                            tv.insert(c, st.line);
                        } else {
                            tv.remove(&c);
                        }
                    }
                    continue;
                }
                let killed = expr_has_sanitizer_call(&st.rhs_text, &rule.sanitizers)
                    || is_pure_constant_expr(&st.rhs_text);
                if killed {
                    for lv in &st.lhs_vars {
                        tv.remove(lv.trim_start_matches('$'));
                    }
                } else {
                    let has_t = expr_has_lang_untrusted_source(&st.rhs_text, lang_key, &rule.sources)
                        || extract_identifiers_ascii(&st.rhs_text).iter().any(|id| {
                            tv.get(id.as_str())
                                .map(|&asn_ln| !is_killed_by_dominator(id, st.line, asn_ln, &ast_sum.dominator_kills))
                                .unwrap_or(false)
                        });
                    for lv in &st.lhs_vars {
                        let c = lv.trim_start_matches('$').to_string();
                        if has_t {
                            if !is_safe_infra_param(&c) {
                                tv.insert(c, st.line);
                            }
                        } else {
                            tv.remove(&c);
                        }
                    }
                }
                continue;
            }
            if st.is_call && !st.receiver_var.is_empty() {
                let sc = st.short_callee.as_str();
                let arg_t = |a: &str| -> bool {
                    !is_pure_constant_expr(a)
                        && !expr_has_sanitizer_call(a, &rule.sanitizers)
                        && (expr_has_lang_untrusted_source(a, lang_key, &rule.sources)
                            || extract_identifiers_ascii(a)
                                .iter()
                                .any(|id| tv.contains_key(id.as_str())))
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
                } else if (sc == "add" || sc == "append" || sc == "push") && st.args_text.len() == 1 {
                    let vt = arg_t(&st.args_text[0]);
                    cont.list_push(&st.receiver_var, vt);
                    if sc == "append" && vt {
                        tv.insert(st.receiver_var.clone(), st.line);
                    }
                } else if (sc == "add" || sc == "insert") && st.args_text.len() == 2 {
                    if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                        cont.list_insert(&st.receiver_var, idx, arg_t(&st.args_text[1]));
                    }
                } else if (sc == "remove" || sc == "pop") && st.args_text.len() == 1 {
                    if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                        cont.list_remove(&st.receiver_var, idx);
                    }
                }
            }
            if st.is_return {
                saw_ret = true;
                let r = &st.rhs_text;
                let ret_t = if let Some(pt) =
                    resolve_container_or_helper_rhs(r, &cont, helpers, &empty_clean, &empty_src)
                {
                    pt
                } else if is_pure_constant_expr(r) || expr_has_sanitizer_call(r, &rule.sanitizers) {
                    false
                } else {
                    expr_has_lang_untrusted_source(r, lang_key, &rule.sources)
                        || extract_identifiers_ascii(r).iter().any(|id| {
                            tv.get(id.as_str())
                                .map(|&asn_ln| !is_killed_by_dominator(id, st.line, asn_ln, &ast_sum.dominator_kills))
                                .unwrap_or(false)
                        })
                };
                if ret_t {
                    any_tainted_ret = true;
                }
            }
        }
        if saw_ret && !any_tainted_ret {
            clean_fns.insert(short_fn.to_string());
        } else if f.params.is_empty() && saw_ret && any_tainted_ret {
            source_fns.insert(short_fn.to_string());
        }
    }
    (clean_fns, source_fns)
}

fn evaluate_file_against_rules(
    file_path: &str,
    lang_key: &str,
    lexer_lang: SourceLang,
    content: &str,
    rules: &[DeclarativeSastRule],
    ast_sum: &FileAstCfgSsaSummary,
    stmts: &[ExtractedAstStmt],
    helpers: &HelperSummaryMap,
) -> Vec<DeclarativeSastHit> {
    let _ = lexer_lang;
    let lines: Vec<&str> = content.lines().collect();
    let mut hits = Vec::new();
    let mut seen_dedup: HashSet<(String, usize)> = HashSet::new();

    for rule in rules {
        if !rule.languages.contains(lang_key) {
            continue;
        }

        // Build top-level non-overlapping lexical function intervals so sibling functions
        // never leak local taint or shadow/kill parameters across function boundaries,
        // while nested closures still inherit outer lexical scope variables.
        let mut sorted_fns = ast_sum.functions.clone();
        sorted_fns.sort_by_key(|f| (f.start_line, std::cmp::Reverse(f.end_line)));
        let mut top_scopes: Vec<(usize, usize, String, Vec<(String, usize)>)> = Vec::new();
        for f in &sorted_fns {
            let short_fn = f
                .fn_name
                .rsplit(|c| c == '.' || c == ':')
                .next()
                .unwrap_or(&f.fn_name)
                .to_string();
            let mut f_params = Vec::new();
            for p in &f.params {
                if !is_safe_infra_param(&p.name) {
                    f_params.push((p.name.trim_start_matches('$').to_string(), p.line));
                }
            }
            if let Some(last_sc) = top_scopes.last_mut() {
                if f.start_line <= last_sc.1 {
                    if f.end_line > last_sc.1 {
                        last_sc.1 = f.end_line;
                    }
                    last_sc.3.extend(f_params);
                    continue;
                }
            }
            top_scopes.push((f.start_line, f.end_line.max(f.start_line), short_fn, f_params));
        }

        // Sort statements in exact lexical execution order to track SSA reassignments and container mutations
        let mut ordered = stmts.to_vec();
        ordered.sort_by_key(|s| (s.line, s.seq));
        let (local_clean_fns, local_source_fns) =
            compute_intra_file_clean_functions(ast_sum, &ordered, lang_key, rule, helpers);
        let file_has_sax_ges = content.contains("feature_external_ges, True")
            || content.contains("feature_external_pes, True");

        // Pre-pass: determine which intra-file helper functions are ONLY invoked with clean arguments
        let mut intra_call_has_taint: HashMap<String, bool> = HashMap::new();
        if rule.param_sources && top_scopes.len() > 1 {
            let mut pre_tv: HashMap<String, usize> = HashMap::new();
            let mut pre_cont = ContainerTaintState::default();
            let mut pre_sc: Option<usize> = None;
            let known_fn_names: HashSet<&str> =
                top_scopes.iter().map(|s| s.2.as_str()).filter(|n| !n.is_empty()).collect();
            for st in &ordered {
                let enc = top_scopes
                    .iter()
                    .position(|(s_ln, e_ln, _, _)| st.line >= *s_ln && st.line <= *e_ln);
                if enc != pre_sc {
                    pre_tv.clear();
                    pre_cont.clear();
                    pre_sc = enc;
                    if let Some(si) = enc {
                        for (pn, pl) in &top_scopes[si].3 {
                            pre_tv.insert(pn.clone(), *pl);
                        }
                    }
                }
                if st.is_assign {
                    if let Some(pt) = resolve_container_or_helper_rhs(
                        &st.rhs_text,
                        &pre_cont,
                        helpers,
                        &local_clean_fns,
                        &local_source_fns,
                    ) {
                        for lv in &st.lhs_vars {
                            let cl = lv.trim_start_matches('$').to_string();
                            if pt && !is_safe_infra_param(&cl) {
                                pre_tv.insert(cl, st.line);
                            } else {
                                pre_tv.remove(&cl);
                            }
                        }
                    } else if expr_has_sanitizer_call(&st.rhs_text, &rule.sanitizers)
                        || is_pure_constant_expr(&st.rhs_text)
                    {
                        for lv in &st.lhs_vars {
                            pre_tv.remove(lv.trim_start_matches('$'));
                        }
                    } else {
                        let ht = expr_has_lang_untrusted_source(&st.rhs_text, lang_key, &rule.sources)
                            || extract_identifiers_ascii(&st.rhs_text)
                                .iter()
                                .any(|id| pre_tv.contains_key(id.as_str()));
                        for lv in &st.lhs_vars {
                            let cl = lv.trim_start_matches('$').to_string();
                            if ht && !is_safe_infra_param(&cl) {
                                pre_tv.insert(cl, st.line);
                            } else {
                                pre_tv.remove(&cl);
                            }
                        }
                    }
                } else if st.is_call && known_fn_names.contains(st.short_callee.as_str()) {
                    let any_arg_t = st.args_text.iter().any(|a| {
                        !is_pure_constant_expr(a)
                            && !expr_has_sanitizer_call(a, &rule.sanitizers)
                            && (expr_has_lang_untrusted_source(a, lang_key, &rule.sources)
                                || extract_identifiers_ascii(a)
                                    .iter()
                                    .any(|id| pre_tv.contains_key(id.as_str())))
                    });
                    let entry = intra_call_has_taint
                        .entry(st.short_callee.clone())
                        .or_insert(false);
                    if any_arg_t {
                        *entry = true;
                    }
                }
            }
        }

        let mut tainted_vars: HashMap<String, usize> = HashMap::new();
        let mut containers = ContainerTaintState::default();
        let mut active_scope_idx: Option<usize> = None;

        for st in &ordered {
            let enclosing_idx = top_scopes
                .iter()
                .position(|(s_ln, e_ln, _, _)| st.line >= *s_ln && st.line <= *e_ln);
            if enclosing_idx != active_scope_idx {
                tainted_vars.clear();
                containers.clear();
                active_scope_idx = enclosing_idx;
                if rule.param_sources {
                    if let Some(sc_i) = enclosing_idx {
                        let fn_nm = &top_scopes[sc_i].2;
                        let only_called_clean =
                            intra_call_has_taint.get(fn_nm.as_str()) == Some(&false);
                        if !only_called_clean {
                            for (p_name, p_ln) in &top_scopes[sc_i].3 {
                                tainted_vars.insert(p_name.clone(), *p_ln);
                            }
                        }
                    }
                }
            }

            if let ContainerWriteOp::MapSet {
                ref var,
                ref key,
                ref val_expr,
            } = st.container_write
            {
                let v_tainted = !is_pure_constant_expr(val_expr)
                    && !expr_has_sanitizer_call(val_expr, &rule.sanitizers)
                    && (expr_has_lang_untrusted_source(val_expr, lang_key, &rule.sources)
                        || extract_identifiers_ascii(val_expr)
                            .iter()
                            .any(|id| tainted_vars.contains_key(id.as_str())));
                containers.set_map_key(var, key, v_tainted);
                continue;
            }

            if st.is_assign {
                if st.rhs_text.trim() == "[]"
                    || st.rhs_text.trim() == "{}"
                    || st.rhs_text.contains("ArrayList")
                    || st.rhs_text.contains("HashMap")
                {
                    for lv in &st.lhs_vars {
                        let clean = lv.trim_start_matches('$');
                        tainted_vars.remove(clean);
                        containers.list_entries.remove(clean);
                    }
                    continue;
                }
                if let Some(precise_taint) = resolve_container_or_helper_rhs(
                    &st.rhs_text,
                    &containers,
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
                        } else {
                            tainted_vars.remove(&clean_lv);
                        }
                    }
                    continue;
                }
                let killed_by_san = expr_has_sanitizer_call(&st.rhs_text, &rule.sanitizers);
                let is_const = is_pure_constant_expr(&st.rhs_text);
                if killed_by_san || is_const {
                    for lv in &st.lhs_vars {
                        tainted_vars.remove(lv.trim_start_matches('$'));
                    }
                } else {
                    let rhs_ids = extract_identifiers_ascii(&st.rhs_text);
                    let has_src = expr_has_lang_untrusted_source(&st.rhs_text, lang_key, &rule.sources);
                    let has_tainted_id = rhs_ids.iter().any(|id| {
                        tainted_vars
                            .get(id.as_str())
                            .map(|&asn_ln| !is_killed_by_dominator(id, st.line, asn_ln, &ast_sum.dominator_kills))
                            .unwrap_or(false)
                    });
                    for lv in &st.lhs_vars {
                        let clean_lv = lv.trim_start_matches('$').to_string();
                        if has_src || has_tainted_id {
                            if !is_safe_infra_param(&clean_lv) {
                                tainted_vars.insert(clean_lv, st.line);
                            }
                        } else {
                            tainted_vars.remove(&clean_lv);
                        }
                    }
                }
                continue;
            }

            // Track stateful Map/List/StringBuilder method mutations before checking sinks
            if st.is_call && !st.receiver_var.is_empty() {
                let sc = st.short_callee.as_str();
                let arg_is_tainted = |a: &str| -> bool {
                    !is_pure_constant_expr(a)
                        && !expr_has_sanitizer_call(a, &rule.sanitizers)
                        && (expr_has_lang_untrusted_source(a, lang_key, &rule.sources)
                            || extract_identifiers_ascii(a)
                                .iter()
                                .any(|id| tainted_vars.contains_key(id.as_str())))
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
                } else if (sc == "add" || sc == "insert") && st.args_text.len() == 2 {
                    if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                        containers.list_insert(
                            &st.receiver_var,
                            idx,
                            arg_is_tainted(&st.args_text[1]),
                        );
                    }
                } else if (sc == "remove" || sc == "pop") && st.args_text.len() == 1 {
                    if let Ok(idx) = st.args_text[0].trim().parse::<usize>() {
                        containers.list_remove(&st.receiver_var, idx);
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
                let rhs_ids = extract_identifiers_ascii(rhs);
                let is_tainted = expr_has_lang_untrusted_source(rhs, lang_key, &rule.sources)
                    || rhs_ids.iter().any(|id| {
                        tainted_vars
                            .get(id.as_str())
                            .map(|&asn_ln| !is_killed_by_dominator(id, st.line, asn_ln, &ast_sum.dominator_kills))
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
            if !callee_matches_rule(&st.full_callee, &st.short_callee, &rule.callees) {
                continue;
            }

            if !rule.arg_must_not_contain_any.is_empty() {
                let blocked = rule
                    .arg_must_not_contain_any
                    .iter()
                    .any(|neg| !neg.is_empty() && st.whole_call_text.contains(neg.as_str()));
                if blocked {
                    continue;
                }
            }
            if !rule.arg_must_contain_any.is_empty() {
                let matched_req = rule.arg_must_contain_any.iter().any(|req| {
                    !req.is_empty()
                        && (st.whole_call_text.contains(req.as_str())
                            || (req == "SAX_EXT_GES_ACTIVE" && file_has_sax_ges))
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
            if st.args_text.is_empty() {
                continue;
            }
            // Parameterized query suppression: e.g. `cursor.execute(sql_const, (uid,))` or `db.Query("... $1", uid)`
            if rule.require_single_arg && st.args_text.len() >= 2 {
                let first_arg = &st.args_text[0];
                let first_ids = extract_identifiers_ascii(first_arg);
                let first_tainted = expr_has_lang_untrusted_source(first_arg, lang_key, &rule.sources)
                    || first_ids.iter().any(|id| tainted_vars.contains_key(id.as_str()));
                if !first_tainted {
                    continue;
                }
            }

            let check_indices: Vec<usize> = if rule.tainted_arg_indices.is_empty() {
                (0..st.args_text.len()).collect()
            } else {
                rule.tainted_arg_indices.clone()
            };

            let mut arg_tainted = false;
            for idx in check_indices {
                let Some(arg_s) = st.args_text.get(idx) else {
                    continue;
                };
                if is_pure_constant_expr(arg_s) || expr_has_sanitizer_call(arg_s, &rule.sanitizers) {
                    continue;
                }
                if expr_has_lang_untrusted_source(arg_s, lang_key, &rule.sources) {
                    arg_tainted = true;
                    break;
                }
                let arg_ids = extract_identifiers_ascii(arg_s);
                for id in arg_ids {
                    if let Some(&asn_ln) = tainted_vars.get(id.as_str()) {
                        if !is_killed_by_dominator(&id, st.line, asn_ln, &ast_sum.dominator_kills)
                        {
                            // Also check join-point Phi-SSA kills (`!phi.may_tainted` at `join_line <= st.line`)
                            let phi_clean = ast_sum.phi_nodes.iter().any(|phi| {
                                phi.var_name.trim_start_matches('$') == id
                                    && !phi.may_tainted
                                    && phi.join_line <= st.line
                                    && asn_ln < phi.join_line
                            });
                            if !phi_clean {
                                arg_tainted = true;
                                break;
                            }
                        }
                    }
                }
                if arg_tainted {
                    break;
                }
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
    if let Some(h_arr) = root.get("helper_files").and_then(|v| v.as_arr()) {
        for h_val in h_arr {
            let hp = j_str(h_val, "path", "");
            let hc = h_val.get("content").and_then(|v| v.as_str()).unwrap_or("");
            if !hp.is_empty() && !hc.is_empty() {
                helper_pairs.push((hp, hc.to_string()));
            }
        }
    }
    let helpers = build_helper_summaries_ts(&helper_pairs);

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
        let file_hits = evaluate_file_against_rules(
            &path,
            lang_key,
            lexer_lang,
            content,
            &rules,
            &ast_sum,
            &stmts,
            &helpers,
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
