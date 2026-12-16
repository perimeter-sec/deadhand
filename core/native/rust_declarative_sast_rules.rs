// SPECTRE Declarative YAML tree-sitter CST + CFG/Phi-SSA SAST Rule Executor (ABI v1000)
// SPDX-License-Identifier: MIT
// Evaluates open user-authored `sast-taint-v1` rules (`plugins/sast/*.yaml`) over genuine
// 8-grammar tree-sitter Concrete Syntax Trees, Basic-Block CFG dominator kills, and SSA
// reassignment/sanitizer kills with zero panics and zero `.unwrap()` / `.expect()` calls.

use std::collections::{HashMap, HashSet};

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

fn is_killed_by_dominator(var_name: &str, line: usize, kills: &[CfgDominatorGuardKill]) -> bool {
    let clean = var_name.trim().trim_start_matches('$');
    for k in kills {
        let kv = k.var_name.trim().trim_start_matches('$');
        if kv == clean && line >= k.effective_from_line && line <= k.scope_end_line {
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
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && (in_sq || in_dq) {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if b == b'"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if in_sq || in_dq {
            // Check interpolated `{var}` or `$var` inside f-strings / template strings / PHP double quotes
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
    for san in sanitizers {
        let s = san.trim();
        if s.is_empty() {
            continue;
        }
        let pat1 = format!("{}(", s);
        let pat2 = format!("{} (", s);
        if trimmed.contains(&pat1) || trimmed.contains(&pat2) {
            return true;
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
    false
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
        if r.contains('.') || r.contains("::") || r.contains("->") {
            if fc == r || fc.ends_with(&format!(".{}", r)) || fc.ends_with(r) {
                return true;
            }
        } else if sc == r || fc == r {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug)]
struct ExtractedAstStmt {
    line: usize,
    is_assign: bool,
    lhs_vars: Vec<String>,
    rhs_text: String,
    is_call: bool,
    full_callee: String,
    short_callee: String,
    args_text: Vec<String>,
    whole_call_text: String,
    is_dom_prop_assign: bool,
    dom_prop_name: String,
}

#[cfg(feature = "treesitter")]
fn build_ts_parser_for_lang(lang_key: &str) -> Option<tree_sitter::Parser> {
    let mut parser = tree_sitter::Parser::new();
    let ts_lang: tree_sitter::Language = match lang_key {
        "python" => tree_sitter_python::LANGUAGE.into(),
        "typescript" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "javascript" => tree_sitter_javascript::LANGUAGE.into(),
        "go" => tree_sitter_go::LANGUAGE.into(),
        "java" => tree_sitter_java::LANGUAGE.into(),
        "php" => tree_sitter_php::LANGUAGE_PHP.into(),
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
fn collect_cst_statements_ts(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    out: &mut Vec<ExtractedAstStmt>,
) {
    let kind = node.kind();
    // Skip pure type/interface declarations so TypeScript `dangerouslySetInnerHTML?: ...` never triggers!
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

    let line = node.start_position().row + 1;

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
            .or_else(|| node.child_by_field_name("name"));
        let rhs_opt = node
            .child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value"));
        if let (Some(l_n), Some(r_n)) = (lhs_opt, rhs_opt) {
            let l_txt = node_slice(l_n, src).trim();
            let r_txt = node_slice(r_n, src).trim();
            if l_txt.ends_with(".innerHTML") || l_txt.ends_with(".outerHTML") {
                let prop = if l_txt.ends_with(".outerHTML") {
                    "outerHTML"
                } else {
                    "innerHTML"
                };
                out.push(ExtractedAstStmt {
                    line,
                    is_assign: false,
                    lhs_vars: Vec::new(),
                    rhs_text: String::new(),
                    is_call: false,
                    full_callee: prop.to_string(),
                    short_callee: prop.to_string(),
                    args_text: vec![r_txt.to_string()],
                    whole_call_text: node_slice(node, src).trim().to_string(),
                    is_dom_prop_assign: true,
                    dom_prop_name: prop.to_string(),
                });
            } else {
                let lhs_ids = extract_identifiers_ascii(l_txt);
                if !lhs_ids.is_empty() && !r_txt.is_empty() {
                    out.push(ExtractedAstStmt {
                        line,
                        is_assign: true,
                        lhs_vars: lhs_ids,
                        rhs_text: r_txt.to_string(),
                        is_call: false,
                        full_callee: String::new(),
                        short_callee: String::new(),
                        args_text: Vec::new(),
                        whole_call_text: String::new(),
                        is_dom_prop_assign: false,
                        dom_prop_name: String::new(),
                    });
                }
            }
        }
    }

    // 2. JSX `dangerouslySetInnerHTML={{ __html: expr }}`
    if kind == "jsx_attribute" {
        let whole = node_slice(node, src).trim();
        if whole.starts_with("dangerouslySetInnerHTML") {
            out.push(ExtractedAstStmt {
                line,
                is_assign: false,
                lhs_vars: Vec::new(),
                rhs_text: String::new(),
                is_call: false,
                full_callee: "dangerouslySetInnerHTML".to_string(),
                short_callee: "dangerouslySetInnerHTML".to_string(),
                args_text: vec![whole.to_string()],
                whole_call_text: whole.to_string(),
                is_dom_prop_assign: true,
                dom_prop_name: "dangerouslySetInnerHTML".to_string(),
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
            let args_vec = match args_node {
                Some(an) => extract_call_args_ts(an, src),
                None => Vec::new(),
            };
            if !short_c.is_empty() {
                out.push(ExtractedAstStmt {
                    line,
                    is_assign: false,
                    lhs_vars: Vec::new(),
                    rhs_text: String::new(),
                    is_call: true,
                    full_callee: full_c,
                    short_callee: short_c,
                    args_text: args_vec,
                    whole_call_text: node_slice(node, src).trim().to_string(),
                    is_dom_prop_assign: false,
                    dom_prop_name: String::new(),
                });
            }
        }
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_cst_statements_ts(ch, src, out);
    }
}

fn evaluate_file_against_rules(
    file_path: &str,
    lang_key: &str,
    lexer_lang: SourceLang,
    content: &str,
    rules: &[DeclarativeSastRule],
    ast_sum: &FileAstCfgSsaSummary,
    stmts: &[ExtractedAstStmt],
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
        let mut top_scopes: Vec<(usize, usize, Vec<(String, usize)>)> = Vec::new();
        for f in &sorted_fns {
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
                    last_sc.2.extend(f_params);
                    continue;
                }
            }
            top_scopes.push((f.start_line, f.end_line.max(f.start_line), f_params));
        }

        let mut tainted_vars: HashMap<String, usize> = HashMap::new();
        let mut active_scope_idx: Option<usize> = None;

        // Sort statements in source order to track SSA assignments and kills
        let mut ordered = stmts.to_vec();
        ordered.sort_by_key(|s| (s.line, if s.is_assign { 0usize } else { 1usize }));

        for st in &ordered {
            let enclosing_idx = top_scopes
                .iter()
                .position(|(s_ln, e_ln, _)| st.line >= *s_ln && st.line <= *e_ln);
            if enclosing_idx != active_scope_idx {
                tainted_vars.clear();
                active_scope_idx = enclosing_idx;
                if rule.param_sources {
                    if let Some(sc_i) = enclosing_idx {
                        for (p_name, p_ln) in &top_scopes[sc_i].2 {
                            tainted_vars.insert(p_name.clone(), *p_ln);
                        }
                    }
                }
            }
            if st.is_assign {
                let killed_by_san = expr_has_sanitizer_call(&st.rhs_text, &rule.sanitizers);
                let is_const = is_pure_constant_expr(&st.rhs_text);
                if killed_by_san || is_const {
                    for lv in &st.lhs_vars {
                        tainted_vars.remove(lv.trim_start_matches('$'));
                    }
                } else {
                    let rhs_ids = extract_identifiers_ascii(&st.rhs_text);
                    let has_src = expr_has_source_token(&st.rhs_text, &rule.sources);
                    let has_tainted_id = rhs_ids.iter().any(|id| {
                        tainted_vars.contains_key(id.as_str())
                            && !is_killed_by_dominator(id, st.line, &ast_sum.dominator_kills)
                    });
                    if has_src || has_tainted_id {
                        for lv in &st.lhs_vars {
                            let clean_lv = lv.trim_start_matches('$').to_string();
                            if !is_safe_infra_param(&clean_lv) {
                                tainted_vars.insert(clean_lv, st.line);
                            }
                        }
                    }
                }
                continue;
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
                let is_tainted = expr_has_source_token(rhs, &rule.sources)
                    || rhs_ids.iter().any(|id| {
                        tainted_vars.contains_key(id.as_str())
                            && !is_killed_by_dominator(id, st.line, &ast_sum.dominator_kills)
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
                let matched_req = rule
                    .arg_must_contain_any
                    .iter()
                    .any(|req| !req.is_empty() && st.whole_call_text.contains(req.as_str()));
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
                let first_tainted = expr_has_source_token(first_arg, &rule.sources)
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
                if expr_has_source_token(arg_s, &rule.sources) {
                    arg_tainted = true;
                    break;
                }
                let arg_ids = extract_identifiers_ascii(arg_s);
                for id in arg_ids {
                    if tainted_vars.contains_key(id.as_str())
                        && !is_killed_by_dominator(&id, st.line, &ast_sum.dominator_kills)
                    {
                        // Also check join-point Phi-SSA kills (`!phi.may_tainted` at `join_line <= st.line`)
                        let phi_clean = ast_sum.phi_nodes.iter().any(|phi| {
                            phi.var_name.trim_start_matches('$') == id
                                && !phi.may_tainted
                                && phi.join_line <= st.line
                                && tainted_vars.get(id.as_str()).copied().unwrap_or(0) < phi.join_line
                        });
                        if !phi_clean {
                            arg_tainted = true;
                            break;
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
            if let Some(mut parser) = build_ts_parser_for_lang(lang_key) {
                if let Some(tree) = parser.parse(content.as_bytes(), None) {
                    collect_cst_statements_ts(tree.root_node(), content.as_bytes(), &mut stmts);
                }
            }
        }
        let file_hits = evaluate_file_against_rules(
            &path,
            lang_key,
            lexer_lang,
            content,
            &rules,
            &ast_sum,
            &stmts,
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
