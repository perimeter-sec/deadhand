// DEADHAND 6-Language tree-sitter Compiler CST/AST, Basic-Block CFG, Phi-SSA & Tarjan SCC Engine (ABI v1000)
// SPDX-License-Identifier: MIT
// Genuine compiler Concrete Syntax Tree (CST) -> DEADHAND Unified Taint IR -> Intra-Procedural Basic-Block
// Control-Flow Graph (CFG) -> Join-Point Phi-Node SSA + Reassignment/Dominator Kills -> Inter-Procedural
// Tarjan Strongly Connected Components (SCC) reverse-topological FunctionSummary solver across
// Python, TypeScript/TSX/JavaScript, Go, Java, PHP, and C#.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};
use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};
use crate::rust_sast_sharp_engine::json_escape_into;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CfgTerminator {
    Fallthrough,
    BranchExit,
    Return,
    Throw,
    ProcessExit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfgPhiNode {
    pub var_name: String,
    pub dst_version: u32,
    pub incoming_versions: Vec<u32>,
    pub may_tainted: bool,
    pub join_line: usize,
}

#[derive(Clone, Debug)]
pub struct CfgBasicBlock {
    pub block_id: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub terminator: CfgTerminator,
    pub succs: Vec<usize>,
    pub ssa_defs: Vec<(String, u32)>,
    pub phi_nodes: Vec<CfgPhiNode>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfgDominatorGuardKill {
    pub var_name: String,
    pub guard_line: usize,
    pub effective_from_line: usize,
    pub scope_end_line: usize,
    pub guard_kind: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrParam {
    pub name: String,
    pub index: usize,
    pub destructured_from: Option<String>,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrCallSite {
    pub callee: String,
    pub receiver: Option<String>,
    pub arg_vars: Vec<Vec<String>>,
    pub generic_type_args: usize,
    pub line: usize,
}

#[derive(Clone, Debug)]
pub struct IrFunctionSummary {
    pub file_path: String,
    pub fn_name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub params: Vec<IrParam>,
    pub calls: Vec<IrCallSite>,
    pub return_vars: Vec<String>,
    pub return_calls: Vec<(String, Vec<String>)>,
    pub param_to_return_mask: u32,
    pub sanitized_param_mask: u32,
    pub sink_param_mask: u32,
    pub returns_taint_source: bool,
    pub scc_id: usize,
}

#[derive(Clone, Debug)]
pub struct FileAstCfgSsaSummary {
    pub normalized_source: String,
    pub generic_calls_stripped: usize,
    pub ast_node_count: usize,
    pub ast_error_nodes: usize,
    pub parser_engine: &'static str,
    pub blocks: Vec<CfgBasicBlock>,
    pub phi_nodes: Vec<CfgPhiNode>,
    pub ssa_max_versions: HashMap<String, u32>,
    pub dominator_kills: Vec<CfgDominatorGuardKill>,
    pub ssa_reassignment_kills: usize,
    pub functions: Vec<IrFunctionSummary>,
}

#[inline]
fn is_ident_byte(b: u8, allow_dollar: bool) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || (allow_dollar && b == b'$')
}

fn scan_generic_angle_span(bytes: &[u8], lt_pos: usize) -> Option<usize> {
    let n = bytes.len();
    if lt_pos >= n || bytes[lt_pos] != b'<' {
        return None;
    }
    let mut depth = 0i32;
    let mut i = lt_pos;
    let mut saw_ident = false;
    while i < n {
        let b = bytes[i];
        if b == b';' || b == b'{' || b == b'}' || b == b'=' || b == b'(' || b == b')' {
            return None;
        }
        if b == b'<' {
            depth += 1;
            if depth > 10 {
                return None;
            }
        } else if b == b'>' {
            depth -= 1;
            if depth == 0 {
                if !saw_ident {
                    return None;
                }
                let mut k = i + 1;
                while k < n && matches!(bytes[k], b' ' | b'\t' | b'\r' | b'\n') {
                    k += 1;
                }
                if k < n && bytes[k] == b'(' {
                    return Some(i);
                }
                return None;
            }
        } else if b.is_ascii_alphabetic() || b == b'_' {
            saw_ident = true;
        } else if !matches!(
            b,
            b'0'..=b'9' | b' ' | b'\t' | b'\r' | b'\n' | b',' | b'.' | b':' | b'?' | b'[' | b']' | b'&' | b'|'
        ) {
            return None;
        }
        i += 1;
    }
    None
}

fn blank_byte_range_preserving_newlines(buf: &mut [u8], start: usize, end_excl: usize) {
    let hi = end_excl.min(buf.len());
    if start >= hi {
        return;
    }
    for b in &mut buf[start..hi] {
        if *b != b'\n' && *b != b'\r' {
            *b = b' ';
        }
    }
}

fn fallback_strip_generics_lex(src: &str, lang: SourceLang, out: &mut [u8]) -> usize {
    if matches!(lang, SourceLang::Python | SourceLang::Php) {
        return 0;
    }
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut stripped_cnt = 0usize;
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_bt = false;
    while i < n {
        let b = bytes[i];
        if (in_sq || in_dq || in_bt) && b == b'\\' {
            i += 2;
            continue;
        }
        if !in_dq && !in_bt && b == b'\'' {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if !in_sq && !in_bt && b == b'"' {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq && b == b'`' {
            in_bt = !in_bt;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq && !in_bt && b == b'<' && i > 0 && is_ident_byte(bytes[i - 1], true) {
            if out[i] == b'<' {
                if let Some(gt_end) = scan_generic_angle_span(bytes, i) {
                    blank_byte_range_preserving_newlines(out, i, gt_end + 1);
                    stripped_cnt += 1;
                    i = gt_end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    stripped_cnt
}

#[cfg(feature = "treesitter")]
fn build_ts_parser_for_lang(lang: SourceLang, path_hint: &str, raw_src: &str) -> Option<tree_sitter::Parser> {
    let mut parser = tree_sitter::Parser::new();
    let ext = path_hint.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let ts_lang: tree_sitter::Language = match lang {
        SourceLang::Python => tree_sitter_python::LANGUAGE.into(),
        SourceLang::JsTs => {
            if ext == "tsx" {
                tree_sitter_typescript::LANGUAGE_TSX.into()
            } else if matches!(ext.as_str(), "js" | "jsx" | "mjs" | "cjs") {
                tree_sitter_javascript::LANGUAGE.into()
            } else if raw_src.contains("</") && raw_src.contains("/>") && !raw_src.contains("<?") {
                tree_sitter_typescript::LANGUAGE_TSX.into()
            } else {
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            }
        }
        SourceLang::Go => tree_sitter_go::LANGUAGE.into(),
        SourceLang::Java => tree_sitter_java::LANGUAGE.into(),
        SourceLang::Php => {
            if raw_src.contains("<?") {
                tree_sitter_php::LANGUAGE_PHP.into()
            } else {
                tree_sitter_php::LANGUAGE_PHP_ONLY.into()
            }
        }
        SourceLang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        _ => return None,
    };
    if parser.set_language(&ts_lang).is_err() {
        return None;
    }
    Some(parser)
}

#[cfg(feature = "treesitter")]
fn strip_generics_via_treesitter(
    src: &str,
    lang: SourceLang,
    tree: &tree_sitter::Tree,
) -> (String, usize, usize, usize) {
    let mut out = src.as_bytes().to_vec();
    let mut stripped = 0usize;
    let mut node_cnt = 0usize;
    let mut err_cnt = 0usize;
    let mut stack = Vec::with_capacity(128);
    stack.push(tree.root_node());
    while let Some(node) = stack.pop() {
        node_cnt += 1;
        if node.is_error() || node.is_missing() {
            err_cnt += 1;
        }
        let kind = node.kind();
        let is_call_type_arg = if matches!(kind, "type_arguments" | "type_argument_list") {
            node.parent().map_or(false, |p| {
                matches!(
                    p.kind(),
                    "call_expression"
                        | "method_invocation"
                        | "invocation_expression"
                        | "generic_name"
                        | "member_access_expression"
                        | "object_creation_expression"
                        | "new_expression"
                        | "instantiation_expression"
                )
            })
        } else if lang == SourceLang::Go && matches!(kind, "type_arguments" | "index_list_expression") {
            node.parent().map_or(false, |p| p.kind() == "call_expression")
        } else {
            false
        };
        if is_call_type_arg {
            let sb = node.start_byte();
            let eb = node.end_byte();
            if sb < eb && eb <= out.len() && out[sb] != b' ' {
                blank_byte_range_preserving_newlines(&mut out, sb, eb);
                stripped += 1;
            }
        }
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                if stack.len() < 8192 {
                    stack.push(cursor.node());
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }
    if err_cnt > 0 && !matches!(lang, SourceLang::Python | SourceLang::Php) {
        stripped += fallback_strip_generics_lex(src, lang, &mut out);
    }
    let norm = String::from_utf8(out).unwrap_or_else(|_| src.to_string());
    (norm, stripped, node_cnt, err_cnt)
}

/// Strips balanced generic call type arguments (`repo.query<UserRow>(sql)` -> `repo.query         (sql)`)
/// using real `tree-sitter` CST `type_arguments` nodes while preserving 1:1 byte/line offsets.
pub fn normalize_generic_type_args_for_ast(src: &str, lang: SourceLang) -> (String, usize) {
    if matches!(lang, SourceLang::Python | SourceLang::Php) {
        return (src.to_string(), 0);
    }
    #[cfg(feature = "treesitter")]
    {
        if let Some(mut parser) = build_ts_parser_for_lang(lang, "", src) {
            if let Some(tree) = parser.parse(src, None) {
                let (norm, cnt, _, _) = strip_generics_via_treesitter(src, lang, &tree);
                return (norm, cnt);
            }
        }
    }
    let mut out = src.as_bytes().to_vec();
    let cnt = fallback_strip_generics_lex(src, lang, &mut out);
    let norm = String::from_utf8(out).unwrap_or_else(|_| src.to_string());
    (norm, cnt)
}

#[inline]
fn clean_var_ident(raw: &str) -> String {
    let t = raw.trim().trim_start_matches('$').trim_start_matches('&').trim();
    t.to_string()
}

fn is_taint_source_expr_text(txt: &str) -> bool {
    let low = txt.to_ascii_lowercase();
    for pat in [
        "req.query",
        "req.params",
        "req.body",
        "req.headers",
        "req.cookies",
        "request.args",
        "request.form",
        "request.json",
        "request.get_json",
        "request.query_params",
        "request.getparameter",
        "request.getheader",
        "$_get",
        "$_post",
        "$_request",
        "$_cookie",
        "r.url.query",
        "r.formvalue",
        "c.query(",
        "c.param(",
        "ctx.query(",
        "httpcontext.request",
        "os.environ",
        "process.env",
    ] {
        if low.contains(pat) {
            return true;
        }
    }
    false
}

fn is_sanitizer_call_name(callee_low: &str, full_txt_low: &str) -> bool {
    for san in [
        "strconv.atoi",
        "strconv.parseint",
        "strconv.parseuint",
        "strconv.parsefloat",
        "integer.parseint",
        "long.parselong",
        "uuid.fromstring",
        "int.parse",
        "int.tryparse",
        "long.tryparse",
        "guid.parse",
        "guid.tryparse",
        "intval",
        "floatval",
        "absint",
        "ctype_digit",
        "preparedstatement",
    ] {
        if callee_low == san
            || callee_low.ends_with(&format!(".{san}"))
            || callee_low.ends_with(&format!("::{san}"))
            || callee_low.ends_with(&format!("->{san}"))
        {
            return true;
        }
    }
    if matches!(callee_low, "int" | "float" | "bool" | "number" | "bigint") {
        return true;
    }
    if (callee_low == "filter_var" || callee_low.ends_with("\\filter_var"))
        && full_txt_low.contains("filter_validate_")
    {
        return true;
    }
    false
}

fn is_security_sink_callee(callee_low: &str) -> bool {
    for sk in [
        "execute",
        "executeraw",
        "query",
        "queryraw",
        "whereraw",
        "raw",
        "exec",
        "system",
        "popen",
        "spawn",
        "eval",
        "send_file",
        "readfile",
        "readfilesync",
        "open",
        "redirect",
        "render_template_string",
    ] {
        if callee_low == sk || callee_low.ends_with(&format!(".{sk}")) || callee_low.ends_with(&format!("->{sk}")) {
            return true;
        }
    }
    false
}

fn classify_exit_statement(stmt: &str, _lang: SourceLang) -> Option<CfgTerminator> {
    let s = stmt.trim();
    if s.is_empty() {
        return None;
    }
    if s == "return"
        || s == "return;"
        || s.starts_with("return ")
        || s.starts_with("return(")
        || s.starts_with("return\t")
    {
        return Some(CfgTerminator::Return);
    }
    if s.starts_with("throw ")
        || s.starts_with("throw;")
        || s.starts_with("throw new ")
        || s.starts_with("raise ")
        || s == "raise"
    {
        return Some(CfgTerminator::Throw);
    }
    for ex in [
        "os.Exit(",
        "sys.exit(",
        "process.exit(",
        "exit(",
        "die(",
        "abort(",
        "django.http.Http404",
        "fastapi.HTTPException",
        "log.Fatal(",
        "log.Fatalf(",
        "panic(",
    ] {
        if s.starts_with(ex) || s.contains(&format!(" {ex}")) || s.contains(&format!(";{ex}")) {
            return Some(CfgTerminator::ProcessExit);
        }
    }
    None
}

fn strip_outer_balanced_parens(mut s: &str) -> &str {
    s = s.trim();
    while s.len() >= 2 && s.starts_with('(') && s.ends_with(')') {
        let bytes = s.as_bytes();
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 && idx + 1 < bytes.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all && depth == 0 {
            s = s[1..s.len() - 1].trim();
        } else {
            break;
        }
    }
    s
}

fn detect_strict_single_quoted_literal_guard(c: &str) -> Option<String> {
    // Matches 3-clause disjunction: `not v.startswith("'") or not v.endswith("'") or "'" in v[1:-1]`
    let mut sw_var = String::new();
    let mut ew_var = String::new();
    let mut q_var = String::new();
    for raw_p in c.split(" or ") {
        let p = strip_outer_balanced_parens(raw_p);
        if let Some(nr) = p.strip_prefix("not ") {
            if let Some(v) = nr
                .strip_suffix(".startswith('\\'')")
                .or_else(|| nr.strip_suffix(".startswith(\"'\")"))
            {
                let cv = clean_var_ident(v);
                if !cv.is_empty() && cv.bytes().all(|b| is_ident_byte(b, false)) {
                    sw_var = cv;
                }
            } else if let Some(v) = nr
                .strip_suffix(".endswith('\\'')")
                .or_else(|| nr.strip_suffix(".endswith(\"'\")"))
            {
                let cv = clean_var_ident(v);
                if !cv.is_empty() && cv.bytes().all(|b| is_ident_byte(b, false)) {
                    ew_var = cv;
                }
            }
        } else if let Some(rest) = p.strip_prefix("'\\'' in ").or_else(|| p.strip_prefix("\"'\" in ")) {
            let base = rest.split('[').next().unwrap_or(rest);
            let cv = clean_var_ident(base);
            if !cv.is_empty() && cv.bytes().all(|b| is_ident_byte(b, false)) {
                q_var = cv;
            }
        }
    }
    if !sw_var.is_empty() && sw_var == ew_var && sw_var == q_var {
        Some(sw_var)
    } else {
        None
    }
}

fn push_guard_with_origin_chain(
    out: &mut Vec<(String, &'static str)>,
    var0: String,
    kind0: &'static str,
    recent_err_origins: &HashMap<String, String>,
) {
    let mut cur = var0;
    for _ in 0..6 {
        if !cur.starts_with("__") && !out.iter().any(|x| x.0 == cur && x.1 == kind0) {
            out.push((cur.clone(), kind0));
        }
        if let Some(next) = recent_err_origins.get(&cur) {
            if next != &cur && !next.starts_with("__") {
                cur = next.clone();
                continue;
            }
        }
        break;
    }
}

fn extract_guard_vars_from_condition(
    cond: &str,
    lang: SourceLang,
    recent_err_origins: &HashMap<String, String>,
) -> Vec<(String, &'static str)> {
    let c = strip_outer_balanced_parens(cond);
    let mut out = Vec::new();
    if c.is_empty() {
        return out;
    }
    // De Morgan disjunction on early-exit (`if BAD_1 or BAD_2: return` -> `!BAD_1 && !BAD_2` post-guard)
    if !c.contains("&&") && !c.contains(" and ") {
        if let Some(lit_v) = detect_strict_single_quoted_literal_guard(c) {
            push_guard_with_origin_chain(
                &mut out,
                lit_v,
                "strict_single_quoted_literal_guard",
                recent_err_origins,
            );
        }
        if c.contains(" || ") {
            for part in c.split(" || ") {
                if let Some((v, k)) = extract_single_guard_clause(part, lang, recent_err_origins) {
                    push_guard_with_origin_chain(&mut out, v, k, recent_err_origins);
                }
            }
            return out;
        }
        if c.contains(" or ") {
            for part in c.split(" or ") {
                if let Some((v, k)) = extract_single_guard_clause(part, lang, recent_err_origins) {
                    push_guard_with_origin_chain(&mut out, v, k, recent_err_origins);
                }
            }
            return out;
        }
    }
    if c.contains("||") || c.contains(" or ") {
        return out;
    }
    if let Some((v, k)) = extract_single_guard_clause(c, lang, recent_err_origins) {
        push_guard_with_origin_chain(&mut out, v, k, recent_err_origins);
    }
    out
}

fn strip_java_path_chain(raw: &str) -> (&str, bool) {
    let mut s = raw.trim();
    let mut saw_to_path = false;
    let mut saw_canon_str = false;
    loop {
        if let Some(r) = s.strip_suffix(".normalize()") {
            s = r.trim();
            saw_to_path = true;
        } else if let Some(r) = s.strip_suffix(".toPath()") {
            s = r.trim();
            saw_to_path = true;
        } else if let Some(r) = s.strip_suffix(".toAbsolutePath()") {
            s = r.trim();
        } else if let Some(r) = s.strip_suffix(".getCanonicalFile()") {
            s = r.trim();
        } else if let Some(r) = s.strip_suffix(".getCanonicalPath()") {
            s = r.trim();
            if !saw_to_path {
                saw_canon_str = true;
            }
        } else if let Some(r) = s.strip_suffix(".toFile()") {
            s = r.trim();
        } else if let Some(r) = s.strip_suffix(".toString()") {
            s = r.trim();
        } else if let Some(r) = s.strip_suffix(".resolve()") {
            s = r.trim();
        } else if let Some(r) = s.strip_suffix(".absolute()") {
            s = r.trim();
        } else {
            break;
        }
    }
    (s, saw_canon_str && !saw_to_path)
}

fn resolve_derived_guard_origin(cand: String, recent_err_origins: &HashMap<String, String>) -> String {
    let mut cur = cand;
    for _ in 0..4 {
        if let Some(next) = recent_err_origins.get(&cur) {
            if next != &cur {
                cur = next.clone();
                continue;
            }
        }
        break;
    }
    cur
}

fn extract_single_guard_clause(
    cond: &str,
    _lang: SourceLang,
    recent_err_origins: &HashMap<String, String>,
) -> Option<(String, &'static str)> {
    let c = strip_outer_balanced_parens(cond);
    if c.is_empty() {
        return None;
    }
    if let Some(semi_pos) = c.find(';') {
        let init_part = c[..semi_pos].trim();
        let test_part = c[semi_pos + 1..].trim();
        if (test_part.contains("!= nil") || test_part.contains("!= null"))
            && (init_part.contains("Atoi(")
                || init_part.contains("ParseInt(")
                || init_part.contains("ParseUint(")
                || init_part.contains("ParseFloat(")
                || init_part.contains("uuid.Parse("))
        {
            if let Some(lp) = init_part.rfind('(') {
                if let Some(rp) = init_part[lp + 1..].find(')') {
                    let arg = clean_var_ident(&init_part[lp + 1..lp + 1 + rp]);
                    if !arg.is_empty() && arg.bytes().all(|b| is_ident_byte(b, false)) {
                        return Some((arg, "inline_parse_err_guard"));
                    }
                }
            }
        }
    }
    if let Some(ne_pos) = c.find("!= nil") {
        let err_ident = clean_var_ident(&c[..ne_pos]);
        if let Some(orig_var) = recent_err_origins.get(&err_ident) {
            return Some((orig_var.clone(), "two_step_parse_err_guard"));
        }
    }
    if c.starts_with('!') && c.contains(".test(") {
        if let Some(tp) = c.find(".test(") {
            let pat_slice = &c[1..tp];
            if pat_slice.contains('^') && pat_slice.contains('$') {
                let after = &c[tp + 6..];
                if let Some(rp) = after.find(')') {
                    let arg = clean_var_ident(&after[..rp]);
                    if !arg.is_empty() && arg.bytes().all(|b| is_ident_byte(b, true)) {
                        return Some((arg, "anchored_regex_allowlist"));
                    }
                }
            }
        }
    }
    for (fn_pat, kind) in [
        ("!Number.isInteger(", "numeric_type_guard"),
        ("!Number.isFinite(", "numeric_type_guard"),
        ("isNaN(", "numeric_type_guard"),
        ("Number.isNaN(", "numeric_type_guard"),
        ("!validator.isUUID(", "uuid_allowlist_guard"),
        ("!validator.isAlphanumeric(", "alnum_allowlist_guard"),
        ("!ctype_digit(", "numeric_type_guard"),
        ("!ctype_alnum(", "alnum_allowlist_guard"),
        ("!is_numeric(", "numeric_type_guard"),
        ("!preg_match(", "anchored_regex_allowlist"),
        ("!int.TryParse(", "numeric_type_guard"),
        ("!long.TryParse(", "numeric_type_guard"),
        ("!Guid.TryParse(", "uuid_allowlist_guard"),
        ("not re.fullmatch(", "anchored_regex_allowlist"),
    ] {
        if let Some(pos) = c.find(fn_pat) {
            let after = &c[pos + fn_pat.len()..];
            let end_p = after.find([',', ')']).unwrap_or(after.len());
            let cand = if fn_pat == "!preg_match(" || fn_pat == "not re.fullmatch(" {
                if let Some(comma) = after.find(',') {
                    let tail = &after[comma + 1..];
                    let rp = tail.find([',', ')']).unwrap_or(tail.len());
                    clean_var_ident(&tail[..rp])
                } else {
                    String::new()
                }
            } else {
                clean_var_ident(&after[..end_p])
            };
            if !cand.is_empty() && cand.bytes().all(|b| is_ident_byte(b, false)) {
                return Some((cand, kind));
            }
        }
    }
    if let Some(not_rest) = c.strip_prefix("not ") {
        for (m_sfx, kind) in [(".isdigit()", "numeric_type_guard"), (".isalnum()", "alnum_allowlist_guard")] {
            if let Some(v_raw) = not_rest.strip_suffix(m_sfx) {
                let v = clean_var_ident(v_raw);
                if !v.is_empty() && v.bytes().all(|b| is_ident_byte(b, false)) {
                    return Some((v, kind));
                }
            }
        }
        // Python `if not p.startswith(BASE): return` / `if not str(p).startswith(BASE): return`
        for p_meth in [".startswith(", ".is_relative_to(", ".startsWith("] {
            if let Some(mp) = not_rest.find(p_meth) {
                let arg_slice = not_rest[mp + p_meth.len()..].trim();
                if arg_slice.starts_with("'\\''")
                    || arg_slice.starts_with("\"'\"")
                    || arg_slice.starts_with("'\"'")
                    || arg_slice.starts_with("\"\\\"\"")
                {
                    continue;
                }
                let recv = not_rest[..mp]
                    .trim()
                    .trim_end_matches(".as_posix()")
                    .trim_end_matches(".resolve()")
                    .trim_end_matches(".absolute()")
                    .trim();
                let cand = if let Some(inner) = recv
                    .strip_prefix("os.path.abspath(")
                    .or_else(|| recv.strip_prefix("os.path.realpath("))
                    .or_else(|| recv.strip_prefix("os.fspath("))
                    .or_else(|| recv.strip_prefix("str("))
                    .and_then(|s| s.strip_suffix(')'))
                {
                    clean_var_ident(
                        inner
                            .trim_end_matches(".as_posix()")
                            .trim_end_matches(".resolve()")
                            .trim_end_matches(".absolute()"),
                    )
                } else {
                    clean_var_ident(recv)
                };
                if !cand.is_empty() && cand.bytes().all(|b| is_ident_byte(b, false)) {
                    return Some((cand, "path_containment_guard"));
                }
            }
        }
    }
    // JS/Java `if (!p.startsWith(base)) return` and chained NIO/canonical `startsWith`
    if let Some(bang_rest) = c.strip_prefix('!') {
        if let Some(mp) = bang_rest.find(".startsWith(") {
            let arg_part = bang_rest[mp + 12..].trim_end_matches(')').trim();
            let (base_recv, raw_canon_str) = strip_java_path_chain(&bang_rest[..mp]);
            let is_unterm_var =
                recent_err_origins.contains_key(&format!("__unterm_canon__:{arg_part}"));
            let partial_vuln = raw_canon_str
                && ((arg_part.ends_with(".getCanonicalPath()")
                    && !arg_part.contains("File.separator")
                    && !arg_part.contains("+ \"/\""))
                    || is_unterm_var);
            if !partial_vuln {
                let recv = clean_var_ident(base_recv);
                if !recv.is_empty() && recv.bytes().all(|b| is_ident_byte(b, true)) {
                    return Some((recv, "path_containment_guard"));
                }
            }
        }
        if let Some(ap) = bang_rest.find(".class.isAssignableFrom(") {
            let after = &bang_rest[ap + 24..];
            if let Some(rp) = after.find(')') {
                let arg = clean_var_ident(&after[..rp]);
                if !arg.is_empty() && arg.bytes().all(|b| is_ident_byte(b, true)) {
                    return Some((arg, "type_assignable_guard"));
                }
            }
        }
    }
    // Java `if (entryName.contains("..")) throw` / `if (name.indexOf("..") != -1) throw`
    for dot_pat in [".contains(\"..\")", ".indexOf(\"..\") != -1", ".indexOf(\"..\") >= 0", ".indexOf(\"..\") > -1"] {
        if let Some(dp) = c.find(dot_pat) {
            let recv = clean_var_ident(c[..dp].trim());
            if !recv.is_empty() && recv.bytes().all(|b| is_ident_byte(b, true)) {
                return Some((recv, "path_containment_guard"));
            }
        }
    }
    for path_tok in [
        "'../' in ",
        "\"../\" in ",
        "'..\\\\' in ",
        "\"..\\\\\" in ",
        "'..' in ",
        "\"..\" in ",
        "'/' in ",
        "\"/\" in ",
        "os.sep in ",
    ] {
        if let Some(rest) = c.strip_prefix(path_tok) {
            let base = rest.split('[').next().unwrap_or(rest);
            let v = clean_var_ident(base);
            if !v.is_empty() && v.bytes().all(|b| is_ident_byte(b, false)) {
                return Some((v, "path_containment_guard"));
            }
        }
    }
    for (quote_tok, q_kind) in [
        ("'\\'' in ", "single_quote_rejection_guard"),
        ("\"'\" in ", "single_quote_rejection_guard"),
        ("'\"' in ", "double_quote_rejection_guard"),
        ("\"\\\"\" in ", "double_quote_rejection_guard"),
    ] {
        if let Some(rest) = c.strip_prefix(quote_tok) {
            let base = rest.split('[').next().unwrap_or(rest);
            let v = clean_var_ident(base);
            if !v.is_empty() && v.bytes().all(|b| is_ident_byte(b, false)) {
                return Some((v, q_kind));
            }
        }
    }
    for url_prop in [".netloc not in ", ".hostname not in ", ".host not in ", ".netloc != ", ".hostname != ", ".host != ", ".origin != "] {
        if let Some(up) = c.find(url_prop) {
            let uvar = clean_var_ident(&c[..up]);
            if !uvar.is_empty() && uvar.bytes().all(|b| is_ident_byte(b, false)) {
                let orig = resolve_derived_guard_origin(uvar, recent_err_origins);
                return Some((orig, "url_allowlist_guard"));
            }
        }
    }
    if c.contains("commonpath(") && c.contains("!=") {
        if let Some(lb) = c.find('[') {
            if let Some(rb) = c[lb + 1..].find(']') {
                for item in c[lb + 1..lb + 1 + rb].split(',') {
                    let cand = clean_var_ident(item);
                    if !cand.is_empty()
                        && cand.bytes().all(|b| is_ident_byte(b, false))
                        && !c[lb + 1 + rb..].contains(&cand)
                    {
                        return Some((cand, "path_containment_guard"));
                    }
                }
            }
        }
    }
    if let Some(ni_pos) = c.find(" not in ") {
        let lhs = clean_var_ident(&c[..ni_pos]);
        if !lhs.is_empty() && lhs.bytes().all(|b| is_ident_byte(b, false)) {
            return Some((lhs, "membership_allowlist_guard"));
        }
    }
    for (neg_inc, kind) in [(".includes(", "membership_allowlist_guard"), (".has(", "membership_allowlist_guard")] {
        if c.starts_with('!') {
            if let Some(pos) = c.find(neg_inc) {
                let after = &c[pos + neg_inc.len()..];
                if let Some(rp) = after.find(')') {
                    let arg = clean_var_ident(&after[..rp]);
                    if !arg.is_empty() && arg.bytes().all(|b| is_ident_byte(b, true)) {
                        return Some((arg, kind));
                    }
                }
            }
        }
    }
    None
}

fn split_top_level_and_conjuncts(cond: &str) -> Option<Vec<&str>> {
    let bytes = cond.as_bytes();
    let mut parts = Vec::new();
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
            b'|' if dp == 0 && db == 0 && dc == 0 && bytes.get(i + 1) == Some(&b'|') => {
                return None;
            }
            b'&' if dp == 0 && db == 0 && dc == 0 && bytes.get(i + 1) == Some(&b'&') => {
                if let Some(seg) = cond.get(start..i) {
                    parts.push(seg.trim());
                }
                i += 2;
                start = i;
                continue;
            }
            _ => {
                if dp == 0 && db == 0 && dc == 0 {
                    if bytes[i..].starts_with(b" or ") || bytes[i..].starts_with(b"\tor ") {
                        return None;
                    }
                    if bytes[i..].starts_with(b" and ") || bytes[i..].starts_with(b"\tand ") {
                        if let Some(seg) = cond.get(start..i) {
                            parts.push(seg.trim());
                        }
                        i += 5;
                        start = i;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    if let Some(seg) = cond.get(start..) {
        let t = seg.trim();
        if !t.is_empty() {
            parts.push(t);
        }
    }
    Some(parts)
}

fn normalize_positive_bool_conjunct(raw: &str) -> Option<&str> {
    let mut c = strip_outer_balanced_parens(raw);
    if c.is_empty() || c.starts_with('!') || c.starts_with("not ") || c.contains("||") || c.contains(" or ") {
        return None;
    }
    for neg_sfx in [
        "==false", "== false", "==False", "== False", "==Boolean.FALSE", "== Boolean.FALSE",
        "!=true", "!= true", "!=True", "!= True", "!=Boolean.TRUE", "!= Boolean.TRUE",
        "is False", "==0", "== 0",
    ] {
        if c.ends_with(neg_sfx) {
            return None;
        }
    }
    for pos_sfx in [
        "==true", "== true", "==True", "== True", "==Boolean.TRUE", "== Boolean.TRUE",
        "!=false", "!= false", "!=False", "!= False", "!=Boolean.FALSE", "!= Boolean.FALSE",
        "is True",
    ] {
        if let Some(stripped) = c.strip_suffix(pos_sfx) {
            c = strip_outer_balanced_parens(stripped.trim());
        }
    }
    if c.is_empty() || c.starts_with('!') || c.starts_with("not ") {
        return None;
    }
    Some(c)
}

fn extract_positive_guard_var_from_condition(
    cond: &str,
    recent_err_origins: &HashMap<String, String>,
) -> Vec<(String, &'static str)> {
    let outer = strip_outer_balanced_parens(cond);
    let mut out = Vec::new();
    let Some(conjuncts) = split_top_level_and_conjuncts(outer) else {
        return out;
    };
    for raw_conj in conjuncts {
        let Some(c) = normalize_positive_bool_conjunct(raw_conj) else {
            continue;
        };
        if let Some(tp) = c.find(".test(") {
            let pat_slice = &c[..tp];
            if pat_slice.contains('^') && pat_slice.contains('$') {
                let after = &c[tp + 6..];
                if let Some(rp) = after.find(')') {
                    let arg = clean_var_ident(&after[..rp]);
                    if !arg.is_empty() && arg.bytes().all(|b| is_ident_byte(b, true)) {
                        push_guard_with_origin_chain(
                            &mut out,
                            arg,
                            "positive_regex_else_exit_guard",
                            recent_err_origins,
                        );
                        continue;
                    }
                }
            }
        }
        let mut matched_sfx = false;
        for (sfx, kind) in [(".isdigit()", "positive_numeric_else_exit_guard"), (".isalnum()", "positive_alnum_else_exit_guard")] {
            if let Some(v_raw) = c.strip_suffix(sfx) {
                let v = clean_var_ident(v_raw);
                if !v.is_empty() && v.bytes().all(|b| is_ident_byte(b, false)) {
                    push_guard_with_origin_chain(&mut out, v, kind, recent_err_origins);
                    matched_sfx = true;
                    break;
                }
            }
        }
        if matched_sfx {
            continue;
        }
        if let Some(ap) = c.find(".class.isAssignableFrom(") {
            let after = &c[ap + 24..];
            if let Some(rp) = after.find(')') {
                let arg = clean_var_ident(&after[..rp]);
                if !arg.is_empty() && arg.bytes().all(|b| is_ident_byte(b, true)) {
                    push_guard_with_origin_chain(
                        &mut out,
                        arg,
                        "type_assignable_guard",
                        recent_err_origins,
                    );
                    continue;
                }
            }
        }
        let mut matched_path = false;
        for p_meth in [".startswith(", ".is_relative_to(", ".startsWith("] {
            if let Some(mp) = c.find(p_meth) {
                let arg_part = c[mp + p_meth.len()..].trim_end_matches(')').trim();
                let (base_recv, raw_canon_str) = strip_java_path_chain(&c[..mp]);
                let is_unterm_var =
                    recent_err_origins.contains_key(&format!("__unterm_canon__:{arg_part}"));
                let partial_vuln = raw_canon_str
                    && ((arg_part.ends_with(".getCanonicalPath()")
                        && !arg_part.contains("File.separator")
                        && !arg_part.contains("+ \"/\""))
                        || is_unterm_var);
                if !partial_vuln {
                    let recv = clean_var_ident(base_recv);
                    if !recv.is_empty() && recv.bytes().all(|b| is_ident_byte(b, true)) {
                        push_guard_with_origin_chain(
                            &mut out,
                            recv,
                            "path_containment_guard",
                            recent_err_origins,
                        );
                        matched_path = true;
                        break;
                    }
                }
            }
        }
        if matched_path {
            continue;
        }
        if let Some(in_pos) = c.find(" in ") {
            if !c.contains(" not in ") {
                let lhs = clean_var_ident(&c[..in_pos]);
                if !lhs.is_empty() && lhs.bytes().all(|b| is_ident_byte(b, false)) {
                    push_guard_with_origin_chain(
                        &mut out,
                        lhs,
                        "positive_allowlist_else_exit_guard",
                        recent_err_origins,
                    );
                }
            }
        }
    }
    out
}

#[cfg(feature = "treesitter")]
mod ts_compiler {
    use super::*;
    use tree_sitter::Node;

    #[derive(Clone, Default)]
    struct SsaEnv {
        ver: HashMap<String, u32>,
        tainted: HashMap<String, bool>,
        proven_clean: HashMap<String, bool>,
    }

    struct CfgBuilderState<'a> {
        src: &'a [u8],
        lang: SourceLang,
        file_path: &'a str,
        next_ver: HashMap<String, u32>,
        blocks: Vec<CfgBasicBlock>,
        phi_nodes: Vec<CfgPhiNode>,
        dominator_kills: Vec<CfgDominatorGuardKill>,
        reassignment_kills: usize,
        functions: Vec<IrFunctionSummary>,
        recent_err_origins: HashMap<String, String>,
        active_try_throw_bounds: Option<(usize, usize, bool)>,
    }

    #[inline]
    fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
        let sb = node.start_byte();
        let eb = node.end_byte();
        if sb <= eb && eb <= src.len() {
            std::str::from_utf8(&src[sb..eb]).unwrap_or("")
        } else {
            ""
        }
    }

    #[inline]
    fn node_start_line(node: Node<'_>) -> usize {
        node.start_position().row + 1
    }

    #[inline]
    fn node_end_line(node: Node<'_>) -> usize {
        node.end_position().row + 1
    }

    fn is_function_cst_kind(kind: &str) -> bool {
        matches!(
            kind,
            "function_definition"
                | "function_declaration"
                | "method_declaration"
                | "method_definition"
                | "arrow_function"
                | "function_expression"
                | "generator_function_declaration"
                | "func_literal"
                | "lambda"
                | "lambda_expression"
                | "anonymous_function"
                | "anonymous_method_expression"
                | "local_function_statement"
                | "constructor_declaration"
                | "compact_constructor_declaration"
        )
    }

    fn is_structural_wrapper_cst_kind(kind: &str) -> bool {
        matches!(
            kind,
            "export_statement"
                | "decorated_definition"
                | "class_definition"
                | "class_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "interface_declaration"
                | "trait_declaration"
                | "class_body"
                | "declaration_list"
                | "namespace_declaration"
                | "file_scoped_namespace_declaration"
                | "namespace_definition"
                | "else_clause"
                | "block"
                | "statement_block"
                | "compound_statement"
        )
    }

    fn is_ident_cst_kind(kind: &str) -> bool {
        matches!(
            kind,
            "identifier"
                | "variable_name"
                | "shorthand_property_identifier_pattern"
                | "shorthand_property_identifier"
                | "property_identifier"
                | "field_identifier"
        )
    }

    fn is_field_access_cst_kind(kind: &str) -> bool {
        matches!(
            kind,
            "attribute"
                | "member_expression"
                | "selector_expression"
                | "field_access"
                | "member_access_expression"
                | "member_access"
        )
    }

    fn is_call_cst_kind(kind: &str) -> bool {
        matches!(
            kind,
            "call"
                | "call_expression"
                | "method_invocation"
                | "invocation_expression"
                | "function_call_expression"
                | "member_call_expression"
                | "scoped_call_expression"
                | "object_creation_expression"
                | "new_expression"
        )
    }

    fn is_pure_literal_cst(node: Node<'_>, src: &[u8]) -> bool {
        let kind = node.kind();
        if matches!(
            kind,
            "integer"
                | "float"
                | "number"
                | "decimal_integer_literal"
                | "integer_literal"
                | "real_literal"
                | "true"
                | "false"
                | "boolean"
                | "null"
                | "nil"
                | "none"
                | "null_literal"
        ) {
            return true;
        }
        if matches!(
            kind,
            "string"
                | "string_literal"
                | "interpreted_string_literal"
                | "raw_string_literal"
                | "encapsed_string"
        ) {
            let mut st = vec![node];
            while let Some(cur) = st.pop() {
                if matches!(
                    cur.kind(),
                    "interpolation" | "template_substitution" | "variable_name" | "identifier"
                ) && cur.id() != node.id()
                {
                    return false;
                }
                let mut wc = cur.walk();
                if wc.goto_first_child() {
                    loop {
                        if st.len() < 256 {
                            st.push(wc.node());
                        }
                        if !wc.goto_next_sibling() {
                            break;
                        }
                    }
                }
            }
            let txt = node_text(node, src);
            return !txt.contains("${") && !txt.contains("{$");
        }
        false
    }

    fn normalize_field_expr(node: Node<'_>, src: &[u8]) -> Option<String> {
        let txt = node_text(node, src).trim();
        for pfx in ["this.", "self.", "$this->", "cls."] {
            if let Some(rest) = txt.strip_prefix(pfx) {
                let fld = rest.split(['(', '[', ' ', '\t', '\n']).next().unwrap_or("");
                if !fld.is_empty() && fld.bytes().all(|b| is_ident_byte(b, false) || b == b'.') {
                    let norm_pfx = if pfx == "$this->" { "this." } else { pfx };
                    return Some(format!("{norm_pfx}{fld}"));
                }
            }
        }
        None
    }

    fn collect_expr_vars(node: Node<'_>, src: &[u8], out: &mut Vec<String>) {
        let mut stack = Vec::with_capacity(32);
        stack.push(node);
        while let Some(cur) = stack.pop() {
            let k = cur.kind();
            if is_field_access_cst_kind(k) {
                if let Some(fk) = normalize_field_expr(cur, src) {
                    if !out.contains(&fk) {
                        out.push(fk);
                    }
                    continue;
                }
            }
            if matches!(k, "identifier" | "variable_name") {
                if let Some(parent) = cur.parent() {
                    let pk = parent.kind();
                    if is_call_cst_kind(pk) {
                        if let Some(fn_child) = parent.child_by_field_name("function").or_else(|| parent.child_by_field_name("name")) {
                            if fn_child.id() == cur.id() {
                                continue;
                            }
                        }
                    }
                }
                let v = clean_var_ident(node_text(cur, src));
                if !v.is_empty()
                    && !matches!(v.as_str(), "this" | "self" | "true" | "false" | "null" | "None" | "nil" | "err")
                    && !out.contains(&v)
                {
                    out.push(v);
                }
            }
            let mut wc = cur.walk();
            if wc.goto_first_child() {
                loop {
                    if stack.len() < 512 {
                        stack.push(wc.node());
                    }
                    if !wc.goto_next_sibling() {
                        break;
                    }
                }
            }
        }
    }

    fn extract_lhs_bindings(lhs: Node<'_>, src: &[u8], out: &mut Vec<(String, bool, Option<String>)>) {
        let k = lhs.kind();
        if is_field_access_cst_kind(k) {
            if let Some(fk) = normalize_field_expr(lhs, src) {
                out.push((fk, true, None));
                return;
            }
        }
        if is_ident_cst_kind(k) {
            let v = clean_var_ident(node_text(lhs, src));
            if !v.is_empty() && v != "_" {
                out.push((v, false, None));
            }
            return;
        }
        let mut stack = vec![lhs];
        while let Some(cur) = stack.pop() {
            let ck = cur.kind();
            if ck == "pair_pattern" {
                let prop_opt = cur.child_by_field_name("key").map(|n| clean_var_ident(node_text(n, src)));
                if let Some(val_n) = cur.child_by_field_name("value") {
                    let v = clean_var_ident(node_text(val_n, src));
                    if !v.is_empty() && v != "_" {
                        out.push((v, false, prop_opt));
                    }
                }
                continue;
            }
            if ck == "shorthand_property_identifier_pattern" || ck == "shorthand_property_identifier" {
                let v = clean_var_ident(node_text(cur, src));
                if !v.is_empty() {
                    out.push((v.clone(), false, Some(v)));
                }
                continue;
            }
            if matches!(ck, "identifier" | "variable_name") {
                if let Some(p) = cur.parent() {
                    if p.kind() == "type_annotation" || p.kind() == "predefined_type" || p.kind() == "type_identifier" {
                        continue;
                    }
                }
                let v = clean_var_ident(node_text(cur, src));
                if !v.is_empty() && v != "_" {
                    out.push((v, false, None));
                }
                continue;
            }
            let mut wc = cur.walk();
            if wc.goto_first_child() {
                loop {
                    if stack.len() < 256 {
                        stack.push(wc.node());
                    }
                    if !wc.goto_next_sibling() {
                        break;
                    }
                }
            }
        }
    }

    fn parse_call_node(call_n: Node<'_>, src: &[u8]) -> Option<IrCallSite> {
        if !is_call_cst_kind(call_n.kind()) {
            return None;
        }
        let mut callee_raw = String::new();
        let mut receiver = None;
        if let Some(obj_n) = call_n.child_by_field_name("object") {
            let r_txt = node_text(obj_n, src).trim();
            if !r_txt.is_empty() {
                receiver = Some(r_txt.to_string());
            }
            if let Some(name_n) = call_n.child_by_field_name("name") {
                let m_txt = node_text(name_n, src).trim();
                callee_raw = format!("{r_txt}.{m_txt}");
            }
        }
        if callee_raw.is_empty() {
            if let Some(fn_n) = call_n
                .child_by_field_name("function")
                .or_else(|| call_n.child_by_field_name("name"))
                .or_else(|| call_n.child_by_field_name("type"))
            {
                let f_txt = node_text(fn_n, src).trim();
                if let Some((rec, meth)) = f_txt.rsplit_once('.') {
                    receiver = Some(rec.trim().to_string());
                    callee_raw = format!("{}.{}", rec.trim(), meth.trim());
                } else if let Some((rec, meth)) = f_txt.rsplit_once("->") {
                    receiver = Some(rec.trim().to_string());
                    callee_raw = format!("{}->{}", rec.trim(), meth.trim());
                } else {
                    callee_raw = f_txt.to_string();
                }
            }
        }
        if callee_raw.is_empty() {
            let full = node_text(call_n, src).trim();
            callee_raw = full.split(['(', '<', ' ', '\n']).next().unwrap_or("").to_string();
        }
        if callee_raw.is_empty() {
            return None;
        }
        let mut generic_type_args = 0usize;
        let mut arg_vars = Vec::new();
        let mut wc = call_n.walk();
        if wc.goto_first_child() {
            loop {
                let ch = wc.node();
                let ck = ch.kind();
                if matches!(ck, "type_arguments" | "type_argument_list") {
                    generic_type_args += 1;
                } else if matches!(ck, "arguments" | "argument_list") {
                    let mut ac = ch.walk();
                    if ac.goto_first_child() {
                        loop {
                            let arg_n = ac.node();
                            if arg_n.is_named() {
                                let mut vs = Vec::new();
                                collect_expr_vars(arg_n, src, &mut vs);
                                arg_vars.push(vs);
                            }
                            if !ac.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                }
                if !wc.goto_next_sibling() {
                    break;
                }
            }
        }
        Some(IrCallSite {
            callee: callee_raw,
            receiver,
            arg_vars,
            generic_type_args,
            line: node_start_line(call_n),
        })
    }

    fn collect_calls_in_subtree(node: Node<'_>, src: &[u8], out: &mut Vec<IrCallSite>) {
        let mut stack = vec![node];
        while let Some(cur) = stack.pop() {
            if cur.id() != node.id() && is_function_cst_kind(cur.kind()) {
                continue;
            }
            if is_call_cst_kind(cur.kind()) {
                if let Some(cs) = parse_call_node(cur, src) {
                    out.push(cs);
                }
            }
            let mut wc = cur.walk();
            if wc.goto_first_child() {
                loop {
                    if stack.len() < 1024 {
                        stack.push(wc.node());
                    }
                    if !wc.goto_next_sibling() {
                        break;
                    }
                }
            }
        }
    }

    fn subtree_exits_unconditionally(node: Node<'_>, src: &[u8], lang: SourceLang) -> Option<CfgTerminator> {
        let k = node.kind();
        if matches!(k, "return_statement" | "yield_statement") {
            return Some(CfgTerminator::Return);
        }
        if matches!(k, "throw_statement" | "raise_statement") {
            return Some(CfgTerminator::Throw);
        }
        if matches!(
            k,
            "block"
                | "statement_block"
                | "compound_statement"
                | "consequence"
                | "else_clause"
                | "catch_clause"
                | "except_clause"
                | "switch_body"
        ) {
            let mut last_named = None;
            let mut wc = node.walk();
            if wc.goto_first_child() {
                loop {
                    let ch = wc.node();
                    if ch.is_named() && !matches!(ch.kind(), "comment" | "line_comment" | "block_comment") {
                        last_named = Some(ch);
                    }
                    if !wc.goto_next_sibling() {
                        break;
                    }
                }
            }
            if let Some(ln) = last_named {
                return subtree_exits_unconditionally(ln, src, lang);
            }
            return None;
        }
        if matches!(k, "if_statement" | "if_expression") {
            let cons = node.child_by_field_name("consequence").or_else(|| node.named_child(1));
            let alt = node.child_by_field_name("alternative");
            if let (Some(c_n), Some(a_n)) = (cons, alt) {
                if let (Some(t1), Some(_t2)) = (
                    subtree_exits_unconditionally(c_n, src, lang),
                    subtree_exits_unconditionally(a_n, src, lang),
                ) {
                    return Some(t1);
                }
            }
            return None;
        }
        classify_exit_statement(node_text(node, src), lang)
    }

    impl<'a> CfgBuilderState<'a> {
        fn bump_ssa(&mut self, var: &str, tainted: bool, env: &mut SsaEnv, defs: &mut Vec<(String, u32)>) -> u32 {
            let nv = self.next_ver.get(var).copied().unwrap_or(0) + 1;
            self.next_ver.insert(var.to_string(), nv);
            env.ver.insert(var.to_string(), nv);
            env.tainted.insert(var.to_string(), tainted);
            defs.push((var.to_string(), nv));
            nv
        }

        fn eval_stmt_sequence(
            &mut self,
            container: Node<'_>,
            env: &mut SsaEnv,
            fn_end_line: usize,
            in_branch_depth: usize,
            fn_sum: &mut Option<IrFunctionSummary>,
        ) -> CfgTerminator {
            let mut cur_defs: Vec<(String, u32)> = Vec::new();
            let mut blk_start = node_start_line(container);
            let mut last_line = blk_start;
            let mut wc = container.walk();
            if !wc.goto_first_child() {
                return CfgTerminator::Fallthrough;
            }
            loop {
                let stmt = wc.node();
                if !stmt.is_named() || matches!(stmt.kind(), "comment" | "line_comment" | "block_comment") {
                    if !wc.goto_next_sibling() {
                        break;
                    }
                    continue;
                }
                let sk = stmt.kind();
                let s_line = node_start_line(stmt);
                let e_line = node_end_line(stmt);
                last_line = e_line;

                if is_function_cst_kind(sk) {
                    self.analyze_function_cst(stmt, env);
                    if !wc.goto_next_sibling() {
                        break;
                    }
                    continue;
                }

                if is_structural_wrapper_cst_kind(sk) {
                    let sub_term = self.eval_stmt_sequence(stmt, env, fn_end_line, in_branch_depth, fn_sum);
                    if matches!(sub_term, CfgTerminator::Return | CfgTerminator::Throw | CfgTerminator::ProcessExit) {
                        return sub_term;
                    }
                    if !wc.goto_next_sibling() {
                        break;
                    }
                    continue;
                }

                if matches!(sk, "if_statement" | "if_expression") {
                    let head_bid = self.blocks.len();
                    self.blocks.push(CfgBasicBlock {
                        block_id: head_bid,
                        start_line: blk_start.min(s_line),
                        end_line: s_line,
                        terminator: CfgTerminator::BranchExit,
                        succs: Vec::new(),
                        ssa_defs: std::mem::take(&mut cur_defs),
                        phi_nodes: Vec::new(),
                    });

                    let cond_txt = if let Some(cn) = stmt.child_by_field_name("condition") {
                        let init_txt = stmt
                            .child_by_field_name("initializer")
                            .map(|in_n| node_text(in_n, self.src).trim())
                            .unwrap_or("");
                        let c_t = node_text(cn, self.src).trim();
                        if !init_txt.is_empty() {
                            format!("{init_txt}; {c_t}")
                        } else {
                            c_t.to_string()
                        }
                    } else {
                        let full_if = node_text(stmt, self.src);
                        full_if.lines().next().unwrap_or("").trim_start_matches("if").trim().to_string()
                    };

                    let cons_opt = stmt.child_by_field_name("consequence").or_else(|| {
                        let mut c_cur = stmt.walk();
                        if c_cur.goto_first_child() {
                            loop {
                                let n_i = c_cur.node();
                                if matches!(n_i.kind(), "block" | "statement_block" | "compound_statement") {
                                    return Some(n_i);
                                }
                                if !c_cur.goto_next_sibling() {
                                    break;
                                }
                            }
                        }
                        None
                    });
                    let mut alt_clauses: Vec<Node<'_>> = Vec::new();
                    let mut a_cur = stmt.walk();
                    if a_cur.goto_first_child() {
                        loop {
                            let n_i = a_cur.node();
                            if matches!(n_i.kind(), "elif_clause" | "elseif_clause" | "else_clause") {
                                alt_clauses.push(n_i);
                            }
                            if !a_cur.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                    if alt_clauses.is_empty() {
                        if let Some(alt_f) = stmt.child_by_field_name("alternative") {
                            alt_clauses.push(alt_f);
                        }
                    }

                    let env_before = env.clone();
                    let mut env_then = env_before.clone();
                    let then_first_bid = self.blocks.len();
                    let then_term = if let Some(cons_n) = cons_opt {
                        let sub_t = subtree_exits_unconditionally(cons_n, self.src, self.lang);
                        let seq_t = self.eval_stmt_sequence(cons_n, &mut env_then, fn_end_line, in_branch_depth + 1, fn_sum);
                        sub_t.unwrap_or(seq_t)
                    } else {
                        subtree_exits_unconditionally(stmt, self.src, self.lang).unwrap_or(CfgTerminator::Fallthrough)
                    };
                    if then_first_bid < self.blocks.len() {
                        self.blocks[head_bid].succs.push(then_first_bid);
                    }
                    let then_exits = matches!(then_term, CfgTerminator::Return | CfgTerminator::Throw | CfgTerminator::ProcessExit);

                    let has_any_alt = !alt_clauses.is_empty();
                    let mut has_true_else = false;
                    let mut branch_outcomes: Vec<(SsaEnv, CfgTerminator, bool)> = Vec::with_capacity(alt_clauses.len() + 2);
                    branch_outcomes.push((env_then, then_term.clone(), then_exits));

                    for alt_n in &alt_clauses {
                        let ak = alt_n.kind();
                        let mut env_b = env_before.clone();
                        let b_first_bid = self.blocks.len();
                        let b_term = if ak == "elif_clause" || ak == "elseif_clause" {
                            let elif_body = alt_n.child_by_field_name("consequence").or_else(|| {
                                let mut ec = alt_n.walk();
                                if ec.goto_first_child() {
                                    loop {
                                        let ci = ec.node();
                                        if matches!(ci.kind(), "block" | "statement_block" | "compound_statement") {
                                            return Some(ci);
                                        }
                                        if !ec.goto_next_sibling() {
                                            break;
                                        }
                                    }
                                }
                                None
                            });
                            if let Some(eb) = elif_body {
                                let sub_e = subtree_exits_unconditionally(eb, self.src, self.lang);
                                let seq_e = self.eval_stmt_sequence(eb, &mut env_b, fn_end_line, in_branch_depth + 1, fn_sum);
                                sub_e.unwrap_or(seq_e)
                            } else {
                                CfgTerminator::Fallthrough
                            }
                        } else {
                            has_true_else = true;
                            let sub_e = subtree_exits_unconditionally(*alt_n, self.src, self.lang);
                            let seq_e = self.eval_stmt_sequence(*alt_n, &mut env_b, fn_end_line, in_branch_depth + 1, fn_sum);
                            sub_e.unwrap_or(seq_e)
                        };
                        if b_first_bid < self.blocks.len() {
                            self.blocks[head_bid].succs.push(b_first_bid);
                        }
                        let b_exits = matches!(b_term, CfgTerminator::Return | CfgTerminator::Throw | CfgTerminator::ProcessExit);
                        branch_outcomes.push((env_b, b_term, b_exits));
                    }

                    if !has_true_else {
                        let mut env_fall = env_before.clone();
                        for v_k in env_fall.ver.keys().cloned().collect::<Vec<_>>() {
                            env_fall.proven_clean.insert(v_k, false);
                        }
                        branch_outcomes.push((env_fall, CfgTerminator::Fallthrough, false));
                    }

                    let container_end_line = node_end_line(container);
                    let dom_scope_end = if in_branch_depth == 0 {
                        fn_end_line
                    } else {
                        container_end_line.min(fn_end_line)
                    };
                    let push_scoped_guard_kill = |dom_kills: &mut Vec<CfgDominatorGuardKill>,
                                                  g_var: String,
                                                  g_kind: &'static str,
                                                  exit_term: &CfgTerminator,
                                                  try_bounds: Option<(usize, usize, bool)>| {
                        if let Some((try_body_end, try_stmt_end, catches_exit)) = try_bounds {
                            let inner_end = try_body_end.min(dom_scope_end);
                            if e_line + 1 <= inner_end {
                                dom_kills.push(CfgDominatorGuardKill {
                                    var_name: g_var.clone(),
                                    guard_line: s_line,
                                    effective_from_line: e_line + 1,
                                    scope_end_line: inner_end,
                                    guard_kind: g_kind,
                                });
                            }
                            let dominates_post_try = match exit_term {
                                CfgTerminator::Throw => catches_exit,
                                CfgTerminator::Return | CfgTerminator::ProcessExit => true,
                                _ => false,
                            };
                            if dominates_post_try && try_stmt_end + 1 <= dom_scope_end {
                                dom_kills.push(CfgDominatorGuardKill {
                                    var_name: g_var,
                                    guard_line: s_line,
                                    effective_from_line: try_stmt_end + 1,
                                    scope_end_line: dom_scope_end,
                                    guard_kind: g_kind,
                                });
                            }
                        } else if e_line + 1 <= dom_scope_end {
                            dom_kills.push(CfgDominatorGuardKill {
                                var_name: g_var,
                                guard_line: s_line,
                                effective_from_line: e_line + 1,
                                scope_end_line: dom_scope_end,
                                guard_kind: g_kind,
                            });
                        }
                    };

                    let pos_guards =
                        extract_positive_guard_var_from_condition(&cond_txt, &self.recent_err_origins);
                    if !pos_guards.is_empty() {
                        if let Some(cons_n) = cons_opt {
                            let c_s = node_start_line(cons_n);
                            let c_e = node_end_line(cons_n);
                            for (g_var, g_kind) in &pos_guards {
                                if c_s <= c_e {
                                    self.dominator_kills.push(CfgDominatorGuardKill {
                                        var_name: g_var.clone(),
                                        guard_line: s_line,
                                        effective_from_line: c_s,
                                        scope_end_line: c_e,
                                        guard_kind: g_kind,
                                    });
                                }
                                branch_outcomes[0].0.tainted.insert(g_var.clone(), false);
                            }
                        }
                    }

                    if then_exits && !has_any_alt {
                        for (g_var, g_kind) in
                            extract_guard_vars_from_condition(&cond_txt, self.lang, &self.recent_err_origins)
                        {
                            push_scoped_guard_kill(
                                &mut self.dominator_kills,
                                g_var.clone(),
                                g_kind,
                                &then_term,
                                self.active_try_throw_bounds,
                            );
                            if let Some((last_env, _, _)) = branch_outcomes.last_mut() {
                                last_env.tainted.insert(g_var, false);
                            }
                        }
                    } else if alt_clauses.len() == 1
                        && has_true_else
                        && branch_outcomes.get(1).is_some_and(|(_, _, ex)| *ex)
                        && !then_exits
                    {
                        let else_t = branch_outcomes[1].1.clone();
                        for (g_var, g_kind) in pos_guards {
                            push_scoped_guard_kill(
                                &mut self.dominator_kills,
                                g_var.clone(),
                                g_kind,
                                &else_t,
                                self.active_try_throw_bounds,
                            );
                            branch_outcomes[0].0.tainted.insert(g_var, false);
                        }
                    }

                    let live_envs: Vec<SsaEnv> = branch_outcomes
                        .into_iter()
                        .filter(|(_, _, ex)| !*ex)
                        .map(|(e, _, _)| e)
                        .collect();

                    if live_envs.is_empty() {
                        return CfgTerminator::Return;
                    } else if live_envs.len() == 1 {
                        *env = live_envs.into_iter().next().unwrap_or_default();
                    } else {
                        let join_ln = e_line + 1;
                        let mut join_phis = Vec::new();
                        let mut all_vars: HashSet<String> = HashSet::new();
                        for le in &live_envs {
                            for k in le.ver.keys() {
                                all_vars.insert(k.clone());
                            }
                        }
                        let mut sorted_vars: Vec<String> = all_vars.into_iter().collect();
                        sorted_vars.sort();
                        for v_name in sorted_vars {
                            let vb = env_before.ver.get(&v_name).copied().unwrap_or(0);
                            let vers: Vec<u32> = live_envs
                                .iter()
                                .map(|le| le.ver.get(&v_name).copied().unwrap_or(0))
                                .collect();
                            let any_ver_diff = vers.windows(2).any(|w| w[0] != w[1]);
                            let any_ver_pos = vers.iter().any(|&v| v > 0);
                            let any_t = live_envs
                                .iter()
                                .any(|le| le.tainted.get(&v_name).copied().unwrap_or(false));
                            let all_overwritten_clean = has_true_else
                                && live_envs.iter().all(|le| {
                                    let lv = le.ver.get(&v_name).copied().unwrap_or(0);
                                    let lc = le.proven_clean.get(&v_name).copied().unwrap_or(false);
                                    let lt = le.tainted.get(&v_name).copied().unwrap_or(false);
                                    lv != vb && lc && !lt
                                });
                            if any_ver_diff && any_ver_pos {
                                let nv = self.next_ver.get(&v_name).copied().unwrap_or(0) + 1;
                                self.next_ver.insert(v_name.clone(), nv);
                                let may_t = !all_overwritten_clean || any_t;
                                env.ver.insert(v_name.clone(), nv);
                                env.tainted.insert(v_name.clone(), any_t);
                                env.proven_clean.insert(v_name.clone(), all_overwritten_clean);
                                let phi = CfgPhiNode {
                                    var_name: v_name.clone(),
                                    dst_version: nv,
                                    incoming_versions: vers,
                                    may_tainted: may_t,
                                    join_line: join_ln,
                                };
                                self.phi_nodes.push(phi.clone());
                                join_phis.push(phi);
                                let was_t = env_before.tainted.get(&v_name).copied().unwrap_or(false);
                                if in_branch_depth == 0
                                    && all_overwritten_clean
                                    && was_t
                                    && self.active_try_throw_bounds.is_none()
                                    && join_ln <= fn_end_line
                                {
                                    self.reassignment_kills += 1;
                                    self.dominator_kills.push(CfgDominatorGuardKill {
                                        var_name: v_name,
                                        guard_line: e_line,
                                        effective_from_line: join_ln,
                                        scope_end_line: fn_end_line,
                                        guard_kind: "ssa_phi_both_branches_clean",
                                    });
                                }
                            } else {
                                if let Some(&v0) = vers.first() {
                                    if v0 > 0 {
                                        env.ver.insert(v_name.clone(), v0);
                                    }
                                }
                                env.tainted.insert(v_name.clone(), any_t);
                                env.proven_clean.insert(v_name, all_overwritten_clean);
                            }
                        }
                        if !join_phis.is_empty() {
                            let join_bid = self.blocks.len();
                            if !has_true_else {
                                self.blocks[head_bid].succs.push(join_bid);
                            }
                            self.blocks.push(CfgBasicBlock {
                                block_id: join_bid,
                                start_line: join_ln.min(fn_end_line),
                                end_line: join_ln.min(fn_end_line),
                                terminator: CfgTerminator::Fallthrough,
                                succs: Vec::new(),
                                ssa_defs: Vec::new(),
                                phi_nodes: join_phis,
                            });
                        }
                    }
                    blk_start = e_line + 1;
                    if !wc.goto_next_sibling() {
                        break;
                    }
                    continue;
                }

                if sk == "try_statement" {
                    let try_txt = node_text(stmt, self.src);
                    let mut all_catches_exit = false;
                    let mut saw_catch = false;
                    let mut tc = stmt.walk();
                    if tc.goto_first_child() {
                        loop {
                            let cn = tc.node();
                            if matches!(cn.kind(), "catch_clause" | "except_clause") {
                                saw_catch = true;
                                if subtree_exits_unconditionally(cn, self.src, self.lang).is_some() {
                                    all_catches_exit = true;
                                } else {
                                    all_catches_exit = false;
                                    break;
                                }
                            }
                            if !tc.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                    if in_branch_depth == 0 && saw_catch && all_catches_exit {
                        for parse_fn in [
                            "Integer.parseInt(",
                            "Long.parseLong(",
                            "UUID.fromString(",
                            "int.Parse(",
                            "Guid.Parse(",
                            "int(",
                            "uuid.UUID(",
                        ] {
                            if let Some(pos) = try_txt.find(parse_fn) {
                                let after = &try_txt[pos + parse_fn.len()..];
                                if let Some(rp) = after.find([',', ')']) {
                                    let arg = clean_var_ident(&after[..rp]);
                                    if !arg.is_empty() && arg.bytes().all(|b| is_ident_byte(b, false)) && e_line + 1 <= fn_end_line {
                                        self.dominator_kills.push(CfgDominatorGuardKill {
                                            var_name: arg.clone(),
                                            guard_line: s_line,
                                            effective_from_line: e_line + 1,
                                            scope_end_line: fn_end_line,
                                            guard_kind: "try_catch_type_parse_guard",
                                        });
                                        env.tainted.insert(arg, false);
                                    }
                                }
                            }
                        }
                    }
                    // Walk `try` body with bounded `active_try_throw_bounds` so `raise`/`throw` never leaks into `except` or past swallowed `except`
                    let prev_try_bounds = self.active_try_throw_bounds;
                    let mut tw = stmt.walk();
                    if tw.goto_first_child() {
                        loop {
                            let cn = tw.node();
                            let ck = cn.kind();
                            if ck == "block" || ck == "statement_block" || ck == "compound_statement" {
                                let try_body_end = node_end_line(cn);
                                self.active_try_throw_bounds = Some((try_body_end, e_line, saw_catch && all_catches_exit));
                                let _ = self.eval_stmt_sequence(cn, env, fn_end_line, in_branch_depth, fn_sum);
                                self.active_try_throw_bounds = prev_try_bounds;
                            } else if ck == "finally_clause" {
                                self.active_try_throw_bounds = prev_try_bounds;
                                let _ = self.eval_stmt_sequence(cn, env, fn_end_line, in_branch_depth, fn_sum);
                            } else if matches!(ck, "catch_clause" | "except_clause" | "else_clause") {
                                self.active_try_throw_bounds = prev_try_bounds;
                                let mut c_env = env.clone();
                                let _ = self.eval_stmt_sequence(cn, &mut c_env, fn_end_line, in_branch_depth + 1, fn_sum);
                            }
                            if !tw.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                    self.active_try_throw_bounds = prev_try_bounds;
                    blk_start = e_line + 1;
                    if !wc.goto_next_sibling() {
                        break;
                    }
                    continue;
                }

                if matches!(sk, "switch_statement" | "switch_expression" | "match_statement") {
                    self.extract_stmt_assigns_and_calls(stmt, env, &mut cur_defs, fn_end_line, in_branch_depth + 1, fn_sum);
                    blk_start = e_line + 1;
                    if !wc.goto_next_sibling() {
                        break;
                    }
                    continue;
                }

                if matches!(
                    sk,
                    "while_statement"
                        | "do_statement"
                        | "for_statement"
                        | "enhanced_for_statement"
                        | "for_in_statement"
                        | "foreach_statement"
                ) {
                    let body_opt = stmt.child_by_field_name("body").filter(|bn| {
                        matches!(bn.kind(), "block" | "statement_block" | "compound_statement")
                    });
                    if let Some(bn) = body_opt {
                        let mut hw = stmt.walk();
                        if hw.goto_first_child() {
                            loop {
                                let hn = hw.node();
                                if hn.is_named() && hn.id() != bn.id() {
                                    self.extract_stmt_assigns_and_calls(
                                        hn,
                                        env,
                                        &mut cur_defs,
                                        fn_end_line,
                                        in_branch_depth + 1,
                                        fn_sum,
                                    );
                                }
                                if !hw.goto_next_sibling() {
                                    break;
                                }
                            }
                        }
                        let mut loop_env = env.clone();
                        let _ = self.eval_stmt_sequence(bn, &mut loop_env, fn_end_line, in_branch_depth + 1, fn_sum);
                    } else {
                        self.extract_stmt_assigns_and_calls(stmt, env, &mut cur_defs, fn_end_line, in_branch_depth + 1, fn_sum);
                    }
                    blk_start = e_line + 1;
                    if !wc.goto_next_sibling() {
                        break;
                    }
                    continue;
                }

                self.extract_stmt_assigns_and_calls(stmt, env, &mut cur_defs, fn_end_line, in_branch_depth, fn_sum);

                if let Some(term) = subtree_exits_unconditionally(stmt, self.src, self.lang) {
                    if term == CfgTerminator::Return {
                        if let Some(fs) = fn_sum.as_mut() {
                            let mut r_vars = Vec::new();
                            collect_expr_vars(stmt, self.src, &mut r_vars);
                            for rv in r_vars {
                                if !fs.return_vars.contains(&rv) {
                                    fs.return_vars.push(rv);
                                }
                            }
                            let mut r_calls = Vec::new();
                            collect_calls_in_subtree(stmt, self.src, &mut r_calls);
                            for rc in r_calls {
                                let flat_args: Vec<String> = rc.arg_vars.into_iter().flatten().collect();
                                fs.return_calls.push((rc.callee, flat_args));
                            }
                            if is_taint_source_expr_text(node_text(stmt, self.src)) {
                                fs.returns_taint_source = true;
                            }
                        }
                    }
                    let bid = self.blocks.len();
                    self.blocks.push(CfgBasicBlock {
                        block_id: bid,
                        start_line: blk_start.min(s_line),
                        end_line: e_line,
                        terminator: term.clone(),
                        succs: Vec::new(),
                        ssa_defs: std::mem::take(&mut cur_defs),
                        phi_nodes: Vec::new(),
                    });
                    return term;
                }

                if !wc.goto_next_sibling() {
                    break;
                }
            }

            if !cur_defs.is_empty() || self.blocks.is_empty() {
                let bid = self.blocks.len();
                self.blocks.push(CfgBasicBlock {
                    block_id: bid,
                    start_line: blk_start.min(last_line.max(1)),
                    end_line: last_line.max(blk_start),
                    terminator: CfgTerminator::Fallthrough,
                    succs: Vec::new(),
                    ssa_defs: cur_defs,
                    phi_nodes: Vec::new(),
                });
            }
            CfgTerminator::Fallthrough
        }

        fn extract_stmt_assigns_and_calls(
            &mut self,
            stmt: Node<'_>,
            env: &mut SsaEnv,
            cur_defs: &mut Vec<(String, u32)>,
            fn_end_line: usize,
            in_branch_depth: usize,
            fn_sum: &mut Option<IrFunctionSummary>,
        ) {
            let mut calls = Vec::new();
            collect_calls_in_subtree(stmt, self.src, &mut calls);
            if let Some(fs) = fn_sum.as_mut() {
                for cs in &calls {
                    fs.calls.push(cs.clone());
                }
            }

            let mut stack = vec![stmt];
            while let Some(cur) = stack.pop() {
                if cur.id() != stmt.id() && is_function_cst_kind(cur.kind()) {
                    self.analyze_function_cst(cur, env);
                    continue;
                }
                if cur.id() != stmt.id() && matches!(cur.kind(), "if_statement" | "if_expression") {
                    continue;
                }
                let ck = cur.kind();
                let is_assign = matches!(
                    ck,
                    "assignment"
                        | "assignment_expression"
                        | "variable_declarator"
                        | "short_var_declaration"
                        | "var_spec"
                        | "augmented_assignment"
                        | "property_declaration"
                );
                if is_assign {
                    let lhs_opt = cur
                        .child_by_field_name("left")
                        .or_else(|| cur.child_by_field_name("name"))
                        .or_else(|| cur.named_child(0));
                    let rhs_opt = cur
                        .child_by_field_name("right")
                        .or_else(|| cur.child_by_field_name("value"))
                        .or_else(|| {
                            if cur.named_child_count() >= 2 {
                                cur.named_child(cur.named_child_count() - 1)
                            } else {
                                None
                            }
                        });
                    if let Some(lhs_n) = lhs_opt {
                        let mut lhs_bindings = Vec::new();
                        extract_lhs_bindings(lhs_n, self.src, &mut lhs_bindings);
                        let (rhs_tainted, rhs_clean_kill, parse_arg_opt) = if let Some(rhs_n) = rhs_opt {
                            let r_txt = node_text(rhs_n, self.src);
                            let r_low = r_txt.to_ascii_lowercase();
                            let pure_lit = is_pure_literal_cst(rhs_n, self.src);
                            let mut r_calls = Vec::new();
                            collect_calls_in_subtree(rhs_n, self.src, &mut r_calls);
                            let any_san = r_calls
                                .iter()
                                .any(|c| is_sanitizer_call_name(&c.callee.to_ascii_lowercase(), &r_low));
                            let mut r_vars = Vec::new();
                            collect_expr_vars(rhs_n, self.src, &mut r_vars);
                            let any_var_tainted = r_vars.iter().any(|v| env.tainted.get(v).copied().unwrap_or(false));
                            let is_src = is_taint_source_expr_text(r_txt);
                            let tainted = !pure_lit && !any_san && (is_src || any_var_tainted);
                            let clean_kill = ck != "augmented_assignment" && (pure_lit || any_san);
                            let parse_arg = if any_san {
                                r_calls.first().and_then(|c| c.arg_vars.first()).and_then(|v| v.first()).cloned()
                            } else {
                                None
                            };
                            (tainted, clean_kill, parse_arg)
                        } else {
                            (false, false, None)
                        };

                        if lhs_bindings.len() == 2 {
                            if let Some(orig_arg) = parse_arg_opt {
                                let err_var = &lhs_bindings[1].0;
                                self.recent_err_origins.insert(err_var.clone(), orig_arg);
                            }
                        }

                        if lhs_bindings.len() == 1 {
                            if let Some(rhs_n) = rhs_opt {
                                let rt = node_text(rhs_n, self.src).trim();
                                for upat in ["urlparse(", "urlsplit(", "new URL(", "Class.forName("] {
                                    if let Some(pos) = rt.find(upat) {
                                        let after = &rt[pos + upat.len()..];
                                        let rp = after.find([',', ')']).unwrap_or(after.len());
                                        let src_v = clean_var_ident(&after[..rp]);
                                        if !src_v.is_empty() && src_v.bytes().all(|b| is_ident_byte(b, false)) {
                                            self.recent_err_origins.insert(lhs_bindings[0].0.clone(), src_v);
                                        }
                                    }
                                }
                                let has_sep_rt = rt.contains("File.separator")
                                    || rt.contains("separatorChar")
                                    || rt.contains("+ \"/\"")
                                    || rt.contains("+ '\\\\'");
                                if rt.contains(".getCanonicalPath()") && !has_sep_rt {
                                    self.recent_err_origins.insert(
                                        format!("__unterm_canon__:{}", lhs_bindings[0].0),
                                        "1".to_string(),
                                    );
                                } else if has_sep_rt {
                                    self.recent_err_origins
                                        .remove(&format!("__unterm_canon__:{}", lhs_bindings[0].0));
                                }
                                if let Some(base_r) = rt.strip_suffix(".getCanonicalPath()").or_else(|| rt.strip_suffix(".toPath()")) {
                                    let (b_v, _) = strip_java_path_chain(base_r);
                                    let cv = clean_var_ident(b_v);
                                    if !cv.is_empty() && cv.bytes().all(|b| is_ident_byte(b, false)) {
                                        self.recent_err_origins.insert(lhs_bindings[0].0.clone(), cv);
                                    }
                                } else if let Some(rp) = rt.find(".resolve(") {
                                    let after = &rt[rp + 9..];
                                    let ep = after.find([',', ')']).unwrap_or(after.len());
                                    let cv = clean_var_ident(&after[..ep]);
                                    if !cv.is_empty() && cv.bytes().all(|b| is_ident_byte(b, false)) {
                                        self.recent_err_origins.insert(lhs_bindings[0].0.clone(), cv);
                                    }
                                } else {
                                    for fpat in ["new File(", "new java.io.File(", "Paths.get(", "Path.of(", "FileUtils.resolveFile("] {
                                        if let Some(fp) = rt.find(fpat) {
                                            let after = &rt[fp + fpat.len()..];
                                            if let Some(rp) = after.rfind(')') {
                                                let last_a = after[..rp].rsplit(',').next().unwrap_or(&after[..rp]);
                                                let cv = clean_var_ident(last_a);
                                                if !cv.is_empty() && cv.bytes().all(|b| is_ident_byte(b, false)) {
                                                    self.recent_err_origins.insert(lhs_bindings[0].0.clone(), cv);
                                                }
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        let ln = node_start_line(cur);
                        for (v_name, _is_fld, _destruct) in lhs_bindings {
                            let prev_ver = self.next_ver.get(&v_name).copied().unwrap_or(0);
                            self.bump_ssa(&v_name, rhs_tainted, env, cur_defs);
                            env.proven_clean.insert(v_name.clone(), rhs_clean_kill);
                            if in_branch_depth == 0 && prev_ver >= 1 && rhs_clean_kill && ln + 1 <= fn_end_line {
                                self.reassignment_kills += 1;
                                self.dominator_kills.push(CfgDominatorGuardKill {
                                    var_name: v_name,
                                    guard_line: ln,
                                    effective_from_line: ln + 1,
                                    scope_end_line: fn_end_line,
                                    guard_kind: "ssa_reassignment_kill",
                                });
                            }
                        }
                    }
                    continue;
                }
                let mut wc = cur.walk();
                if wc.goto_first_child() {
                    loop {
                        if stack.len() < 512 {
                            stack.push(wc.node());
                        }
                        if !wc.goto_next_sibling() {
                            break;
                        }
                    }
                }
            }
        }

        fn analyze_function_cst(&mut self, fn_node: Node<'_>, outer_env: &SsaEnv) {
            let start_line = node_start_line(fn_node);
            let end_line = node_end_line(fn_node);
            let fn_name = fn_node
                .child_by_field_name("name")
                .map(|n| node_text(n, self.src).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("anon_fn_L{start_line}"));

            let mut params = Vec::new();
            if let Some(p_node) = fn_node.child_by_field_name("parameters").or_else(|| fn_node.child_by_field_name("parameter")) {
                let mut p_idx = 0usize;
                let mut pc = p_node.walk();
                if pc.goto_first_child() {
                    loop {
                        let pn = pc.node();
                        if pn.is_named() && !matches!(pn.kind(), "comment" | "type_annotation") {
                            if pn.kind() == "self_parameter" {
                                if !pc.goto_next_sibling() {
                                    break;
                                }
                                continue;
                            }
                            let mut binds = Vec::new();
                            extract_lhs_bindings(pn, self.src, &mut binds);
                            let mut pushed_any = false;
                            let mut saw_receiver_ident = false;
                            for (b_name, _, destruct) in binds {
                                if matches!(b_name.as_str(), "self" | "cls" | "this") {
                                    saw_receiver_ident = true;
                                } else {
                                    params.push(IrParam {
                                        name: b_name,
                                        index: p_idx,
                                        destructured_from: destruct,
                                        line: node_start_line(pn),
                                    });
                                    pushed_any = true;
                                }
                            }
                            if pushed_any || !saw_receiver_ident {
                                p_idx += 1;
                            }
                        }
                        if !pc.goto_next_sibling() {
                            break;
                        }
                    }
                }
            }

            let mut fn_env = outer_env.clone();
            let mut param_defs = Vec::new();
            for p in &params {
                self.bump_ssa(&p.name, true, &mut fn_env, &mut param_defs);
            }

            let mut fn_sum = Some(IrFunctionSummary {
                file_path: self.file_path.to_string(),
                fn_name,
                start_line,
                end_line,
                params: params.clone(),
                calls: Vec::new(),
                return_vars: Vec::new(),
                return_calls: Vec::new(),
                param_to_return_mask: 0,
                sanitized_param_mask: 0,
                sink_param_mask: 0,
                returns_taint_source: false,
                scc_id: 0,
            });

            if let Some(body_n) = fn_node.child_by_field_name("body") {
                if matches!(
                    body_n.kind(),
                    "block" | "statement_block" | "compound_statement" | "declaration_list"
                ) {
                    let _ = self.eval_stmt_sequence(body_n, &mut fn_env, end_line, 0, &mut fn_sum);
                } else {
                    let mut r_vars = Vec::new();
                    collect_expr_vars(body_n, self.src, &mut r_vars);
                    if let Some(fs) = fn_sum.as_mut() {
                        fs.return_vars = r_vars;
                        if is_taint_source_expr_text(node_text(body_n, self.src)) {
                            fs.returns_taint_source = true;
                        }
                        collect_calls_in_subtree(body_n, self.src, &mut fs.calls);
                    }
                }
            }

            if let Some(mut fs) = fn_sum {
                for p in &fs.params {
                    if p.index >= 31 {
                        continue;
                    }
                    let bit = 1u32 << p.index;
                    let killed_at_end = is_var_killed_by_dominator_guard(&self.dominator_kills, &p.name, end_line, p.line)
                        || !fn_env.tainted.get(&p.name).copied().unwrap_or(true);
                    if killed_at_end {
                        fs.sanitized_param_mask |= bit;
                    } else if fs.return_vars.iter().any(|rv| rv == &p.name) {
                        fs.param_to_return_mask |= bit;
                    }
                    for cs in &fs.calls {
                        let c_low = cs.callee.to_ascii_lowercase();
                        if is_security_sink_callee(&c_low)
                            && cs.arg_vars.iter().any(|av| av.iter().any(|v| v == &p.name))
                            && !is_var_killed_by_dominator_guard(&self.dominator_kills, &p.name, cs.line, p.line)
                        {
                            fs.sink_param_mask |= bit;
                        }
                    }
                }
                self.functions.push(fs);
            }
        }
    }

    pub fn analyze_with_treesitter(
        raw_src: &str,
        lang: SourceLang,
        file_path: &str,
    ) -> Option<FileAstCfgSsaSummary> {
        let mut parser = build_ts_parser_for_lang(lang, file_path, raw_src)?;
        let tree = parser.parse(raw_src, None)?;
        let (normalized_source, generic_calls_stripped, ast_node_count, ast_error_nodes) =
            strip_generics_via_treesitter(raw_src, lang, &tree);

        let total_lines = raw_src.lines().count().max(1);
        let mut state = CfgBuilderState {
            src: raw_src.as_bytes(),
            lang,
            file_path,
            next_ver: HashMap::new(),
            blocks: Vec::new(),
            phi_nodes: Vec::new(),
            dominator_kills: Vec::new(),
            reassignment_kills: 0,
            functions: Vec::new(),
            recent_err_origins: HashMap::new(),
            active_try_throw_bounds: None,
        };
        let mut root_env = SsaEnv::default();
        let _ = state.eval_stmt_sequence(tree.root_node(), &mut root_env, total_lines, 0, &mut None);

        for i in 0..state.blocks.len() {
            if state.blocks[i].succs.is_empty()
                && matches!(state.blocks[i].terminator, CfgTerminator::Fallthrough | CfgTerminator::BranchExit)
                && i + 1 < state.blocks.len()
            {
                state.blocks[i].succs.push(i + 1);
            }
        }

        Some(FileAstCfgSsaSummary {
            normalized_source,
            generic_calls_stripped,
            ast_node_count,
            ast_error_nodes,
            parser_engine: "tree-sitter-cst-v1",
            blocks: state.blocks,
            phi_nodes: state.phi_nodes,
            ssa_max_versions: state.next_ver,
            dominator_kills: state.dominator_kills,
            ssa_reassignment_kills: state.reassignment_kills,
            functions: state.functions,
        })
    }
}

/// Iterative Tarjan's Strongly Connected Components (`O(V + E)`), returning SCCs in
/// reverse topological order (leaf callees first, callers after).
pub fn compute_tarjan_sccs(num_nodes: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut index = 0usize;
    let mut indices = vec![usize::MAX; num_nodes];
    let mut lowlink = vec![usize::MAX; num_nodes];
    let mut on_stack = vec![false; num_nodes];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..num_nodes {
        if indices[start] != usize::MAX {
            continue;
        }
        let mut dfs_stack: Vec<(usize, usize)> = vec![(start, 0)];
        indices[start] = index;
        lowlink[start] = index;
        index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;

        while let Some((v, edge_idx)) = dfs_stack.pop() {
            let neighbors = adj.get(v).map(|x| x.as_slice()).unwrap_or(&[]);
            if edge_idx < neighbors.len() {
                dfs_stack.push((v, edge_idx + 1));
                let w = neighbors[edge_idx];
                if w >= num_nodes {
                    continue;
                }
                if indices[w] == usize::MAX {
                    indices[w] = index;
                    lowlink[w] = index;
                    index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    dfs_stack.push((w, 0));
                } else if on_stack[w] && indices[w] < lowlink[v] {
                    lowlink[v] = indices[w];
                }
            } else {
                if let Some(&(parent, _)) = dfs_stack.last() {
                    if lowlink[v] < lowlink[parent] {
                        lowlink[parent] = lowlink[v];
                    }
                }
                if lowlink[v] == indices[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }
    sccs
}

fn solve_interproc_function_summaries(summaries: &mut [IrFunctionSummary]) -> (usize, usize) {
    let n = summaries.len();
    if n == 0 {
        return (0, 0);
    }
    let mut name_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, fs) in summaries.iter().enumerate() {
        let short = fs.fn_name.rsplit(['.', ':']).next().unwrap_or(&fs.fn_name).to_string();
        name_to_indices.entry(short).or_default().push(idx);
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (caller_idx, fs) in summaries.iter().enumerate() {
        for cs in &fs.calls {
            let short = cs.callee.rsplit(['.', ':']).next().unwrap_or(&cs.callee);
            if let Some(targets) = name_to_indices.get(short) {
                for &callee_idx in targets {
                    if !adj[caller_idx].contains(&callee_idx) {
                        adj[caller_idx].push(callee_idx);
                    }
                }
            }
        }
    }

    let sccs = compute_tarjan_sccs(n, &adj);
    let mut interproc_flows = 0usize;
    for (scc_id, comp) in sccs.iter().enumerate() {
        for &idx in comp {
            summaries[idx].scc_id = scc_id;
        }
        let max_iters = comp.len().clamp(1, 6);
        for _ in 0..max_iters {
            let mut changed = false;
            for &idx in comp {
                let params_snap = summaries[idx].params.clone();
                let calls_snap = summaries[idx].calls.clone();
                let ret_calls_snap = summaries[idx].return_calls.clone();
                let mut new_sink_mask = summaries[idx].sink_param_mask;
                let mut new_ret_mask = summaries[idx].param_to_return_mask;
                let mut new_ret_src = summaries[idx].returns_taint_source;

                for cs in &calls_snap {
                    let short = cs.callee.rsplit(['.', ':']).next().unwrap_or(&cs.callee);
                    let Some(targets) = name_to_indices.get(short) else {
                        continue;
                    };
                    for &t_idx in targets {
                        if t_idx == idx {
                            continue;
                        }
                        let callee_sink = summaries[t_idx].sink_param_mask;
                        for (arg_i, arg_vs) in cs.arg_vars.iter().enumerate() {
                            if arg_i < 31 && (callee_sink & (1u32 << arg_i)) != 0 {
                                for p in &params_snap {
                                    if p.index < 31
                                        && (summaries[idx].sanitized_param_mask & (1u32 << p.index)) == 0
                                        && arg_vs.iter().any(|v| v == &p.name)
                                    {
                                        new_sink_mask |= 1u32 << p.index;
                                    }
                                }
                            }
                        }
                    }
                }

                for (rc_name, rc_args) in &ret_calls_snap {
                    let short = rc_name.rsplit(['.', ':']).next().unwrap_or(rc_name);
                    let Some(targets) = name_to_indices.get(short) else {
                        continue;
                    };
                    for &t_idx in targets {
                        if summaries[t_idx].returns_taint_source {
                            new_ret_src = true;
                        }
                        if summaries[t_idx].param_to_return_mask != 0 {
                            for p in &params_snap {
                                if p.index < 31
                                    && (summaries[idx].sanitized_param_mask & (1u32 << p.index)) == 0
                                    && rc_args.iter().any(|v| v == &p.name)
                                {
                                    new_ret_mask |= 1u32 << p.index;
                                }
                            }
                        }
                    }
                }

                if new_sink_mask != summaries[idx].sink_param_mask
                    || new_ret_mask != summaries[idx].param_to_return_mask
                    || new_ret_src != summaries[idx].returns_taint_source
                {
                    summaries[idx].sink_param_mask = new_sink_mask;
                    summaries[idx].param_to_return_mask = new_ret_mask;
                    summaries[idx].returns_taint_source = new_ret_src;
                    interproc_flows += 1;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }
    (sccs.len(), interproc_flows)
}

fn fallback_analyze_lexical_cfg_ssa(raw_src: &str, lang: SourceLang) -> FileAstCfgSsaSummary {
    let cleaned_bytes = strip_comments_for_lang(raw_src.as_bytes(), lang);
    let cleaned = String::from_utf8(cleaned_bytes).unwrap_or_else(|_| raw_src.to_string());
    let (normalized_source, generic_calls_stripped) = normalize_generic_type_args_for_ast(&cleaned, lang);
    let lines: Vec<&str> = normalized_source.lines().collect();
    let total_lines = lines.len().max(1);
    let mut blocks = Vec::new();
    let mut ssa_versions: HashMap<String, u32> = HashMap::new();
    let mut dominator_kills = Vec::new();
    let recent_err_origins: HashMap<String, String> = HashMap::new();

    for (idx, &raw_ln) in lines.iter().enumerate() {
        let lineno = idx + 1;
        let trimmed = raw_ln.trim();
        if trimmed.starts_with("if ") || trimmed.starts_with("if(") {
            let cond = trimmed.trim_start_matches("if").trim();
            if trimmed.contains("return") || trimmed.contains("throw ") || trimmed.contains("raise ") {
                for (gv, gk) in extract_guard_vars_from_condition(cond, lang, &recent_err_origins) {
                    dominator_kills.push(CfgDominatorGuardKill {
                        var_name: gv,
                        guard_line: lineno,
                        effective_from_line: lineno + 1,
                        scope_end_line: total_lines,
                        guard_kind: gk,
                    });
                }
            }
        }
        if let Some(eq_p) = trimmed.find('=') {
            if eq_p > 0 && !trimmed[..eq_p].ends_with(['!', '<', '>', '=']) {
                let lhs = clean_var_ident(trimmed[..eq_p].split_whitespace().last().unwrap_or(""));
                if !lhs.is_empty() && lhs.bytes().all(|b| is_ident_byte(b, false)) {
                    let nv = ssa_versions.get(&lhs).copied().unwrap_or(0) + 1;
                    ssa_versions.insert(lhs, nv);
                }
            }
        }
    }
    blocks.push(CfgBasicBlock {
        block_id: 0,
        start_line: 1,
        end_line: total_lines,
        terminator: CfgTerminator::Fallthrough,
        succs: Vec::new(),
        ssa_defs: Vec::new(),
        phi_nodes: Vec::new(),
    });
    let line_cnt = lines.len();
    drop(lines);
    FileAstCfgSsaSummary {
        normalized_source,
        generic_calls_stripped,
        ast_node_count: line_cnt,
        ast_error_nodes: 0,
        parser_engine: "lexical-fallback",
        blocks,
        phi_nodes: Vec::new(),
        ssa_max_versions: ssa_versions,
        dominator_kills,
        ssa_reassignment_kills: 0,
        functions: Vec::new(),
    }
}

pub fn analyze_file_ast_cfg_ssa_with_path(
    raw_src: &str,
    lang: SourceLang,
    file_path: &str,
) -> FileAstCfgSsaSummary {
    if matches!(
        lang,
        SourceLang::Rust | SourceLang::Kotlin | SourceLang::Ruby | SourceLang::CCpp
    ) {
        return crate::rust_sast_4lang_cst_ssa::analyze_4lang_cst_cfg_ssa(raw_src, lang, file_path);
    }
    #[cfg(feature = "treesitter")]
    {
        if let Some(ts_sum) = ts_compiler::analyze_with_treesitter(raw_src, lang, file_path) {
            return ts_sum;
        }
    }
    let _ = file_path;
    fallback_analyze_lexical_cfg_ssa(raw_src, lang)
}

pub fn analyze_file_ast_cfg_ssa(raw_src: &str, lang: SourceLang) -> FileAstCfgSsaSummary {
    analyze_file_ast_cfg_ssa_with_path(raw_src, lang, "")
}

#[inline]
pub fn is_var_killed_by_dominator_guard(
    kills: &[CfgDominatorGuardKill],
    var_name: &str,
    stmt_line: usize,
    last_taint_assign_line: usize,
) -> bool {
    let vn = var_name.trim().trim_start_matches('$');
    kills.iter().any(|k| {
        k.var_name.trim().trim_start_matches('$') == vn
            && stmt_line >= k.effective_from_line
            && stmt_line <= k.scope_end_line
            && k.guard_line >= last_taint_assign_line
    })
}

pub fn analyze_ast_cfg_ssa_json(raw_json: &str) -> String {
    let Some((root, _)) = parse_j_val(raw_json.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"ast_engine\":\"tree-sitter-cst-v1\",\"files\":[]}".to_string();
    };
    let arr_opt = match &root {
        JsonVal::Arr(a) => Some(a.as_slice()),
        JsonVal::Obj(_) => root.get("files").and_then(|v| v.as_arr()),
        _ => None,
    };
    let Some(items) = arr_opt else {
        return "{\"abi\":1000,\"ast_engine\":\"tree-sitter-cst-v1\",\"files\":[]}".to_string();
    };

    let mut per_file: Vec<(String, FileAstCfgSsaSummary)> = Vec::new();
    let mut all_fns: Vec<IrFunctionSummary> = Vec::new();
    for item in items {
        let Some(path) = item.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(content) = item.get("content").and_then(|v| v.as_str()) else {
            continue;
        };
        let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let lang = match ext.as_str() {
            "py" => SourceLang::Python,
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => SourceLang::JsTs,
            "go" => SourceLang::Go,
            "java" => SourceLang::Java,
            "php" => SourceLang::Php,
            "cs" => SourceLang::CSharp,
            "rs" => SourceLang::Rust,
            "kt" | "kts" => SourceLang::Kotlin,
            "rb" => SourceLang::Ruby,
            "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => SourceLang::CCpp,
            _ => continue,
        };
        let sum = analyze_file_ast_cfg_ssa_with_path(content, lang, path);
        for fs in &sum.functions {
            all_fns.push(fs.clone());
        }
        per_file.push((path.to_string(), sum));
    }

    let (scc_count, interproc_flows) = solve_interproc_function_summaries(&mut all_fns);
    let mut guarded_vars_set: HashSet<String> = HashSet::new();
    let engine_name = per_file
        .first()
        .map(|(_, s)| s.parser_engine)
        .unwrap_or(if cfg!(feature = "treesitter") { "tree-sitter-cst-v1" } else { "lexical-fallback" });

    let mut out = String::from("{\"abi\":1000,\"ast_engine\":\"");
    json_escape_into(&mut out, engine_name);
    out.push_str("\",\"tarjan_scc_count\":");
    out.push_str(&scc_count.to_string());
    out.push_str(",\"interproc_propagations\":");
    out.push_str(&interproc_flows.to_string());
    out.push_str(",\"files\":[");
    for (idx, (path, sum)) in per_file.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        for k in &sum.dominator_kills {
            guarded_vars_set.insert(format!("{}:{}", path, k.var_name));
        }
        out.push_str("{\"path\":\"");
        json_escape_into(&mut out, path);
        out.push_str("\",\"parser\":\"");
        json_escape_into(&mut out, sum.parser_engine);
        out.push_str("\",\"ast_nodes\":");
        out.push_str(&sum.ast_node_count.to_string());
        out.push_str(",\"ast_error_nodes\":");
        out.push_str(&sum.ast_error_nodes.to_string());
        out.push_str(",\"basic_blocks\":");
        out.push_str(&sum.blocks.len().to_string());
        out.push_str(",\"phi_nodes\":");
        out.push_str(&sum.phi_nodes.len().to_string());
        out.push_str(",\"generic_calls_stripped\":");
        out.push_str(&sum.generic_calls_stripped.to_string());
        out.push_str(",\"ssa_variables\":");
        out.push_str(&sum.ssa_max_versions.len().to_string());
        out.push_str(",\"ssa_reassignment_kills\":");
        out.push_str(&sum.ssa_reassignment_kills.to_string());
        out.push_str(",\"functions_extracted\":");
        out.push_str(&sum.functions.len().to_string());
        out.push_str(",\"dominator_guard_kills\":[");
        for (ki, k) in sum.dominator_kills.iter().enumerate() {
            if ki > 0 {
                out.push(',');
            }
            out.push_str("{\"var\":\"");
            json_escape_into(&mut out, &k.var_name);
            out.push_str("\",\"guard_line\":");
            out.push_str(&k.guard_line.to_string());
            out.push_str(",\"effective_from_line\":");
            out.push_str(&k.effective_from_line.to_string());
            out.push_str(",\"scope_end_line\":");
            out.push_str(&k.scope_end_line.to_string());
            out.push_str(",\"kind\":\"");
            json_escape_into(&mut out, k.guard_kind);
            out.push_str("\"}");
        }
        out.push_str("]}");
    }
    out.push_str("],\"function_summaries\":[");
    for (fi, fs) in all_fns.iter().enumerate() {
        if fi > 0 {
            out.push(',');
        }
        out.push_str("{\"file\":\"");
        json_escape_into(&mut out, &fs.file_path);
        out.push_str("\",\"name\":\"");
        json_escape_into(&mut out, &fs.fn_name);
        out.push_str("\",\"scc_id\":");
        out.push_str(&fs.scc_id.to_string());
        out.push_str(",\"params\":");
        out.push_str(&fs.params.len().to_string());
        out.push_str(",\"param_to_return_mask\":");
        out.push_str(&fs.param_to_return_mask.to_string());
        out.push_str(",\"sanitized_param_mask\":");
        out.push_str(&fs.sanitized_param_mask.to_string());
        out.push_str(",\"sink_param_mask\":");
        out.push_str(&fs.sink_param_mask.to_string());
        out.push_str(",\"returns_taint_source\":");
        out.push_str(if fs.returns_taint_source { "true" } else { "false" });
        out.push('}');
    }
    out.push_str("],\"guarded_variables_count\":");
    out.push_str(&guarded_vars_set.len().to_string());
    out.push('}');
    out
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_python_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_python::LANGUAGE.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_typescript_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_tsx_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_typescript::LANGUAGE_TSX.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_javascript_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_javascript::LANGUAGE.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_go_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_go::LANGUAGE.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_java_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_java::LANGUAGE.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_php_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_php::LANGUAGE_PHP.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}

#[cfg(feature = "treesitter")]
#[no_mangle]
pub extern "C" fn tree_sitter_c_sharp_grammar_abi() -> u32 {
    std::panic::catch_unwind(|| {
        let l: tree_sitter::Language = tree_sitter_c_sharp::LANGUAGE.into();
        l.node_kind_count() as u32
    })
    .unwrap_or(0)
}
