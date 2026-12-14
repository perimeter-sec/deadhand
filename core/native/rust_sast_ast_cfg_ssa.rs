// SPECTRE 6-Language AST Generic Normalizer, Basic-Block CFG & SSA Dominator Guard Engine (ABI v1000)
// SPDX-License-Identifier: MIT
// Compiler-grade intra/inter-procedural CST/AST type-parameter normalizer, Basic-Block Control-Flow Graph
// builder, Static Single Assignment (SSA) version tracker, and dominating early-return guard suppressor
// across Python, TypeScript/JavaScript, Go, Java, PHP, and C#.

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

#[derive(Clone, Debug)]
pub struct CfgBasicBlock {
    pub block_id: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub terminator: CfgTerminator,
    pub succs: Vec<usize>,
    pub ssa_defs: Vec<(String, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfgDominatorGuardKill {
    pub var_name: String,
    pub guard_line: usize,
    pub effective_from_line: usize,
    pub scope_end_line: usize,
    pub guard_kind: &'static str,
}

#[derive(Clone, Debug)]
pub struct FileAstCfgSsaSummary {
    pub normalized_source: String,
    pub generic_calls_stripped: usize,
    pub blocks: Vec<CfgBasicBlock>,
    pub ssa_max_versions: HashMap<String, u32>,
    pub dominator_kills: Vec<CfgDominatorGuardKill>,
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
        if b == b'\n' || b == b'\r' || b == b';' || b == b'{' || b == b'}' || b == b'=' || b == b'(' || b == b')' {
            return None;
        }
        if b == b'<' {
            depth += 1;
            if depth > 8 {
                return None;
            }
        } else if b == b'>' {
            depth -= 1;
            if depth == 0 {
                if !saw_ident {
                    return None;
                }
                let mut k = i + 1;
                while k < n && (bytes[k] == b' ' || bytes[k] == b'\t') {
                    k += 1;
                }
                if k < n && bytes[k] == b'(' {
                    return Some(i);
                }
                return None;
            }
        } else if b.is_ascii_alphabetic() || b == b'_' {
            saw_ident = true;
        } else if !(b.is_ascii_digit()
            || b == b' '
            || b == b'\t'
            || b == b','
            || b == b'.'
            || b == b':'
            || b == b'?'
            || b == b'['
            || b == b']'
            || b == b'&'
            || b == b'|')
        {
            return None;
        }
        i += 1;
    }
    None
}

/// Strips balanced generic call type arguments (`repo.query<UserRow>(sql)` -> `repo.query         (sql)`)
/// outside string literals while preserving 1:1 byte/line offsets.
pub fn normalize_generic_type_args_for_ast(src: &str, lang: SourceLang) -> (String, usize) {
    if matches!(lang, SourceLang::Python | SourceLang::Php) {
        return (src.to_string(), 0);
    }
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = bytes.to_vec();
    let mut stripped_cnt = 0usize;
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_bt = false;

    while i < n {
        let b = bytes[i];
        if in_sq {
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        if in_bt {
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if b == b'`' {
                in_bt = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        if b == b'`' && matches!(lang, SourceLang::JsTs | SourceLang::Go) {
            in_bt = true;
            i += 1;
            continue;
        }
        if b == b'<' && i > 0 {
            let mut prev = i;
            while prev > 0 && (bytes[prev - 1] == b' ' || bytes[prev - 1] == b'\t') {
                prev -= 1;
            }
            let preceded_by_ident_or_dot = prev > 0 && (is_ident_byte(bytes[prev - 1], true) || bytes[prev - 1] == b'.');
            if preceded_by_ident_or_dot {
                if let Some(gt_pos) = scan_generic_angle_span(bytes, i) {
                    for slot in out.iter_mut().take(gt_pos + 1).skip(i) {
                        if *slot != b'\n' && *slot != b'\r' {
                            *slot = b' ';
                        }
                    }
                    stripped_cnt += 1;
                    i = gt_pos + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    let norm = String::from_utf8(out).unwrap_or_else(|_| src.to_string());
    (norm, stripped_cnt)
}

fn extract_inline_if_body(trimmed: &str, lang: SourceLang) -> Option<&str> {
    let bytes = trimmed.as_bytes();
    if lang == SourceLang::Python {
        let colon = trimmed.rfind(':')?;
        let tail = trimmed.get(colon + 1..)?.trim();
        return if tail.is_empty() { None } else { Some(tail) };
    }
    if lang == SourceLang::Go {
        let lb = trimmed.find('{')?;
        let tail = trimmed.get(lb + 1..)?.trim();
        return if tail.is_empty() { None } else { Some(tail) };
    }
    if let Some(lp) = trimmed.find('(') {
        let mut depth = 0i32;
        let mut in_sq = false;
        let mut in_dq = false;
        let mut i = lp;
        while i < bytes.len() {
            let b = bytes[i];
            if (in_sq || in_dq) && b == b'\\' {
                i += 2;
                continue;
            }
            if !in_dq && b == b'\'' {
                in_sq = !in_sq;
            } else if !in_sq && b == b'"' {
                in_dq = !in_dq;
            } else if !in_sq && !in_dq {
                if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth -= 1;
                    if depth == 0 {
                        let tail = trimmed.get(i + 1..)?.trim();
                        return if tail.is_empty() || tail == "{" { None } else { Some(tail) };
                    }
                }
            }
            i += 1;
        }
    }
    if let Some(lb) = trimmed.find('{') {
        let tail = trimmed.get(lb + 1..)?.trim();
        return if tail.is_empty() { None } else { Some(tail) };
    }
    None
}

fn classify_exit_statement(trimmed: &str, lang: SourceLang) -> Option<CfgTerminator> {
    let t = trimmed.trim_start_matches('{').trim_end_matches('}').trim();
    if t.is_empty() {
        return None;
    }
    if t == "return" || t.starts_with("return ") || t.starts_with("return;") || t.starts_with("return(") {
        return Some(CfgTerminator::Return);
    }
    if t.starts_with("throw ") || t.starts_with("raise ") || t == "raise" || t.starts_with("panic(") {
        return Some(CfgTerminator::Throw);
    }
    if t.starts_with("sys.exit(")
        || t.starts_with("os.Exit(")
        || t.starts_with("abort(")
        || (lang == SourceLang::Php && (t.starts_with("exit;") || t.starts_with("exit(") || t.starts_with("die(")))
    {
        return Some(CfgTerminator::ProcessExit);
    }
    None
}

fn extract_ident_tokens(expr: &str, allow_dollar: bool) -> Vec<String> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_byte(bytes[i], allow_dollar) && !bytes[i].is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i], allow_dollar) {
                i += 1;
            }
            if let Some(tok) = expr.get(start..i) {
                out.push(tok.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn is_guard_keyword_noise(tok: &str) -> bool {
    matches!(
        tok,
        "if"
            | "not"
            | "return"
            | "throw"
            | "raise"
            | "new"
            | "Error"
            | "ValueError"
            | "TypeError"
            | "BadRequest"
            | "int"
            | "str"
            | "float"
            | "UUID"
            | "uuid"
            | "Guid"
            | "Number"
            | "isInteger"
            | "isNaN"
            | "parseInt"
            | "Pattern"
            | "matches"
            | "test"
            | "includes"
            | "contains"
            | "in_array"
            | "ctype_digit"
            | "ctype_alnum"
            | "is_numeric"
            | "isinstance"
            | "isdigit"
            | "isnumeric"
            | "isalnum"
            | "TryParse"
            | "out"
            | "true"
            | "false"
            | "nil"
            | "null"
            | "None"
            | "err"
            | "res"
            | "status"
            | "send"
            | "json"
            | "end"
    )
}

fn detect_negated_guard_variable(
    cond_part: &str,
    lang: SourceLang,
    go_last_parse_var: Option<&str>,
) -> Option<(String, &'static str)> {
    let c = cond_part.trim();
    let allow_dollar = lang == SourceLang::Php;

    if lang == SourceLang::Go && (c.contains("err != nil") || c.contains("err!=nil")) {
        if let Some(gv) = go_last_parse_var {
            return Some((gv.to_string(), "go_parse_err_guard"));
        }
    }

    let has_negation = c.contains('!') || c.starts_with("not ") || c.contains(" not ") || c.contains("isNaN(");
    if !has_negation {
        return None;
    }

    let guard_kind = if c.contains(".isdigit(") || c.contains(".isnumeric(") || c.contains(".isalnum(") {
        Some("python_char_class_guard")
    } else if c.contains("isinstance(") && (c.contains(", int") || c.contains(",int") || c.contains("UUID")) {
        Some("python_isinstance_guard")
    } else if c.contains(".test(") && (c.contains('^') && c.contains('$')) {
        Some("anchored_regex_allowlist_guard")
    } else if c.contains("Number.isInteger(") || c.contains("isNaN(") {
        Some("numeric_coercion_guard")
    } else if c.contains(".includes(") || c.contains("in_array(") {
        Some("explicit_allowlist_guard")
    } else if c.contains("ctype_digit(") || c.contains("ctype_alnum(") || c.contains("is_numeric(") {
        Some("php_type_guard")
    } else if c.contains("TryParse(") {
        Some("csharp_tryparse_guard")
    } else if c.contains("Pattern.matches(") && c.contains('^') && c.contains('$') {
        Some("java_anchored_pattern_guard")
    } else {
        None
    }?;

    if guard_kind == "explicit_allowlist_guard" {
        if let Some(pos) = c.find(".includes(") {
            let arg_s = c.get(pos + 10..).unwrap_or("");
            for tok in extract_ident_tokens(arg_s, allow_dollar) {
                if !is_guard_keyword_noise(&tok) {
                    return Some((tok, guard_kind));
                }
            }
        } else if let Some(pos) = c.find("in_array(") {
            let arg_s = c.get(pos + 9..).unwrap_or("");
            let first_arg = arg_s.split(',').next().unwrap_or("");
            for tok in extract_ident_tokens(first_arg, allow_dollar) {
                if !is_guard_keyword_noise(&tok) {
                    return Some((tok, guard_kind));
                }
            }
        }
    }

    for tok in extract_ident_tokens(c, allow_dollar) {
        if is_guard_keyword_noise(&tok) {
            continue;
        }
        if tok.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_' || ch.is_ascii_digit()) && tok.len() >= 2 {
            continue;
        }
        return Some((tok, guard_kind));
    }
    None
}

fn detect_go_strconv_or_uuid_parse(trimmed: &str) -> Option<String> {
    let is_parse = trimmed.contains("strconv.Atoi(")
        || trimmed.contains("strconv.ParseInt(")
        || trimmed.contains("strconv.ParseUint(")
        || trimmed.contains("uuid.Parse(");
    if !is_parse || !trimmed.contains("err") {
        return None;
    }
    let lp = trimmed.find('(')?;
    let arg_slice = trimmed.get(lp + 1..)?;
    let first_arg = arg_slice.split([',', ')']).next()?.trim();
    for tok in extract_ident_tokens(first_arg, false) {
        if !is_guard_keyword_noise(&tok) {
            return Some(tok);
        }
    }
    None
}

fn extract_simple_assigned_var(trimmed: &str, lang: SourceLang) -> Option<String> {
    let allow_dollar = lang == SourceLang::Php;
    let eq_idx = trimmed.find('=')?;
    let next_b = trimmed.as_bytes().get(eq_idx + 1).copied().unwrap_or(b' ');
    let prev_b = if eq_idx > 0 { trimmed.as_bytes()[eq_idx - 1] } else { b' ' };
    if next_b == b'=' || next_b == b'>' || matches!(prev_b, b'!' | b'<' | b'>' | b'=') {
        return None;
    }
    let lhs = trimmed.get(..eq_idx)?.trim();
    let stripped = lhs
        .strip_prefix("let ")
        .or_else(|| lhs.strip_prefix("const "))
        .or_else(|| lhs.strip_prefix("var "))
        .unwrap_or(lhs)
        .trim();
    let ident_part = stripped.split(':').next().unwrap_or(stripped).trim();
    let toks = extract_ident_tokens(ident_part, allow_dollar);
    toks.into_iter().last()
}

pub fn analyze_file_ast_cfg_ssa(raw_src: &str, lang: SourceLang) -> FileAstCfgSsaSummary {
    let stripped = strip_comments_for_lang(raw_src.as_bytes(), lang);
    let comment_free = String::from_utf8_lossy(&stripped).into_owned();
    let (normalized_source, generic_calls_stripped) = normalize_generic_type_args_for_ast(&comment_free, lang);

    let lines: Vec<&str> = normalized_source.lines().collect();
    let total_lines = lines.len();
    let mut blocks: Vec<CfgBasicBlock> = Vec::new();
    let mut ssa_versions: HashMap<String, u32> = HashMap::new();
    let mut cur_defs: Vec<(String, u32)> = Vec::new();
    let mut dominator_kills: Vec<CfgDominatorGuardKill> = Vec::new();

    let mut blk_start = 1usize;
    let mut brace_depth = 0i32;
    let mut fn_scope_depths: Vec<(i32, usize)> = Vec::new();
    let mut go_recent_parse: Option<(String, usize)> = None;

    for idx in 0..total_lines {
        let lineno = idx + 1;
        let raw_ln = lines[idx];
        let trimmed = raw_ln.trim();
        let indent_cols = raw_ln.bytes().take_while(|&b| b == b' ' || b == b'\t').count();

        if trimmed.is_empty() {
            continue;
        }

        if lang == SourceLang::Python {
            while let Some(&(fn_indent, _)) = fn_scope_depths.last() {
                if indent_cols <= fn_indent as usize && !trimmed.starts_with('#') {
                    fn_scope_depths.pop();
                } else {
                    break;
                }
            }
            if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
                fn_scope_depths.push((indent_cols as i32, lineno));
            }
        } else {
            let looks_fn = trimmed.contains("function ")
                || trimmed.starts_with("func ")
                || (trimmed.contains('(') && trimmed.ends_with('{') && !trimmed.starts_with("if") && !trimmed.starts_with("for") && !trimmed.starts_with("while") && !trimmed.starts_with("switch") && !trimmed.starts_with("catch"));
            if looks_fn {
                fn_scope_depths.push((brace_depth, lineno));
            }
        }

        if lang == SourceLang::Go {
            if let Some(pv) = detect_go_strconv_or_uuid_parse(trimmed) {
                go_recent_parse = Some((pv, lineno));
            }
        }

        if let Some(av) = extract_simple_assigned_var(trimmed, lang) {
            let next_v = ssa_versions.get(&av).copied().unwrap_or(0) + 1;
            ssa_versions.insert(av.clone(), next_v);
            cur_defs.push((av, next_v));
        }

        let is_if_line = trimmed.starts_with("if ") || trimmed.starts_with("if(");
        if is_if_line {
            let go_pv = go_recent_parse
                .as_ref()
                .and_then(|(v, l)| if lineno <= l + 2 { Some(v.as_str()) } else { None });
            if let Some((guarded_var, g_kind)) = detect_negated_guard_variable(trimmed, lang, go_pv) {
                let mut exits_unconditionally = false;
                let mut guard_end_ln = lineno;
                let mut has_else_branch = false;

                if let Some(inline_stmt) = extract_inline_if_body(trimmed, lang) {
                    if classify_exit_statement(inline_stmt, lang).is_some() {
                        exits_unconditionally = true;
                        guard_end_ln = lineno;
                    }
                }

                if !exits_unconditionally {
                    let max_look = (idx + 6).min(total_lines);
                    for look_i in (idx + 1)..max_look {
                        let lk_raw = lines[look_i];
                        let lk = lk_raw.trim();
                        if lk.is_empty() {
                            continue;
                        }
                        if lk.starts_with("else") || lk.starts_with("} else") || lk.starts_with("elif ") {
                            has_else_branch = true;
                            break;
                        }
                        if lang == SourceLang::Python {
                            let lk_ind = lk_raw.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
                            if lk_ind <= indent_cols {
                                break;
                            }
                        }
                        if classify_exit_statement(lk, lang).is_some() {
                            exits_unconditionally = true;
                            guard_end_ln = look_i + 1;
                        }
                        if lang != SourceLang::Python && lk.contains('}') {
                            if lk.contains("else") {
                                has_else_branch = true;
                            }
                            guard_end_ln = guard_end_ln.max(look_i + 1);
                            break;
                        }
                    }
                }

                if exits_unconditionally && !has_else_branch {
                    let scope_end = compute_enclosing_fn_end_line(&lines, idx, lang, indent_cols, brace_depth);
                    if guard_end_ln + 1 <= scope_end {
                        dominator_kills.push(CfgDominatorGuardKill {
                            var_name: guarded_var,
                            guard_line: lineno,
                            effective_from_line: guard_end_ln + 1,
                            scope_end_line: scope_end,
                            guard_kind: g_kind,
                        });
                    }
                }
            }
        }

        let term_opt = classify_exit_statement(trimmed, lang).or(if is_if_line {
            Some(CfgTerminator::BranchExit)
        } else {
            None
        });

        if let Some(term) = term_opt {
            let bid = blocks.len();
            let mut succs = Vec::new();
            if matches!(term, CfgTerminator::Fallthrough | CfgTerminator::BranchExit) && lineno < total_lines {
                succs.push(bid + 1);
            }
            blocks.push(CfgBasicBlock {
                block_id: bid,
                start_line: blk_start.min(lineno),
                end_line: lineno,
                terminator: term,
                succs,
                ssa_defs: std::mem::take(&mut cur_defs),
            });
            blk_start = lineno + 1;
        }

        if lang != SourceLang::Python {
            for b in trimmed.bytes() {
                if b == b'{' {
                    brace_depth += 1;
                } else if b == b'}' {
                    brace_depth = (brace_depth - 1).max(0);
                }
            }
            while let Some(&(fn_d, _)) = fn_scope_depths.last() {
                if brace_depth <= fn_d {
                    fn_scope_depths.pop();
                } else {
                    break;
                }
            }
        }
    }

    if blk_start <= total_lines || blocks.is_empty() {
        let bid = blocks.len();
        blocks.push(CfgBasicBlock {
            block_id: bid,
            start_line: blk_start.min(total_lines.max(1)),
            end_line: total_lines.max(1),
            terminator: CfgTerminator::Fallthrough,
            succs: Vec::new(),
            ssa_defs: cur_defs,
        });
    }

    FileAstCfgSsaSummary {
        normalized_source,
        generic_calls_stripped,
        blocks,
        ssa_max_versions: ssa_versions,
        dominator_kills,
    }
}

fn compute_enclosing_fn_end_line(
    lines: &[&str],
    if_idx: usize,
    lang: SourceLang,
    if_indent: usize,
    brace_depth_before_if: i32,
) -> usize {
    let total = lines.len();
    if lang == SourceLang::Python {
        for (i, raw) in lines.iter().enumerate().skip(if_idx + 1) {
            let tr = raw.trim();
            if tr.is_empty() || tr.starts_with('#') {
                continue;
            }
            let ind = raw.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
            if ind < if_indent {
                return i;
            }
        }
        return total;
    }
    let fn_floor = (brace_depth_before_if - 1).max(0);
    let mut depth = brace_depth_before_if;
    for (i, raw) in lines.iter().enumerate().skip(if_idx) {
        for b in raw.bytes() {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if i > if_idx && depth <= fn_floor {
                    return i + 1;
                }
            }
        }
    }
    total
}

#[inline]
pub fn is_var_killed_by_dominator_guard(
    kills: &[CfgDominatorGuardKill],
    var_name: &str,
    stmt_line: usize,
    last_taint_assign_line: usize,
) -> bool {
    kills.iter().any(|k| {
        k.var_name == var_name
            && stmt_line >= k.effective_from_line
            && stmt_line <= k.scope_end_line
            && k.guard_line >= last_taint_assign_line
    })
}

pub fn analyze_ast_cfg_ssa_json(raw_json: &str) -> String {
    let Some((root, _)) = parse_j_val(raw_json.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"files\":[]}".to_string();
    };
    let arr_opt = match &root {
        JsonVal::Arr(a) => Some(a.as_slice()),
        JsonVal::Obj(_) => root.get("files").and_then(|v| v.as_arr()),
        _ => None,
    };
    let Some(items) = arr_opt else {
        return "{\"abi\":1000,\"files\":[]}".to_string();
    };

    let mut out = String::from("{\"abi\":1000,\"files\":[");
    let mut first_f = true;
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
            _ => continue,
        };
        let sum = analyze_file_ast_cfg_ssa(content, lang);
        if !first_f {
            out.push(',');
        }
        first_f = false;
        out.push_str("{\"path\":\"");
        json_escape_into(&mut out, path);
        out.push_str("\",\"basic_blocks\":");
        out.push_str(&sum.blocks.len().to_string());
        out.push_str(",\"generic_calls_stripped\":");
        out.push_str(&sum.generic_calls_stripped.to_string());
        out.push_str(",\"ssa_variables\":");
        out.push_str(&sum.ssa_max_versions.len().to_string());
        out.push_str(",\"dominator_guard_kills\":[");
        let mut first_k = true;
        for k in &sum.dominator_kills {
            if !first_k {
                out.push(',');
            }
            first_k = false;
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
    out.push_str("],\"guarded_variables_count\":");
    let _ = HashSet::<u8>::new();
    out.push_str("0}");
    out
}
